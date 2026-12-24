use super::*;

mod authenticate;

pub(super) async fn handle_direct_holder_connection(
    conn: quinn::Connection,
    ddos: DdosHandle,
    cfg: DirectSurvivalConfig,
    endpoint_info: DirectSurvivalEndpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let auth_fut = authenticate::authenticate(&conn, &ddos, &cfg);
    let (negotiated_caps, mut ctrl_send, mut ctrl_recv) =
        tokio::time::timeout(DIRECT_LOGIN_GRACE, auth_fut)
            .await
            .map_err(|_| {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"login grace timeout",
                );
                OxError::Timeout("direct survival login grace expired".into())
            })??;

    // Refresh SessionHandoff on the direct connection's control stream.
    let _ = write_message(
        &mut ctrl_send,
        &OxMessage::SessionHandoff {
            session_id: cfg.session_id,
            direct_udp_port: endpoint_info.direct_udp_port,
            direct_tcp_port: endpoint_info.direct_tcp_port,
            holder_cert_sha256: endpoint_info.holder_cert_sha256,
        },
    )
    .await;

    // Dedicated cancel-safe control reader so `read_message` is never dropped mid-frame.
    let (ctrl_in_tx, mut ctrl_in_rx) = tokio::sync::mpsc::channel::<Result<OxMessage>>(64);
    let ctrl_reader_task = tokio::spawn(async move {
        loop {
            let res = read_message(&mut ctrl_recv).await;
            let stop = res.is_err();
            if ctrl_in_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_ctrl = ctrl_in_rx.recv() => {
                let Some(ctrl_msg) = maybe_ctrl else { break; };
                match ctrl_msg {
                    Ok(OxMessage::Ping { id, sent_ms }) => {
                        if write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(OxMessage::SessionListRequest) => {
                        let sessions = match cfg.handle.info().await {
                            Ok(info) => vec![info.to_summary()],
                            Err(_) => Vec::new(),
                        };
                        if write_message(&mut ctrl_send, &OxMessage::SessionListResponse { sessions })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(OxMessage::SessionEnd { session_id }) => {
                        if session_id == cfg.session_id {
                            let _ = cfg.handle.terminate().await;
                        }
                    }
                    Ok(OxMessage::KeystrokeChaff { .. }) | Ok(OxMessage::RedundancyFeedback { .. }) => {}
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            bi = conn.accept_bi() => {
                let (mut send, mut recv) = match bi {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let handle = cfg.handle.clone();
                let expected_sid = cfg.session_id;
                let default_cwd = cfg.default_cwd.clone();
                let conn_c = conn.clone();
                tokio::spawn(async move {
                    match read_message(&mut recv).await {
                        Ok(OxMessage::SessionResume {
                            session_id,
                            resume_secret,
                            last_acked_offset,
                        }) => {
                            if session_id != expected_sid {
                                let _ = write_message(
                                    &mut send,
                                    &OxMessage::ErrorNotice {
                                        code: 404,
                                        message: "unknown session on direct holder".into(),
                                    },
                                )
                                .await;
                                let _ = send.finish();
                                return;
                            }
                            let _ = send.set_priority(StreamPriority::Shell.as_i32());
                            let att = match handle
                                .attach(AttachAuth::ResumeSecret(resume_secret), last_acked_offset)
                                .await
                            {
                                Ok(a) => a,
                                Err(err) => {
                                    let _ = write_message(
                                        &mut send,
                                        &OxMessage::ErrorNotice {
                                            code: 403,
                                            message: err.to_string(),
                                        },
                                    )
                                    .await;
                                    let _ = send.finish();
                                    return;
                                }
                            };

                            if write_message(
                                &mut send,
                                &OxMessage::SessionResumed {
                                    session_id,
                                    replay_from_offset: att.replay_from_offset(),
                                    truncated: att.truncated(),
                                    last_input_seq: att.last_input_seq().unwrap_or(0),
                                },
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }

                            let initial_snap = att.snapshot_terminal().await.ok().flatten();
                            let is_pty = initial_snap.is_some();
                            let initial_size = initial_snap
                                .as_ref()
                                .map(|s| WindowSize {
                                    cols: u32::from(s.cols),
                                    rows: u32::from(s.rows),
                                    pixel_width: 0,
                                    pixel_height: 0,
                                })
                                .unwrap_or_default();

                            let screen_diff_enabled = false;

                            let stats = conn_c.stats().path;
                            let rtt_ms = stats.rtt.as_millis().min(u128::from(u32::MAX)) as u32;
                            let loss_ppm = stats
                                .lost_packets
                                .saturating_mul(1_000_000)
                                .checked_div(stats.sent_packets)
                                .unwrap_or(0)
                                .min(1_000_000) as u32;
                            let bw_tier = BandwidthTier::from_metrics(rtt_ms, loss_ppm);

                            let assist_cfg = ShellAssistSessionConfig {
                                is_pty,
                                initial_size,
                                shell_assist_enabled: false,
                                nested_passthrough_enabled: false,
                                max_history: 1000,
                                default_cwd,
                                user_home_dir: None,
                                user_uid: None,
                                user_gid: None,
                                enable_zstd: negotiated_caps.zstd_compression,
                                bandwidth_tier: bw_tier,
                            };

                            let mut assist = ShellAssistController::new(assist_cfg);
                            assist.set_allow_screen_diff(negotiated_caps.screen_diff);
                            let _ = assist
                                .set_allow_local_shell_assist(negotiated_caps.shell_assist);
                            let _ = assist.set_local_screen_diff_active(screen_diff_enabled);

                            bridge_ox_session_attachment_shifted(
                                att,
                                send,
                                recv,
                                negotiated_caps.zstd_compression,
                                true,
                                0,
                                assist,
                                true,
                                screen_diff_enabled,
                            )
                            .await;
                        }
                        Ok(other) => {
                            warn!(?other, "unsupported stream message on direct survival holder");
                            let _ = write_message(
                                &mut send,
                                &OxMessage::ChannelResponse {
                                    ok: false,
                                    bound_port: None,
                                    message: "direct survival endpoint only serves SessionResume".into(),
                                },
                            )
                            .await;
                            let _ = send.finish();
                        }
                        Err(_) => {}
                    }
                });
            }
        }
    }

    ctrl_reader_task.abort();
    let _ = ctrl_send.finish();
    Ok(())
}
