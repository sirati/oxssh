use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_udp_upgrade_prober(
    base_params: ConnectParams,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    handoff_watch_rx: watch::Receiver<Option<SessionHandoffInfo>>,
    mut stop_rx: watch::Receiver<bool>,
) -> mpsc::Receiver<OxQuicClient> {
    let (tx, rx) = mpsc::channel::<OxQuicClient>(1);
    tokio::spawn(async move {
        let mut interval = UDP_UPGRADE_INITIAL_INTERVAL;
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(interval) => {}
            }

            if *stop_rx.borrow() {
                break;
            }

            let mut udp_params = base_params.clone();
            udp_params.transport_mode = TransportMode::Quic;
            udp_params.tcp_companion = TcpCompanionMode::No;
            udp_params.handshake_id = None;
            udp_params.prebuilt_zero_rtt_envelope = None;
            udp_params.forward_secret_zero_rtt_envelopes = None;
            udp_params.forward_secret_zero_rtt_builder = None;
            udp_params.zero_rtt = None;
            udp_params.connect_timeout = Duration::from_secs(3);
            udp_params.auth.pubkey_auth = false;
            udp_params.auth.password_auth = false;
            udp_params.auth.kbd_interactive_auth = false;
            udp_params.auth.session_resume = Some((session_id, resume_secret.clone()));

            let handoff = *handoff_watch_rx.borrow();
            let probe_fut = async {
                let mut oxsshd_udp = Box::pin(async {
                    match HandshakeRacer::connect(udp_params).await? {
                        RacedConnection::OxQuic(c) => Ok(c),
                        other => {
                            ClientTransport::from(other).close();
                            Err(OxError::Transport("non-QUIC probe result".into()))
                        }
                    }
                });
                let mut holder_udp = Box::pin(async {
                    if let Some(h) = handoff
                        && !base_params.known_hosts.requires_server_identity()
                        && h.direct_udp_port != 0
                    {
                        let mut hp = DirectHolderConnectParams::from_connect_params(
                            &base_params,
                            h,
                            resume_secret.clone(),
                        );
                        hp.connect_timeout = Duration::from_secs(3);
                        HandshakeRacer::connect_direct_holder_udp_only(hp).await
                    } else {
                        Err(OxError::Transport("no holder direct UDP port".into()))
                    }
                });

                let mut ox_done = false;
                let mut h_done = false;
                let mut holder_winner: Option<OxQuicClient> = None;
                let mut grace: Option<Pin<Box<tokio::time::Sleep>>> = None;

                loop {
                    if ox_done {
                        if let Some(c) = holder_winner.take() {
                            return Some(c);
                        }
                        if h_done {
                            return None;
                        }
                    }
                    tokio::select! {
                        res = &mut oxsshd_udp, if !ox_done => {
                            ox_done = true;
                            if let Ok(c) = res {
                                if let Some(hc) = holder_winner.take() {
                                    hc.close_with_reason(OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE);
                                }
                                return Some(c);
                            }
                        }
                        res = &mut holder_udp, if !h_done => {
                            h_done = true;
                            if let Ok(c) = res {
                                if ox_done {
                                    return Some(c);
                                }
                                holder_winner = Some(c);
                                grace = Some(Box::pin(tokio::time::sleep(Duration::from_millis(120))));
                            }
                        }
                        _ = async {
                            match grace.as_mut() {
                                Some(s) => s.await,
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            grace = None;
                            if let Some(c) = holder_winner.take() {
                                return Some(c);
                            }
                        }
                    }
                }
            };

            let maybe_udp = tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                    None
                }
                c = probe_fut => c,
            };

            if let Some(udp_client) = maybe_udp {
                if tokio::time::timeout(Duration::from_secs(2), udp_client.ping())
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    let _ = tx.send(udp_client).await;
                    break;
                }
                udp_client.close_with_reason(OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE);
            }

            interval = (interval * 2).min(UDP_UPGRADE_MAX_INTERVAL);
        }
    });
    rx
}

pub(super) async fn configure_ox_session_stream(
    stream: &mut OxSessionStream,
    opts: &PrimarySessionOptions,
    pre_enhance: Option<(&OxQuicClient, &mut InteractiveEnhanceState)>,
) -> Result<()> {
    for (k, v) in &opts.env_vars {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
        let _ = stream.set_env(k, v).await;
    }
    if opts.allocate_pty {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        let size = local_window_size().unwrap_or_default();
        diag_debug1!("Requesting pty ({}, {}x{}).", term, size.cols, size.rows);
        stream.request_pty(&term, size, Vec::new()).await?;
        if let Some((client, enhance)) = pre_enhance
            && !opts.is_subsystem
        {
            enhance
                .prepare_nested_host_before_launch(client, opts, size)
                .await;
            enhance.send_stream_controls(client, stream, opts, false).await;
        }
    }
    if opts.is_subsystem {
        let sub = opts
            .command
            .as_deref()
            .ok_or_else(|| OxError::Config("subsystem (-s) requires a subsystem name".into()))?;
        diag_debug1!("Sending subsystem: {}", sub);
        stream.request_subsystem(sub).await?;
    } else if let Some(ref cmd) = opts.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
        stream.request_exec(cmd).await?;
    } else {
        diag_debug1!("Entering interactive session.");
        stream.request_shell().await?;
    }
    Ok(())
}
