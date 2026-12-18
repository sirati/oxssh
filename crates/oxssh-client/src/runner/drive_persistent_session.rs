use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_persistent_session(
    active: ActiveOxSession,
    resolved: &ResolvedHostConfig,
    base_params: &ConnectParams,
    jump_specs: &[JumpConnectSpec],
    opts: &PrimarySessionOptions,
    forward_registry: &ForwardRegistryHandle,
    transport_watch_tx: &watch::Sender<ClientTransport>,
    aux_stop_rx: &watch::Receiver<bool>,
    overlay_cleanup: &Arc<OverlayCleanupFlags>,
    persist_all_metadata: impl Fn(SessionId, &ResumeSecret, Option<[u8; 32]>, Option<&str>),
) -> Result<SessionExitOutcome> {
    let ActiveOxSession {
        mut client,
        mut session_stream,
        session_id,
        resume_secret,
        mut server_x25519_pub,
        mut host_key_fingerprint,
        mut stdin_rx,
        escape_ctrl,
        mut resize_rx,
        is_resumed,
        initial_size,
        initial_last_input_seq,
    } = active;
    // Opt-in interactive enhancements (strictly OFF / no-op unless explicitly enabled).
    let mut enhance = InteractiveEnhanceState::new(opts, initial_size)
        .with_overlay_cleanup(Arc::clone(overlay_cleanup));
    enhance
        .on_ox_stream_ready(&client, &mut session_stream, opts, is_resumed)
        .await;

    let mut escape_proc = EscapeProcessor::new(opts.escape_char);
    let mut last_acked_offset: u64 = 0;
    let mut next_input_seq: u64 = initial_last_input_seq.saturating_add(1);
    let mut stdin_eof_sent = opts.stdin_null;
    let mut recent_inputs = RecentInputBuffer::default();
    let mut current_handoff: Option<SessionHandoffInfo> = client.session_handoff(session_id);
    let (handoff_watch_tx, handoff_watch_rx) = watch::channel(current_handoff);
    let mut bytes_sent: u64 = 0;
    let mut bytes_received: u64 = 0;

    // In-memory-only, session-scoped 0-RTT reconnect pool (3 pre-prepared batches x 8 unlinkable
    // spearheads, zero disk writes, zero SSH pubkey / 1Password interaction on reconnect!).
    let mut reconnect_pool = if opts.persist_session && opts.zero_rtt {
        InMemorySessionReconnectPool::new(&resolved.user, session_id, resume_secret.clone()).ok()
    } else {
        None
    };
    let (session_replenish_tx, mut session_replenish_rx) =
        mpsc::channel::<SessionChallengeReplenishItem>(4);
    if let Some(ref pool) = reconnect_pool
        && peer_host_key_binding(client.connection()).is_ok()
    {
        spawn_session_reconnect_replenish(
            client.clone(),
            session_id,
            resume_secret.clone(),
            pool.device_binding(),
            pool.needed_challenges(),
            session_replenish_tx.clone(),
        );
    }

    if opts.stdin_null {
        let _ = session_stream.finish();
    }

    loop {
        if let Some(h) = client.session_handoff(session_id)
            && current_handoff != Some(h)
        {
            current_handoff = Some(h);
            handoff_watch_tx.send_replace(current_handoff);
        }

        let outcome = drive_ox_session_once(
            &client,
            session_id,
            &resume_secret,
            base_params,
            jump_specs,
            session_stream,
            opts,
            forward_registry,
            &mut enhance,
            &mut stdin_rx,
            escape_ctrl.as_ref(),
            &mut resize_rx,
            &mut escape_proc,
            &mut last_acked_offset,
            &mut next_input_seq,
            &mut stdin_eof_sent,
            &mut recent_inputs,
            &mut current_handoff,
            &handoff_watch_tx,
            handoff_watch_rx.clone(),
            &mut bytes_sent,
            &mut bytes_received,
        )
        .await?;

        let (path, retry_after, prefer_tcp_qmux, upgrade) = match outcome {
            OxIoOutcome::Exited(code) => {
                let qstats = client.connection().stats();
                let tx_total = bytes_sent.max(qstats.udp_tx.bytes);
                let rx_total = bytes_received.max(qstats.udp_rx.bytes);
                return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                    code,
                    tx_total,
                    rx_total,
                });
            }
            OxIoOutcome::UserDisconnect => {
                return Ok(SessionExitOutcome::UserDisconnect {
                    already_printed: true,
                });
            }
            OxIoOutcome::LocalDetached => {
                return Ok(SessionExitOutcome::LocalDetached);
            }
            OxIoOutcome::UpgradeTransport(new_udp_client) => {
                match tokio::time::timeout(
                    POST_RECONNECT_SETUP_TIMEOUT,
                    new_udp_client.resume_session(
                        session_id,
                        resume_secret.clone(),
                        last_acked_offset,
                    ),
                )
                .await
                {
                    Ok(Ok((resumed_info, new_stream))) => (
                        ResumePath::Upgraded,
                        None,
                        false,
                        Some((new_udp_client, resumed_info, new_stream)),
                    ),
                    Ok(Err(e)) => {
                        debug!(error = %e, "UDP upgrade resume failed; re-attaching session cleanly");
                        new_udp_client.close();
                        (
                            ResumePath::UpgradeFallback,
                            Some(Duration::ZERO),
                            true,
                            None,
                        )
                    }
                    Err(_) => {
                        debug!("UDP upgrade resume timed out; re-attaching session cleanly");
                        new_udp_client.close();
                        (
                            ResumePath::UpgradeFallback,
                            Some(Duration::ZERO),
                            true,
                            None,
                        )
                    }
                }
            }
            OxIoOutcome::ReconnectNeeded {
                retry_after,
                reason,
                prefer_tcp_qmux,
            } => {
                if !opts.persist_session {
                    let detail = reason.as_deref().unwrap_or("connection lost");
                    return Err(OxError::Transport(format!(
                        "{detail} (session persistence disabled; enable via --persist or `PersistSession yes`)"
                    )));
                }

                // Refresh handoff from client control watch before reconnecting (e.g. if `oxsshd`
                // sent a fresh `SessionHandoff` right alongside `GracefulRestartNotice`).
                if let Some(h) = client.session_handoff(session_id) {
                    current_handoff = Some(h);
                    handoff_watch_tx.send_replace(current_handoff);
                }

                (ResumePath::Reconnected, retry_after, prefer_tcp_qmux, None)
            }
        };
        let (new_client, resumed_info, mut new_stream) = if let Some(upgrade) = upgrade {
            upgrade
        } else {
            drain_session_reconnect_replenish(&mut reconnect_pool, &mut session_replenish_rx);

            match reconnect_ox_session_loop(
                base_params,
                jump_specs,
                opts,
                session_id,
                &resume_secret,
                last_acked_offset,
                &mut reconnect_pool,
                current_handoff,
                retry_after,
                prefer_tcp_qmux,
                &mut stdin_rx,
                &mut escape_proc,
            )
            .await?
            {
                ReconnectLoopOutcome::Connected(c, i, s) => (c, i, s),
                ReconnectLoopOutcome::UserDisconnect => {
                    return Ok(SessionExitOutcome::UserDisconnect {
                        already_printed: true,
                    });
                }
                ReconnectLoopOutcome::LocalDetached => {
                    return Ok(SessionExitOutcome::LocalDetached);
                }
            }
        };
        next_input_seq = next_input_seq.max(resumed_info.last_input_seq.saturating_add(1));
        replay_session_input(&resumed_info, &mut recent_inputs, &mut new_stream, path).await;
        if path == ResumePath::Upgraded {
            info!("upgraded active TCP QMUX session seamlessly back to direct UDP QUIC");
        }
        client.close();
        client = new_client;
        let binding = peer_host_key_binding(client.connection()).ok();
        if path == ResumePath::Upgraded {
            let is_oxsshd = binding.is_some();
            if is_oxsshd && opts.tcp_companion != TcpCompanionMode::No {
                let tcp_addr =
                    SocketAddr::new(client.connection().remote_address().ip(), base_params.port);
                HandshakeRacer::spawn_tcp_companion(client.clone(), tcp_addr, base_params.clone());
            }
        }
        if path == ResumePath::Reconnected {
            server_x25519_pub = client.server_x25519_pub().or(server_x25519_pub);
            host_key_fingerprint = binding
                .as_ref()
                .map(|b| b.fingerprint_sha256.clone())
                .or(host_key_fingerprint);
        }
        if let Some(h) = client.session_handoff(session_id) {
            current_handoff = Some(h);
            handoff_watch_tx.send_replace(current_handoff);
        }
        session_stream = new_stream;

        if path != ResumePath::UpgradeFallback {
            // Replenish ONLY the RAM-only, session-scoped 0-RTT reconnect pool (authenticates
            // with `resume_secret`, never touches disk or SSH pubkey/1Password!). Do NOT call
            // `spawn_zero_rtt_vault_replenish` on a `SessionResume` reconnect!
            drain_session_reconnect_replenish(&mut reconnect_pool, &mut session_replenish_rx);
            if binding.is_some()
                && let Some(ref pool) = reconnect_pool
                && pool.needed_challenges() > 0
            {
                spawn_session_reconnect_replenish(
                    client.clone(),
                    session_id,
                    resume_secret.clone(),
                    pool.device_binding(),
                    pool.needed_challenges(),
                    session_replenish_tx.clone(),
                );
            }
        }
        if path == ResumePath::Reconnected {
            persist_all_metadata(
                session_id,
                &resume_secret,
                server_x25519_pub,
                host_key_fingerprint.as_deref(),
            );
        }
        restore_session_transport(
            &client,
            &mut session_stream,
            opts,
            &mut enhance,
            transport_watch_tx,
            forward_registry,
            aux_stop_rx,
            path == ResumePath::Reconnected && binding.is_some(),
        )
        .await;
    }
}
