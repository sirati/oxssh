mod dial;

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn reconnect_ox_session_loop(
    base_params: &ConnectParams,
    jump_specs: &[JumpConnectSpec],
    opts: &PrimarySessionOptions,
    session_id: SessionId,
    resume_secret: &ResumeSecret,
    last_acked_offset: u64,
    reconnect_pool: &mut Option<InMemorySessionReconnectPool>,
    current_handoff: Option<SessionHandoffInfo>,
    retry_after: Option<Duration>,
    prefer_tcp_qmux: bool,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
) -> Result<ReconnectLoopOutcome> {
    let mut backoff = if prefer_tcp_qmux || current_handoff.is_some() {
        Duration::ZERO
    } else {
        retry_after.unwrap_or(Duration::from_millis(200))
    };
    let mut attempt = 0u32;
    let mut consecutive_auth_failures = 0u32;

    loop {
        attempt = attempt.saturating_add(1);
        debug!(
            attempt,
            delay_ms = backoff.as_millis() as u64,
            last_acked_offset,
            prefer_tcp_qmux,
            has_handoff = current_handoff.is_some(),
            "reconnecting OxQuic session (pubkey-free session-scoped 0-RTT / 1-RTT SessionResume)"
        );

        if !backoff.is_zero() {
            match wait_reconnect_backoff(
                backoff,
                stdin_rx,
                escape_proc,
                opts.allocate_pty,
                opts.persist_session,
            )
            .await
            {
                BackoffWaitOutcome::Elapsed => {}
                BackoffWaitOutcome::UserDisconnect => {
                    return Ok(ReconnectLoopOutcome::UserDisconnect);
                }
                BackoffWaitOutcome::LocalDetached => {
                    return Ok(ReconnectLoopOutcome::LocalDetached);
                }
            }
        }

        let mut reconnect_params = base_params.clone();
        reconnect_params.handshake_id = None;
        reconnect_params.prebuilt_zero_rtt_envelope = None;
        reconnect_params.forward_secret_zero_rtt_envelopes = None;
        reconnect_params.forward_secret_zero_rtt_builder = None;
        reconnect_params.zero_rtt = None;
        // Strictly disable ALL pubkey / SSH-agent / password / keyboard-interactive auth on
        // live-process reconnect! Reconnect authenticates ONLY via pre-prepared in-memory
        // session-scoped 0-RTT envelopes or 1-RTT `AuthMethodPayload::SessionResume`.
        reconnect_params.auth.pubkey_auth = false;
        reconnect_params.auth.try_agent = false;
        reconnect_params.auth.identity_files.clear();
        reconnect_params.auth.password_auth = false;
        reconnect_params.auth.kbd_interactive_auth = false;
        reconnect_params.auth.session_resume = Some((session_id, resume_secret.clone()));
        if prefer_tcp_qmux {
            reconnect_params.transport_mode = TransportMode::QuicOverUdpMux;
            reconnect_params.udpmux_links = base_params.tcp_companion_links.max(1);
        }

        // Pop ONE pre-generated, pre-solved session-scoped 0-RTT spearhead batch from working
        // memory (ZERO SSH pubkey / 1Password / disk I/O!). If the in-memory pool is exhausted
        // or the peer does not issue session challenges, transparently fall back to 1-RTT
        // `AuthMethodPayload::SessionResume`.
        if opts.zero_rtt
            && let Some(pool) = reconnect_pool.as_mut()
            && let Ok(Some(batch)) = pool.pop_batch()
        {
            diag_debug2!(
                "Using pre-prepared in-memory session-scoped 0-RTT batch ({} remaining, {} spearheads).",
                pool.available_batches(),
                batch.envelopes.len()
            );
            reconnect_params.set_forward_secret_zero_rtt(&batch);
        }

        let oxsshd_delay = if attempt == 1 && !prefer_tcp_qmux && current_handoff.is_some() {
            retry_after.unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        };

        // Run the dial+resume attempt in an abortable spawned task so `Enter ~.` or SIGHUP/SIGTERM
        // cancels reconnect IMMEDIATELY (<1 ms) even if sockets/TLS are stalled!
        let (res_tx, res_rx) =
            oneshot::channel::<Result<(OxQuicClient, SessionResumedInfo, OxSessionStream)>>();
        let resume = dial::ResumeAttempt {
            dial_base_params: base_params.clone(),
            reconnect_params,
            dial_jumps: jump_specs.to_vec(),
            dial_secret: resume_secret.clone(),
            session_id,
            last_acked_offset,
            current_handoff,
            prefer_tcp_qmux,
            oxsshd_delay,
        };
        let dial_task = tokio::spawn(async move {
            let _ = res_tx.send(resume.dial().await);
        });

        let attempt_res = match wait_reconnect_attempt_or_cancel(
            res_rx,
            &dial_task,
            stdin_rx,
            escape_proc,
            opts.allocate_pty,
            opts.persist_session,
        )
        .await
        {
            AttemptWaitOutcome::Finished(res) => res,
            AttemptWaitOutcome::UserDisconnect => {
                dial_task.abort();
                return Ok(ReconnectLoopOutcome::UserDisconnect);
            }
            AttemptWaitOutcome::LocalDetached => {
                dial_task.abort();
                return Ok(ReconnectLoopOutcome::LocalDetached);
            }
        };

        match attempt_res {
            Ok((reconnected, info, stream)) => {
                return Ok(ReconnectLoopOutcome::Connected(reconnected, info, stream));
            }
            Err(OxError::SessionNotFound(msg)) => {
                return Err(OxError::SessionNotFound(format!(
                    "remote session ended during reconnect: {msg}"
                )));
            }
            Err(OxError::PermissionDenied(msg)) => {
                return Err(OxError::PermissionDenied(format!(
                    "remote session rejected reconnect: {msg}"
                )));
            }
            Err(OxError::AuthFailed(msg)) => {
                consecutive_auth_failures = consecutive_auth_failures.saturating_add(1);
                if consecutive_auth_failures >= MAX_SESSION_RESUME_AUTH_RETRIES {
                    return Err(OxError::AuthFailed(format!(
                        "remote session no longer accepts resume token after {consecutive_auth_failures} attempts: {msg}"
                    )));
                }
                warn!(attempt, error = %msg, "session resume rejected; retrying briefly");
            }
            Err(e) => {
                consecutive_auth_failures = 0;
                warn!(attempt, error = %e, "reconnect attempt failed; retrying");
            }
        }

        backoff = if backoff.is_zero() {
            Duration::from_millis(200)
        } else {
            (backoff * 2).min(Duration::from_secs(5))
        };
    }
}
