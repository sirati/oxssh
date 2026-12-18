//! One cancellable resume attempt. Dial candidates in parallel, then resume on one connection.

use super::*;

pub(super) struct ResumeAttempt {
    pub(super) dial_base_params: ConnectParams,
    pub(super) reconnect_params: ConnectParams,
    pub(super) dial_jumps: Vec<JumpConnectSpec>,
    pub(super) dial_secret: ResumeSecret,
    pub(super) session_id: SessionId,
    pub(super) last_acked_offset: u64,
    pub(super) current_handoff: Option<SessionHandoffInfo>,
    pub(super) prefer_tcp_qmux: bool,
    pub(super) oxsshd_delay: Duration,
}

impl ResumeAttempt {
    pub(super) async fn dial(self) -> Result<(OxQuicClient, SessionResumedInfo, OxSessionStream)> {
        let Self {
            dial_base_params,
            reconnect_params,
            dial_jumps,
            dial_secret,
            session_id,
            last_acked_offset,
            current_handoff,
            prefer_tcp_qmux,
            oxsshd_delay,
        } = self;
        // Read-only transport connect + auth (NEVER sends `SessionResume` while racing!).
        let dial_oxsshd = {
            let p = reconnect_params;
            let jumps = dial_jumps.clone();
            async move {
                if !oxsshd_delay.is_zero() {
                    tokio::time::sleep(oxsshd_delay).await;
                }
                let raced = if jumps.is_empty() {
                    HandshakeRacer::connect(p).await?
                } else {
                    HandshakeRacer::connect_with_proxy_jump(&jumps, p).await?
                };
                match raced {
                    RacedConnection::OxQuic(reconnected) => Ok(reconnected),
                    other => {
                        ClientTransport::from(other).close();
                        Err(OxError::Transport(
                            "reconnected over non-QUIC transport; need oxssh/1 resume".into(),
                        ))
                    }
                }
            }
        };

        let resume_single =
            |source: &'static str, reconnected: OxQuicClient, secret: ResumeSecret| async move {
                match reconnected
                    .resume_session(session_id, secret, last_acked_offset)
                    .await
                {
                    Ok((info, stream)) => {
                        if source == "holder" {
                            info!(
                                session_id = %session_id,
                                tcp_qmux = reconnected.is_tcp_qmux(),
                                "zero-drop handoff succeeded directly to detached --session-holder"
                            );
                        }
                        Ok((reconnected, info, stream))
                    }
                    Err(e) => {
                        reconnected.close();
                        Err(e)
                    }
                }
            };

        if dial_jumps.is_empty()
            && !dial_base_params.known_hosts.requires_server_identity()
            && let Some(handoff) = current_handoff
        {
            let holder_params = DirectHolderConnectParams::from_connect_params(
                &dial_base_params,
                handoff,
                dial_secret.clone(),
            );
            let (win_tx, mut win_rx) = mpsc::channel::<(&'static str, Result<OxQuicClient>)>(2);
            let h_tx = win_tx.clone();
            let h_task = tokio::spawn(async move {
                let res = if prefer_tcp_qmux {
                    HandshakeRacer::connect_direct_holder_tcp_only(holder_params).await
                } else {
                    HandshakeRacer::connect_direct_holder(holder_params).await
                };
                let _ = h_tx.send(("holder", res)).await;
            });
            let o_task = tokio::spawn(async move {
                let res = dial_oxsshd.await;
                let _ = win_tx.send(("oxsshd", res)).await;
            });

            let mut last_err: Option<OxError> = None;
            let mut winner: Option<(&'static str, OxQuicClient)> = None;
            while let Some((source, res)) = win_rx.recv().await {
                match res {
                    Ok(client) => {
                        winner = Some((source, client));
                        break;
                    }
                    Err(e) => {
                        debug!(source, error = %e, "reconnect transport candidate failed");
                        last_err = Some(e);
                    }
                }
            }
            h_task.abort();
            o_task.abort();

            // Drain any losing transport that finished right before abort so we never leak
            // an idle connection (and can fall back to it cleanly if the winner fails resume).
            let mut backup: Option<(&'static str, OxQuicClient)> = None;
            while let Ok((src, res)) = win_rx.try_recv() {
                if let Ok(c) = res
                    && let Some((_, prev)) = backup.replace((src, c))
                {
                    prev.close();
                }
            }

            // Send `SessionResume` strictly ONCE on the chosen winning transport.
            match winner {
                Some((source, client)) => {
                    match resume_single(source, client, dial_secret.clone()).await {
                        Ok(triple) => {
                            if let Some((_, b)) = backup {
                                b.close();
                            }
                            Ok(triple)
                        }
                        Err(first_err) => {
                            if let Some((b_src, b_client)) = backup {
                                debug!(
                                    source,
                                    error = %first_err,
                                    backup = b_src,
                                    "primary reconnect resume failed; trying ready backup transport"
                                );
                                resume_single(b_src, b_client, dial_secret).await
                            } else {
                                Err(first_err)
                            }
                        }
                    }
                }
                None => {
                    if let Some((_, b)) = backup {
                        b.close();
                    }
                    Err(last_err.unwrap_or_else(|| {
                        OxError::Transport("direct holder and oxsshd reconnect both failed".into())
                    }))
                }
            }
        } else {
            match dial_oxsshd.await {
                Ok(client) => resume_single("oxsshd", client, dial_secret).await,
                Err(e) => Err(e),
            }
        }
    }
}
