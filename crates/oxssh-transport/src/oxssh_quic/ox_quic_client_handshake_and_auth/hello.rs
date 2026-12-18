use super::*;

pub(super) struct NegotiatedHello {
    pub(super) negotiated_caps: Capabilities,
    pub(super) banner: Option<String>,
    pub(super) resumed_session: Option<SessionId>,
    pub(super) sent_zero_rtt: bool,
    pub(super) used_forward_secret_0rtt: bool,
}

pub(super) async fn negotiate(
    conn: &quinn::Connection,
    options: &mut OxHandshakeOptions,
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
    has_fallback_1rtt: bool,
) -> Result<NegotiatedHello> {
    let timeout = options.timeout;
    // Determine whether this attempt carries a forward-secret challenge-pool 0-RTT envelope.
    let mut used_forward_secret_0rtt = false;
    let mut negotiated_pair: Option<(Capabilities, Option<String>, Option<SessionId>)> = None;

    if let Some(ref fs_envelopes) = options.forward_secret_zero_rtt_envelopes
        && !fs_envelopes.is_empty()
    {
        let envelope = fs_envelopes
            .get(options.attempt_idx as usize)
            .cloned()
            .ok_or_else(|| {
                OxError::Protocol(format!(
                    "missing forward-secret 0-RTT envelope for attempt_idx {} (have {})",
                    options.attempt_idx,
                    fs_envelopes.len()
                ))
            })?;

        let hello = OxMessage::ZeroRttChallengeHello {
            version: OXSSH_PROTO_VERSION,
            capabilities: options.capabilities,
            envelope,
        };
        debug!(
            target: "oxssh_diag::d2",
            "Sending forward-secret 0-RTT challenge hello (attempt_idx={})",
            options.attempt_idx
        );
        tokio::time::timeout(timeout, write_message(ctrl_send, &hello))
            .await
            .map_err(|_| OxError::Timeout("timed out writing ZeroRttChallengeHello".into()))??;

        let server_hello = tokio::time::timeout(timeout, read_message(ctrl_recv))
            .await
            .map_err(|_| {
                OxError::Timeout("timed out reading ServerHello after ZeroRttChallengeHello".into())
            })??;

        validate_server_hello(&server_hello, options.capabilities)?;
        match server_hello {
            OxMessage::ServerHello {
                accepted: true,
                capabilities,
                banner,
                resumed_session,
                ..
            } => {
                used_forward_secret_0rtt = true;
                negotiated_pair = Some((capabilities, banner, resumed_session));
            }
            OxMessage::ServerHello {
                accepted: false,
                duplicate_winner: true,
                ..
            } => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"benign duplicate",
                );
                return Err(OxError::DuplicateHandshake);
            }
            OxMessage::ServerHello {
                accepted: false,
                duplicate_winner: false,
                banner,
                ..
            } => {
                let reason = banner.unwrap_or_else(|| "0-RTT challenge rejected by server".into());
                let lower = reason.to_ascii_lowercase();
                if lower.contains("replay") || lower.contains("expired") {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                        b"0-RTT challenge replay rejected",
                    );
                    return Err(OxError::ReplayRejected(reason));
                }
                if !has_fallback_1rtt {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        b"0-RTT challenge rejected",
                    );
                    return Err(OxError::AuthFailed(reason));
                }
                // Try seamless same-connection 1-RTT fallback (`ClientHello` on the same
                // control stream). If the server stayed open (`UnknownOrBurned`), this avoids
                // a reconnect; if the server closed (`InvalidEnvelope` after host key
                // rotation), we propagate `AuthFailed` so `HandshakeRacer` retries in 1-RTT.
                debug!(%reason, "forward-secret 0-RTT unavailable; attempting 1-RTT ClientHello fallback");
            }
            other => {
                return Err(OxError::Protocol(format!(
                    "expected ServerHello after ZeroRttChallengeHello, got {other:?}"
                )));
            }
        }
    }

    let mut sent_zero_rtt = used_forward_secret_0rtt;
    let (negotiated_caps, banner, resumed_session) = if let Some(pair) = negotiated_pair {
        pair
    } else {
        // Standard `ClientHello` (or same-connection 1-RTT fallback after `UnknownOrBurned`).
        let fallback_mode = options
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_some_and(|v| !v.is_empty());
        let zero_rtt_env = if fallback_mode {
            None
        } else if let Some(prebuilt) = options.prebuilt_zero_rtt_envelope.take() {
            Some(prebuilt)
        } else if let Some(ref spec) = options.zero_rtt {
            Some(spec.seal_for_attempt(
                options.handshake_id,
                options.attempt_idx,
                &options.auth.username,
                now_unix_ms(),
            )?)
        } else {
            None
        };
        sent_zero_rtt = zero_rtt_env.is_some();

        let hello = OxMessage::ClientHello {
            version: OXSSH_PROTO_VERSION,
            handshake_id: options.handshake_id,
            attempt_idx: options.attempt_idx,
            username: options.auth.username.clone(),
            capabilities: options.capabilities,
            zero_rtt: zero_rtt_env,
        };
        tokio::time::timeout(timeout, write_message(ctrl_send, &hello))
            .await
            .map_err(|_| OxError::Timeout("timed out writing ClientHello".into()))??;

        let server_hello = tokio::time::timeout(timeout, read_message(ctrl_recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading ServerHello".into()))??;

        validate_server_hello(&server_hello, options.capabilities)?;
        match server_hello {
            OxMessage::ServerHello {
                accepted: false,
                duplicate_winner: true,
                ..
            } => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"benign duplicate",
                );
                return Err(OxError::DuplicateHandshake);
            }
            OxMessage::ServerHello {
                accepted: false,
                duplicate_winner: false,
                banner,
                ..
            } => {
                let reason = banner.unwrap_or_else(|| "handshake rejected by server".into());
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                    b"handshake rejected",
                );
                let lower = reason.to_ascii_lowercase();
                if lower.contains("replay") || lower.contains("expired") {
                    return Err(OxError::ReplayRejected(reason));
                }
                return Err(OxError::AuthFailed(reason));
            }
            OxMessage::ServerHello {
                accepted: true,
                capabilities,
                banner,
                resumed_session,
                ..
            } => (capabilities, banner, resumed_session),
            other => {
                return Err(OxError::Protocol(format!(
                    "expected ServerHello, got {other:?}"
                )));
            }
        }
    };

    Ok(NegotiatedHello {
        negotiated_caps,
        banner,
        resumed_session,
        sent_zero_rtt,
        used_forward_secret_0rtt,
    })
}
