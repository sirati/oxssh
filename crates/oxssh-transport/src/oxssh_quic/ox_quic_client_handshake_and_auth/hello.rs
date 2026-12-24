use super::*;

pub(super) struct NegotiatedHello {
    pub(super) negotiated_caps: Capabilities,
    pub(super) banner: Option<String>,
    pub(super) resumed_session: Option<SessionId>,
    pub(super) sent_zero_rtt: bool,
    pub(super) used_forward_secret_0rtt: bool,
    pub(super) auth_key_fingerprint: Option<String>,
}

pub(super) async fn negotiate(
    conn: &quinn::Connection,
    options: &mut OxHandshakeOptions,
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
    has_fallback_1rtt: bool,
) -> Result<NegotiatedHello> {
    let timeout = options.timeout;
    // Determine whether this attempt carries a forward-secret challenge-pool 0-RTT envelope
    // (either pre-sealed SessionReconnect spearheads or live post-TLS GeneralLogin builder).
    let mut used_forward_secret_0rtt = false;
    let mut fs_attempted = false;
    let mut auth_key_fingerprint: Option<String> = None;
    let mut negotiated_pair: Option<(Capabilities, Option<String>, Option<SessionId>)> = None;

    let fs_envelope: Option<Vec<u8>> = if let Some(ref fs_envelopes) =
        options.forward_secret_zero_rtt_envelopes
        && !fs_envelopes.is_empty()
    {
        Some(
            fs_envelopes
                .get(options.attempt_idx as usize)
                .cloned()
                .ok_or_else(|| {
                    OxError::Protocol(format!(
                        "missing forward-secret 0-RTT envelope for attempt_idx {} (have {})",
                        options.attempt_idx,
                        fs_envelopes.len()
                    ))
                })?,
        )
    } else if let Some(builder) = options.forward_secret_zero_rtt_builder.take() {
        let host_fp = peer_host_key_binding(conn)?.fingerprint_sha256;
        let tls_auth_secret = export_oxssh_auth_secret(conn)?;
        match builder(
            host_fp,
            options.auth.username.clone(),
            options.attempt_idx,
            tls_auth_secret,
        )
        .await
        {
            Ok(Some(sealed)) => {
                options.handshake_id = sealed.handshake_id;
                auth_key_fingerprint = sealed.auth_key_fingerprint;
                Some(sealed.envelope)
            }
            Ok(None) => None,
            Err(e) => {
                if !has_fallback_1rtt {
                    return Err(e);
                }
                debug!(error = %e, "deferred forward-secret 0-RTT sealing skipped; proceeding with 1-RTT");
                None
            }
        }
    } else {
        None
    };

    if let Some(envelope) = fs_envelope {
        fs_attempted = true;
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
                // control stream). Generate a fresh handshake_id so the fallback ClientHello
                // never collides with any prior attempt.
                let mut fresh_hid = [0u8; 16];
                rand::rng().fill_bytes(&mut fresh_hid);
                options.handshake_id = HandshakeId(fresh_hid);
                auth_key_fingerprint = None;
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
        // Standard `ClientHello` (or same-connection 1-RTT fallback after `UnknownOrBurned` /
        // `InvalidClientSignature`).
        let zero_rtt_env = if fs_attempted {
            None
        } else if let Some(prebuilt) = options.prebuilt_zero_rtt_envelope.take() {
            Some(prebuilt)
        } else if let Some(ref spec) = options.zero_rtt {
            let tls_auth_secret = export_oxssh_auth_secret(conn)?;
            if let ZeroRttClientIntent::FreshConnect { private_key, .. } = &spec.intent {
                auth_key_fingerprint = Some(ssh_fingerprint_sha256(private_key.public_key()));
            }
            Some(spec.seal_for_attempt_bound(
                options.handshake_id,
                options.attempt_idx,
                &options.auth.username,
                now_unix_ms(),
                &tls_auth_secret,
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
        auth_key_fingerprint,
    })
}
