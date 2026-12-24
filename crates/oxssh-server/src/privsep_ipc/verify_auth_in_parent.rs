use super::*;

mod interactive;

pub(super) async fn verify_auth_in_parent(
    cfg: &InProcessPrivsepConfig,
    server_cfg: &ServerConfig,
    username: &str,
    peer_addr: SocketAddr,
    method: PrivsepAuthMethod,
) -> Result<VerifyAuthOutcome> {
    let peer_ip = peer_addr.ip();

    match method {
        PrivsepAuthMethod::PublicKeyProbe {
            public_key_openssh,
            certificate_openssh,
        } => {
            let verifier_res = resolve_authorized_keys_verifier(
                server_cfg,
                &cfg.overrides,
                username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await;
            let presented_str = certificate_openssh
                .as_deref()
                .unwrap_or(&public_key_openssh);
            let parsed_res = parse_openssh_pubkey(presented_str);
            let (ok, eff_opt) = match (&verifier_res, &parsed_res) {
                (Ok((verifier, eff)), Ok(presented)) => {
                    let policy_ok = eff.login_allowed & eff.pubkey_authentication;
                    let authz_ok = verifier
                        .authorize(username, presented, peer_ip)
                        .and_then(|perms| {
                            enforce_root_forced_command_policy(username, eff, &perms)?;
                            Ok(perms)
                        })
                        .is_ok();
                    (policy_ok & authz_ok, Some(Box::new(eff.clone())))
                }
                (Ok((_, eff)), Err(e)) => {
                    tracing::debug!(user = %username, %peer_ip, error = %e, "privsep pubkey probe parse failed");
                    (false, Some(Box::new(eff.clone())))
                }
                (Err(e), _) => {
                    tracing::debug!(user = %username, %peer_ip, error = %e, "privsep pubkey probe resolver failed");
                    (false, None)
                }
            };
            Ok(VerifyAuthOutcome {
                exec_grant: None,
                accepted: false,
                probe_ok: ok,
                message: if ok {
                    "public key probe accepted".into()
                } else {
                    GENERIC_AUTH_FAILED_MSG.into()
                },
                permissions: None,
                effective: eff_opt,
                challenge: None,
            })
        }
        PrivsepAuthMethod::PublicKey {
            public_key_openssh,
            certificate_openssh,
            signature_blob,
            exporter_secret,
        } => {
            // Always resolve verifier, parse presented key, check authorization & root policy,
            // AND execute `verify_tls_binding` (using fixed dummy Ed25519 key + dummy transcript
            // if key parsing fails) without early returns.
            let verifier_res = resolve_authorized_keys_verifier(
                server_cfg,
                &cfg.overrides,
                username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await;
            let presented_str = certificate_openssh
                .as_deref()
                .unwrap_or(&public_key_openssh);
            let parsed_res = parse_openssh_pubkey(presented_str);

            let (policy_ok, authz_res, eff_opt) = match (&verifier_res, &parsed_res) {
                (Ok((verifier, eff)), Ok(presented)) => {
                    let pol = eff.login_allowed & eff.pubkey_authentication;
                    let res = verifier
                        .authorize(username, presented, peer_ip)
                        .and_then(|perms| {
                            enforce_root_forced_command_policy(username, eff, &perms)?;
                            Ok(perms)
                        });
                    (pol, res, Some(Box::new(eff.clone())))
                }
                (Ok((_, eff)), Err(e)) => (
                    eff.login_allowed & eff.pubkey_authentication,
                    Err(OxError::AuthFailed(e.to_string())),
                    Some(Box::new(eff.clone())),
                ),
                (Err(e), _) => (false, Err(OxError::AuthFailed(e.to_string())), None),
            };

            let sig_res = match &parsed_res {
                Ok(presented) => verify_tls_binding(
                    presented,
                    &exporter_secret,
                    cfg.host_key.fingerprint_sha256(),
                    username,
                    &signature_blob,
                ),
                Err(_) => {
                    let dummy_pk = dummy_ed25519_public_key();
                    let dummy_sig = dummy_tls_binding_signature();
                    let _ = std::hint::black_box(verify_tls_binding(
                        &dummy_pk,
                        &[0u8; 32],
                        "SHA256:dummy",
                        "dummy",
                        &dummy_sig,
                    ));
                    Err(OxError::AuthFailed("invalid public key".into()))
                }
            };

            let key_ok = parsed_res.is_ok();
            let authz_ok = authz_res.is_ok();
            let sig_ok = sig_res.is_ok() && parsed_res.as_ref().is_ok_and(|key| {
                authz_res.as_ref().is_ok_and(|p| p.accepts_verified_sshsig(key, &signature_blob))
            });
            let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

            if all_ok {
                let Ok(perms) = authz_res else {
                    unreachable!("all_ok implies authz_res is Ok");
                };
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: true,
                    probe_ok: false,
                    message: "public key authenticated".into(),
                    permissions: Some(WireAuthorizedPermissions::from(&perms)),
                    effective: eff_opt,
                    challenge: None,
                })
            } else {
                tracing::debug!(
                    user = %username,
                    %peer_ip,
                    policy_ok,
                    parse_err = ?parsed_res.err(),
                    authz_err = ?authz_res.err(),
                    sig_err = ?sig_res.err(),
                    "privsep public key auth rejected"
                );
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    permissions: None,
                    effective: eff_opt,
                    challenge: None,
                })
            }
        }
        PrivsepAuthMethod::ZeroRttFresh {
            public_key_openssh,
            signature_blob,
            handshake_id,
            attempt_idx,
            timestamp_ms,
            client_nonce,
            auth_secret,
        } => {
            // Always resolve verifier, parse presented key, check authorization & root policy,
            // AND execute `verify_zero_rtt_fresh_bound` (strictly bound to `auth_secret` from
            // the live TLS 1.3 handshake, using dummy key+sig on parse error) with no early returns.
            let verifier_res = resolve_authorized_keys_verifier(
                server_cfg,
                &cfg.overrides,
                username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await;
            let parsed_res = parse_openssh_pubkey(&public_key_openssh);

            let (policy_ok, authz_res, eff_opt) = match (&verifier_res, &parsed_res) {
                (Ok((verifier, eff)), Ok(presented)) => {
                    let pol = eff.login_allowed & eff.pubkey_authentication;
                    let res = verifier
                        .authorize(username, presented, peer_ip)
                        .and_then(|perms| {
                            enforce_root_forced_command_policy(username, eff, &perms)?;
                            Ok(perms)
                        });
                    (pol, res, Some(Box::new(eff.clone())))
                }
                (Ok((_, eff)), Err(e)) => (
                    eff.login_allowed & eff.pubkey_authentication,
                    Err(OxError::AuthFailed(e.to_string())),
                    Some(Box::new(eff.clone())),
                ),
                (Err(e), _) => (false, Err(OxError::AuthFailed(e.to_string())), None),
            };

            let sig_res = match &parsed_res {
                Ok(presented) => verify_zero_rtt_fresh_bound(
                    presented,
                    handshake_id,
                    attempt_idx,
                    timestamp_ms,
                    &client_nonce,
                    &cfg.host_key.x25519_public_bytes(),
                    username,
                    &auth_secret,
                    &signature_blob,
                ),
                Err(_) => {
                    let dummy_pk = dummy_ed25519_public_key();
                    let dummy_sig = dummy_zero_rtt_fresh_bound_signature();
                    let _ = std::hint::black_box(verify_zero_rtt_fresh_bound(
                        &dummy_pk,
                        HandshakeId([0u8; 16]),
                        0,
                        0,
                        &[0u8; 16],
                        &[0u8; 32],
                        "dummy",
                        &[0u8; 32],
                        &dummy_sig,
                    ));
                    Err(OxError::AuthFailed("invalid public key".into()))
                }
            };

            let key_ok = parsed_res.is_ok();
            let authz_ok = authz_res.is_ok();
            let sig_ok = sig_res.is_ok()
                && parsed_res.as_ref().is_ok_and(|key| {
                    authz_res
                        .as_ref()
                        .is_ok_and(|p| p.accepts_verified_sshsig(key, &signature_blob))
                });
            let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

            if all_ok {
                let Ok(perms) = authz_res else {
                    unreachable!("all_ok implies authz_res is Ok");
                };
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: true,
                    probe_ok: false,
                    message: "0-RTT fresh connect authenticated".into(),
                    permissions: Some(WireAuthorizedPermissions::from(&perms)),
                    effective: eff_opt,
                    challenge: None,
                })
            } else {
                tracing::debug!(
                    user = %username,
                    %peer_ip,
                    policy_ok,
                    parse_err = ?parsed_res.err(),
                    authz_err = ?authz_res.err(),
                    sig_err = ?sig_res.err(),
                    "privsep 0-RTT fresh auth rejected"
                );
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                    permissions: None,
                    effective: eff_opt,
                    challenge: None,
                })
            }
        }
        PrivsepAuthMethod::Password { password } => {
            interactive::password(cfg, server_cfg, username, peer_ip, password).await
        }
        PrivsepAuthMethod::InteractiveExchange { .. } => Err(OxError::Protocol(
            "interactive continuation outside parent registry".into(),
        )),
        PrivsepAuthMethod::KeyboardInteractive { responses } => {
            interactive::keyboard_interactive(cfg, server_cfg, username, peer_ip, responses).await
        }
    }
}
