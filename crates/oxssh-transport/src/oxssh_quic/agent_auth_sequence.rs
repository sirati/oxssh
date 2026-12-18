use super::*;

/// Authenticate over `oxssh/1` using identities exposed by a local SSH agent
/// (OpenSSH `ssh-agent`, 1Password agent, hardware token agents, Windows named pipe).
///
/// Always sends `PublicKeyProbe` first so multi-key agents only sign (or prompt for)
/// the exact key the server authorizes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn try_agent_auth_sequence(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    username: &str,
    agent_spec: &AgentConnectSpec,
    identities_only: bool,
    identity_files: &[PathBuf],
    explicit_certs: &[Certificate],
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
) -> Result<Option<OxAuthOutcome>> {
    debug!(
        target: "oxssh_diag::d1",
        "Trying SSH agent ({})",
        describe_ox_agent_spec(agent_spec)
    );
    let mut agent = match connect_agent_client(agent_spec).await {
        Ok(a) => a,
        Err(e) => {
            debug!(
                target: "oxssh_diag::d2",
                "SSH agent unavailable for oxssh/1 auth ({})",
                e
            );
            return Ok(None);
        }
    };

    let identities = match agent.request_identities().await {
        Ok(ids) => ids,
        Err(e) => {
            debug!(
                target: "oxssh_diag::d2",
                "Failed to list SSH agent identities for oxssh/1 auth ({})",
                e
            );
            return Ok(None);
        }
    };
    debug!(
        target: "oxssh_diag::d2",
        "SSH agent returned {} identity(ies)",
        identities.len()
    );

    let allowed_pubkeys: Option<Vec<PublicKey>> = if identities_only && !identity_files.is_empty() {
        let mut allowed = Vec::new();
        for p in identity_files {
            let pub_path = PathBuf::from(format!("{}.pub", p.display()));
            if let Ok(pk) = load_public_key(&pub_path) {
                allowed.push(pk);
            } else if let Ok(pk) = load_public_key(p) {
                allowed.push(pk);
            }
        }
        Some(allowed)
    } else {
        None
    };

    let signed_data = tls_binding_signed_data(exporter_secret, host_key_fp, username)?;

    for (idx, identity) in identities.into_iter().enumerate() {
        let pubkey = identity.public_key();
        let alg = pubkey.algorithm().to_string();
        let fp = ssh_fingerprint_sha256(&pubkey);
        let comment = pubkey.comment();
        let label = if comment.is_empty() {
            "agent".to_owned()
        } else {
            comment.to_string()
        };
        if let Some(ref allowed) = allowed_pubkeys
            && !allowed.iter().any(|a| a.key_data() == pubkey.key_data())
        {
            debug!(
                target: "oxssh_diag::d2",
                "Agent key #{}: {} {} comment=\"{}\" (skipped: IdentitiesOnly=yes)",
                idx + 1,
                alg,
                fp,
                comment
            );
            continue;
        }
        if let Err(e) = validate_public_key(&pubkey) {
            debug!(
                target: "oxssh_diag::d2",
                "Agent key #{}: {} {} comment=\"{}\" (skipped: {})",
                idx + 1,
                alg,
                fp,
                comment,
                e
            );
            continue;
        }
        debug!(
            target: "oxssh_diag::d2",
            "Agent key #{}: {} {} comment=\"{}\" (queued)",
            idx + 1,
            alg,
            fp,
            comment
        );

        // Try matching explicit user certificate first, then raw public key.
        let matching_cert = explicit_certs
            .iter()
            .find(|c| c.public_key() == pubkey.key_data());
        let attempts: [Option<&Certificate>; 2] = [matching_cert, None];

        for cert_opt in attempts {
            if cert_opt.is_none() && matching_cert.is_some() {
                // Fall back to plain key if cert was rejected.
            } else if cert_opt.is_some() && matching_cert.is_none() {
                continue;
            }

            let cert_tag = if cert_opt.is_some() { " cert" } else { "" };
            let public_key_openssh = format_openssh_pubkey(&pubkey)?;
            let certificate_openssh =
                match cert_opt {
                    Some(cert) => {
                        if validate_certificate_keys(cert).is_err() {
                            continue;
                        }
                        Some(cert.to_openssh().map_err(|e| {
                            OxError::Crypto(format!("failed to encode user cert: {e}"))
                        })?)
                    }
                    None => None,
                };

            debug!(
                target: "oxssh_diag::d1",
                "Offering public key: {} {} {} agent{}",
                label,
                alg,
                fp,
                cert_tag
            );

            // Step 1: Probe BEFORE asking the agent to sign.
            write_message(
                send,
                &OxMessage::AuthRequest {
                    username: username.to_owned(),
                    method: AuthMethodPayload::PublicKeyProbe {
                        public_key_openssh: public_key_openssh.clone(),
                        certificate_openssh: certificate_openssh.clone(),
                    },
                },
            )
            .await?;

            if !probe_accepted(read_message(recv).await?)? {
                debug!(
                    target: "oxssh_diag::d2",
                    "Server rejected agent key: {} {} {}{}", label, alg, fp, cert_tag
                );
                continue;
            }
            debug!(
                target: "oxssh_diag::d1",
                "Server accepts agent key: {} {} {}{}", label, alg, fp, cert_tag
            );

            // Step 2: Key was accepted by server; request signature from agent.
            let hash_alg = match pubkey.algorithm() {
                ssh_key::Algorithm::Rsa { .. } => Some(ssh_key::HashAlg::Sha512),
                _ => None,
            };
            let sig = match agent
                .sign_request_signature(&pubkey, hash_alg, &signed_data)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "SSH agent refused or failed to sign with {} {} ({}): {}",
                        label,
                        alg,
                        fp,
                        e
                    );
                    continue;
                }
            };
            let signature_blob = build_tls_binding_sshsig(&pubkey, sig)?;
            write_message(
                send,
                &OxMessage::AuthRequest {
                    username: username.to_owned(),
                    method: AuthMethodPayload::PublicKey {
                        public_key_openssh,
                        certificate_openssh,
                        signature_blob,
                    },
                },
            )
            .await?;

            match read_message(recv).await? {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub,
                    ..
                } => {
                    return Ok(Some(OxAuthOutcome {
                        server_x25519_pub,
                        method: "publickey(agent)".into(),
                        key_fingerprint: Some(fp),
                    }));
                }
                OxMessage::AuthResult { ok: false, .. } => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "Server rejected agent signature for: {} {} {}",
                        label,
                        alg,
                        fp
                    );
                    continue;
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected AuthResult after agent PublicKey signature, got {other:?}"
                    )));
                }
            }
        }
    }

    Ok(None)
}

pub(super) async fn load_key_with_passphrase(
    path: &std::path::Path,
    passphrase_provider: Option<&PassphraseCallback>,
    batch_mode: bool,
) -> Result<PrivateKey> {
    let pem = oxssh_crypto::read_private_key_text(path).await?;
    let key = PrivateKey::from_openssh(&*pem)
        .map_err(|e| OxError::Crypto(format!("failed to parse private key: {e}")))?;
    if key.is_encrypted() {
        if batch_mode {
            return Err(OxError::AuthFailed("encrypted key in batch mode".into()));
        }
        let provider = passphrase_provider
            .ok_or_else(|| OxError::AuthFailed("no passphrase provider configured".into()))?;
        let pass = provider(path.to_path_buf())
            .await
            .ok_or_else(|| OxError::AuthFailed("passphrase prompt cancelled".into()))?;
        let dec = key
            .decrypt(&*pass)
            .map_err(|e| OxError::AuthFailed(format!("key decrypt failed: {e}")))?;
        validate_private_key(&dec)?;
        Ok(dec)
    } else {
        validate_private_key(&key)?;
        Ok(key)
    }
}

pub(super) fn load_certs(paths: &[PathBuf]) -> Vec<Certificate> {
    let mut out = Vec::new();
    for p in paths {
        if let Ok(txt) = std::fs::read_to_string(p)
            && let Ok(c) = parse_openssh_certificate(&txt)
        {
            out.push(c);
        }
    }
    out
}
