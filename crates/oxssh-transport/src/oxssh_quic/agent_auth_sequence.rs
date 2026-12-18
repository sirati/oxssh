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
    let agent = match connect_agent_client(agent_spec).await {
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

    let (mut agent, identities) = match oxssh_ssh2::list_agent_identities(agent).await {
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

    use oxssh_ssh2::russh::keys::agent::AgentIdentity;
    let allowed = oxssh_crypto::configured_public_keys(identity_files);
    let mut certificates = explicit_certs.to_vec();
    for path in identity_files {
        let mut companion = path.as_os_str().to_owned();
        companion.push("-cert.pub");
        if let Ok(cert) = oxssh_crypto::load_openssh_certificate(companion)
            && cert.cert_type().is_user() && !certificates.contains(&cert)
        {
            certificates.push(cert);
        }
    }
    for key in &allowed {
        if let Some(cert) = key.key_data().certificate()
            && cert.cert_type().is_user() && !certificates.contains(cert)
        {
            certificates.push(cert.clone());
        }
    }
    let mut identities = identities;
    identities.sort_by_key(|id| {
        let pk = id.public_key();
        allowed.iter().position(|a| a.key_data() == pk.key_data()).unwrap_or(usize::MAX)
    });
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
        let raw_allowed = !identities_only || allowed.iter().any(|a| a.key_data() == pubkey.key_data());
        let agent_cert = match &identity {
            AgentIdentity::Certificate {certificate, ..} => Some(certificate),
            _ => None,
        };
        let signing_key = agent_cert.map(|cert| PublicKey::new(cert.clone().into(), ""));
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

        // A certificate held by an agent must be addressed by its certificate
        // blob. A separate CertificateFile uses the matching raw signing key.
        let certs = certificates.iter().filter(|c| c.public_key() == pubkey.key_data()
            && agent_cert.is_none_or(|agent| agent == *c));
        let agent_only = agent_cert.filter(|cert| !identities_only && !certificates.contains(cert));
        let attempts = certs.chain(agent_only).map(Some)
            .chain((raw_allowed && agent_cert.is_none()).then_some(None));
        for cert_opt in attempts {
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
                .sign_request_signature(signing_key.as_ref().unwrap_or(&pubkey), hash_alg, &signed_data)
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
    oxssh_crypto::load_private_key_with_prompt(path, || async {
        if batch_mode {
            return Err(OxError::AuthFailed(format!(
                "key {} is encrypted and BatchMode is enabled",
                path.display()
            )));
        }
        let provider = passphrase_provider.ok_or_else(|| {
            OxError::AuthFailed(format!(
                "key {} is encrypted and no passphrase provider is configured",
                path.display()
            ))
        })?;
        provider(path.to_path_buf()).await.ok_or_else(|| {
            OxError::AuthFailed(format!("passphrase entry cancelled for {}", path.display()))
        })
    })
    .await
}

pub(super) fn load_certs(paths: &[PathBuf]) -> Vec<Certificate> {
    paths
        .iter()
        .filter_map(|path| oxssh_crypto::load_openssh_certificate(path).ok())
        .collect()
}
