use super::*;

pub(super) async fn authenticate(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    auth: &OxAuthConfig,
) -> Result<Option<OxAuthOutcome>> {
    let user = &auth.username;
    let exporter_secret = export_oxssh_auth_secret(conn)?;
    let host_binding = peer_host_key_binding(conn)?;
    let host_fp = &host_binding.fingerprint_sha256;

    // In-memory identities.
    for ident in &auth.in_memory_keys {
        let fp = ssh_fingerprint_sha256(ident.private_key.public_key());
        if let Some(srv_pub) = try_pubkey_auth_one(
            send,
            recv,
            user,
            "<in-memory>",
            &ident.private_key,
            ident.certificate.as_ref(),
            &exporter_secret,
            host_fp,
        )
        .await?
        {
            return Ok(Some(OxAuthOutcome {
                server_x25519_pub: srv_pub,
                method: if ident.certificate.is_some() {
                    "publickey(cert)".into()
                } else {
                    "publickey".into()
                },
                key_fingerprint: Some(fp),
            }));
        }
    }

    // Disk identity files + companion/explicit user certificates.
    let explicit_certs = load_certs(&auth.certificate_files);
    for key_path in &auth.identity_files {
        if !key_path.exists() {
            debug!(
                target: "oxssh_diag::d2",
                "Trying private key: {} (no such identity)",
                key_path.display()
            );
            continue;
        }
        let privkey = match load_key_with_passphrase(
            key_path,
            auth.passphrase_provider.as_ref(),
            auth.batch_mode,
        )
        .await
        {
            Ok(k) => k,
            Err(e) => {
                debug!(
                    target: "oxssh_diag::d2",
                    "Skipping oxssh/1 identity file {}: {}",
                    key_path.display(),
                    e
                );
                continue;
            }
        };
        let label = key_path.display().to_string();
        let fp = ssh_fingerprint_sha256(privkey.public_key());
        let cert = find_matching_user_cert(key_path, privkey.public_key(), &explicit_certs);
        if let Some(ref c) = cert
            && let Some(srv_pub) = try_pubkey_auth_one(
                send,
                recv,
                user,
                &label,
                &privkey,
                Some(c),
                &exporter_secret,
                host_fp,
            )
            .await?
        {
            return Ok(Some(OxAuthOutcome {
                server_x25519_pub: srv_pub,
                method: "publickey(cert)".into(),
                key_fingerprint: Some(fp),
            }));
        }
        if let Some(srv_pub) = try_pubkey_auth_one(
            send,
            recv,
            user,
            &label,
            &privkey,
            None,
            &exporter_secret,
            host_fp,
        )
        .await?
        {
            return Ok(Some(OxAuthOutcome {
                server_x25519_pub: srv_pub,
                method: "publickey".into(),
                key_fingerprint: Some(fp),
            }));
        }
    }

    // SSH agent authentication (PublicKeyProbe first so multi-key agents like
    // 1Password or hardware tokens ONLY sign keys the server explicitly accepts!).
    if auth.try_agent
        && let Some(agent_out) = try_agent_auth_sequence(
            send,
            recv,
            user,
            &auth.agent,
            auth.identities_only,
            &auth.identity_files,
            &explicit_certs,
            &exporter_secret,
            host_fp,
        )
        .await?
    {
        return Ok(Some(agent_out));
    }
    Ok(None)
}
