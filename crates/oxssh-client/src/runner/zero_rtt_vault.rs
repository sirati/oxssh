use super::*;
use oxssh_crypto::{
    CLIENT_CHALLENGE_VAULT_FILENAME, IssuedChallenge, load_private_key,
    sign_zero_rtt_challenge_proof_bound, zero_rtt_challenge_agent_sign_data_bound,
};
use oxssh_proto::ZeroRttIntent;
use oxssh_ssh2::{AgentConnectSpec, connect_agent_client};

mod helpers;
pub(crate) use helpers::vault_account_bucket_key;
use helpers::{find_matching_unencrypted_identity_key, load_vault_key_hint, save_vault_key_hint};

/// Best-effort background replenishment of the sealed forward-secret single-use 0-RTT
/// challenge vault after a successful `oxssh/1` `FullAccount` connection (`ZeroRtt yes`).
pub(super) fn spawn_zero_rtt_vault_replenish(
    client: OxQuicClient,
    resolved: ResolvedHostConfig,
) -> Option<tokio::task::JoinHandle<()>> {
    if client.resumed_session().is_some() {
        return None;
    }
    Some(tokio::spawn(async move {
        if let Err(e) = replenish_zero_rtt_vault_once(&client, &resolved).await {
            debug!(error = %e, "0-RTT challenge vault replenishment skipped");
        }
    }))
}

/// Wait briefly for an in-flight background 0-RTT vault replenishment before closing the
/// connection on exit so short `oxssh -o ZeroRtt=yes host cmd` runs persist issued challenges.
pub(super) async fn finish_zero_rtt_vault_replenish(task: Option<tokio::task::JoinHandle<()>>) {
    if let Some(handle) = task {
        let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
    }
}

pub(super) async fn replenish_zero_rtt_vault_once(
    client: &OxQuicClient,
    resolved: &ResolvedHostConfig,
) -> Result<()> {
    if client.resumed_session().is_some() {
        return Ok(());
    }
    let Some(server_x25519_pub) = client.server_x25519_pub() else {
        return Ok(());
    };
    let host_fp = peer_host_key_binding(client.connection())?.fingerprint_sha256;
    let username = client.username();
    let bucket_key = vault_account_bucket_key(&host_fp, username);
    let config_dir = paths::config_dir();

    let (unused_before, needs_replenish, device_binding, backend_name) = {
        let vault = ClientChallengeVault::open_default(&config_dir)?;
        let unused = vault.unused_count(&bucket_key);
        (
            unused,
            unused < ZERO_RTT_VAULT_LOW_WATERMARK,
            vault.device_binding_for_host(&bucket_key),
            vault.backend_name().to_owned(),
        )
    };
    diag_debug2!(
        "0-RTT challenge vault ({}): {} unused challenge(s) for {}@{}.",
        backend_name,
        unused_before,
        username,
        host_fp
    );
    if !needs_replenish {
        return Ok(());
    }

    let (resp_fp, wire_challenges) = client
        .request_zero_rtt_challenges(device_binding, ZERO_RTT_VAULT_REPLENISH_COUNT)
        .await?;
    if wire_challenges.is_empty() {
        return Ok(());
    }
    let effective_fp = if resp_fp.is_empty() { host_fp } else { resp_fp };
    let effective_bucket = vault_account_bucket_key(&effective_fp, username);
    let issued: Vec<IssuedChallenge> = wire_challenges
        .into_iter()
        .map(IssuedChallenge::from)
        .collect();

    // Only encrypt challenge secrets to a local unencrypted Ed25519 key when that exact key
    // authenticated this connection (never lock out sign-only ssh-agent / 1Password / FIDO2 keys!).
    let authed_fp = client.auth_key_fingerprint();
    let local_ed25519_pub =
        find_matching_unencrypted_identity_key(&resolved.identity_files, authed_fp)
            .and_then(|k| k.key_data().ed25519().map(|kp| kp.public.0));

    let mut vault = ClientChallengeVault::open_default(&config_dir)?;
    if let Some(ed_pub) = local_ed25519_pub {
        vault.store_challenges_encrypted_ed25519(
            &effective_bucket,
            server_x25519_pub,
            issued,
            &ed_pub,
            ZERO_RTT_VAULT_MAX_PER_HOST,
        )?;
    } else {
        vault.store_challenges_plain(
            &effective_bucket,
            server_x25519_pub,
            issued,
            ZERO_RTT_VAULT_MAX_PER_HOST,
        )?;
    }
    if let Some(key_fp) = authed_fp {
        save_vault_key_hint(&config_dir, &effective_bucket, key_fp);
    }
    diag_debug2!(
        "0-RTT challenge vault replenished: {} unused challenge(s) for {}@{}.",
        vault.unused_count(&effective_bucket),
        username,
        effective_fp
    );
    Ok(())
}

/// Build a deferred post-TLS [`ForwardSecretZeroRttBuilder`] that pops ONE single-use
/// `ChallengeScope::GeneralLogin` challenge from the local vault and signs it live over the
/// winning QUIC connection's `tls_auth_secret` (invoking `ssh-agent` / 1Password / FIDO2 or local
/// key at most ONCE, with zero extra RTTs).
pub(super) fn make_forward_secret_zero_rtt_builder(
    intent: ZeroRttIntent,
    resolved: ResolvedHostConfig,
) -> ForwardSecretZeroRttBuilder {
    Arc::new(move |host_fp, username, attempt_idx, tls_auth_secret| {
        let intent = intent.clone();
        let resolved = resolved.clone();
        Box::pin(async move {
            seal_bound_general_login_zero_rtt(
                &host_fp,
                &username,
                &intent,
                attempt_idx,
                &tls_auth_secret,
                &resolved,
            )
            .await
        })
    })
}

async fn seal_bound_general_login_zero_rtt(
    host_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    attempt_idx: u8,
    tls_auth_secret: &[u8; 32],
    resolved: &ResolvedHostConfig,
) -> Result<Option<SealedBoundZeroRttEnvelope>> {
    let config_dir = paths::config_dir();
    if !config_dir.join(CLIENT_CHALLENGE_VAULT_FILENAME).is_file() {
        return Ok(None);
    }
    let mut vault = match ClientChallengeVault::open_default(&config_dir) {
        Ok(v) => v,
        Err(e) => {
            debug!(error = %e, "0-RTT challenge vault unavailable");
            return Ok(None);
        }
    };
    let bucket_key = vault_account_bucket_key(host_fp, username);
    if vault.unused_count(&bucket_key) == 0 {
        return Ok(None);
    }
    let preferred_fp = load_vault_key_hint(&config_dir, &bucket_key);

    // 1. Prefer a matching unencrypted local identity key (zero agent round-trip).
    if let Some(privkey) =
        find_matching_unencrypted_identity_key(&resolved.identity_files, preferred_fp.as_deref())
    {
        let key_fp = ssh_fingerprint_sha256(privkey.public_key());
        let ed25519_priv = privkey
            .key_data()
            .ed25519()
            .map(|kp| kp.private.to_bytes());
        match vault.pop_and_seal_bound_with_signer(
            &bucket_key,
            username,
            intent,
            attempt_idx,
            tls_auth_secret,
            ed25519_priv.as_ref(),
            |cid, hid, _bucket, user, intent, secret| {
                sign_zero_rtt_challenge_proof_bound(
                    &privkey, cid, hid, host_fp, user, intent, secret,
                )
            },
        ) {
            Ok(Some(mut batch)) => {
                return Ok(batch.envelopes.pop().map(|envelope| SealedBoundZeroRttEnvelope {
                    handshake_id: batch.handshake_id,
                    envelope,
                    auth_key_fingerprint: Some(key_fp),
                }));
            }
            Ok(None) => return Ok(None),
            Err(e) => debug!(error = %e, "local key bound 0-RTT sealing failed; trying ssh-agent"),
        }
    }

    // 2. Live TLS-bound signing via local `ssh-agent` (1Password / YubiKey / FIDO2 / ssh-agent).
    let agent_spec = match &resolved.identity_agent {
        oxssh_config::IdentityAgent::Disabled => return Ok(None),
        oxssh_config::IdentityAgent::Path(p) => AgentConnectSpec::Path(p.clone()),
        oxssh_config::IdentityAgent::Default | oxssh_config::IdentityAgent::SshAuthSock => {
            AgentConnectSpec::Env
        }
    };
    let Ok(agent) = connect_agent_client(&agent_spec).await else { return Ok(None); };
    let Ok((mut agent, identities)) = oxssh_ssh2::list_agent_identities(agent).await else {
        return Ok(None);
    };
    let allowed = resolved
        .identities_only
        .then(|| oxssh_crypto::configured_public_keys(&resolved.identity_files));

    use oxssh_ssh2::russh::keys::agent::AgentIdentity;
    let chosen = identities.into_iter().find(|id| {
        let pk = id.public_key();
        let allowed_ok = allowed
            .as_ref()
            .is_none_or(|list| list.iter().any(|p| p.key_data() == pk.key_data()));
        allowed_ok
            && match preferred_fp.as_deref() {
                Some(want_fp) => ssh_fingerprint_sha256(&pk) == want_fp,
                None => true,
            }
    });
    let Some(identity) = chosen else { return Ok(None); };

    let pubkey = identity.public_key().into_owned();
    let key_fp = ssh_fingerprint_sha256(&pubkey);
    let signing_key = match &identity {
        AgentIdentity::Certificate { certificate, .. } => {
            oxssh_ssh2::russh::keys::ssh_key::PublicKey::new(certificate.clone().into(), "")
        }
        _ => pubkey.clone(),
    };
    let hash_alg = match pubkey.algorithm() {
        oxssh_ssh2::russh::keys::ssh_key::Algorithm::Rsa { .. } => {
            Some(oxssh_ssh2::russh::keys::ssh_key::HashAlg::Sha512)
        }
        _ => None,
    };

    let actual_host_fp = host_fp.to_owned();
    let res = vault
        .pop_and_seal_bound_with_async_signer(
            &bucket_key, username, intent, attempt_idx, tls_auth_secret, None,
            move |cid, hid, _bucket, user, intent, secret| async move {
                let sign_data = zero_rtt_challenge_agent_sign_data_bound(
                    &cid, &hid, &actual_host_fp, &user, &intent, &secret,
                )?;
                let sig = agent
                    .sign_request_signature(&signing_key, hash_alg, &sign_data)
                    .await
                    .map_err(|e| OxError::AuthFailed(format!("ssh-agent bound 0-RTT sign failed: {e}")))?;
                Ok(sig.as_bytes().to_vec())
            },
        )
        .await?;

    Ok(res.and_then(|mut batch| {
        batch.envelopes.pop().map(|envelope| SealedBoundZeroRttEnvelope {
            handshake_id: batch.handshake_id,
            envelope,
            auth_key_fingerprint: Some(key_fp),
        })
    }))
}
