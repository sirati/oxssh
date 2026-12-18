use super::*;

pub(super) async fn wait_reconnect_attempt_or_cancel<T>(
    mut res_rx: oneshot::Receiver<Result<T>>,
    _dial_task: &tokio::task::JoinHandle<()>,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> AttemptWaitOutcome<T> {
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        #[cfg(unix)]
        let sig_fut = async {
            match (sighup.as_mut(), sigterm.as_mut()) {
                (Some(h), Some(t)) => {
                    tokio::select! {
                        _ = h.recv() => {}
                        _ = t.recv() => {}
                    }
                }
                (Some(h), None) => {
                    let _ = h.recv().await;
                }
                (None, Some(t)) => {
                    let _ = t.recv().await;
                }
                (None, None) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let sig_fut = std::future::pending::<()>();

        tokio::select! {
            biased;
            _ = sig_fut => {
                return if persist_session {
                    AttemptWaitOutcome::LocalDetached
                } else {
                    AttemptWaitOutcome::UserDisconnect
                };
            }
            maybe_in = recv_opt(stdin_rx), if stdin_rx.is_some() => {
                if matches!(maybe_in, None | Some(StdinChunk::Eof)) {
                    *stdin_rx = None;
                    continue;
                }
                match check_local_cancel_chunk(maybe_in, escape_proc, allocate_pty, persist_session) {
                    Some(BackoffWaitOutcome::UserDisconnect) => {
                        return AttemptWaitOutcome::UserDisconnect;
                    }
                    Some(BackoffWaitOutcome::LocalDetached) => {
                        return AttemptWaitOutcome::LocalDetached;
                    }
                    _ => {}
                }
            }
            res = &mut res_rx => {
                return AttemptWaitOutcome::Finished(res.unwrap_or_else(|_| {
                    Err(OxError::Transport("reconnect attempt task aborted".into()))
                }));
            }
        }
    }
}

/// Best-effort background replenishment of the sealed forward-secret single-use 0-RTT
/// challenge vault after a successful `oxssh/1` connection.
pub(super) fn spawn_zero_rtt_vault_replenish(client: OxQuicClient, resolved: ResolvedHostConfig) {
    tokio::spawn(async move {
        if let Err(e) = replenish_zero_rtt_vault_once(&client, &resolved).await {
            debug!(error = %e, "0-RTT challenge vault replenishment skipped");
        }
    });
}

pub(super) async fn replenish_zero_rtt_vault_once(
    client: &OxQuicClient,
    resolved: &ResolvedHostConfig,
) -> Result<()> {
    let Some(server_x25519_pub) = client.server_x25519_pub() else {
        return Ok(());
    };
    let host_fp = peer_host_key_binding(client.connection())?.fingerprint_sha256;
    let config_dir = paths::config_dir();

    let (unused_before, needs_replenish, device_binding, backend_name) = {
        let vault = ClientChallengeVault::open_default(&config_dir)?;
        let unused = vault.unused_count(&host_fp);
        (
            unused,
            unused < ZERO_RTT_VAULT_LOW_WATERMARK,
            vault.device_binding_for_host(&host_fp),
            vault.backend_name().to_owned(),
        )
    };
    diag_debug2!(
        "0-RTT challenge vault ({}): {} unused challenge(s) for {}.",
        backend_name,
        unused_before,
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
    let issued: Vec<IssuedChallenge> = wire_challenges
        .into_iter()
        .map(IssuedChallenge::from)
        .collect();

    // If an unencrypted local Ed25519 identity file is present, seal challenge secrets directly
    // to that Ed25519 public key; otherwise store under the OS VaultSealer (TPM2/Keychain/DPAPI/0600).
    let local_ed25519_pub = find_first_unencrypted_identity_key(&resolved.identity_files)
        .and_then(|k| k.key_data().ed25519().map(|kp| kp.public.0));

    let mut vault = ClientChallengeVault::open_default(&config_dir)?;
    if let Some(ed_pub) = local_ed25519_pub {
        vault.store_challenges_encrypted_ed25519(
            &effective_fp,
            server_x25519_pub,
            issued,
            &ed_pub,
            ZERO_RTT_VAULT_MAX_PER_HOST,
        )?;
    } else {
        vault.store_challenges_plain(
            &effective_fp,
            server_x25519_pub,
            issued,
            ZERO_RTT_VAULT_MAX_PER_HOST,
        )?;
    }
    diag_debug2!(
        "Replenished 0-RTT challenge vault ({}): {} unused challenge(s) available for {}.",
        vault.backend_name(),
        vault.unused_count(&effective_fp),
        effective_fp
    );
    Ok(())
}

/// Pop ONE unused forward-secret 0-RTT challenge for `host_fp`, sign the live SSH proof ONCE
/// (using a local identity key or `ssh-agent`), and seal `route_count` unlinkable spearhead envelopes.
pub(super) async fn try_seal_forward_secret_zero_rtt(
    host_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    route_count: u8,
    resolved: &ResolvedHostConfig,
) -> Option<SealedSpearheadBatch> {
    let config_dir = paths::config_dir();
    let mut vault = ClientChallengeVault::open_default(&config_dir).ok()?;
    let unused = vault.unused_count(host_fp);
    diag_debug2!(
        "0-RTT challenge pool ({}): {} unused challenge(s) for {}.",
        vault.backend_name(),
        unused,
        host_fp
    );
    if unused == 0 {
        return None;
    }

    // 1. Prefer an unlocked local identity key file (also able to decrypt Ed25519-sealed secrets).
    if let Some(privkey) = find_first_unencrypted_identity_key(&resolved.identity_files) {
        match vault.pop_and_seal_spearheads_with_key(
            host_fp,
            username,
            intent,
            route_count,
            &privkey,
        ) {
            Ok(Some(batch)) => return Some(batch),
            Ok(None) => return None,
            Err(e) => {
                debug!(error = %e, "local key 0-RTT challenge sealing failed; trying ssh-agent");
            }
        }
    }

    // 2. Fall back to live signing via local `ssh-agent` (1Password / FIDO2 / agent-loaded key).
    let agent_spec = match &resolved.identity_agent {
        oxssh_config::IdentityAgent::Disabled => return None,
        oxssh_config::IdentityAgent::Path(p) => AgentConnectSpec::Path(p.clone()),
        oxssh_config::IdentityAgent::Default | oxssh_config::IdentityAgent::SshAuthSock => {
            AgentConnectSpec::Env
        }
    };
    let agent = connect_agent_client(&agent_spec).await.ok()?;
    let (mut agent, identities) = oxssh_ssh2::list_agent_identities(agent).await.ok()?;
    let allowed = resolved.identities_only.then(|| oxssh_crypto::configured_public_keys(&resolved.identity_files));
    let first_pubkey = identities.into_iter().map(|id|id.public_key().into_owned())
        .find(|key| allowed.as_ref().is_none_or(|list|list.iter().any(|p|p.key_data()==key.key_data())))?;
    let hash_alg = match first_pubkey.algorithm() {
        oxssh_ssh2::russh::keys::ssh_key::Algorithm::Rsa { .. } => {
            Some(oxssh_ssh2::russh::keys::ssh_key::HashAlg::Sha512)
        }
        _ => None,
    };

    let host_fp_owned = host_fp.to_owned();
    let user_owned = username.to_owned();
    let intent_owned = intent.clone();
    let handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || {
        vault.pop_and_seal_spearheads_with_signer(
            &host_fp_owned,
            &user_owned,
            &intent_owned,
            route_count,
            None,
            |cid, hid, fp, user, intent| {
                let sign_data = zero_rtt_challenge_agent_sign_data(cid, hid, fp, user, intent)?;
                let sig = handle
                    .block_on(agent.sign_request_signature(&first_pubkey, hash_alg, &sign_data))
                    .map_err(|e| {
                        OxError::AuthFailed(format!("ssh-agent 0-RTT sign failed: {e}"))
                    })?;
                Ok(sig.as_bytes().to_vec())
            },
        )
    })
    .await
    .ok()?
    .ok()
    .flatten()
}

pub(super) fn find_first_unencrypted_identity_key(
    identity_files: &[PathBuf],
) -> Option<oxssh_ssh2::russh::keys::ssh_key::PrivateKey> {
    for path in identity_files {
        if path.is_file()
            && let Ok(key) = load_private_key(path, None)
        {
            return Some(key);
        }
    }
    None
}

/// Automatic macOS Terminal.app / iTerm2 tab restore handler (`--restore-terminal-session`).
pub(super) async fn run_restore_terminal_session() -> Result<i32> {
    let Some(tid) = current_terminal_session_id() else {
        return Ok(0);
    };
    let Some(record) = load_terminal_session_record(&tid) else {
        return Ok(0);
    };

    // Ensure the persistent `client_sessions.json` also contains this record so 0-RTT
    // ResumeSession lookup via `--attach <session_id>` always hits immediately.
    save_session_record(&SavedSessionRecord {
        remote_user: record.remote_user.clone(),
        host: record.host.clone(),
        quic_port: record.quic_port,
        session_id: record.session_id,
        name: record.name.clone(),
        resume_secret: record.resume_secret.clone(),
        server_x25519_pub: record.server_x25519_pub,
        host_key_fingerprint: record.host_key_fingerprint.clone(),
    });

    let mut restore_argv = strip_restore_args(&record.args);
    // Insert `--wait-for-network` and `--attach <sid>` BEFORE positional destination/command
    // so CLI option parsing always accepts them even if trailing args existed.
    let mut final_argv = Vec::with_capacity(restore_argv.len() + 3);
    final_argv.push("--wait-for-network".to_owned());
    final_argv.push("--attach".to_owned());
    final_argv.push(record.session_id.to_string());
    final_argv.append(&mut restore_argv);

    let mut parsed = CliArgs::parse_from(final_argv)?;
    // Preserve clean user args so subsequent reboots also keep the exact original flags.
    parsed.raw_argv = strip_restore_args(&record.args);
    Box::pin(run_cli(parsed)).await
}

pub(super) fn saved_sessions_file_path() -> PathBuf {
    // Store in persistent `config_dir()` (survives reboots on macOS/Linux/Windows).
    paths::config_dir().join("client_sessions.json")
}

pub(super) fn legacy_saved_sessions_file_path() -> PathBuf {
    paths::runtime_dir().join("client_sessions.json")
}
