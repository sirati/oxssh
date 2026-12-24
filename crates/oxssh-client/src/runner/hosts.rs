use super::*;

// ============================================================================
// Connection Establishment (Direct, ProxyJump, ProxyCommand)
// ============================================================================

pub(super) fn is_fatal_connect_error(err: &OxError) -> bool {
    matches!(
        err,
        OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_) | OxError::Config(_)
    )
}

pub(super) async fn connect_with_config(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    zero_rtt: Option<ZeroRttClientSpec>,
    forward_secret_builder: Option<ForwardSecretZeroRttBuilder>,
) -> Result<(RacedConnection, ConnectParams, Vec<JumpConnectSpec>)> {
    let mut params = build_connect_params(resolved, zero_rtt)?;
    params.forward_secret_zero_rtt_builder = forward_secret_builder;

    // Resolve ProxyJump hops via `ClientConfigLoader` if configured.
    let mut jump_specs = Vec::new();
    if !resolved.proxy_jump.is_empty() {
        let hop_desc: Vec<String> = resolved
            .proxy_jump
            .iter()
            .map(|h| match (&h.user, h.port) {
                (Some(u), Some(p)) => format!("{u}@{}:{p}", h.host),
                (Some(u), None) => format!("{u}@{}", h.host),
                (None, Some(p)) => format!("{}:{p}", h.host),
                (None, None) => h.host.clone(),
            })
            .collect();
        diag_debug1!("ProxyJump configured: {}", hop_desc.join(", "));
        for hop in &resolved.proxy_jump {
            let mut hop_loader = oxssh_config::ClientConfigLoader::new();
            if let Some(ref cfg_file) = args.config_file {
                hop_loader = hop_loader.with_config_file(cfg_file);
            }
            let mut hop_overrides = oxssh_config::CliOverrides::default();
            if let Some(ref u) = hop.user {
                hop_overrides.user = Some(u.clone());
            }
            if let Some(p) = hop.port {
                hop_overrides.port = Some(p);
            }
            let hop_resolved = hop_loader
                .with_cli_overrides(hop_overrides)
                .resolve(&hop.host)?;
            let hop_params = build_connect_params(&hop_resolved, None)?;
            jump_specs.push(
                JumpConnectSpec::new(hop_params)
                    .with_udpmux_links(resolved.udpmux_links)
                    .with_trusted_relay(resolved.is_trusted_proxy_jump(&hop.host)),
            );
        }
    }

    // Handle `ProxyCommand` if configured (and no `ProxyJump`).
    if jump_specs.is_empty()
        && let Some(ref proxy_cmd) = resolved.proxy_command
    {
        diag_debug1!(
            "Executing proxy command: {}",
            diag::command_label(proxy_cmd)
        );
        diag_debug1!(
            "Connecting to {} [proxy] port {} (user={}, transport=ssh2).",
            resolved.hostname,
            resolved.port,
            resolved.user
        );
        let stream = spawn_proxy_command(proxy_cmd)?;
        let mut ssh2_cfg = Ssh2ClientConfig::from_resolved(resolved)?;
        load_oxssh_known_hosts_from(
            &mut ssh2_cfg.known_hosts,
            resolved,
            &paths::oxssh_known_hosts(),
        )?;
        if ssh2_cfg.known_hosts.advertises_host_certificates() {
            let mut base_pref = oxssh_ssh2::preferred_algorithms(resolved.require_post_quantum, true);
            ssh2_cfg.known_hosts.order_host_keys(base_pref.key.to_mut());
            ssh2_cfg.preferred = Some(
                oxssh_ssh2::kex::resolve_compat_overrides(base_pref, &resolved.compat_options).0,
            );
        }
        ssh2_cfg.host_key_prompt = params.ssh2_host_key_prompt.clone();
        let ssh2_auth = params.auth.to_ssh2_auth_config();
        let (ssh2, _auth_summary) =
            Ssh2Client::connect_stream_and_authenticate(stream, ssh2_cfg, &ssh2_auth).await?;
        return Ok((RacedConnection::Ssh2(ssh2), params, jump_specs));
    }

    // Direct connection with `ConnectionAttempts` retry support (and optional
    // `--wait-for-network` loop for macOS post-reboot reconnect while Wi-Fi /
    // Tailscale / SSH agent unlock are still initializing).
    let attempts = resolved.connection_attempts.max(1);
    let mut attempt: u32 = 0;
    let mut wait_backoff = Duration::from_millis(500);
    let mut notified_waiting = false;
    let mut notified_agent_wait = false;

    loop {
        attempt = attempt.saturating_add(1);
        let connect_fut = async {
            if jump_specs.is_empty() {
                HandshakeRacer::connect(params.clone()).await
            } else {
                HandshakeRacer::connect_with_proxy_jump(&jump_specs, params.clone()).await
            }
        };
        let res = if args.wait_for_network {
            tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => {
                    let _ = write_local_stderr(b"\r\n[oxssh: restore cancelled]\r\n");
                    return Err(OxError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "restore cancelled",
                    )));
                }
                r = connect_fut => r,
            }
        } else {
            connect_fut.await
        };

        match res {
            Ok(conn) => {
                if notified_waiting {
                    let msg = format!("\r\n[oxssh: reconnected to {}]\r\n", resolved.original_host);
                    let _ = write_local_stderr(msg.as_bytes());
                }
                return Ok((conn, params, jump_specs));
            }
            Err(e) => {
                if is_fatal_connect_error(&e) {
                    return Err(e);
                }
                if args.wait_for_network {
                    if matches!(e, OxError::AuthFailed(_)) && !notified_agent_wait {
                        let msg = format!(
                            "\r\n[oxssh: waiting for SSH agent / 1Password unlock to restore {} (Ctrl-C to cancel)...]\r\n",
                            resolved.original_host
                        );
                        let _ = write_local_stderr(msg.as_bytes());
                        notified_waiting = true;
                        notified_agent_wait = true;
                    } else if !notified_waiting {
                        let msg = format!(
                            "\r\n[oxssh: restoring session on {} (waiting for network; Ctrl-C to cancel)...]\r\n",
                            resolved.original_host
                        );
                        let _ = write_local_stderr(msg.as_bytes());
                        notified_waiting = true;
                    }
                    debug!(attempt, error = %e, "waiting for network/auth during terminal session restore");
                    params.prebuilt_zero_rtt_envelope = None;
                    params.forward_secret_zero_rtt_envelopes = None;
                    params.forward_secret_zero_rtt_builder = None;
                    params.handshake_id = None;
                    tokio::select! {
                        biased;
                        _ = tokio::signal::ctrl_c() => {
                            let _ = write_local_stderr(b"\r\n[oxssh: restore cancelled]\r\n");
                            return Err(OxError::Io(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "restore cancelled",
                            )));
                        }
                        _ = tokio::time::sleep(wait_backoff) => {}
                    }
                    wait_backoff = (wait_backoff * 2).min(Duration::from_secs(3));
                    continue;
                }

                // Standard non-waiting mode: do not retry fatal auth failures.
                if matches!(e, OxError::AuthFailed(_)) || attempt >= attempts {
                    return Err(e);
                }
                diag_debug1!(
                    "Connection attempt {}/{} failed ({}); retrying.",
                    attempt,
                    attempts,
                    e
                );
                // Clear any single-use 0-RTT override on retry so a burned challenge is never reused.
                params.prebuilt_zero_rtt_envelope = None;
                params.forward_secret_zero_rtt_envelopes = None;
                params.forward_secret_zero_rtt_builder = None;
                params.handshake_id = None;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Returns `true` when `path` is a sentinel disabling a `known_hosts` file
/// (`/dev/null`, `none`, or Windows `NUL`).
pub(super) fn is_disabled_known_hosts_path(path: &Path) -> bool {
    path == Path::new("/dev/null")
        || path.as_os_str().eq_ignore_ascii_case("none")
        || path.as_os_str().eq_ignore_ascii_case("nul")
}

/// Returns `true` when OxSSH's own `known_hosts` file (`~/.config/oxssh/known_hosts`) should be
/// loaded in addition to `UserKnownHostsFile` / `GlobalKnownHostsFile`.
///
/// Suppressed only when the user explicitly disabled user `known_hosts` loading via
/// `-o UserKnownHostsFile=/dev/null` or `-o UserKnownHostsFile=none`.
pub(super) fn should_load_oxssh_known_hosts(resolved: &ResolvedHostConfig) -> bool {
    if resolved.user_known_hosts_files.is_empty() {
        return false;
    }
    !resolved
        .user_known_hosts_files
        .iter()
        .all(|p| is_disabled_known_hosts_path(p))
}

/// Append entries from `oxssh_known_hosts_path` into `store` unless user `known_hosts` files
/// were explicitly disabled (e.g. `-o UserKnownHostsFile=/dev/null`) or the path was already
/// included in `UserKnownHostsFile` / `GlobalKnownHostsFile`.
pub fn load_oxssh_known_hosts_from(
    store: &mut oxssh_crypto::KnownHostsStore,
    resolved: &ResolvedHostConfig,
    oxssh_known_hosts_path: &Path,
) -> Result<()> {
    if !should_load_oxssh_known_hosts(resolved) {
        return Ok(());
    }
    if resolved
        .user_known_hosts_files
        .iter()
        .chain(resolved.global_known_hosts_files.iter())
        .any(|p| p == oxssh_known_hosts_path)
    {
        return Ok(());
    }
    store.load_file(oxssh_known_hosts_path)?;
    Ok(())
}

/// Load a [`oxssh_crypto::KnownHostsStore`] from `resolved`'s `UserKnownHostsFile` and
/// `GlobalKnownHostsFile`, ALWAYS also loading [`oxssh_core::paths::oxssh_known_hosts`]
/// (`~/.config/oxssh/known_hosts`) unless user `known_hosts` was explicitly disabled
/// (`-o UserKnownHostsFile=/dev/null` or `none`).
pub fn load_known_hosts_store(
    resolved: &ResolvedHostConfig,
) -> Result<oxssh_crypto::KnownHostsStore> {
    load_known_hosts_store_with_oxssh_path(resolved, &paths::oxssh_known_hosts())
}

/// Variant of [`load_known_hosts_store`] taking an explicit `oxssh_known_hosts_path`
/// (useful for hermetic testing without mutating process environment variables).
pub fn load_known_hosts_store_with_oxssh_path(
    resolved: &ResolvedHostConfig,
    oxssh_known_hosts_path: &Path,
) -> Result<oxssh_crypto::KnownHostsStore> {
    let mut store = oxssh_crypto::KnownHostsStore::new();
    for p in &resolved.user_known_hosts_files {
        if !is_disabled_known_hosts_path(p) {
            store.load_file(p)?;
        }
    }
    for p in &resolved.global_known_hosts_files {
        if !is_disabled_known_hosts_path(p) {
            store.load_file(p)?;
        }
    }
    store.set_host_trust_options(
        &resolved.compat_options,
        resolved.known_hosts_command_args()?,
    )?;
    load_oxssh_known_hosts_from(&mut store, resolved, oxssh_known_hosts_path)?;
    Ok(store)
}
