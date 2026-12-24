use super::*;

pub(super) fn requires_full_account_scope(resolved: &ResolvedHostConfig) -> bool {
    let has_port_forwards = !resolved.clear_all_forwardings
        && (!resolved.local_forwards.is_empty()
            || !resolved.remote_forwards.is_empty()
            || !resolved.dynamic_forwards.is_empty());
    let has_agent = !matches!(resolved.forward_agent, ForwardAgent::No);
    let has_x11 = resolved.forward_x11 || resolved.forward_x11_trusted;
    let has_tunnel = resolved.tunnel != TunnelOption::No;
    let has_control_master = matches!(
        resolved.control_master,
        ControlMaster::Yes | ControlMaster::Ask | ControlMaster::Auto | ControlMaster::AutoAsk
    );
    let has_stdio_forward = resolved.stdio_forward.is_some();
    let is_no_command = resolved.session_type == SessionType::None;
    let is_subsystem = resolved.session_type == SessionType::Subsystem;
    has_port_forwards
        || has_agent
        || has_x11
        || has_tunnel
        || has_control_master
        || has_stdio_forward
        || is_no_command
        || is_subsystem
}

pub(super) fn should_load_saved_attach(args: &CliArgs, resolved: &ResolvedHostConfig) -> bool {
    !(args.list_sessions
        || args.end_session.is_some()
        || resolved.session_type == SessionType::None
        || resolved.session_type == SessionType::Subsystem
        || resolved.stdio_forward.is_some()
        || (args.attach.is_none() && args.remote_command_string().is_some()))
}

pub(super) fn effective_attach_name(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
) -> Option<String> {
    should_load_saved_attach(args, resolved)
        .then(|| {
            args.attach
                .clone()
                .or_else(|| resolved.restore_session.clone())
        })
        .flatten()
}

pub(super) fn build_initial_zero_rtt_specs_for_cli(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    saved_attach: Option<&SavedSessionRecord>,
) -> (Option<ZeroRttClientSpec>, Option<ForwardSecretZeroRttBuilder>) {
    let effective_attach = if should_load_saved_attach(args, resolved) {
        saved_attach
    } else {
        None
    };
    build_initial_zero_rtt_specs(resolved, effective_attach)
}

pub(super) fn build_initial_zero_rtt_specs(
    resolved: &ResolvedHostConfig,
    saved_attach: Option<&SavedSessionRecord>,
) -> (Option<ZeroRttClientSpec>, Option<ForwardSecretZeroRttBuilder>) {
    if !resolved.zero_rtt || resolved.transport_mode == TransportMode::Ssh2Tcp {
        return (None, None);
    }

    // When `ZeroRtt yes` is configured on a pubkey-capable QUIC connection, ALWAYS use
    // `ZeroRttIntent::FreshConnect` for the live-signed pubkey builder so the server grants
    // `ConnectionScope::FullAccount` in 2 RTT. `open_initial_ox_session` then resumes or opens
    // the session cleanly with full `-L`/`-R`/`-D`/`-A`/`-X`/`-w`/`-M`/`~C` support and zero
    // extra `ssh-agent` prompts if a saved session already exited.
    let initial_fs_builder = if resolved.pubkey_authentication
        != oxssh_config::PubkeyAuthentication::No
    {
        let intent = oxssh_proto::ZeroRttIntent::FreshConnect {
            public_key_openssh: String::new(),
            signature_blob: Vec::new(),
            initial_command: None,
            pty: None,
        };
        Some(make_forward_secret_zero_rtt_builder(
            intent,
            resolved.clone(),
        ))
    } else {
        None
    };

    // Only use v1 `SessionResume` 0-RTT when live-signed pubkey 0-RTT is not active AND no
    // forwarding, agent forwarding, X11, tunnel, or ControlMaster requires `FullAccount` scope.
    let initial_zero_rtt = if initial_fs_builder.is_none()
        && !requires_full_account_scope(resolved)
        && let Some(saved) = saved_attach
        && let Some(pub_key) = saved.server_x25519_pub
    {
        Some(ZeroRttClientSpec {
            server_x25519_pub: pub_key,
            intent: ZeroRttClientIntent::ResumeSession {
                session_id: saved.session_id,
                resume_secret: saved.resume_secret.clone(),
                last_acked_offset: 0,
            },
        })
    } else {
        None
    };

    (initial_zero_rtt, initial_fs_builder)
}

pub(super) async fn establish_primary_connection(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
) -> Result<Option<InitialConnection>> {
    // Prepare optional saved-session metadata unless this connection is a session-management
    // (`--list-sessions` / `--end-session`), no-command (`-N`), subsystem (`-s`), stdio-forward
    // (`-W`), or non-`--attach` CLI remote command invocation.
    let saved_attach = effective_attach_name(args, resolved).and_then(|name| {
        load_saved_session(
            &resolved.hostname,
            resolved.effective_quic_port(),
            &resolved.user,
            &name,
        )
    });

    let (initial_zero_rtt, initial_fs_builder) =
        build_initial_zero_rtt_specs_for_cli(args, resolved, saved_attach.as_ref());

    // Establish authenticated connection via HandshakeRacer (direct, ProxyJump, or ProxyCommand).
    let (raced, base_params, jump_specs) = match connect_with_config(
        args,
        resolved,
        initial_zero_rtt,
        initial_fs_builder,
    )
    .await
    {
        Ok(conn) => conn,
        Err(OxError::Io(ref e))
            if e.kind() == io::ErrorKind::Interrupted && args.wait_for_network =>
        {
            if let Some(tid) = current_terminal_session_id() {
                remove_terminal_session_record(&tid);
            }
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let transport = ClientTransport::from(raced);
    log_established_connection(&transport, resolved);

    let mut zero_rtt_replenish_task = None;
    if let Some(ox) = transport.as_ox_quic() {
        let bonded = ox.bonded_path_count();
        if bonded > 1 {
            diag_debug1!(
                "Multipath bonded QUIC paths active (active_paths={}, policy={}).",
                bonded,
                resolved.multipath
            );
        }
        if resolved.zero_rtt {
            zero_rtt_replenish_task = spawn_zero_rtt_vault_replenish(ox.clone(), resolved.clone());
        }
    }

    if !resolved.batch_mode && diag::current_level() != diag::DiagLevel::Quiet {
        if let Some(ox) = transport.as_ox_quic()
            && let Some(banner) = ox.server_banner()
            && !banner.is_empty()
        {
            eprint!("{banner}");
        } else if let Some(s2) = transport.as_ssh2()
            && let Some(banner) = s2.auth_banner()
            && !banner.is_empty()
        {
            eprint!("{banner}");
        }
    }

    Ok(Some(InitialConnection {
        transport,
        base_params,
        jump_specs,
        saved_attach,
        zero_rtt_replenish_task,
    }))
}
