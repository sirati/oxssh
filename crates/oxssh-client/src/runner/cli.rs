use super::*;

/// Main async entry point for [`ClientRunner`].
pub async fn run_cli(args: CliArgs) -> Result<i32> {
    if let Some(code) = handle_local_cli(&args).await? {
        return Ok(code);
    }
    // Initialize early CLI diagnostics when `run_cli` is called directly (idempotent if `main.rs` ran it).
    diag::init_for_cli(&args)?;
    diag::emit_version_banner_once();

    let resolved = args.resolve_config()?;
    let _effective_log_level = diag::apply_resolved_config(&args, &resolved)?;
    diag::emit_version_banner_once();
    diag::log_config_files_read(&args);
    diag::log_resolved_config(&resolved);

    if resolved.refuse_connection {
        return Err(OxError::PermissionDenied(format!(
            "connection to '{}' refused by RefuseConnection configuration",
            resolved.original_host
        )));
    }

    for option in oxssh_config::client::unsupported_options(&resolved) {
        eprintln!("oxssh: unsupported client option {option} has no effect");
    }
    if args.print_config {
        print_effective_ssh_config(&resolved)?;
        return Ok(0);
    }

    if args.doctor {
        let report = run_doctor(&resolved).await;
        print!("{}", report.format_report());
        return Ok(i32::from(!(report.tcp_reachable || report.udp_bind_ok)));
    }

    // Prevent proxy commands and local hooks from inheriting application IPC.
    #[cfg(unix)]
    if let Some(fd) = resolved.rich_transport_fd.or_else(|| {
        std::env::var(oxssh_rich::RICH_ENV_FD)
            .ok()?
            .parse()
            .ok()
            .filter(|n| *n >= 3)
    }) {
        oxssh_platform::set_fd_cloexec(fd, true)?;
    }

    if let Some(command) = args.control_command {
        return run_master_command(&args, &resolved, command).await;
    }
    let effective_command = args
        .remote_command_string()
        .or_else(|| resolved.remote_command.clone());

    if resolved.fork_after_authentication
        && resolved.session_type != SessionType::None
        && effective_command.is_none()
        && resolved.stdio_forward.is_none()
    {
        return Err(OxError::Config(
            "Cannot fork into background without a command to execute.".into(),
        ));
    }

    let stdin_is_tty = io::stdin().is_terminal();
    let allocate_pty = decide_allocate_pty(
        resolved.request_tty,
        stdin_is_tty,
        effective_command.is_some(),
        resolved.session_type,
        resolved.stdin_null,
    );

    if let Some(code) =
        try_mux_session(&args, &resolved, allocate_pty, effective_command.as_deref()).await?
    {
        return Ok(code);
    }
    let Some(InitialConnection {
        transport,
        base_params,
        jump_specs,
        saved_attach,
        zero_rtt_replenish_task,
    }) = establish_primary_connection(&args, &resolved).await?
    else {
        return Ok(0);
    };
    if handle_remote_cli(&args, &resolved, &transport).await? {
        return Ok(0);
    }

    let ActiveForwards {
        mut forward_registry,
        aux_stop_tx,
        aux_stop_rx,
        agent_override,
        x11_config,
    } = prepare_session_forwards(&transport, &resolved).await?;
    let agent_enabled = agent_override.is_some();
    let (transport_watch_tx, transport_watch_rx) = watch::channel(transport.clone());
    forward_registry.set_account_transport_tx(transport_watch_tx.clone());

    let netmon_persist_enabled = if resolved.persist_session_explicit {
        resolved.persist_session
    } else if resolved.session_type == SessionType::None {
        true
    } else {
        allocate_pty
    };
    if transport.as_ox_quic().is_some()
        && (resolved.session_type == SessionType::None || !netmon_persist_enabled)
    {
        spawn_netmon_migration_task(
            transport_watch_rx.clone(),
            base_params.local_bind_addr,
            netmon_persist_enabled,
            aux_stop_rx.clone(),
        );
    }

    // Start in-process ControlMasterActor if requested (`ControlMaster=yes|ask|auto|autoask`).
    let want_control_master = matches!(
        resolved.control_master,
        ControlMaster::Yes | ControlMaster::Ask | ControlMaster::Auto | ControlMaster::AutoAsk
    );
    let mut master_handle: Option<ControlMasterHandle> = None;
    let mut master_join = None;

    if want_control_master && let Some(ref ctl_path) = resolved.control_path {
        let (backend, backend_rx) = ChannelMuxBackend::channel(128);
        spawn_transport_mux_backend(
            backend_rx,
            transport_watch_rx.clone(),
            forward_registry.clone(),
            resolved.bulk_ram_mb,
            resolved.require_post_quantum,
        );
        let mux_cfg =
            ControlMasterConfig::new(ctl_path, map_control_persist(resolved.control_persist))
                .with_primary_attached(resolved.session_type != SessionType::None);
        match ControlMasterActor::bind(mux_cfg, backend).await {
            Ok((actor, handle)) => {
                let view = forward_registry.clone();
                let join = tokio::spawn(
                    actor
                        .with_forward_snapshot(move || view.mux_snapshot())
                        .run(),
                );
                forward_registry.master = Some(format!(
                    "PID {}, ControlPath {}, ControlPersist {}",
                    std::process::id(),
                    ctl_path.display(),
                    resolved.control_persist
                ));
                diag_debug1!(
                    "Control socket \"{}\" listening (ControlMaster={}, ControlPersist={}).",
                    ctl_path.display(),
                    resolved.control_master,
                    resolved.control_persist
                );
                master_handle = Some(handle);
                master_join = Some(join);
            }
            Err(e) => {
                emit_pre_session_error(&format!(
                    "oxssh: ControlMaster {}: {}",
                    ctl_path.display(),
                    format_setup_error(&e)
                ));
            }
        }
    }
    forward_recovery::maybe_mint_initial_forward_grant(&transport, &resolved, &forward_registry, master_handle.is_some()).await;

    if resolved.permit_local_command && let Some(ref local_cmd) = resolved.local_command {
        spawn_local_command(local_cmd);
    }
    notify_bg_ready_and_detach(resolved.fork_after_authentication);
    let exit_code = if resolved.session_type == SessionType::None {
        let mut notice_rx = forward_registry.subscribe_notices();
        let notice_task = tokio::spawn(async move {
            loop {
                match notice_rx.recv().await {
                    Ok(notice) => {
                        if let Some(line) = forward_recovery::format_client_notice_stderr(&notice) {
                            let _ = write_local_stderr(line.as_bytes());
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        let code = run_no_command_loop(
            &args,
            &resolved,
            base_params,
            jump_specs,
            transport_watch_tx.clone(),
            forward_registry.clone(),
            master_handle.as_mut(),
        )
        .await;
        notice_task.abort();
        code?
    } else {
        let env_vars = collect_forwarded_env(&resolved);
        let effective_persist_session = if resolved.persist_session_explicit { resolved.persist_session } else { allocate_pty };
        let effective_zero_rtt = if resolved.zero_rtt_explicit { resolved.zero_rtt } else { effective_persist_session };
        let session_opts = PrimarySessionOptions {
            command: effective_command,
            is_subsystem: resolved.session_type == SessionType::Subsystem,
            allocate_pty,
            stdin_null: resolved.stdin_null,
            escape_char: resolved.escape_char,
            obscure_keystroke_timing: resolved.obscure_keystroke_timing,
            env_vars,
            forward_agent: agent_enabled,
            x11: x11_config,
            persist_session: effective_persist_session,
            attach_name: effective_attach_name(&args, &resolved),
            saved_attach,
            zero_rtt: effective_zero_rtt,
            host: resolved.hostname.clone(),
            quic_port: resolved.effective_quic_port(),
            screen_diff: resolved.screen_diff,
            predictive_echo: resolved.predictive_echo,
            predict_underline: resolved.predict_underline,
            predict_threshold_ms: resolved.predict_threshold_ms,
            shell_assist: resolved.shell_assist,
            shell_assist_max_history: resolved.shell_assist_max_history,
            nested_terminal_passthrough: resolved.nested_terminal_passthrough,
            tcp_companion: resolved.tcp_companion,
        };

        let initial_transport = transport_watch_rx.borrow().clone();
        match initial_transport {
            ClientTransport::OxQuic(ox_client) => {
                run_ox_quic_session_with_reconnect(
                    ox_client,
                    &args,
                    &resolved,
                    base_params,
                    jump_specs,
                    session_opts,
                    forward_registry.clone(),
                    transport_watch_tx.clone(),
                    aux_stop_rx.clone(),
                )
                .await?
            }
            ClientTransport::Ssh2(ssh2_client) => {
                crate::rich::decline(resolved.rich_transport_fd).await;
                run_ssh2_session(
                    ssh2_client,
                    &jump_specs,
                    session_opts,
                    forward_registry.clone(),
                )
                .await?
            }
            ClientTransport::Ssh3(ssh3_client) => {
                crate::rich::decline(resolved.rich_transport_fd).await;
                run_ssh3_session(
                    ssh3_client,
                    &jump_specs,
                    session_opts,
                    forward_registry.clone(),
                )
                .await?
            }
        }
    };

    if let Some(mut handle) = master_handle {
        let _ = handle.detach_primary().await;
        if handle.is_running() {
            let reason = handle.wait_exit().await;
            debug!(?reason, "ControlMaster exited");
        }
    }
    if let Some(join) = master_join {
        let _ = join.await;
    }

    let _ = forward_registry.shutdown().await;
    let _ = aux_stop_tx.send(true);
    finish_zero_rtt_vault_replenish(zero_rtt_replenish_task).await;
    let active_transport = transport_watch_rx.borrow().clone();
    forward_recovery::revoke_forward_grant_on_exit(&active_transport, &forward_registry).await;
    active_transport.close_graceful().await;
    Ok(exit_code)
}
