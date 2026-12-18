use super::*;

pub(super) async fn try_mux_session(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    allocate_pty: bool,
    effective_command: Option<&str>,
) -> Result<Option<i32>> {
    // Try reusing an existing ControlMaster if configured and applicable.
    let can_use_existing_master = matches!(
        resolved.control_master,
        ControlMaster::No | ControlMaster::Auto | ControlMaster::AutoAsk
    ) && resolved.stdio_forward.is_none()
        && resolved.tunnel == TunnelOption::No
        && !args.list_sessions
        && args.end_session.is_none()
        && args.attach.is_none();

    if can_use_existing_master && let Some(ref ctl_path) = resolved.control_path {
        diag_debug1!(
            "auto-mux: Trying existing master at '{}'",
            ctl_path.display()
        );
        let ctl_client = ControlClient::new(ctl_path);
        match ctl_client.check().await {
            Ok(info)
                if resolved.session_type == SessionType::Subsystem && !info.supports_subsystems =>
            {
                diag_debug2!("Legacy master lacks subsystem support; connecting directly.");
            }
            Ok(info) => {
                diag_debug1!(
                    "Control socket \"{}\" active (pid={}, sessions={}, forwards={}); reusing master.",
                    ctl_path.display(),
                    info.master_pid,
                    info.active_sessions,
                    info.forwards
                );
                // Apply any CLI-supplied forwards to the running master.
                for spec in args
                    .local_forwards
                    .iter()
                    .chain(args.remote_forwards.iter())
                    .chain(args.dynamic_forwards.iter())
                {
                    match ctl_client.add_forward(spec.clone()).await {
                        Ok(item) => {
                            diag_debug1!(
                                "ControlMaster forwarding active: {} (bound {}).",
                                format_forward_spec(&item.spec),
                                item.bound_addr
                            );
                        }
                        Err(e) => {
                            if resolved.exit_on_forward_failure {
                                return Err(e);
                            }
                            emit_pre_session_error(&format!(
                                "oxssh: forward {}: {}",
                                format_forward_spec(spec),
                                format_setup_error(&e)
                            ));
                        }
                    }
                }
                if resolved.session_type == SessionType::None {
                    notify_bg_ready_and_detach(resolved.fork_after_authentication);
                    return Ok(Some(0));
                }
                let pty = if allocate_pty {
                    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
                    let size = local_window_size().unwrap_or_default();
                    Some(PtySpec::new(term, size))
                } else {
                    None
                };
                let env_vars = collect_forwarded_env(resolved);
                let is_subsystem = resolved.session_type == SessionType::Subsystem;
                let (mux_cmd, mux_subsystem) = if is_subsystem {
                    (None, effective_command.map(str::to_owned))
                } else {
                    (effective_command.map(str::to_owned), None)
                };
                // Each invoking process owns its own inherited descriptors.
                let listener = if !is_subsystem
                    && !allocate_pty
                    && mux_cmd.is_some()
                    && crate::rich::requested(resolved.rich_transport_fd)
                {
                    crate::mux_bulk::rendezvous().ok()
                } else {
                    None
                };
                let app_transport_sock = listener.as_ref().map(|l| l.path().display().to_string());
                let req = OpenSessionRequest {
                    command: mux_cmd,
                    subsystem: mux_subsystem,
                    pty,
                    env: env_vars,
                    forward_agent: !matches!(resolved.forward_agent, ForwardAgent::No),
                    app_transport_sock,
                    sftp_bulk: resolved.sftp_bulk,
                    sftp_bulk_auto: resolved.sftp_bulk_auto,
                };
                notify_bg_ready_and_detach(resolved.fork_after_authentication);
                return run_mux_slave_session(
                    ctl_client,
                    ctl_path,
                    resolved,
                    req,
                    allocate_pty,
                    listener,
                )
                .await
                .map(Some);
            }
            Err(_) => {
                diag_debug2!(
                    "Control socket \"{}\" does not exist or is not listening; establishing direct connection.",
                    ctl_path.display()
                );
            }
        }
    }

    Ok(None)
}
