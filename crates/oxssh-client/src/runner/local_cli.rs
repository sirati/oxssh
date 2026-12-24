use super::*;

pub(super) async fn handle_local_cli(args: &CliArgs) -> Result<Option<i32>> {
    if args.print_version {
        eprintln!("{VERSION_STRING}");
        return Ok(Some(0));
    }

    if args.print_help {
        println!("{}", format_usage());
        return Ok(Some(0));
    }

    if let Some(shell) = args.completions {
        print!("{}", generate_client_completions(shell));
        return Ok(Some(0));
    }

    if let Some(shell_kind) = args.shell_init {
        match shell_kind {
            ShellInitKind::Bash => print!("{}", generate_bash_init()),
            ShellInitKind::Zsh => print!("{}", generate_zsh_init()),
        }
        return Ok(Some(0));
    }

    if args.install_macos_reconnect {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("oxssh"));
        let report = install_macos_reconnect(&exe)?;
        println!(
            "Installed macOS Terminal.app / iTerm2 auto-reconnect hook: {}",
            report.hook_script_path.display()
        );
        println!(
            "Session manifests directory: {}",
            report.sessions_dir.display()
        );
        for p in &report.modified_rc_files {
            println!("Updated shell startup file: {}", p.display());
        }
        if report.terminal_defaults_updated {
            println!("Enabled com.apple.Terminal NSQuitAlwaysKeepsWindows=true");
        }
        for note in &report.manual_snippets {
            println!("Note: {note}");
        }
        return Ok(Some(0));
    }

    if args.uninstall_macos_reconnect {
        let removed = uninstall_macos_reconnect()?;
        if removed.is_empty() {
            println!("No macOS auto-reconnect hook files were installed.");
        } else {
            for p in removed {
                println!("Cleaned: {}", p.display());
            }
        }
        return Ok(Some(0));
    }

    if args.restore_terminal_session {
        return run_restore_terminal_session().await.map(Some);
    }

    if let Some(ref query) = args.query_option {
        return run_query_option(query).map(Some);
    }

    Ok(None)
}

pub(super) async fn handle_remote_cli(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    transport: &ClientTransport,
) -> Result<bool> {
    // Handle OxSSH persistent session management subcommands (`--list-sessions`, `--end-session`).
    if args.list_sessions {
        let Some(ox) = transport.as_ox_quic() else {
            return Err(OxError::Unsupported(
                "--list-sessions requires a native oxssh/1 QUIC server".into(),
            ));
        };
        let sessions = ox.list_sessions().await?;
        print!("{}", format_session_table(&sessions));
        transport.close_graceful().await;
        return Ok(true);
    }

    if let Some(ref target_name) = args.end_session {
        let Some(ox) = transport.as_ox_quic() else {
            return Err(OxError::Unsupported(
                "--end-session requires a native oxssh/1 QUIC server".into(),
            ));
        };
        let sessions = ox.list_sessions().await?;
        let sid = resolve_session_id_by_name_or_hex(target_name, &sessions)?;
        ox.end_session(sid).await?;
        remove_saved_session(&resolved.hostname, resolved.effective_quic_port(), sid);
        eprintln!("Ended session {sid}.");
        transport.close_graceful().await;
        return Ok(true);
    }

    // Handle `-W host:port` stdio forwarding.
    if let Some(ForwardSpec::Stdio {
        target_host,
        target_port,
    }) = &resolved.stdio_forward
    {
        diag_debug1!("Forwarding stdio to {}:{}.", target_host, target_port);
        let established_guard = diag::SessionEstablishedGuard::enter();
        run_stdio_forward(transport, target_host, *target_port).await?;
        drop(established_guard);
        transport.close_graceful().await;
        return Ok(true);
    }

    Ok(false)
}

pub(super) async fn run_master_command(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    ctl_cmd: ControlCommand,
) -> Result<i32> {
    let ctl_path = resolved.control_path.as_deref().ok_or_else(|| {
        OxError::Config("ControlPath is not configured (use -S <path> or ControlPath)".into())
    })?;
    diag_debug1!(
        "Control socket \"{}\" command: {}.",
        ctl_path.display(),
        ctl_cmd
    );
    let mut forwards = Vec::new();
    if !args.local_forwards.is_empty()
        || !args.remote_forwards.is_empty()
        || !args.dynamic_forwards.is_empty()
    {
        forwards.extend(args.local_forwards.iter().cloned());
        forwards.extend(args.remote_forwards.iter().cloned());
        forwards.extend(args.dynamic_forwards.iter().cloned());
    } else {
        forwards.extend(resolved.local_forwards.iter().cloned());
        forwards.extend(resolved.remote_forwards.iter().cloned());
        forwards.extend(resolved.dynamic_forwards.iter().cloned());
    }

    let output = execute_control_command(ctl_path, ctl_cmd, &forwards).await?;
    match output {
        ControlCommandOutput::Check(info) => {
            eprintln!(
                "Master running (pid={}, sessions={}, forwards={})",
                info.master_pid, info.active_sessions, info.forwards
            );
        }
        ControlCommandOutput::ExitSent => eprintln!("Exit request sent."),
        ControlCommandOutput::StopSent => eprintln!("Stop listening request sent."),
        ControlCommandOutput::ForwardsAdded(list) => {
            for item in list {
                eprintln!(
                    "Forward #{} established ({} -> {})",
                    item.id,
                    format_forward_spec(&item.spec),
                    item.bound_addr
                );
            }
        }
        ControlCommandOutput::ForwardsCancelled(n) => {
            eprintln!("Cancelled {n} forward(s).");
        }
    }
    Ok(0)
}
