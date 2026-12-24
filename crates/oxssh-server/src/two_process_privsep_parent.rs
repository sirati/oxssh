use super::*;

pub(super) async fn run_two_process_privsep_parent(
    cli: &OxsshdCli,
    cfg: oxssh_config::ServerConfig,
    host_keys: Vec<oxssh_crypto::HostKeyPair>,
    data_dir: std::path::PathBuf,
    sessions_dir: std::path::PathBuf,
) -> Result<()> {
    let exe = std::env::current_exe()?;
    // Pre-bind configured listener sockets while still root so the unprivileged
    // privsep net child never needs CAP_NET_BIND_SERVICE or root privileges
    // (fixes macOS / BSD / non-Linux privileged UDP port < 1024 EACCES).
    #[cfg(unix)]
    let prebound = {
        let prebound = oxssh_server::privsep_ipc::prebind_configured_listeners(&cfg)?;
        info!(
            addrs = ?prebound.bound_addrs(),
            "privsep parent pre-bound listener sockets"
        );
        prebound
    };

    let (cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));

    let parent_authority = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::new(host_keys[0].clone()),
        config_rx: cfg_rx,
        sessions_dir: sessions_dir.clone(),
        single_user: false,
        strict_modes: true,
        use_subprocess_holders: true,
        holder_executable: Some(exe.clone()),
        overrides: ServerAuthOverrides::default(),
    });

    #[cfg(unix)]
    let (mut parent_ipc, child_stdin) = {
        let (parent_std, child_std) = std::os::unix::net::UnixStream::pair()?;
        parent_std.set_nonblocking(true)?;
        let parent_ipc = tokio::net::UnixStream::from_std(parent_std)?;
        let child_stdin = std::process::Stdio::from(std::os::fd::OwnedFd::from(child_std));
        (parent_ipc, child_stdin)
    };

    let mut cmd = Command::new(&exe);
    cmd.env_clear()
        .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
    cmd.arg("--privsep-net-child")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--sessions-dir")
        .arg(&sessions_dir)
        .stderr(child_stderr()?);
    #[cfg(unix)]
    cmd.stdin(child_stdin).stdout(std::process::Stdio::null());
    #[cfg(not(unix))]
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    if cli.ipv4 {
        cmd.arg("-4");
    }
    if cli.ipv6 {
        cmd.arg("-6");
    }
    if cli.quiet {
        cmd.arg("-q");
    }
    if let Some(grace) = cli.login_grace {
        cmd.arg("-g").arg(grace.to_string());
    }
    if let Some(ref cfg_file) = cli.config_file {
        cmd.arg("-f").arg(cfg_file);
    }
    for &p in &cli.ports {
        cmd.arg("-p").arg(p.to_string());
    }
    for opt in &cli.options {
        cmd.arg("-o").arg(opt);
    }
    if cli.udp_only {
        cmd.arg("--udp-only");
    }
    if cli.tcp_only {
        cmd.arg("--tcp-only");
    }

    let mut child = cmd.spawn()?;
    // Close parent's copy of child stdio descriptors immediately so an early child
    // exit yields EOF instead of waiting for the bootstrap timeout.
    drop(cmd);

    #[cfg(unix)]
    let ipc_task = {
        let transfer = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            oxssh_server::privsep_ipc::send_prebound_listeners(&mut parent_ipc, prebound),
        )
        .await;
        match transfer {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = child.kill().await;
                return Err(err);
            }
            Err(_) => {
                let _ = child.kill().await;
                return Err(oxssh_core::OxError::Timeout(
                    "timed out sending pre-bound listener sockets to privsep net child".into(),
                ));
            }
        }
        let (ipc_read, ipc_write) = parent_ipc.into_split();
        tokio::spawn(async move {
            if let Err(err) =
                PrivsepParentServer::serve(ipc_read, ipc_write, parent_authority).await
            {
                error!(error = %err, "privsep parent IPC loop ended with error");
            }
        })
    };

    #[cfg(not(unix))]
    let ipc_task = {
        let child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| oxssh_core::OxError::Io(std::io::Error::other("child stdin missing")))?;
        let child_stdout = child.stdout.take().ok_or_else(|| {
            oxssh_core::OxError::Io(std::io::Error::other("child stdout missing"))
        })?;
        tokio::spawn(async move {
            if let Err(err) =
                PrivsepParentServer::serve(child_stdout, child_stdin, parent_authority).await
            {
                error!(error = %err, "privsep parent IPC loop ended with error");
            }
        })
    };

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sighup = signal(SignalKind::hangup())?;

        loop {
            tokio::select! {
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
                _ = sighup.recv() => {
                    match load_and_apply_config(cli) {
                        Ok(new_cfg) if new_cfg.use_pam != cfg_tx.borrow().use_pam => {
                            warn!("SIGHUP rejected: changing UsePAM requires a restart");
                        }
                        Ok(new_cfg) if new_cfg.validate().is_ok() => {
                            cfg_tx.send_replace(Arc::new(new_cfg));
                            info!("privsep parent reloaded ServerConfig on SIGHUP");
                        }
                        Ok(_) => warn!("SIGHUP reload rejected: config validation failed"),
                        Err(err) => warn!(error = %err, "SIGHUP reload failed"),
                    }
                }
                status = child.wait() => {
                    info!(?status, "privsep net child exited");
                    break;
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = cfg_tx;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = child.wait() => {}
        }
    }

    let _ = child.kill().await;
    let _ = ipc_task.await;
    Ok(())
}

pub(super) async fn drive_daemon_signals(
    cli: &OxsshdCli,
    server: RunningServer,
    _algorithms: std::collections::BTreeMap<String, String>,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::time::Duration;
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sighup = signal(SignalKind::hangup())?;

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    info!("received SIGTERM; broadcasting SessionHandoff + GracefulRestartNotice, releasing listeners, and draining active SSHv2 sessions");
                    break;
                }
                _ = sigint.recv() => {
                    info!("received SIGINT; broadcasting SessionHandoff + GracefulRestartNotice, releasing listeners, and draining active SSHv2 sessions");
                    break;
                }
                _ = sighup.recv() => {
                    match oxssh_server::cli::load_and_apply_config_with_algorithms(cli) {
                        Ok((_, changed)) if changed != _algorithms => {
                            warn!("SIGHUP rejected: SSH2 transport lists changed, restart required");
                        }
                        Ok((new_cfg, _)) => {
                            if let Err(err) = server.reload_config(new_cfg) {
                                warn!(error = %err, "SIGHUP reload rejected");
                            }
                        }
                        Err(err) => warn!(error = %err, "SIGHUP config reload failed"),
                    }
                }
            }
        }

        // Release listening sockets immediately and drain active SSHv2 sessions up to 30 s
        // (a second SIGTERM/SIGINT aborts the drain immediately).
        tokio::select! {
            res = server.graceful_restart_with_drain(500, Duration::from_secs(30)) => res,
            _ = sigterm.recv() => {
                info!("received second SIGTERM during SSHv2 drain; exiting immediately");
                Ok(())
            }
            _ = sigint.recv() => {
                info!("received second SIGINT during SSHv2 drain; exiting immediately");
                Ok(())
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = cli;
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl-C; broadcasting GracefulRestartNotice and shutting down");
        server
            .graceful_restart_with_drain(500, std::time::Duration::from_secs(30))
            .await
    }
}

pub(super) async fn wait_for_shutdown_signal(stop_tx: watch::Sender<bool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    let _ = stop_tx.send(true);
}
