//! `oxsshd` server daemon binary entry point.
//!
//! Supports:
//! - Standard foreground (`-D`) and background daemon operation
//! - Config validation (`-t`) and effective config dumping (`-T -C user=...,addr=...`)
//! - Two-process Unix privilege separation (`--privsep-net-child`)
//! - Detached per-session holder subprocesses surviving daemon restarts (`--session-holder`)
//! - Unprivileged single-user mode (`--single-user`) and embedded/test mode (`--no-privsep`)
//! - Live `SIGHUP` config reload (zero locks via `watch::Sender<Arc<ServerConfig>>`)
//! - Graceful `SIGTERM`/`SIGINT` shutdown broadcasting `GracefulRestartNotice { retry_after_ms: 500 }`

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use oxssh_core::Result;
use oxssh_server::{
    InProcessPrivsepConfig, OxsshdCli, PrivsepAuthHandle, PrivsepParentServer, RunningServer,
    RunningServerOptions, ServerAuthOverrides, close_child_extra_fds, generate_server_completions,
    load_and_apply_config, load_host_keys, resolve_data_dir, resolve_sessions_dir,
    run_dump_effective_mode, run_privsep_net_child, run_session_holder_subprocess, run_test_mode,
};
use tokio::process::Command;
use tokio::sync::watch;
use tracing::{error, info};
#[cfg(unix)]
use tracing::warn;
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--sftp-worker")) {
        close_child_extra_fds();
        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            return ExitCode::FAILURE;
        };
        let result = rt.block_on(oxssh_server::sftp_worker::run());
        // A pending blocking stdin read must not hold up process exit on protocol errors.
        rt.shutdown_background();
        return if result.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let cli = OxsshdCli::parse();

    if let Some(shell) = cli.completions {
        print!("{}", generate_server_completions(shell));
        return ExitCode::SUCCESS;
    }

    // Standalone subprocess roles MUST close inherited extra FDs BEFORE initializing the
    // Tokio runtime (closing FDs after Tokio creates its epoll/kqueue reactor aborts).
    if cli.session_holder {
        let _ = oxssh_platform::detach_daemon_session();
        close_child_extra_fds();
    } else if cli.privsep_net_child {
        close_child_extra_fds();
    }

    // Modes that produce structured output or framed IPC on stdout must log strictly to stderr.
    init_tracing(&cli);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oxsshd: failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oxsshd: {err}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing(cli: &OxsshdCli) {
    let default_level = match cli.verbosity() {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("oxssh={default_level},warn")));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

async fn run(cli: OxsshdCli) -> Result<()> {
    // 1. Internal detached session-holder subprocess role.
    if cli.session_holder {
        let sessions_dir = resolve_sessions_dir(&cli);
        return run_session_holder_subprocess(&sessions_dir).await;
    }

    // 2. Internal unprivileged network parser child role (two-process Unix privsep).
    if cli.privsep_net_child {
        let cfg = load_and_apply_config(&cli)?;
        let data_dir = resolve_data_dir(&cli);
        let sessions_dir = resolve_sessions_dir(&cli);
        let privsep = PrivsepAuthHandle::over_ipc(tokio::io::stdin(), tokio::io::stdout());
        let (stop_tx, stop_rx) = watch::channel(false);
        let stop_signal = tokio::spawn(wait_for_shutdown_signal(stop_tx));
        let res = run_privsep_net_child(cfg, data_dir, sessions_dir, privsep, stop_rx).await;
        stop_signal.abort();
        res?;
        return Ok(());
    }

    // 3. Config + host-key syntax validation (`-t`).
    if cli.test_config {
        return run_test_mode(&cli);
    }

    // 4. Effective configuration dump (`-T` / `-T -C user=...,addr=...`).
    if cli.extended_test {
        let output = run_dump_effective_mode(&cli)?;
        print!("{output}");
        return Ok(());
    }

    // 5. Full daemon startup.
    let (cfg, algorithms) = oxssh_server::cli::load_and_apply_config_with_algorithms(&cli)?;
    cfg.validate()?;

    let data_dir = resolve_data_dir(&cli);
    let sessions_dir = resolve_sessions_dir(&cli);
    oxssh_platform::create_private_dir(&data_dir)?;
    oxssh_platform::create_private_dir(&sessions_dir)?;

    let auto_gen_dir = if cli.host_keys.is_empty()
        && (cli.single_user || oxssh_platform::current_euid() != 0 || cli.data_dir.is_some())
    {
        Some(data_dir.as_path())
    } else {
        None
    };
    let host_keys = load_host_keys(&cfg, auto_gen_dir)?;

    // Two-process Unix privilege separation when running as root without `--no-privsep`/`--single-user`
    // and UDP-only (or when full privsep subprocess split is selected).
    #[cfg(unix)]
    let use_two_process_privsep =
        oxssh_platform::current_euid() == 0 && !cli.no_privsep && !cli.single_user && !cfg.tcp_enabled;
    #[cfg(not(unix))]
    let use_two_process_privsep = false;

    if use_two_process_privsep {
        return run_two_process_privsep_parent(&cli, cfg, host_keys, data_dir, sessions_dir).await;
    }

    let mut options = RunningServerOptions::new(
        cfg,
        host_keys[0].clone(),
        data_dir,
        sessions_dir,
    );
    options.host_keys = host_keys;
    options.single_user = cli.single_user;
    options.strict_modes = true;
    options.use_subprocess_holders = true;
    options.auth_overrides = ServerAuthOverrides::default();

    let server = RunningServer::start_with_algorithms(options, &algorithms).await?;
    info!(
        addrs = ?server.listen_addrs(),
        fingerprint = %server.host_key().fingerprint_sha256(),
        "oxsshd started"
    );

    drive_daemon_signals(&cli, server, algorithms).await
}

async fn run_two_process_privsep_parent(
    cli: &OxsshdCli,
    cfg: oxssh_config::ServerConfig,
    host_keys: Vec<oxssh_crypto::HostKeyPair>,
    data_dir: std::path::PathBuf,
    sessions_dir: std::path::PathBuf,
) -> Result<()> {
    let exe = std::env::current_exe()?;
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

    let mut cmd = Command::new(&exe);
    cmd.env_clear().env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
    cmd.arg("--privsep-net-child")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--sessions-dir")
        .arg(&sessions_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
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

    let mut child = cmd.spawn()?;
    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| oxssh_core::OxError::Io(std::io::Error::other("child stdin missing")))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| oxssh_core::OxError::Io(std::io::Error::other("child stdout missing")))?;

    let ipc_task = tokio::spawn(async move {
        if let Err(err) =
            PrivsepParentServer::serve(child_stdout, child_stdin, parent_authority).await
        {
            error!(error = %err, "privsep parent IPC loop ended with error");
        }
    });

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

async fn drive_daemon_signals(cli: &OxsshdCli, server: RunningServer, _algorithms: std::collections::BTreeMap<String,String>) -> Result<()> {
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

async fn wait_for_shutdown_signal(stop_tx: watch::Sender<bool>) {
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
