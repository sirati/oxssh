use super::*;

// A single handle opened by the original process, before any privilege
// transition. Child daemons inherit it as stderr and never re-open the path.
static LOG: std::sync::OnceLock<Arc<std::fs::File>> = std::sync::OnceLock::new();

pub(super) fn child_stderr() -> std::io::Result<std::process::Stdio> {
    match LOG.get() {
        Some(file) => Ok(file.try_clone()?.into()),
        None => Ok(std::process::Stdio::inherit()),
    }
}

pub(super) fn fatal(message: std::fmt::Arguments<'_>) {
    use std::io::Write;
    if let Some(file) = LOG.get() {
        let _ = writeln!(&**file, "oxsshd: {message}");
    } else {
        eprintln!("oxsshd: {message}");
    }
}

pub(super) fn init_tracing(cli: &OxsshdCli) -> std::io::Result<()> {
    let default_level = match cli.verbosity() {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = if cli.quiet {
        EnvFilter::new("off")
    } else {
        EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(format!("oxssh={default_level},warn")))
    };
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if let Some(path) = &cli.log_file {
        let file = Arc::new(open_log(path)?);
        LOG.set(file.clone())
            .map_err(|_| std::io::Error::other("log already open"))?;
        subscriber.with_ansi(false).with_writer(file).try_init()
    } else {
        subscriber.with_writer(std::io::stderr).try_init()
    }
    .map_err(std::io::Error::other)
}

fn open_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        let flags = OFlags::CREATE
            | OFlags::WRONLY
            | OFlags::APPEND
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::NOCTTY;
        let file = std::fs::File::from(open(path, flags, Mode::RUSR | Mode::WUSR)?);
        if !file.metadata()?.is_file() && path != std::path::Path::new("/dev/null") {
            return Err(std::io::Error::other("log must be a regular file"));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

pub(super) async fn run(cli: OxsshdCli) -> Result<()> {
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
        let (stop_tx, stop_rx) = watch::channel(false);
        let stop_signal = tokio::spawn(wait_for_shutdown_signal(stop_tx));
        #[cfg(unix)]
        let res = {
            // Drop privileges to `privsep_user` FIRST, before receiving pre-bound sockets
            // or processing any IPC / untrusted network traffic.
            oxssh_server::drop_to_privsep_user(&cfg.privsep_user)?;
            let mut ipc_stream =
                oxssh_server::privsep_ipc::adopt_privsep_ipc_stream_from_stdin()?;
            let prebound = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                oxssh_server::privsep_ipc::recv_prebound_listeners(&mut ipc_stream),
            )
            .await
            .map_err(|_| {
                oxssh_core::OxError::Timeout(
                    "timed out receiving pre-bound listener sockets from privsep parent".into(),
                )
            })??;
            let (ipc_read, ipc_write) = ipc_stream.into_split();
            let privsep = PrivsepAuthHandle::over_ipc(ipc_read, ipc_write);
            oxssh_server::backend::run_privsep_net_child_with_prebound(
                cfg,
                data_dir,
                sessions_dir,
                privsep,
                Some(prebound),
                stop_rx,
            )
            .await
        };
        #[cfg(not(unix))]
        let res = {
            let privsep = PrivsepAuthHandle::over_ipc(tokio::io::stdin(), tokio::io::stdout());
            run_privsep_net_child(cfg, data_dir, sessions_dir, privsep, stop_rx).await
        };
        stop_signal.abort();
        res?;
        return Ok(());
    }

    // 3. Config + host-key syntax validation (`-t`).
    if cli.test_config {
        return run_test_mode(&cli);
    }

    // 4. Effective configuration dump (`-T` / `-T -C user=...,addr=...`).
    if cli.extended_test || cli.dump_config {
        let output = run_dump_effective_mode(&cli)?;
        print!("{output}");
        return Ok(());
    }

    // 5. Full daemon startup.
    let _inventory = oxssh_platform::inventory::install();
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
    let use_two_process_privsep = oxssh_platform::current_euid() == 0
        && !cli.no_privsep
        && !cli.single_user
        && !cfg.tcp_enabled
        && !cli.inetd;
    #[cfg(not(unix))]
    let use_two_process_privsep = false;

    if use_two_process_privsep {
        return run_two_process_privsep_parent(&cli, cfg, host_keys, data_dir, sessions_dir).await;
    }

    let mut options = RunningServerOptions::new(cfg, host_keys[0].clone(), data_dir, sessions_dir);
    options.host_keys = host_keys;
    options.single_user = cli.single_user;
    options.strict_modes = true;
    options.use_subprocess_holders = true;
    options.auth_overrides = ServerAuthOverrides::default();

    if cli.inetd {
        return oxssh_server::backend::serve_inetd(options, &algorithms).await;
    }

    let server = RunningServer::start_with_algorithms(options, &algorithms).await?;
    info!(
        addrs = ?server.listen_addrs(),
        fingerprint = %server.host_key().fingerprint_sha256(),
        "oxsshd started"
    );

    drive_daemon_signals(&cli, server, algorithms).await
}
