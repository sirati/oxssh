use super::*;

pub(super) fn init_tracing(cli: &OxsshdCli) {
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
    let use_two_process_privsep = oxssh_platform::current_euid() == 0
        && !cli.no_privsep
        && !cli.single_user
        && !cfg.tcp_enabled;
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

    let server = RunningServer::start_with_algorithms(options, &algorithms).await?;
    info!(
        addrs = ?server.listen_addrs(),
        fingerprint = %server.host_key().fingerprint_sha256(),
        "oxsshd started"
    );

    drive_daemon_signals(&cli, server, algorithms).await
}
