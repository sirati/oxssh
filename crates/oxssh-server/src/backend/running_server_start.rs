use super::*;

impl RunningServer {
    /// Start a complete `oxsshd` server with [`RunningServerOptions`].
    pub async fn start(options: RunningServerOptions) -> Result<Self> {
        Self::start_with_algorithms(options, &Default::default()).await
    }

    /// Start using the OpenSSH transport lists returned by the extended loader.
    pub async fn start_with_algorithms(
        options: RunningServerOptions,
        algorithms: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self> {
        options.config.validate()?;
        if options.config.use_pam {
            crate::pam::validate()?;
        }
        if options.host_keys.is_empty() {
            return Err(OxError::Config(
                "RunningServer requires at least one host key".into(),
            ));
        }

        oxssh_platform::create_private_dir(&options.data_dir)?;
        oxssh_platform::create_private_dir(&options.sessions_dir)?;

        let primary_host_key = Arc::new(options.host_keys[0].clone());
        let (config_tx, config_rx) = watch::channel(Arc::new(options.config.clone()));

        let privsep = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
            host_key: Arc::clone(&primary_host_key),
            config_rx: config_rx.clone(),
            sessions_dir: options.sessions_dir.clone(),
            single_user: options.single_user,
            strict_modes: options.strict_modes,
            use_subprocess_holders: options.use_subprocess_holders,
            holder_executable: options.holder_executable.clone(),
            overrides: options.auth_overrides.clone(),
        });

        // Discover any surviving detached `--session-holder` sessions from prior runs!
        let sessions = SessionRegistryHandle::spawn();
        match sessions
            .discover_surviving_sessions(&options.sessions_dir)
            .await
        {
            Ok(found) if !found.is_empty() => {
                info!(
                    count = found.len(),
                    dir = %options.sessions_dir.display(),
                    "rediscovered surviving persistent sessions"
                );
            }
            Ok(_) => {}
            Err(err) => {
                warn!(error = %err, "surviving session discovery returned error");
            }
        }

        let (ox_quic_tx, ox_quic_rx) = mpsc::channel::<OxServerEvent>(512);
        let (ssh3_tx, ssh3_rx) = mpsc::channel::<Ssh3ServerEvent>(512);
        let (ssh2_tx, ssh2_rx) = mpsc::channel::<Ssh2ServerEvent>(512);
        let senders = DualServerSenders {
            ox_quic_tx,
            ssh3_tx,
            ssh2_tx,
        };

        // ONE shared lock-free multipath hub across all `listen_addrs` listeners so dual-stack
        // IPv6 + IPv4 sibling connections bond into the exact same multipath group table.
        let multipath_hub = OxMultipathHub::spawn_default();
        multipath_hub.set_auth_methods_handler(login_policy::spawn_auth_methods_actor(
            config_rx.clone(),
            options.auth_overrides.kbd_interactive_verifier.is_some(),
        ));

        // RAM-only forward-secret single-use 0-RTT challenge pool so `server_eph_sk` and
        // `challenge_secret` never hit CoW APFS/Btrfs/ZFS SSD blocks or snapshots.
        let challenge_pool = ServerChallengePool::spawn(
            &primary_host_key,
            ServerChallengePoolConfig {
                data_dir: None,
                sibling_window: Duration::from_millis(options.config.zero_rtt_sibling_window_ms),
                ..ServerChallengePoolConfig::default()
            },
        )?;

        let nologin_paths = options.system_notice_config.nologin_paths.clone();
        let nologin_check = build_nologin_check(nologin_paths.clone());

        let banner_text = read_banner_file(options.config.banner.as_deref());
        let ox_cfg = build_ox_quic_server_config(
            Arc::clone(&primary_host_key),
            privsep.clone(),
            &options.config,
            banner_text.clone(),
            multipath_hub.clone(),
            challenge_pool.clone(),
            Some(Arc::clone(&nologin_check)),
        );
        let mut ssh2_cfg = build_ssh2_server_config(
            &options.host_keys,
            privsep.clone(),
            &options.config,
            banner_text,
            Some(nologin_check),
        );
        ssh2_cfg.live_server_policy = Some(config_rx.clone());
        let degraded = options.config.tcp_enabled
            && crate::algorithms::configure(
                &mut ssh2_cfg,
                &options.config,
                algorithms,
                &options.host_keys,
            )?;
        let ssh3_cfg = build_ssh3_server_config(
            config_rx.clone(),
            options.auth_overrides.clone(),
            options.single_user,
            options.strict_modes,
        );

        let ddos_cfg = DdosConfig::from_server_config(&options.config);
        let listen_order = order_listen_addrs(&options.config.listen_addrs);
        let mut dual_servers = Vec::new();
        let mut bound_addrs = Vec::new();
        let mut last_bind_err: Option<OxError> = None;

        for addr in listen_order {
            let mut dual_cfg = DualServerConfig::new(
                addr,
                Arc::clone(&primary_host_key),
                Some(ox_cfg.clone()),
                if options.config.ssh3_enabled {
                    Some(ssh3_cfg.clone())
                } else {
                    None
                },
                Some(ssh2_cfg.clone()),
            );
            dual_cfg.udp_enabled = options.config.udp_enabled;
            dual_cfg.tcp_enabled = options.config.tcp_enabled;
            dual_cfg.require_post_quantum = options.config.require_post_quantum;
            dual_cfg.stateless_reset_key_dir = Some(options.data_dir.clone());
            dual_cfg.ddos = ddos_cfg.clone();
            dual_cfg.quic_handshake_timeout =
                login_grace(options.config.login_grace_time_secs).min(Duration::from_secs(120));

            match DualServer::start_with_senders(dual_cfg, senders.clone()).await {
                Ok(srv) => {
                    bound_addrs.push(srv.local_addr());
                    dual_servers.push(srv);
                }
                Err(err) => {
                    // When both `[::]:P` (dual-stack) and `0.0.0.0:P` are configured, the second
                    // may fail with AddrInUse because the dual-stack IPv6 socket already covers IPv4.
                    if !dual_servers.is_empty()
                        && matches!(&err, OxError::Io(io_e) if io_e.kind() == std::io::ErrorKind::AddrInUse)
                    {
                        debug!(%addr, error = %err, "skipping overlapping dual-stack listen address");
                        continue;
                    }
                    last_bind_err = Some(err);
                }
            }
        }

        if dual_servers.is_empty() {
            return Err(last_bind_err.unwrap_or_else(|| {
                OxError::Transport("failed to bind any configured listen_addrs".into())
            }));
        }

        let (runtime_ctrl_tx, runtime_ctrl_rx) = mpsc::channel::<RuntimeControlCmd>(64);
        let sys_notice_rx = spawn_system_notice_monitor(options.system_notice_config);
        let mut runtime = OxServerRuntime::new(
            config_rx,
            privsep.clone(),
            sessions.clone(),
            options.sessions_dir.clone(),
            bound_addrs.clone(),
            options.single_user,
            nologin_paths,
            runtime_ctrl_tx.clone(),
            Some(challenge_pool.clone()),
        );
        runtime.degraded_config = degraded;
        runtime.register_forward_grant_handlers(&multipath_hub);
        #[cfg(target_os = "linux")]
        if degraded {
            crate::algorithms::notify_degraded();
        }
        let runtime_task =
            tokio::spawn(runtime.run(ox_quic_rx, ssh3_rx, ssh2_rx, runtime_ctrl_rx, sys_notice_rx));

        Ok(Self {
            dual_servers,
            listen_addrs: bound_addrs,
            host_key: primary_host_key,
            sessions,
            multipath_hub,
            challenge_pool,
            config_tx,
            privsep,
            runtime_ctrl_tx,
            runtime_task: Some(runtime_task),
            sessions_dir: options.sessions_dir,
        })
    }

    /// Convenience starter using a single host key and default options.
    pub async fn start_simple(
        config: ServerConfig,
        host_key: HostKeyPair,
        data_dir: PathBuf,
        sessions_dir: PathBuf,
    ) -> Result<Self> {
        Self::start(RunningServerOptions::new(
            config,
            host_key,
            data_dir,
            sessions_dir,
        ))
        .await
    }

    /// Primary bound address (`listen_addrs[0]`).
    pub fn local_addr(&self) -> SocketAddr {
        self.listen_addrs[0]
    }

    /// Primary bound UDP address if UDP is enabled.
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.dual_servers.first().and_then(DualServer::udp_addr)
    }

    /// Primary bound TCP address if TCP is enabled.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.dual_servers.first().and_then(DualServer::tcp_addr)
    }

    /// All bound listening addresses.
    pub fn listen_addrs(&self) -> &[SocketAddr] {
        &self.listen_addrs
    }

    /// Primary server SSH host key pair.
    pub fn host_key(&self) -> &Arc<HostKeyPair> {
        &self.host_key
    }

    /// Lock-free handle to the server's session registry.
    pub fn sessions(&self) -> &SessionRegistryHandle {
        &self.sessions
    }

    /// Shared lock-free multipath hub across all bound listeners.
    pub fn multipath_hub(&self) -> &OxMultipathHub {
        &self.multipath_hub
    }

    /// Lock-free handle to the host-key-bound forward-secret 0-RTT challenge pool actor.
    pub fn challenge_pool(&self) -> &ServerChallengePoolHandle {
        &self.challenge_pool
    }

    /// Primary listener's DDoS / anti-replay actor handle.
    pub fn ddos(&self) -> &DdosHandle {
        self.dual_servers[0].ddos()
    }

    /// Subscribe to live-reloaded `ServerConfig` snapshots (zero locks).
    pub fn config_rx(&self) -> watch::Receiver<Arc<ServerConfig>> {
        self.config_tx.subscribe()
    }

    /// Access the privilege-separated authentication/session handle.
    pub fn privsep(&self) -> &PrivsepAuthHandle {
        &self.privsep
    }
}
