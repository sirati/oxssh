use super::*;

impl ConnectParams {
    pub(super) fn ox_auth_config(&self) -> OxAuthConfig {
        let mut auth = self.auth.to_ox_auth_config();
        if let Some(provider) = auth.password_provider.take() {
            let fallback_host = self.host.clone();
            auth.password_provider = Some(Arc::new(move |user, host| {
                let host = if host.is_empty() {
                    fallback_host.clone()
                } else {
                    host
                };
                provider(user, host)
            }));
        }
        auth
    }

    /// Construct default [`ConnectParams`] targeting `(host, port)` with `auth`.
    pub fn new(host: impl Into<String>, port: u16, auth: UnifiedAuthConfig) -> Self {
        Self {
            host: host.into(),
            connect_host: None,
            alt_targets: Vec::new(),
            port,
            quic_port: None,
            address_family: AddressFamily::Any,
            multipath_mode: MultipathMode::Auto,
            tcp_companion: TcpCompanionMode::Auto,
            tcp_companion_links: DEFAULT_TCP_COMPANION_LINKS,
            transport_mode: TransportMode::Auto,
            known_hosts: KnownHostsStore::new(),
            host_key_policy: HostKeyPolicy::Ask,
            known_hosts_write_path: None,
            hash_known_hosts: true,
            quic_host_key_prompt: None,
            ssh2_host_key_prompt: None,
            auth,
            zero_rtt: None,
            handshake_id: None,
            prebuilt_zero_rtt_envelope: None,
            forward_secret_zero_rtt_envelopes: None,
            forward_secret_zero_rtt_builder: None,
            redundancy_mode: RedundancyMode::Auto,
            udpmux_links: DEFAULT_UDPMUX_LINKS,
            ssh3_url_path: DEFAULT_SSH3_URL_PATH.to_owned(),
            connect_timeout: Duration::from_secs(15),
            udp_preference_grace: DEFAULT_UDP_PREFERENCE_GRACE,
            enable_bbr: true,
            idle_timeout_secs: 300,
            keepalive_secs: 15,
            capabilities: Capabilities::client_default(),
            require_post_quantum: false,
            forward_agent: None,
            allow_x11_forwarding: false,
            local_bind_addr: None,
        }
    }

    /// Construct [`ConnectParams`] from a resolved OpenSSH / OxSSH client host config.
    pub fn from_resolved(resolved: &ResolvedHostConfig) -> Result<Self> {
        let mut store = KnownHostsStore::new();
        for p in &resolved.user_known_hosts_files {
            if p != Path::new("/dev/null") && p != Path::new("none") {
                store.load_file(p)?;
            }
        }
        for p in &resolved.global_known_hosts_files {
            if p != Path::new("/dev/null") && p != Path::new("none") {
                store.load_file(p)?;
            }
        }
        let write_path = resolved
            .user_known_hosts_files
            .first()
            .filter(|p| *p != Path::new("/dev/null") && *p != Path::new("none"))
            .cloned();

        let host_key_name = resolved
            .host_key_alias
            .clone()
            .unwrap_or_else(|| resolved.hostname.clone());

        let mut params = Self::new(
            host_key_name,
            resolved.port,
            UnifiedAuthConfig::from_resolved(resolved),
        );
        params.connect_host = Some(resolved.hostname.clone());
        params.alt_targets = resolved.alt_hostnames.clone();
        params.quic_port = resolved.quic_port;
        params.address_family = resolved.address_family;
        params.multipath_mode = resolved.multipath;
        params.tcp_companion = resolved.tcp_companion;
        params.transport_mode = resolved.transport_mode;
        store.set_ssh2_algorithms(&resolved.compat_options);
        store.set_host_trust_options(
            &resolved.compat_options,
            resolved.known_hosts_command_args()?,
        )?;
        store.prepare_host_key_order(&params.host, params.port)?;
        params.known_hosts = store;
        params.host_key_policy = host_key_policy_from_config(resolved.strict_host_key_checking);
        params.known_hosts_write_path = write_path;
        params.hash_known_hosts = resolved.hash_known_hosts;
        params.redundancy_mode = resolved.redundancy_mode;
        params.udpmux_links = resolved.udpmux_links.max(1);
        params.ssh3_url_path = resolved.url_path.clone();
        params.connect_timeout = Duration::from_secs(resolved.connect_timeout_secs.unwrap_or(15));
        params.keepalive_secs = if resolved.server_alive_interval_secs > 0 {
            resolved.server_alive_interval_secs
        } else {
            15
        };
        if resolved.server_alive_interval_secs > 0 {
            let alive_window = resolved
                .server_alive_interval_secs
                .saturating_mul(u64::from(resolved.server_alive_count_max.max(1)))
                .saturating_mul(2);
            params.idle_timeout_secs = params.idle_timeout_secs.max(alive_window);
        }
        // Always advertise client *support* for ScreenDiff and ShellAssist so `Capabilities::intersect`
        // reflects exact server policy even on default-off sessions and inner hops (activation still
        // requires explicit `ScreenDiffControl(true)` / `ShellAssistConfig(true)`).
        params.capabilities.screen_diff = true;
        params.capabilities.shell_assist = true;
        params.capabilities.nested_passthrough = resolved.nested_terminal_passthrough;
        params.capabilities.multipath = resolved.multipath != MultipathMode::Off;
        params.require_post_quantum = resolved.require_post_quantum;
        params.forward_agent = match &resolved.forward_agent {
            oxssh_config::ForwardAgent::No => None,
            oxssh_config::ForwardAgent::Yes => {
                if std::env::var_os("SSH_AUTH_SOCK").is_some_and(|v| !v.is_empty()) {
                    Some(oxssh_ssh2::AgentConnectSpec::Env)
                } else if let oxssh_config::IdentityAgent::Path(p) = &resolved.identity_agent {
                    Some(oxssh_ssh2::AgentConnectSpec::Path(p.clone()))
                } else {
                    Some(oxssh_ssh2::AgentConnectSpec::Env)
                }
            }
            oxssh_config::ForwardAgent::Path(p) => {
                Some(oxssh_ssh2::AgentConnectSpec::Path(p.clone()))
            }
            oxssh_config::ForwardAgent::EnvVar(var) => std::env::var_os(var)
                .map(|v| oxssh_ssh2::AgentConnectSpec::Path(PathBuf::from(v)))
                .or(Some(oxssh_ssh2::AgentConnectSpec::Env)),
        };
        params.allow_x11_forwarding = resolved.forward_x11;
        if let Some(ref bind) = resolved.bind_address
            && let Ok(ip) = bind.parse::<IpAddr>()
        {
            params.local_bind_addr = Some(SocketAddr::new(ip, 0));
        }
        Ok(params)
    }

    pub fn effective_dial_host(&self) -> &str {
        self.connect_host.as_deref().unwrap_or(&self.host)
    }

    pub fn effective_quic_port(&self) -> u16 {
        self.quic_port.unwrap_or(self.port)
    }

    /// Capabilities advertised in `ClientHello`, ensuring `multipath` is disabled when
    /// `multipath_mode == MultipathMode::Off`.
    pub fn effective_capabilities(&self) -> Capabilities {
        let mut caps = self.capabilities;
        if self.multipath_mode == MultipathMode::Off {
            caps.multipath = false;
        }
        caps
    }

    /// Attach a [`SealedSpearheadBatch`] produced by [`oxssh_crypto::ClientChallengeVault`],
    /// binding both `handshake_id` and all distinct per-route forward-secret 0-RTT envelopes.
    pub fn set_forward_secret_zero_rtt(&mut self, batch: &SealedSpearheadBatch) {
        self.handshake_id = Some(batch.handshake_id);
        self.forward_secret_zero_rtt_envelopes = Some(batch.envelopes.clone());
    }

    /// Returns `true` when 0-RTT authentication requires live post-TLS SSH signing
    /// (`GeneralLogin` challenge builder or v1 `FreshConnect`), so dual-UDP races run a single
    /// primary attempt and never double-prompt `ssh-agent` / 1Password / FIDO2.
    pub(super) fn uses_live_signed_zero_rtt(&self) -> bool {
        self.forward_secret_zero_rtt_builder.is_some()
            || matches!(
                self.zero_rtt,
                Some(ZeroRttClientSpec {
                    intent: ZeroRttClientIntent::FreshConnect { .. },
                    ..
                })
            )
    }

    pub(super) fn build_ssh2_client_config(&self) -> Ssh2ClientConfig {
        let mut cfg = Ssh2ClientConfig::new(self.host.clone(), self.port);
        cfg.host_key_policy = self.host_key_policy;
        cfg.known_hosts = self.known_hosts.clone();
        let has_ca = cfg.known_hosts.advertises_host_certificates();
        let mut base = oxssh_ssh2::preferred_algorithms(self.require_post_quantum, has_ca);
        cfg.known_hosts.order_host_keys(base.key.to_mut());
        cfg.preferred = Some(
            oxssh_ssh2::kex::resolve_compat_overrides(base, self.known_hosts.ssh2_algorithms()).0,
        );
        cfg.known_hosts_write_path = self.known_hosts_write_path.clone();
        cfg.hash_known_hosts = self.hash_known_hosts;
        cfg.host_key_prompt = self.ssh2_host_key_prompt.clone();
        cfg.require_post_quantum = self.require_post_quantum;
        cfg.forward_agent = self.forward_agent.clone();
        cfg.allow_manual_agent_channels = self.forward_agent.is_some();
        cfg.allow_x11_forwarding = self.allow_x11_forwarding;
        cfg.connect_timeout = self.connect_timeout;
        cfg.nodelay = true;
        cfg
    }

    pub(super) fn build_ssh3_client_config(&self) -> Result<Ssh3ClientConfig> {
        let auth = self.auth.to_ssh3_client_auth()?;
        let authority = format!("{}:{}", self.host, self.effective_quic_port());
        let mut cfg = Ssh3ClientConfig::new(
            authority,
            self.ssh3_url_path.clone(),
            self.auth.username.clone(),
            auth,
        );
        cfg.connect_timeout = self.connect_timeout;
        Ok(cfg)
    }
}

pub(super) async fn connect_ssh3_with_fallback(
    conn: quinn::Connection,
    params: &ConnectParams,
) -> Result<Ssh3Client> {
    if let Ok(cfg) = params.build_ssh3_client_config() {
        return Ssh3Client::connect_on_connection(conn, cfg).await;
    }
    // Fall back to ssh-agent JWT signing when no local private key / password / bearer token is set.
    if params.auth.pubkey_auth && params.auth.try_agent {
        let conv_id = oxssh_ssh3::export_ssh3_conversation_id(&conn)?;
        let agent = oxssh_ssh2::connect_agent_client(&params.auth.agent).await?;
        let (mut agent, identities) = oxssh_ssh2::list_agent_identities(agent).await?;
        let authority = format!("{}:{}", params.host, params.effective_quic_port());
        let mut last_err = OxError::AuthFailed("no ssh-agent keys accepted by SSH3 server".into());
        let allowed = params.auth.identities_only.then(|| oxssh_crypto::configured_public_keys(&params.auth.identity_files));
        for identity in identities {
            let pk = identity.public_key();
            if allowed.as_ref().is_some_and(|keys| !keys.iter().any(|k|k.key_data()==pk.key_data())) {
                continue;
            }
            let Ok((signing_input, alg, ssh_hash)) =
                oxssh_ssh3::wire::build_ssh3_jwt_signing_input_for_pubkey(
                    &pk,
                    &params.auth.username,
                    &conv_id,
                    oxssh_ssh3::wire::DEFAULT_JWT_TTL_SECS,
                )
            else {
                continue;
            };
            let Ok(sig) = agent
                .sign_request_signature(&pk, ssh_hash, signing_input.as_bytes())
                .await
            else {
                continue;
            };
            let Ok(jwt) =
                oxssh_ssh3::wire::finish_ssh3_jwt_with_ssh_signature(&signing_input, alg, &sig)
            else {
                continue;
            };
            let mut cfg = Ssh3ClientConfig::new(
                authority.clone(),
                params.ssh3_url_path.clone(),
                params.auth.username.clone(),
                Ssh3ClientAuth::BearerToken(jwt),
            );
            cfg.connect_timeout = params.connect_timeout;
            match Ssh3Client::connect_on_connection(conn.clone(), cfg).await {
                Ok(client) => return Ok(client),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }
    params
        .build_ssh3_client_config()
        .and_then(|_| unreachable!())
}
