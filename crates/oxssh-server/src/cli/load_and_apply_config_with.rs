use super::*;

impl OxsshdCli {
    /// Effective verbosity count combining `-d` and `-v`.
    pub fn verbosity(&self) -> u8 {
        self.debug.saturating_add(self.verbose)
    }

    /// True if `-D` or `-d` is set (matching OpenSSH `sshd`, where `-d` implies foreground).
    pub fn run_in_foreground(&self) -> bool {
        self.no_daemon || self.debug > 0 || self.single_user
    }
}

/// Resolve the persistent server data directory (`quic_stateless_reset.key`, auto host keys).
pub fn resolve_data_dir(cli: &OxsshdCli) -> PathBuf {
    if let Some(ref dir) = cli.data_dir {
        return dir.clone();
    }
    if cli.single_user || oxssh_platform::current_euid() != 0 {
        paths::config_dir().join("server")
    } else {
        paths::system_server_dir()
    }
}

/// Resolve the detached session-holder IPC socket directory.
pub fn resolve_sessions_dir(cli: &OxsshdCli) -> PathBuf {
    if let Some(ref dir) = cli.sessions_dir {
        return dir.clone();
    }
    if cli.single_user || oxssh_platform::current_euid() != 0 {
        oxssh_session::default_sessions_dir()
    } else {
        #[cfg(unix)]
        {
            PathBuf::from("/run/oxssh/sessions")
        }
        #[cfg(windows)]
        {
            paths::system_server_dir().join("sessions")
        }
    }
}

/// Load `ServerConfig` from `-f` (or default search locations) and apply all CLI overrides.
pub fn load_and_apply_config(cli: &OxsshdCli) -> Result<ServerConfig> {
    load_and_apply_config_with_algorithms(cli).map(|(cfg, _)| cfg)
}

/// Retain transport policy separately because it applies before a login or Match rule exists.
pub fn load_and_apply_config_with_algorithms(
    cli: &OxsshdCli,
) -> Result<(ServerConfig, BTreeMap<String, String>)> {
    let (mut cfg, file_algorithms) = match &cli.config_file {
        Some(path) => ServerConfig::load_file_with_algorithms(path)?,
        None => ServerConfig::load_default_with_algorithms()?,
    };

    let mut algorithms = BTreeMap::new();
    for opt in &cli.options {
        if let Some((raw_key, raw_value)) = split_option_pair(opt.trim()) {
            let key = raw_key.to_ascii_lowercase();
            if matches!(
                key.as_str(),
                "ciphers" | "macs" | "kexalgorithms" | "hostkeyalgorithms"
            ) {
                let values = oxssh_config::pattern::split_config_tokens(raw_value.trim())?;
                if values.len() > 1 {
                    return Err(OxError::Config(format!(
                        "-o {raw_key} requires one algorithm list"
                    )));
                }
                algorithms
                    .entry(key)
                    .or_insert_with(|| values.into_iter().next().unwrap_or_default());
                continue;
            }
        }
        apply_cli_option(&mut cfg, opt)?;
    }
    for (key, value) in file_algorithms {
        algorithms.entry(key).or_insert(value);
    }

    // Apply explicit `-h <host_key>` overrides.
    if !cli.host_keys.is_empty() {
        cfg.host_keys = cli.host_keys.clone();
    }

    // Apply explicit `-p <port>` overrides across the configured listen IPs.
    if !cli.ports.is_empty() {
        let mut unique_ips: Vec<IpAddr> = Vec::new();
        for addr in &cfg.listen_addrs {
            if !unique_ips.contains(&addr.ip()) {
                unique_ips.push(addr.ip());
            }
        }
        if unique_ips.is_empty() {
            unique_ips.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            unique_ips.push(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        }
        let mut new_addrs = Vec::with_capacity(unique_ips.len() * cli.ports.len());
        for &port in &cli.ports {
            for &ip in &unique_ips {
                let sa = SocketAddr::new(ip, port);
                if !new_addrs.contains(&sa) {
                    new_addrs.push(sa);
                }
            }
        }
        cfg.listen_addrs = new_addrs;
    }

    if cli.udp_only {
        cfg.udp_enabled = true;
        cfg.tcp_enabled = false;
    } else if cli.tcp_only {
        cfg.udp_enabled = false;
        cfg.tcp_enabled = true;
    }

    if cli.single_user
        && let Ok(me) = UserIdentity::current()
        && cfg.allow_users.is_empty()
    {
        cfg.allow_users = vec![me.username];
    }

    if cfg.use_pam {
        tracing::warn!(
            "UsePAM yes requested but OxSSH does not run PAM authentication, account or session modules"
        );
    }
    Ok((cfg, algorithms))
}
