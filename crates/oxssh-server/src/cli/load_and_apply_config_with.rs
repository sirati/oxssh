use super::*;

impl OxsshdCli {
    /// Effective verbosity count combining `-d` and `-v`.
    pub fn verbosity(&self) -> u8 {
        self.debug.saturating_add(self.verbose)
    }

    /// True if `-D` or `-d` is set (matching OpenSSH `sshd`, where `-d` implies foreground).
    pub fn run_in_foreground(&self) -> bool {
        self.no_daemon || self.debug > 0 || self.single_user || self.inetd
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
    let family_option = cli.options.iter().find_map(|opt| {
        let (key, value) = split_option_pair(opt.trim())?;
        key.eq_ignore_ascii_case("addressfamily")
            .then(|| unquote(value.trim()).to_ascii_lowercase())
    });
    let family = if cli.ipv4 {
        Some("inet")
    } else if cli.ipv6 {
        Some("inet6")
    } else {
        family_option.as_deref()
    };
    let path = cli
        .config_file
        .clone()
        .or_else(ServerConfig::default_config_path);
    let native = path.as_ref().is_none_or(|p| {
        p.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    });
    let (mut cfg, file_algorithms) = match path {
        Some(path) if native => ServerConfig::load_file_with_algorithms(&path)?,
        Some(path) => {
            ServerConfig::from_sshd_config_file_with_listeners(&path, family, &cli.ports)?
        }
        None => (ServerConfig::default(), BTreeMap::new()),
    };

    let mut algorithms = BTreeMap::new();
    for opt in &cli.options {
        if let Some((raw_key, raw_value)) = split_option_pair(opt.trim()) {
            let key = raw_key.to_ascii_lowercase();
            if key == "addressfamily" {
                continue;
            }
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

    if !cli.host_certificates.is_empty() {
        cfg.host_certificates = cli.host_certificates.clone();
    }
    if let Some(grace) = cli.login_grace {
        cfg.login_grace_time_secs = grace;
    }

    // Apply explicit `-p <port>` overrides across the configured listen IPs.
    if native && !cli.ports.is_empty() {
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

    if let Some(family) = family {
        apply_address_family(&mut cfg, family)?;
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

    if cfg.use_pam && !cli.dump_config {
        crate::pam::validate()?;
    }
    Ok((cfg, algorithms))
}

pub(super) fn apply_address_family(cfg: &mut ServerConfig, family: &str) -> Result<()> {
    let v6 = match family {
        "any" => {
            cfg.ipv6_only = false;
            return Ok(());
        }
        "inet" => false,
        "inet6" => true,
        _ => return Err(OxError::Config(format!("invalid AddressFamily '{family}'"))),
    };
    cfg.listen_addrs.retain(|a| a.is_ipv6() == v6);
    if cfg.listen_addrs.is_empty() {
        return Err(OxError::Config(
            "no ListenAddress in selected address family".into(),
        ));
    }
    cfg.ipv6_only = v6;
    Ok(())
}
