use super::*;

impl CliArgs {
    /// Effective remote command string joined with spaces (OpenSSH convention), if any.
    pub fn remote_command_string(&self) -> Option<String> {
        if self.command.is_empty() {
            None
        } else {
            Some(self.command.join(" "))
        }
    }

    /// Effective CLI `LogLevel` derived from `-q` / `-v`.
    ///
    /// Matches OpenSSH precedence: explicit `-v` overrides `-q`.
    pub fn cli_log_level(&self) -> Option<LogLevel> {
        match self.verbosity {
            1 => Some(LogLevel::Debug1),
            2 => Some(LogLevel::Debug2),
            n if n >= 3 => Some(LogLevel::Debug3),
            _ if self.quiet => Some(LogLevel::Quiet),
            _ => None,
        }
    }

    /// Convert parsed CLI flags into [`CliOverrides`] for [`ClientConfigLoader`].
    pub fn to_cli_overrides(&self) -> CliOverrides {
        let control_master = match self.master_mode_count {
            0 => None,
            1 => Some(ControlMaster::Yes),
            _ => Some(ControlMaster::Ask),
        };

        let session_type = if self.no_command {
            Some(SessionType::None)
        } else if self.subsystem {
            Some(SessionType::Subsystem)
        } else {
            None
        };

        // If `-w` was given without an explicit `-o Tunnel=...`, enable point-to-point tunnel.
        let has_explicit_tunnel_opt = self.options.iter().any(|o| {
            let trimmed = o.trim();
            let key = trimmed.split(['=', ' ', '\t']).next().unwrap_or_default();
            key.eq_ignore_ascii_case("tunnel")
        });
        let tunnel = if self.tunnel_device.is_some() && !has_explicit_tunnel_opt {
            Some(TunnelOption::PointToPoint)
        } else {
            None
        };

        CliOverrides {
            user: self.effective_cli_user(),
            port: self.effective_cli_port(),
            identity_files: self.identity_files.clone(),
            local_forwards: self.local_forwards.clone(),
            remote_forwards: self.remote_forwards.clone(),
            dynamic_forwards: self.dynamic_forwards.clone(),
            stdio_forward: self.stdio_forward.clone(),
            proxy_jump: self.proxy_jump.clone(),
            forward_agent: self.forward_agent.clone(),
            forward_x11: self.forward_x11,
            forward_x11_trusted: self.forward_x11_trusted,
            request_tty: self.request_tty,
            address_family: self.address_family,
            bind_address: self.bind_address.clone(),
            bind_interface: self.bind_interface.clone(),
            compression: if self.compression { Some(true) } else { None },
            escape_char: self.escape_char,
            control_master,
            control_path: self.control_path.clone(),
            fork_after_authentication: if self.fork_after_auth {
                Some(true)
            } else {
                None
            },
            stdin_null: if self.stdin_null { Some(true) } else { None },
            session_type,
            gateway_ports: if self.gateway_ports { Some(true) } else { None },
            log_level: self.cli_log_level(),
            tunnel,
            tunnel_device: self.tunnel_device,
            batch_mode: None,
            transport_mode: self.transport,
            quic_port: self.quic_port,
            udpmux_links: self.udpmux_links,
            redundancy_mode: self.redundancy,
            persist_session: self.persist_session,
            restore_session: self.attach.as_ref().map(|s| Some(s.clone())),
            zero_rtt: if self.no_zero_rtt { Some(false) } else { None },
            url_path: self.url_path.clone(),
            screen_diff: self.screen_diff,
            predictive_echo: self.predictive_echo,
            predict_underline: self.predict_underline,
            predict_threshold_ms: self.predict_threshold_ms,
            shell_assist: self.shell_assist,
            shell_assist_max_history: self.shell_assist_max_history,
            nested_terminal_passthrough: self.nested_terminal_passthrough,
            alt_hostnames: self.alt_hostnames.clone(),
            multipath: self.multipath,
            require_post_quantum: None,
            tcp_companion: self.tcp_companion,
            rich_transport_fd: None,
            bulk_ram_mb: None,
        }
    }

    /// Construct a [`ClientConfigLoader`] configured with `-F`, `-o`, `-P`, and CLI overrides.
    pub fn build_config_loader(&self) -> ClientConfigLoader {
        let mut loader = ClientConfigLoader::new();
        if let Some(ref cfg_file) = self.config_file {
            loader = loader.with_config_file(cfg_file);
        }
        let mut all_opts = Vec::with_capacity(self.options.len() + usize::from(self.tag.is_some()));
        if let Some(ref tag) = self.tag {
            all_opts.push(format!("Tag={tag}"));
        }
        all_opts.extend(self.options.iter().cloned());
        loader
            .with_cli_options(all_opts)
            .with_cli_overrides(self.to_cli_overrides())
    }

    /// Resolve the final [`ResolvedHostConfig`] for the target destination using standard config files.
    pub fn resolve_config(&self) -> Result<ResolvedHostConfig> {
        let host = self
            .host
            .as_deref()
            .ok_or_else(|| OxError::Config("missing target host".into()))?;
        self.build_config_loader().resolve(host)
    }

    /// Resolve configuration using a caller-supplied base [`ClientConfigLoader`] (handy for tests).
    pub fn resolve_config_with_loader(
        &self,
        mut loader: ClientConfigLoader,
    ) -> Result<ResolvedHostConfig> {
        let host = self
            .host
            .as_deref()
            .ok_or_else(|| OxError::Config("missing target host".into()))?;
        if let Some(ref cfg_file) = self.config_file {
            loader = loader.with_config_file(cfg_file);
        }
        let mut all_opts = Vec::with_capacity(self.options.len() + usize::from(self.tag.is_some()));
        if let Some(ref tag) = self.tag {
            all_opts.push(format!("Tag={tag}"));
        }
        all_opts.extend(self.options.iter().cloned());
        loader
            .with_cli_options(all_opts)
            .with_cli_overrides(self.to_cli_overrides())
            .resolve(host)
    }
}

/// Parse an OpenSSH `-e <escape_char>` argument (`none`, `^X`, or single ASCII character).
pub fn parse_escape_char(raw: &str) -> Result<EscapeChar> {
    if raw.eq_ignore_ascii_case("none") {
        return Ok(EscapeChar::None);
    }
    let bytes = raw.as_bytes();
    if bytes.len() == 1 {
        return Ok(EscapeChar::Char(bytes[0]));
    }
    if bytes.len() == 2 && bytes[0] == b'^' {
        let ch = bytes[1];
        if ch.is_ascii_alphabetic() || matches!(ch, b'@' | b'[' | b'\\' | b']' | b'^' | b'_') {
            return Ok(EscapeChar::Char(ch.to_ascii_uppercase() & 0x1f));
        }
    }
    Err(OxError::Config(format!(
        "invalid escape character '{raw}' (expected single character, '^X', or 'none')"
    )))
}

/// Parse a destination token (`host`, `user@host`, `[::1]`, `user@[::1]`, or `ssh://[user@]host[:port]`).
pub fn parse_destination(raw: &str) -> Result<(Option<String>, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty destination host".into()));
    }

    if let Some(uri_rest) = trimmed.strip_prefix("ssh://") {
        let authority = uri_rest.split('/').next().unwrap_or("");
        let (user, host_port) = split_user_host(authority)?;
        let (host, port) = split_uri_host_port(host_port)?;
        return Ok((user, host, port));
    }

    let (user, host_raw) = split_user_host(trimmed)?;
    let host = strip_ipv6_brackets(host_raw)?;
    if host.is_empty() {
        return Err(OxError::Config(format!(
            "missing hostname in destination '{raw}'"
        )));
    }
    Ok((user, host, None))
}

pub(super) fn split_user_host(s: &str) -> Result<(Option<String>, &str)> {
    if let Some((u, h)) = s.rsplit_once('@') {
        if u.is_empty() {
            return Err(OxError::Config(format!("empty username in '{s}'")));
        }
        Ok((Some(u.to_owned()), h))
    } else {
        Ok((None, s))
    }
}

pub(super) fn split_uri_host_port(s: &str) -> Result<(String, Option<u16>)> {
    if let Some(after_open) = s.strip_prefix('[') {
        let Some((host, rest)) = after_open.split_once(']') else {
            return Err(OxError::Config(format!(
                "unclosed IPv6 bracket in destination '{s}'"
            )));
        };
        if host.is_empty() {
            return Err(OxError::Config(format!(
                "empty IPv6 host in destination '{s}'"
            )));
        }
        let port = if let Some(p_str) = rest.strip_prefix(':') {
            Some(parse_port_nonzero(p_str, "ssh:// URI port")?)
        } else if rest.is_empty() {
            None
        } else {
            return Err(OxError::Config(format!("invalid ssh:// destination '{s}'")));
        };
        return Ok((host.to_owned(), port));
    }

    if let Some((host, p_str)) = s.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() {
            return Err(OxError::Config(format!("missing host in '{s}'")));
        }
        let port = parse_port_nonzero(p_str, "ssh:// URI port")?;
        return Ok((host.to_owned(), Some(port)));
    }

    if s.is_empty() {
        return Err(OxError::Config("missing host in ssh:// URI".into()));
    }
    Ok((s.to_owned(), None))
}

pub(super) fn strip_ipv6_brackets(s: &str) -> Result<String> {
    if let Some(inner) = s.strip_prefix('[') {
        let Some(host) = inner.strip_suffix(']') else {
            return Err(OxError::Config(format!("unclosed bracket in host '{s}'")));
        };
        Ok(host.to_owned())
    } else {
        Ok(s.to_owned())
    }
}

pub(super) fn parse_port_nonzero(raw: &str, label: &str) -> Result<u16> {
    let port: u16 = raw
        .parse()
        .map_err(|_| OxError::Config(format!("invalid port '{raw}' for {label}")))?;
    if port == 0 {
        return Err(OxError::Config(format!(
            "port for {label} must be 1..=65535"
        )));
    }
    Ok(port)
}

pub(super) fn promote_bind_wildcard(ep: &mut ForwardEndpoint) {
    match ep {
        ForwardEndpoint::Tcp { host, .. } | ForwardEndpoint::Udp { host, .. } => {
            *host = "*".to_owned();
        }
        ForwardEndpoint::Unix(_) => {}
    }
}
