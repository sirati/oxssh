use super::*;

impl SshdConfigParser {
    pub(super) fn finish(mut self) -> Result<(ServerConfig, BTreeMap<String, String>)> {
        if let Some(last) = self.current_match.take() {
            self.cfg.match_blocks.push(last);
        }

        let ports = if self.ports.is_empty() {
            vec![DEFAULT_OXSSH_PORT]
        } else {
            self.ports
        };

        let family = self.address_family.unwrap_or(SshdAddrFamily::Any);
        self.cfg.ipv6_only = matches!(family, SshdAddrFamily::Inet6);
        if self.listen_specs.is_empty() {
            let mut addrs = Vec::new();
            for port in ports {
                if matches!(family, SshdAddrFamily::Any | SshdAddrFamily::Inet) {
                    addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
                }
                if matches!(family, SshdAddrFamily::Any | SshdAddrFamily::Inet6) {
                    addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port));
                }
            }
            self.cfg.listen_addrs = addrs;
        } else {
            let mut addrs = Vec::new();
            for spec in self.listen_specs {
                match spec {
                    ListenSpec::Socket(sa) => addrs.push(sa),
                    ListenSpec::IpOnly(ip) => {
                        for &port in &ports {
                            addrs.push(SocketAddr::new(ip, port));
                        }
                    }
                }
            }
            if addrs.iter().any(|addr| match family {
                SshdAddrFamily::Inet => !addr.is_ipv4(),
                SshdAddrFamily::Inet6 => !addr.is_ipv6(),
                SshdAddrFamily::Any => false,
            }) {
                return Err(OxError::Config(
                    "ListenAddress conflicts with AddressFamily".into(),
                ));
            }
            self.cfg.listen_addrs = addrs;
        }

        if !self.host_keys.is_empty() {
            self.cfg.host_keys = self.host_keys;
        } else {
            // OpenSSH's compiled-in host key paths differ from the OxSSH TOML defaults.
            #[cfg(unix)]
            {
                self.cfg.host_keys = ["ed25519", "ecdsa", "rsa", "mldsa44_ed25519"]
                    .map(|name| PathBuf::from(format!("/etc/ssh/ssh_host_{name}_key")))
                    .into();
            }
        }
        if !self.host_certificates.is_empty() {
            self.cfg.host_certificates = self.host_certificates;
        }

        Ok((self.cfg, self.algorithms))
    }
}

pub(super) fn parse_sshd_listen_address(raw: &str) -> Result<ListenSpec> {
    let s = raw.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(ListenSpec::Socket(sa));
    }
    if let Some(stripped) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
        && let Ok(ip) = stripped.parse::<IpAddr>()
    {
        return Ok(ListenSpec::IpOnly(ip));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(ListenSpec::IpOnly(ip));
    }
    Err(OxError::Config(format!("invalid ListenAddress '{raw}'")))
}

pub(super) fn parse_sshd_match_header(clause: &str) -> Result<ServerMatchBlock> {
    let raw_tokens = split_config_tokens(clause)?;
    if raw_tokens.is_empty() {
        return Err(OxError::Config(
            "sshd_config Match requires criteria".into(),
        ));
    }

    let mut tokens = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        if let Some((k, v)) = tok.split_once('=') {
            tokens.push(k.to_string());
            tokens.push(v.to_string());
        } else {
            tokens.push(tok);
        }
    }

    let mut block = ServerMatchBlock::default();
    let mut i = 0usize;
    while i < tokens.len() {
        let raw_key = &tokens[i];
        let (negated, key_str) = match raw_key.strip_prefix('!') {
            Some(s) => (true, s),
            None => (false, raw_key.as_str()),
        };
        let key = key_str.to_ascii_lowercase();
        i += 1;

        match key.as_str() {
            "all" => {
                if negated || tokens.len() != 1 {
                    return Err(OxError::Config("Match All must appear alone".into()));
                }
                block.all = true;
            }
            "user" | "group" | "address" => {
                let arg = tokens.get(i).ok_or_else(|| {
                    OxError::Config(format!("Match criterion '{raw_key}' missing argument"))
                })?;
                i += 1;
                let mut entries = split_criteria_str(arg);
                if entries.is_empty() {
                    return Err(OxError::Config(format!("empty Match {raw_key} criterion")));
                }
                if negated {
                    entries = entries
                        .into_iter()
                        .map(|e| {
                            if let Some(stripped) = e.strip_prefix('!') {
                                stripped.to_string()
                            } else {
                                format!("!{e}")
                            }
                        })
                        .collect();
                }
                match key.as_str() {
                    "user" => block.user.get_or_insert_with(Vec::new).extend(entries),
                    "group" => block.group.get_or_insert_with(Vec::new).extend(entries),
                    "address" => block.address.get_or_insert_with(Vec::new).extend(entries),
                    _ => unreachable!(),
                }
            }
            other => {
                // Dropping one criterion can turn a narrow exception into a global grant.
                return Err(OxError::Config(format!(
                    "unsupported sshd_config Match criterion '{other}'"
                )));
            }
        }
    }

    Ok(block)
}
