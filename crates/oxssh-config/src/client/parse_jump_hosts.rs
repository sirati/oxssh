use super::*;

impl fmt::Display for JumpHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(u) = &self.user {
            write!(f, "{u}@")?;
        }
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]", self.host)?;
        } else {
            f.write_str(&self.host)?;
        }
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        Ok(())
    }
}

/// Parses a `ProxyJump` comma-separated list of `[user@]host[:port]` entries (or `"none"`).
pub fn parse_jump_hosts(raw: &str) -> Result<Vec<JumpHost>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut jumps = Vec::new();
    for entry in trimmed.split(',') {
        let item = entry.trim();
        if item.is_empty() {
            return Err(OxError::Config(format!("empty jump host in '{raw}'")));
        }
        let item = item.strip_prefix("ssh://").unwrap_or(item);
        let (user, host_port) = if let Some((u, rest)) = item.split_once('@') {
            if u.is_empty() {
                return Err(OxError::Config(format!("empty user in jump host '{item}'")));
            }
            (Some(u.to_string()), rest)
        } else {
            (None, item)
        };

        let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
            let Some((h, rest)) = after_open.split_once(']') else {
                return Err(OxError::Config(format!(
                    "unclosed bracket in jump host '{item}'"
                )));
            };
            let port =
                if let Some(p_str) = rest.strip_prefix(':') {
                    Some(p_str.parse::<u16>().map_err(|_| {
                        OxError::Config(format!("invalid port in jump host '{item}'"))
                    })?)
                } else if rest.is_empty() {
                    None
                } else {
                    return Err(OxError::Config(format!("invalid jump host '{item}'")));
                };
            (h.to_string(), port)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| OxError::Config(format!("invalid port in jump host '{item}'")))?;
            (h.to_string(), Some(p))
        } else {
            (host_port.to_string(), None)
        };

        if host.is_empty() {
            return Err(OxError::Config(format!(
                "missing host in jump host '{item}'"
            )));
        }
        jumps.push(JumpHost { user, host, port });
    }
    Ok(jumps)
}

impl HostnameResolver for SystemHostnameResolver {
    fn resolves(&self, hostname: &str) -> bool {
        (hostname, 0u16)
            .to_socket_addrs()
            .map(|mut it| it.next().is_some())
            .unwrap_or(false)
    }
}

/// Dedicated CLI flag overrides that take highest precedence (above `-o` and config files).
#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
    pub local_forwards: Vec<ForwardSpec>,
    pub remote_forwards: Vec<ForwardSpec>,
    pub dynamic_forwards: Vec<ForwardSpec>,
    pub stdio_forward: Option<ForwardSpec>,
    pub proxy_jump: Option<Vec<JumpHost>>,
    pub forward_agent: Option<ForwardAgent>,
    pub forward_x11: Option<bool>,
    pub forward_x11_trusted: Option<bool>,
    pub request_tty: Option<RequestTty>,
    pub address_family: Option<AddressFamily>,
    pub bind_address: Option<String>,
    pub bind_interface: Option<String>,
    pub compression: Option<bool>,
    pub escape_char: Option<EscapeChar>,
    pub control_master: Option<ControlMaster>,
    pub control_path: Option<Option<String>>,
    pub fork_after_authentication: Option<bool>,
    pub stdin_null: Option<bool>,
    pub session_type: Option<SessionType>,
    pub gateway_ports: Option<bool>,
    pub log_level: Option<LogLevel>,
    pub tunnel: Option<TunnelOption>,
    pub tunnel_device: Option<TunnelDeviceSpec>,
    pub batch_mode: Option<bool>,
    pub transport_mode: Option<TransportMode>,
    pub quic_port: Option<u16>,
    pub udpmux_links: Option<usize>,
    pub redundancy_mode: Option<RedundancyMode>,
    pub persist_session: Option<bool>,
    pub restore_session: Option<Option<String>>,
    pub zero_rtt: Option<bool>,
    pub url_path: Option<String>,
    pub screen_diff: Option<ScreenDiffMode>,
    pub predictive_echo: Option<PredictiveEchoConfigMode>,
    pub predict_underline: Option<bool>,
    pub predict_threshold_ms: Option<u32>,
    pub shell_assist: Option<bool>,
    pub shell_assist_max_history: Option<usize>,
    pub nested_terminal_passthrough: Option<bool>,
    pub alt_hostnames: Vec<String>,
    pub multipath: Option<MultipathMode>,
    pub require_post_quantum: Option<bool>,
    pub tcp_companion: Option<TcpCompanionMode>,
    pub rich_transport_fd: Option<i32>,
    pub bulk_ram_mb: Option<u32>,
}
