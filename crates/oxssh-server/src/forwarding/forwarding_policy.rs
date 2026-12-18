use super::*;

impl<'a> ForwardingPolicy<'a> {
    pub fn new(eff: &'a EffectiveServerConfig, perms: &'a AuthorizedPermissions) -> Self {
        Self { eff, perms }
    }

    pub fn check_local_tcp(&self, host: &str, port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_tcp_forwarding.allows_local() {
            return Err(OxError::PermissionDenied(
                "local TCP forwarding is disabled by server policy".into(),
            ));
        }
        if !self.eff.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "TCP forwarding to {host}:{port} denied by PermitOpen"
            )));
        }
        if !self.perms.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "TCP forwarding to {host}:{port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_remote_tcp(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_tcp_forwarding.allows_remote() {
            return Err(OxError::PermissionDenied(
                "remote TCP forwarding is disabled by server policy".into(),
            ));
        }
        let host_opt = if bind_host.is_empty() || bind_host == "*" {
            None
        } else {
            Some(bind_host)
        };
        if !self.eff.is_listen_permitted(host_opt, bind_port) {
            return Err(OxError::PermissionDenied(format!(
                "remote TCP listen on {bind_host}:{bind_port} denied by PermitListen"
            )));
        }
        if !self
            .perms
            .is_listen_permitted(host_opt.unwrap_or("*"), bind_port)
        {
            return Err(OxError::PermissionDenied(format!(
                "remote TCP listen on {bind_host}:{bind_port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_local_udp(&self, host: &str, port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_udp_forwarding.allows_local() {
            return Err(OxError::PermissionDenied(
                "local UDP forwarding is disabled by server policy".into(),
            ));
        }
        if !self.eff.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "UDP forwarding to {host}:{port} denied by PermitOpen"
            )));
        }
        if !self.perms.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "UDP forwarding to {host}:{port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_remote_udp(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_udp_forwarding.allows_remote() {
            return Err(OxError::PermissionDenied(
                "remote UDP forwarding is disabled by server policy".into(),
            ));
        }
        let host_opt = if bind_host.is_empty() || bind_host == "*" {
            None
        } else {
            Some(bind_host)
        };
        if !self.eff.is_listen_permitted(host_opt, bind_port) {
            return Err(OxError::PermissionDenied(format!(
                "remote UDP listen on {bind_host}:{bind_port} denied by PermitListen"
            )));
        }
        if !self
            .perms
            .is_listen_permitted(host_opt.unwrap_or("*"), bind_port)
        {
            return Err(OxError::PermissionDenied(format!(
                "remote UDP listen on {bind_host}:{bind_port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_local_streamlocal(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.allow_stream_local_forwarding.allows_local()
            || !self.perms.allow_port_forwarding
        {
            return Err(OxError::PermissionDenied(
                "local streamlocal forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_remote_streamlocal(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.allow_stream_local_forwarding.allows_remote()
            || !self.perms.allow_port_forwarding
        {
            return Err(OxError::PermissionDenied(
                "remote streamlocal forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_agent_forwarding(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.allow_agent_forwarding
            || !self.perms.allow_agent_forwarding
        {
            return Err(OxError::PermissionDenied(
                "SSH agent forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_x11_forwarding(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.x11_forwarding
            || !self.perms.allow_x11_forwarding
        {
            return Err(OxError::PermissionDenied(
                "X11 forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_tunnel(&self, mode: TunnelMode) -> Result<()> {
        if self.eff.disable_forwarding || !self.perms.allow_port_forwarding {
            return Err(OxError::PermissionDenied(
                "tunnel forwarding disabled by server or key policy".into(),
            ));
        }
        let allowed = matches!(
            (self.eff.permit_tunnel, mode),
            (PermitTunnel::Yes, _)
                | (PermitTunnel::PointToPoint, TunnelMode::PointToPoint)
                | (PermitTunnel::Ethernet, TunnelMode::Ethernet)
        );
        if !allowed {
            return Err(OxError::PermissionDenied(format!(
                "PermitTunnel={} denies {mode:?} tunnel",
                self.eff.permit_tunnel
            )));
        }
        Ok(())
    }

    /// Resolve effective local bind IP/host according to `GatewayPorts`.
    pub fn resolve_bind_host(&self, requested_host: &str) -> String {
        let trimmed = requested_host.trim();
        let wants_v6 = trimmed == "::" || trimmed == "::1" || trimmed.contains(':');
        match self.eff.gateway_ports {
            ServerGatewayPorts::No => {
                if wants_v6 {
                    "::1".to_owned()
                } else {
                    "127.0.0.1".to_owned()
                }
            }
            ServerGatewayPorts::Yes => {
                if wants_v6 {
                    "::".to_owned()
                } else {
                    "0.0.0.0".to_owned()
                }
            }
            ServerGatewayPorts::ClientSpecified => {
                if trimmed.is_empty() || trimmed == "*" {
                    "0.0.0.0".to_owned()
                } else {
                    trimmed.to_owned()
                }
            }
        }
    }
}
