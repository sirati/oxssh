use super::*;

impl Ssh2ServerHandler {
    pub(super) fn allows_pty(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_pty)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| e.permit_tty)
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    pub(super) fn allows_agent_forwarding(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_agent_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| e.allow_agent_forwarding && !e.disable_forwarding)
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    pub(super) fn allows_x11_forwarding(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_x11_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| e.x11_forwarding && !e.disable_forwarding)
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    pub(super) fn allows_direct_tcpip(&self, host: &str, port: u16) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.is_open_permitted(host, port))
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| {
                !e.disable_forwarding
                    && e.allow_tcp_forwarding.allows_local()
                    && e.is_open_permitted(host, port)
            })
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    pub(super) fn allows_direct_streamlocal(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_port_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| !e.disable_forwarding && e.allow_stream_local_forwarding.allows_local())
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    pub(super) fn allows_remote_tcpip(&self, host: &str, port: u16) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.is_listen_permitted(host, port))
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| {
                !e.disable_forwarding
                    && e.allow_tcp_forwarding.allows_remote()
                    && e.is_listen_permitted(if host.is_empty() { None } else { Some(host) }, port)
            })
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    pub(super) fn allows_remote_streamlocal(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_port_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| !e.disable_forwarding && e.allow_stream_local_forwarding.allows_remote())
            .unwrap_or(true);
        perm_ok && pol_ok
    }
}
