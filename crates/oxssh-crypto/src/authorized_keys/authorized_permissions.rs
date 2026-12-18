use super::*;

impl Default for AuthorizedKeyOptions {
    fn default() -> Self {
        Self {
            command: None,
            from: Vec::new(),
            restrict: false,
            allow_pty: true,
            allow_port_forwarding: true,
            allow_agent_forwarding: true,
            allow_x11_forwarding: true,
            allow_user_rc: true,
            permit_open: None,
            permit_listen: None,
            environment: Vec::new(),
            expiry_time: None,
            cert_authority: false,
            principals: None,
            no_touch_required: false,
            verify_required: false,
        }
    }
}

pub(super) fn compute_key_data_digest(key_data: &KeyData) -> [u8; 32] {
    let encoded = key_data.encode_vec().unwrap_or_default();
    let d = sha256_digest(&SHA256, &encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

impl AuthorizedPermissions {
    /// Returns `true` if direct TCP forwarding (`-L` / `DirectTcpOpen`) to `(host, port)` is allowed.
    pub fn is_open_permitted(&self, host: &str, port: u16) -> bool {
        if !self.allow_port_forwarding {
            return false;
        }
        match &self.permit_open {
            None => true,
            Some(targets) => targets.iter().any(|t| t.matches(host, port)),
        }
    }

    /// Returns `true` if reverse TCP listen (`-R` / `ReverseTcpListen`) on `(host, port)` is allowed.
    pub fn is_listen_permitted(&self, host: &str, port: u16) -> bool {
        if !self.allow_port_forwarding {
            return false;
        }
        match &self.permit_listen {
            None => true,
            Some(targets) => targets.iter().any(|t| t.matches(host, port)),
        }
    }
}
