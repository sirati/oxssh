use super::*;

impl EffectiveServerConfig {
    /// Returns `true` if password/keyboard-interactive login is permitted for `user`.
    pub fn allows_password_for(&self, user: &str) -> bool {
        if !self.password_authentication {
            return false;
        }
        if user == "root" {
            return matches!(self.permit_root_login, PermitRootLogin::Yes);
        }
        true
    }

    /// Returns `true` if forwarding to `(host, port)` is permitted by `PermitOpen`.
    pub fn is_open_permitted(&self, host: &str, port: u16) -> bool {
        if self
            .permit_open
            .iter()
            .any(|p| p.eq_ignore_ascii_case("none"))
        {
            return false;
        }
        if self.permit_open.is_empty()
            || self
                .permit_open
                .iter()
                .any(|p| p.eq_ignore_ascii_case("any"))
        {
            return true;
        }
        for entry in &self.permit_open {
            if let Some((pat_host, pat_port)) = split_host_port_pattern(entry) {
                let host_ok = match_wildcard(host, &pat_host, true);
                let port_ok = pat_port == "*" || pat_port.parse::<u16>().ok() == Some(port);
                if host_ok && port_ok {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if remote bind forwarding on `(host, port)` is permitted by `PermitListen`.
    pub fn is_listen_permitted(&self, host: Option<&str>, port: u16) -> bool {
        if self
            .permit_listen
            .iter()
            .any(|p| p.eq_ignore_ascii_case("none"))
        {
            return false;
        }
        if self.permit_listen.is_empty()
            || self
                .permit_listen
                .iter()
                .any(|p| p.eq_ignore_ascii_case("any"))
        {
            return true;
        }
        for entry in &self.permit_listen {
            if let Some((pat_host, pat_port)) = split_host_port_pattern(entry) {
                let host_ok = match host {
                    Some(h) => match_wildcard(h, &pat_host, true),
                    None => pat_host == "*",
                };
                let port_ok = pat_port == "*" || pat_port.parse::<u16>().ok() == Some(port);
                if host_ok && port_ok {
                    return true;
                }
            } else {
                let port_ok = entry == "*" || entry.parse::<u16>().ok() == Some(port);
                if port_ok {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if client environment variable `name` matches `AcceptEnv`.
    pub fn is_env_accepted(&self, name: &str) -> bool {
        self.accept_env
            .iter()
            .any(|pat| match_wildcard(name, pat, false))
    }

    /// Returns `true` if peer `addr` is exempt from `PerSourcePenalties`.
    pub fn is_penalty_exempt(&self, addr: IpAddr) -> bool {
        match_address_list(addr, &self.per_source_penalty_exempt_list, false)
    }
}
