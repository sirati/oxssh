use super::*;

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn permit_open_list_allows(list: &[String], host: &str, port: u16) -> bool {
    if list.iter().any(|p| p.eq_ignore_ascii_case("none")) {
        return false;
    }
    if list.is_empty() || list.iter().any(|p| p.eq_ignore_ascii_case("any")) {
        return true;
    }
    let norm_host = strip_brackets(host);
    for entry in list {
        if let Some((pat_host, pat_port)) = split_host_port_pattern(entry) {
            let host_ok = match_wildcard(norm_host, &pat_host, true);
            let port_ok = pat_port == "*" || pat_port.parse::<u16>().ok() == Some(port);
            if host_ok && port_ok {
                return true;
            }
        }
    }
    false
}

fn permit_listen_list_allows(list: &[String], host: Option<&str>, port: u16) -> bool {
    if list.iter().any(|p| p.eq_ignore_ascii_case("none")) {
        return false;
    }
    if list.is_empty() || list.iter().any(|p| p.eq_ignore_ascii_case("any")) {
        return true;
    }
    let norm_host = host.map(strip_brackets);
    for entry in list {
        if let Some((pat_host, pat_port)) = split_host_port_pattern(entry) {
            let host_ok = match norm_host {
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

    /// Returns `true` if forwarding to `(host, port)` is permitted by `PermitOpen` (and any
    /// intersected snapshotted grant `PermitOpen` constraints).
    pub fn is_open_permitted(&self, host: &str, port: u16) -> bool {
        permit_open_list_allows(&self.permit_open, host, port)
            && self
                .extra_permit_open
                .iter()
                .all(|list| permit_open_list_allows(list, host, port))
    }

    /// Returns `true` if remote bind forwarding on `(host, port)` is permitted by `PermitListen`
    /// (and any intersected snapshotted grant `PermitListen` constraints).
    pub fn is_listen_permitted(&self, host: Option<&str>, port: u16) -> bool {
        permit_listen_list_allows(&self.permit_listen, host, port)
            && self
                .extra_permit_listen
                .iter()
                .all(|list| permit_listen_list_allows(list, host, port))
    }

    /// Intersect `other`'s `PermitOpen` allowlists into `self` so both policies must permit every
    /// forwarded target endpoint.
    pub fn intersect_permit_open(&mut self, other: &Self) {
        if !other.permit_open.is_empty() && !self.extra_permit_open.contains(&other.permit_open) {
            self.extra_permit_open.push(other.permit_open.clone());
        }
        for list in &other.extra_permit_open {
            if !list.is_empty() && !self.extra_permit_open.contains(list) {
                self.extra_permit_open.push(list.clone());
            }
        }
    }

    /// Intersect `other`'s `PermitListen` allowlists into `self` so both policies must permit every
    /// remote bind endpoint.
    pub fn intersect_permit_listen(&mut self, other: &Self) {
        if !other.permit_listen.is_empty()
            && !self.extra_permit_listen.contains(&other.permit_listen)
        {
            self.extra_permit_listen.push(other.permit_listen.clone());
        }
        for list in &other.extra_permit_listen {
            if !list.is_empty() && !self.extra_permit_listen.contains(list) {
                self.extra_permit_listen.push(list.clone());
            }
        }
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
