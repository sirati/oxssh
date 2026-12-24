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

pub(super) fn earliest_expiry(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

impl AuthorizedGrantConstraints {
    /// Returns `true` when `peer_ip` satisfies every captured `from="..."` / `source-address` rule.
    pub fn permits_peer_ip(&self, peer_ip: IpAddr) -> bool {
        self.source_addresses
            .iter()
            .all(|list| list.matches(peer_ip))
    }

    /// Returns `true` when the captured key/certificate expiration timestamp has been reached.
    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        self.expires_at.is_some_and(|exp| now_unix >= exp)
    }

    /// Merge another constraint set into `self` by strict intersection (union of `from` lists and
    /// earliest expiration timestamp).
    pub fn intersect_with(&mut self, other: &Self) {
        for list in &other.source_addresses {
            if !self.source_addresses.contains(list) {
                self.source_addresses.push(list.clone());
            }
        }
        self.expires_at = earliest_expiry(self.expires_at, other.expires_at);
    }
}

/// Validate an OpenSSH user certificate against trusted CA public keys (see
/// [`validate_user_certificate_with_constraints`] for full details).
pub fn validate_user_certificate(
    cert: &Certificate,
    username: &str,
    peer_ip: IpAddr,
    now_unix: u64,
    trusted_cas: &[PublicKey],
    allowed_principals: Option<&[String]>,
    ak_options: Option<&AuthorizedKeyOptions>,
) -> Result<AuthorizedPermissions> {
    validate_user_certificate_with_constraints(
        cert,
        username,
        peer_ip,
        now_unix,
        trusted_cas,
        allowed_principals,
        ak_options,
    )
    .map(|(perms, _)| perms)
}

pub(super) fn check_entry_constraints(
    options: &AuthorizedKeyOptions,
    peer_ip: IpAddr,
    now_unix: u64,
) -> Result<()> {
    if let Some(expiry) = options.expiry_time
        && now_unix >= expiry
    {
        return Err(OxError::AuthFailed(format!(
            "authorized_keys entry expired at unix={expiry} (now={now_unix})"
        )));
    }
    for from_list in &options.from {
        if !from_list.matches(peer_ip) {
            return Err(OxError::AuthFailed(format!(
                "peer IP {peer_ip} denied by authorized_keys from= restriction"
            )));
        }
    }
    Ok(())
}

pub(super) fn permissions_from_options(opts: &AuthorizedKeyOptions) -> AuthorizedPermissions {
    AuthorizedPermissions {
        force_command: opts.command.clone(),
        allow_pty: opts.allow_pty,
        allow_port_forwarding: opts.allow_port_forwarding,
        allow_agent_forwarding: opts.allow_agent_forwarding,
        allow_x11_forwarding: opts.allow_x11_forwarding,
        allow_user_rc: opts.allow_user_rc,
        permit_open: opts.permit_open.clone(),
        permit_listen: opts.permit_listen.clone(),
        environment: opts.environment.clone(),
        no_touch_required: opts.no_touch_required,
        verify_required: opts.verify_required,
        cert_key_id: None,
        cert_serial: None,
    }
}
