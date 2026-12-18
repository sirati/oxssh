use super::*;

impl From<WirePermitTarget> for PermitTarget {
    fn from(w: WirePermitTarget) -> Self {
        Self {
            host: w.host,
            port: w.port,
        }
    }
}

/// Serializable mirror of [`oxssh_crypto::AuthorizedPermissions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireAuthorizedPermissions {
    pub force_command: Option<String>,
    pub allow_pty: bool,
    pub allow_port_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub allow_x11_forwarding: bool,
    pub allow_user_rc: bool,
    pub permit_open: Option<Vec<WirePermitTarget>>,
    pub permit_listen: Option<Vec<WirePermitTarget>>,
    pub environment: Vec<(String, String)>,
    pub no_touch_required: bool,
    pub verify_required: bool,
    pub cert_key_id: Option<String>,
    pub cert_serial: Option<u64>,
}

impl From<&AuthorizedPermissions> for WireAuthorizedPermissions {
    fn from(p: &AuthorizedPermissions) -> Self {
        Self {
            force_command: p.force_command.clone(),
            allow_pty: p.allow_pty,
            allow_port_forwarding: p.allow_port_forwarding,
            allow_agent_forwarding: p.allow_agent_forwarding,
            allow_x11_forwarding: p.allow_x11_forwarding,
            allow_user_rc: p.allow_user_rc,
            permit_open: p
                .permit_open
                .as_ref()
                .map(|v| v.iter().map(WirePermitTarget::from).collect()),
            permit_listen: p
                .permit_listen
                .as_ref()
                .map(|v| v.iter().map(WirePermitTarget::from).collect()),
            environment: p.environment.clone(),
            no_touch_required: p.no_touch_required,
            verify_required: p.verify_required,
            cert_key_id: p.cert_key_id.clone(),
            cert_serial: p.cert_serial,
        }
    }
}
