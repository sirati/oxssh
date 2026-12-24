use super::*;

#[derive(Clone, PartialEq)]
pub(crate) struct Authority {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) bind: Option<String>,
}

pub(crate) fn authorize(
    pol: ForwardingPolicy<'_>,
    req: &ForwardLease,
    account: &crate::UserAccountSummary,
) -> Result<Authority> {
    let size = match &req.endpoint {
        ForwardEndpoint::Tcp { host, .. } | ForwardEndpoint::Udp { host, .. } => host.len(),
        ForwardEndpoint::Unix(path) => path.as_os_str().len(),
    };
    if size > 4096 {
        return Err(OxError::Config("forward endpoint too long".into()));
    }
    let local = req.kind == LeaseKind::Connect;
    let mut auth = Authority {
        uid: account.uid,
        gid: account.gid,
        bind: None,
    };
    match &req.endpoint {
        ForwardEndpoint::Tcp { host, port } if local => pol.check_local_tcp(host, *port)?,
        ForwardEndpoint::Tcp { host, port } => {
            pol.check_remote_tcp(host, *port)?;
            auth.bind = Some(pol.resolve_bind_host(host));
        }
        #[cfg(unix)]
        ForwardEndpoint::Unix(_) if can_serve_user_streamlocal(account.uid) => {
            if local {
                pol.check_local_streamlocal()?;
            } else {
                pol.check_remote_streamlocal()?;
            }
        }
        _ => {
            return Err(OxError::PermissionDenied(
                "unsupported forwarding endpoint".into(),
            ));
        }
    }
    Ok(auth)
}
