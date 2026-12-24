use std::net::IpAddr;

use oxssh_crypto::{PermitTarget, parse_openssh_pubkey};

use super::*;

fn intersect_allow_forwarding(a: AllowForwarding, b: AllowForwarding) -> AllowForwarding {
    let local = a.allows_local() && b.allows_local();
    let remote = a.allows_remote() && b.allows_remote();
    match (local, remote) {
        (true, true) => AllowForwarding::Yes,
        (true, false) => AllowForwarding::Local,
        (false, true) => AllowForwarding::Remote,
        (false, false) => AllowForwarding::No,
    }
}

fn intersect_tunnel(a: PermitTunnel, b: PermitTunnel) -> PermitTunnel {
    match (a, b) {
        (PermitTunnel::Yes, other) | (other, PermitTunnel::Yes) => other,
        (PermitTunnel::PointToPoint, PermitTunnel::PointToPoint) => PermitTunnel::PointToPoint,
        (PermitTunnel::Ethernet, PermitTunnel::Ethernet) => PermitTunnel::Ethernet,
        _ => PermitTunnel::No,
    }
}

fn intersect_gateway(a: ServerGatewayPorts, b: ServerGatewayPorts) -> ServerGatewayPorts {
    match (a, b) {
        (ServerGatewayPorts::No, _) | (_, ServerGatewayPorts::No) => ServerGatewayPorts::No,
        (ServerGatewayPorts::ClientSpecified, _) | (_, ServerGatewayPorts::ClientSpecified) => {
            ServerGatewayPorts::ClientSpecified
        }
        (ServerGatewayPorts::Yes, ServerGatewayPorts::Yes) => ServerGatewayPorts::Yes,
    }
}

fn permit_targets_to_rules(targets: &[PermitTarget]) -> Vec<String> {
    if targets.is_empty() {
        return vec!["none".to_owned()];
    }
    targets
        .iter()
        .map(|t| {
            let host = match t.host.as_deref() {
                None => "*".to_owned(),
                Some(h) if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
                Some(h) => h.to_owned(),
            };
            let port = t.port.map_or_else(|| "*".to_owned(), |p| p.to_string());
            format!("{host}:{port}")
        })
        .collect()
}

/// Strip agent and X11 forwarding capabilities from a grant permission set.
pub(crate) fn strip_agent_x11_perms(mut perms: AuthorizedPermissions) -> AuthorizedPermissions {
    perms.allow_agent_forwarding = false;
    perms.allow_x11_forwarding = false;
    perms
}

/// Merge live server policy with a snapshotted grant policy so live tightening (e.g.
/// `DisableForwarding yes` or `SIGHUP` restrictions) AND original grant restrictions
/// (including `PermitOpen` and `PermitListen`) both apply.
pub(crate) fn effective_with_grant(
    mut live: EffectiveServerConfig,
    grant: &EffectiveServerConfig,
) -> EffectiveServerConfig {
    live.disable_forwarding = live.disable_forwarding || grant.disable_forwarding;
    live.allow_tcp_forwarding =
        intersect_allow_forwarding(live.allow_tcp_forwarding, grant.allow_tcp_forwarding);
    live.allow_udp_forwarding =
        intersect_allow_forwarding(live.allow_udp_forwarding, grant.allow_udp_forwarding);
    live.allow_stream_local_forwarding = intersect_allow_forwarding(
        live.allow_stream_local_forwarding,
        grant.allow_stream_local_forwarding,
    );
    live.allow_agent_forwarding = false;
    live.x11_forwarding = false;
    live.permit_tunnel = intersect_tunnel(live.permit_tunnel, grant.permit_tunnel);
    live.gateway_ports = intersect_gateway(live.gateway_ports, grant.gateway_ports);
    live.intersect_permit_open(grant);
    live.intersect_permit_listen(grant);
    live
}

fn intersect_grant_permissions(
    effective: &mut EffectiveServerConfig,
    mint_perms: &AuthorizedPermissions,
    live_perms: &AuthorizedPermissions,
) -> AuthorizedPermissions {
    let mut merged = live_perms.clone();
    merged.allow_port_forwarding =
        mint_perms.allow_port_forwarding && live_perms.allow_port_forwarding;
    merged.allow_agent_forwarding = false;
    merged.allow_x11_forwarding = false;
    if let Some(ref mint_open) = mint_perms.permit_open {
        let rules = permit_targets_to_rules(mint_open);
        if !effective.extra_permit_open.contains(&rules) {
            effective.extra_permit_open.push(rules);
        }
        if merged.permit_open.is_none() {
            merged.permit_open = Some(mint_open.clone());
        }
    }
    if let Some(ref mint_listen) = mint_perms.permit_listen {
        let rules = permit_targets_to_rules(mint_listen);
        if !effective.extra_permit_listen.contains(&rules) {
            effective.extra_permit_listen.push(rules);
        }
        if merged.permit_listen.is_none() {
            merged.permit_listen = Some(mint_listen.clone());
        }
    }
    merged
}

/// Revalidate a RAM-only `ForwardGrantSnapshot` against live policy, `/run/nologin`, mint-time
/// `from="..."` / `source-address` and `expires_at` constraints, and (for pubkey/cert grants)
/// live `authorized_keys` + `RevokedKeys` / KRL.
pub(crate) async fn revalidate_grant_for_peer(
    grant: &ForwardGrantSnapshot,
    privsep: &PrivsepAuthHandle,
    nologin_paths: &[PathBuf],
    peer_ip: IpAddr,
) -> Option<(EffectiveServerConfig, AuthorizedPermissions)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if !grant.constraints.permits_peer_ip(peer_ip) || grant.constraints.is_expired_at(now_unix) {
        return None;
    }
    let bundle = privsep
        .get_effective_policy(&grant.username, peer_ip)
        .await
        .ok()?;
    if !bundle.effective.login_allowed
        || bundle.effective.disable_forwarding
        || grant.effective.disable_forwarding
    {
        return None;
    }
    if grant.username != "root"
        && bundle.account.uid != 0
        && check_nologin_in_paths(nologin_paths).is_some()
    {
        return None;
    }

    let mut merged_effective = effective_with_grant(bundle.effective, &grant.effective);
    let effective_perms = if let Some(ref pk_str) = grant.auth_pubkey_openssh {
        if !merged_effective.pubkey_authentication {
            return None;
        }
        let (verifier, _) = privsep
            .resolve_authorized_keys(&grant.username, peer_ip)
            .await
            .ok()?;
        let presented = parse_openssh_pubkey(pk_str).ok()?;
        let (live_perms, live_constraints) = verifier
            .authorize_with_constraints_at(&grant.username, &presented, peer_ip, now_unix)
            .ok()?;
        if !live_constraints.permits_peer_ip(peer_ip) || live_constraints.is_expired_at(now_unix) {
            return None;
        }
        intersect_grant_permissions(&mut merged_effective, &grant.permissions, &live_perms)
    } else {
        strip_agent_x11_perms(grant.permissions.clone())
    };

    if merged_effective.disable_forwarding || !effective_perms.allow_port_forwarding {
        return None;
    }
    Some((merged_effective, effective_perms))
}

/// Spawn a lock-free actor verifying pre-auth `AuthFrame::ForwardResume` requests against
/// `store`, live `privsep` policy (`login_allowed`, `!disable_forwarding`), `from="..."` /
/// `source-address`, key/cert expiry, `authorized_keys` + `RevokedKeys`, and `/run/nologin`.
pub(crate) fn spawn_forward_resume_verifier(
    store: ForwardGrantStore,
    privsep: PrivsepAuthHandle,
    nologin_paths: Vec<PathBuf>,
) -> mpsc::Sender<ForwardResumeAuthRequest> {
    let (tx, mut rx) = mpsc::channel::<ForwardResumeAuthRequest>(128);
    tokio::spawn(async move {
        while let Some(req) = rx.recv().await {
            let store = store.clone();
            let privsep = privsep.clone();
            let nologin_paths = nologin_paths.clone();
            tokio::spawn(async move {
                let Some(grant) = store
                    .verify(&req.username, req.grant_id, &req.grant_secret)
                    .await
                else {
                    let _ = req.reply.send(None);
                    return;
                };
                let perms = revalidate_grant_for_peer(
                    &grant,
                    &privsep,
                    &nologin_paths,
                    req.peer_addr.ip(),
                )
                .await
                .map(|(_, perms)| perms);
                let _ = req.reply.send(perms);
            });
        }
    });
    tx
}
