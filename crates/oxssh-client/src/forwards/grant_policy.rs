//! Policy gating initial and on-demand RAM-only `ForwardGrant` minting.
//!
//! Plain connections with zero configured forwards and no active `ControlMaster`
//! never mint a 24-hour `ForwardGrant` on the server. When forwarding or a
//! `ControlMaster` is active at startup, or when a user dynamically adds a
//! forward via `~C` (`-L`/`-R`/`-D`) during a `FullAccount` session, a RAM-only
//! grant is minted on demand so forwards survive network drops seamlessly.

use oxssh_config::{ResolvedHostConfig, TunnelOption};

use super::grant_dial::mint_initial_forward_grant;
use super::{ClientTransport, ForwardRegistryHandle};

/// Return `true` only when forwarding (`-L`, `-R`, `-D`, `-w`) or `ControlMaster`
/// is actually active for this client connection.
pub(crate) fn should_mint_initial_forward_grant(
    resolved: &ResolvedHostConfig,
    registry: &ForwardRegistryHandle,
    control_master_active: bool,
) -> bool {
    let configured_forwards = !resolved.clear_all_forwardings
        && (!resolved.local_forwards.is_empty()
            || !resolved.remote_forwards.is_empty()
            || !resolved.dynamic_forwards.is_empty());
    configured_forwards
        || resolved.tunnel != TunnelOption::No
        || registry.has_forwards()
        || control_master_active
}

/// Mint a RAM-only `ForwardGrant` after initial connection setup ONLY when
/// forwarding or `ControlMaster` is active.
pub(crate) async fn maybe_mint_initial_forward_grant(
    transport: &ClientTransport,
    resolved: &ResolvedHostConfig,
    registry: &ForwardRegistryHandle,
    control_master_active: bool,
) {
    if should_mint_initial_forward_grant(resolved, registry, control_master_active) {
        mint_initial_forward_grant(transport, registry).await;
    }
}

/// Mint a RAM-only `ForwardGrant` on demand when a dynamic forward (`~C`
/// `-L`/`-R`/`-D` or ControlMaster mux add) succeeds on an active `FullAccount`
/// `oxssh/1` session that does not yet hold a grant.
pub(crate) async fn ensure_forward_grant_for_dynamic_forward(registry: &ForwardRegistryHandle) {
    if registry.forward_grant().is_some() {
        return;
    }
    let Some(client) = registry.current_ox_quic() else {
        return;
    };
    if client.connection().close_reason().is_some()
        || client.resumed_session().is_some()
        || matches!(client.auth_method(), "session-resume" | "forward-resume")
    {
        return;
    }
    mint_initial_forward_grant(&ClientTransport::OxQuic(client), registry).await;
}

#[cfg(test)]
#[path = "grant_policy_tests.rs"]
mod tests;
