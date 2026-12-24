//! RAM-only `ForwardGrant` mint/revoke/dial helpers and direct-UDP upgrade prober
//! shared by `forward_recovery.rs`, `no_command_loop.rs`, and `cli.rs`.

use std::net::SocketAddr;
use std::time::Duration;

use oxssh_config::TcpCompanionMode;
use oxssh_core::{OxError, Result, ResumeSecret, SessionId, TransportMode};
use oxssh_transport::{
    ConnectParams, HandshakeRacer, JumpConnectSpec, OxQuicClient, RacedConnection,
    peer_host_key_binding,
};
use tokio::sync::{mpsc, watch};
use tracing::debug;

use super::{ClientTransport, ForwardRegistryHandle};

const GRANT_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_UPGRADE_INITIAL_INTERVAL: Duration = Duration::from_secs(10);
const UDP_UPGRADE_MAX_INTERVAL: Duration = Duration::from_secs(60);

/// Strip interactive/0-RTT/session-resume fields so a reconnect performs non-interactive
/// account authentication (used only when no valid RAM-only `ForwardGrant` is available).
pub(crate) fn account_params(p: &mut ConnectParams) {
    p.handshake_id = None;
    p.prebuilt_zero_rtt_envelope = None;
    p.forward_secret_zero_rtt_envelopes = None;
    p.forward_secret_zero_rtt_builder = None;
    p.zero_rtt = None;
    p.auth.session_resume = None;
    p.auth.forward_grant = None;
    p.auth.batch_mode = true;
    p.auth.password_provider = None;
    p.auth.passphrase_provider = None;
    p.auth.kbd_interactive_handler = None;
    p.auth.kbd_interactive_auth = false;
    p.quic_host_key_prompt = None;
    p.ssh2_host_key_prompt = None;
}

/// Build non-interactive `ConnectParams` that pre-authenticate strictly via RAM-only
/// `AuthFrame::ForwardResume` (zero pubkey / SSH-agent / password / disk touch).
pub(crate) fn forward_grant_params(
    base: &ConnectParams,
    grant: (SessionId, ResumeSecret),
) -> ConnectParams {
    let mut p = base.clone();
    account_params(&mut p);
    p.auth.pubkey_auth = false;
    p.auth.try_agent = false;
    p.auth.identity_files.clear();
    p.auth.password_auth = false;
    p.auth.kbd_interactive_auth = false;
    p.auth.forward_grant = Some(grant);
    p
}

/// Mint one RAM-only `ForwardGrant` after initial account auth when the server advertises
/// `FORWARD_RESUME_V1`. Never writes to disk and never fails connection setup.
pub(crate) async fn mint_initial_forward_grant(
    transport: &ClientTransport,
    registry: &ForwardRegistryHandle,
) {
    let Some(client) = transport.as_ox_quic() else {
        return;
    };
    let supported = tokio::time::timeout(
        GRANT_RPC_TIMEOUT,
        client.negotiate_extensions(&[oxssh_proto::FORWARD_RESUME_V1]),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .is_some_and(|e| e.supported.iter().any(|n| n == oxssh_proto::FORWARD_RESUME_V1));
    if !supported {
        return;
    }
    match tokio::time::timeout(GRANT_RPC_TIMEOUT, client.mint_forward_grant()).await {
        Ok(Ok(grant)) => {
            registry.set_forward_grant(Some(grant));
            debug!("minted RAM-only ForwardGrant for zero-interaction forwarding reconnect");
        }
        Ok(Err(e)) => debug!(error = %e, "RAM-only ForwardGrant mint skipped"),
        Err(_) => debug!("RAM-only ForwardGrant mint timed out"),
    }
}

/// Revoke the RAM-only `ForwardGrant` cleanly on client exit (best-effort, bounded timeout).
pub(crate) async fn revoke_forward_grant_on_exit(
    transport: &ClientTransport,
    registry: &ForwardRegistryHandle,
) {
    let Some((grant_id, grant_secret)) = registry.forward_grant() else {
        return;
    };
    registry.set_forward_grant(None);
    let client = registry
        .current_ox_quic()
        .or_else(|| transport.as_ox_quic().cloned());
    if let Some(c) = client
        && c.connection().close_reason().is_none()
    {
        let _ = tokio::time::timeout(
            Duration::from_secs(2), c.revoke_forward_grant(grant_id, grant_secret),
        ).await;
    }
}

/// Attach a single warm standby-only TCP `QMUX` companion to a direct UDP forwarding link
/// ONLY when `TransportMode::Auto` and explicit `TcpCompanionMode::Yes` are configured.
/// Under default `TcpCompanionMode::Auto`, zero TCP connections are opened while UDP is healthy.
pub(crate) fn maybe_spawn_standby_tcp_companion(
    client: &OxQuicClient,
    base_params: &ConnectParams,
) {
    if !client.is_tcp_qmux()
        && base_params.transport_mode == TransportMode::Auto
        && base_params.tcp_companion == TcpCompanionMode::Yes
        && peer_host_key_binding(client.connection()).is_ok()
    {
        let tcp_addr = SocketAddr::new(client.connection().remote_address().ip(), base_params.port);
        HandshakeRacer::spawn_tcp_companion(client.clone(), tcp_addr, base_params.clone());
    }
}

async fn dial_once(
    params: ConnectParams,
    jumps: &[JumpConnectSpec],
    timeout: Duration,
) -> Result<OxQuicClient> {
    let connect = async {
        if jumps.is_empty() {
            HandshakeRacer::connect(params).await
        } else {
            HandshakeRacer::connect_with_proxy_jump(jumps, params).await
        }
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(Ok(RacedConnection::OxQuic(c))) => Ok(c),
        Ok(Ok(other)) => {
            ClientTransport::from(other).close();
            Err(OxError::Transport("non-QUIC forwarding dial result".into()))
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(OxError::Timeout("forwarding reconnect timed out".into())),
    }
}

/// Dial a forwarding connection using `AuthFrame::ForwardResume` first when a RAM-only grant is
/// present, falling back to non-interactive `account_params` only if the server rejected/cleared
/// the RAM grant (e.g. after server restart). Re-mints a grant after account fallback succeeds.
pub(crate) async fn dial_forwarding_transport(
    base_params: &ConnectParams,
    jumps: &[JumpConnectSpec],
    via_tcp: bool,
    pin: Option<&str>,
    registry: &ForwardRegistryHandle,
    timeout: Duration,
) -> Result<OxQuicClient> {
    let mode = if via_tcp { TransportMode::QuicOverUdpMux } else { TransportMode::Quic };
    if let Some(grant) = registry.forward_grant() {
        let mut p = forward_grant_params(base_params, grant);
        p.transport_mode = mode;
        p.tcp_companion = TcpCompanionMode::No;
        p.auth.resume_host_fingerprint = pin.map(str::to_owned);
        if via_tcp {
            p.udpmux_links = base_params.tcp_companion_links.max(1);
        }
        match dial_once(p, jumps, timeout).await {
            Ok(c) => return Ok(c),
            Err(OxError::AuthFailed(_) | OxError::PermissionDenied(_)) => {
                debug!("ForwardResume grant rejected; clearing RAM grant and falling back to account auth");
                registry.set_forward_grant(None);
            }
            Err(e) => return Err(e),
        }
    }
    let mut p = base_params.clone();
    account_params(&mut p);
    p.transport_mode = mode;
    p.tcp_companion = TcpCompanionMode::No;
    p.auth.resume_host_fingerprint = pin.map(str::to_owned);
    if via_tcp {
        p.udpmux_links = base_params.tcp_companion_links.max(1);
    }
    let client = CloseOnDrop::new(dial_once(p, jumps, timeout).await?);
    mint_initial_forward_grant(&ClientTransport::OxQuic(client.get().clone()), registry).await;
    Ok(client.disarm())
}

/// RAII guard that closes an owned `OxQuicClient` on drop unless disarmed.
pub(crate) struct CloseOnDrop(Option<OxQuicClient>);

impl CloseOnDrop {
    pub(crate) fn new(client: OxQuicClient) -> Self { Self(Some(client)) }
    pub(crate) fn get(&self) -> &OxQuicClient { self.0.as_ref().expect("CloseOnDrop disarmed") }
    pub(crate) fn disarm(mut self) -> OxQuicClient { self.0.take().expect("CloseOnDrop disarmed") }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.close();
        }
    }
}

/// Receiver guard for `spawn_forward_udp_upgrade_prober` that closes any buffered or
/// late-permit `OxQuicClient` on drop so an aborted `select!` never leaks an authenticated link.
pub(crate) struct UpgradeProbeRx {
    rx: mpsc::Receiver<CloseOnDrop>,
}

impl UpgradeProbeRx {
    pub(crate) fn new(rx: mpsc::Receiver<CloseOnDrop>) -> Self { Self { rx } }

    pub(crate) async fn recv(&mut self) -> Option<OxQuicClient> {
        self.rx.recv().await.map(CloseOnDrop::disarm)
    }
}

impl Drop for UpgradeProbeRx {
    fn drop(&mut self) {
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }
}

pub(crate) async fn send_probed_client(
    tx: &mpsc::Sender<CloseOnDrop>,
    udp_client: OxQuicClient,
) {
    let guarded = CloseOnDrop::new(udp_client);
    if let Ok(permit) = tx.reserve().await
        && !tx.is_closed()
    {
        permit.send(guarded);
    }
}

/// Background direct-UDP upgrade prober used while a `-N` or independent forwarding link is
/// running over TCP `QMUX` in `TransportMode::Auto`.
pub(crate) fn spawn_forward_udp_upgrade_prober(
    base_params: ConnectParams,
    pin: Option<String>,
    registry: ForwardRegistryHandle,
    mut stop_rx: watch::Receiver<bool>,
) -> UpgradeProbeRx {
    let (tx, rx) = mpsc::channel::<CloseOnDrop>(1);
    tokio::spawn(async move {
        let mut interval = UDP_UPGRADE_INITIAL_INTERVAL;
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => if res.is_err() || *stop_rx.borrow() { break; },
                _ = tokio::time::sleep(interval) => {}
            }
            if *stop_rx.borrow() { break; }
            let mut probe_params = base_params.clone();
            probe_params.connect_timeout = Duration::from_secs(3);
            let probe = dial_forwarding_transport(
                &probe_params, &[], false, pin.as_deref(), &registry, Duration::from_secs(4),
            );
            let res = tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() { break; }
                    continue;
                }
                res = probe => res,
            };
            if let Ok(udp_client) = res {
                let udp_client = CloseOnDrop::new(udp_client);
                if tokio::time::timeout(Duration::from_secs(2), udp_client.get().ping())
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    send_probed_client(&tx, udp_client.disarm()).await;
                    break;
                }
            }
            interval = (interval * 2).min(UDP_UPGRADE_MAX_INTERVAL);
        }
    });
    UpgradeProbeRx::new(rx)
}

#[cfg(test)]
#[path = "grant_dial_audit6b_tests.rs"]
mod grant_dial_audit6b_tests;
