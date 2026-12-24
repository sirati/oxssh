//! Deterministic regression tests for Audit 6B Finding #3:
//! - Dropping `CloseOnDrop` closes the owned `OxQuicClient`, while `disarm()` returns it open.
//! - Cancelling `dial_forwarding_transport` mid-`mint_initial_forward_grant` closes the newly
//!   authenticated `OxQuicClient` (observed on the server peer).
//! - `UpgradeProbeRx` late-permit push after `close()` closes the dropped `OxQuicClient`, while
//!   normal `UpgradeProbeRx::recv()` disarms and returns an open client.

use super::*;
use crate::forwards::{ForwardConnector, ForwardOptions, ForwardRegistryActor};
use oxssh_config::TcpCompanionMode;
use oxssh_core::TransportMode;
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::Capabilities;
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, ExtensionNegotiateAnswer, HandshakeRacer,
    OxQuicServerConfig, OxServerAuth, OxServerConnectionHandle, OxServerEvent, UnifiedAuthConfig,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio::time::timeout;

type ExtGateRx = mpsc::UnboundedReceiver<(
    OxServerConnectionHandle,
    oneshot::Sender<ExtensionNegotiateAnswer>,
)>;

async fn start_ext_gated_server() -> (ConnectParams, DualServer, watch::Sender<bool>, ExtGateRx) {
    let user_key = HostKeyPair::generate_ed25519("grant-dial-6b-user").unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("grant-dial-6b.local").unwrap());
    let mut ox_cfg =
        OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
    ox_cfg.capabilities = Capabilities::all();
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key, Some(ox_cfg), None, None,
    );
    cfg.tcp_enabled = false;
    cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (ext_tx, ext_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                _ = stop_rx.changed() => break,
                ev = backends.ox_quic_rx.recv() => match ev { Some(e) => e, None => break },
            };
            if let OxServerEvent::ExtensionNegotiate { conn, reply, .. } = ev {
                let _ = ext_tx.send((conn, reply));
            }
        }
    });
    let mut p = ConnectParams::new(
        "localhost", server.local_addr().port(),
        UnifiedAuthConfig::with_private_key("alice", user_key.private_key().clone()),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(5);
    (p, server, stop_tx, ext_rx)
}

async fn dial(p: &ConnectParams) -> OxQuicClient {
    HandshakeRacer::connect(p.clone()).await.unwrap().into_ox_quic().unwrap()
}

async fn assert_closed(c: &OxQuicClient, msg: &str) {
    timeout(Duration::from_secs(3), c.connection().closed()).await.expect(msg);
    assert!(c.connection().close_reason().is_some(), "{msg}");
}

#[tokio::test]
async fn audit6b_grant_dial_close_on_drop_mid_mint_and_upgrade_probe_rx_late_permit() {
    let (params, server, srv_stop, mut ext_rx) = start_ext_gated_server().await;

    // 1. Direct `CloseOnDrop` drop closes client; `disarm()` returns open client.
    let (c_drop, c_keep) = (dial(&params).await, dial(&params).await);
    let g_drop = CloseOnDrop::new(c_drop.clone());
    drop(g_drop);
    assert_closed(&c_drop, "dropping CloseOnDrop must close OxQuicClient").await;

    let disarmed = CloseOnDrop::new(c_keep.clone()).disarm();
    assert!(disarmed.connection().close_reason().is_none());
    disarmed.ping().await.unwrap();

    // 2. Cancelling `dial_forwarding_transport` mid-`mint_initial_forward_grant` must close the
    //    newly authenticated `OxQuicClient` (verified via server peer close notification).
    let registry = ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, ForwardOptions::default());
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let (p_bg, reg_bg) = (params.clone(), registry.clone());
    let dial_task = tokio::spawn(async move {
        tokio::select! {
            _ = cancel_rx => None,
            res = dial_forwarding_transport(&p_bg, &[], false, None, &reg_bg, Duration::from_secs(5)) => {
                Some(res)
            }
        }
    });
    let (srv_conn, _held_ext_reply) = timeout(Duration::from_secs(5), ext_rx.recv())
        .await
        .expect("dial_forwarding_transport must reach mint_initial_forward_grant")
        .unwrap();
    assert!(srv_conn.connection().close_reason().is_none());

    let _ = cancel_tx.send(());
    assert!(dial_task.await.unwrap().is_none(), "dial task must cancel mid-mint");
    timeout(Duration::from_secs(3), srv_conn.connection().closed())
        .await
        .expect("cancelling dial_forwarding_transport mid-mint must close authenticated client");
    assert!(srv_conn.connection().close_reason().is_some());

    // 3. `UpgradeProbeRx` normal `recv()` disarms and returns an open client.
    let (c_ok, c_late, c_closed_send) =
        (dial(&params).await, dial(&params).await, dial(&params).await);
    let (tx, rx) = mpsc::channel::<CloseOnDrop>(1);
    let mut probe_rx = UpgradeProbeRx::new(rx);
    send_probed_client(&tx, c_ok.clone()).await;
    let received = probe_rx.recv().await.expect("UpgradeProbeRx::recv must yield client");
    drop(probe_rx);
    drop(tx);
    assert!(received.connection().close_reason().is_none());
    received.ping().await.unwrap();

    // 4. `UpgradeProbeRx` late-permit push after `close()` + `try_recv()` sees `Empty` must
    //    still close the dropped `OxQuicClient` via `CloseOnDrop`.
    let (tx, rx) = mpsc::channel::<CloseOnDrop>(1);
    let probe_rx = UpgradeProbeRx::new(rx);
    let permit = tx.reserve().await.unwrap();
    drop(probe_rx);
    permit.send(CloseOnDrop::new(c_late.clone()));
    drop(tx);
    assert_closed(&c_late, "late-permit push after UpgradeProbeRx::drop must close client").await;

    // 5. `send_probed_client` after receiver drop closes immediately even while `tx` is alive.
    let (tx, rx) = mpsc::channel::<CloseOnDrop>(1);
    drop(UpgradeProbeRx::new(rx));
    send_probed_client(&tx, c_closed_send.clone()).await;
    assert_closed(&c_closed_send, "send_probed_client on closed channel must close client").await;
    drop(tx);

    let _ = registry.shutdown().await;
    for c in [&disarmed, &received] { c.close(); }
    let _ = srv_stop.send(true);
    server.shutdown().await;
}
