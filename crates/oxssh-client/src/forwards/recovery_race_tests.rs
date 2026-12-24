//! Deterministic regression tests for `forward_recovery` / `recovery_publish` races:
//! - Concurrent shell `publish_account_transport` racing against `try_publish_replacement`.
//! - Audit 5B #3: `UpgradeProbeRx` drop guard, prober send-failure close, and `stop.changed()`
//!   closing superseded `independent_client` while preserving active `account` transport.
//! - Audit 5B #4: Back-to-back `S1 -> S2` shell publishes during `try_publish_replacement`
//!   never regress `registry` to stale `S1`.

use super::*;
use crate::forwards::{ForwardConnector, ForwardOptions, ForwardRegistryActor};
use oxssh_config::TcpCompanionMode;
use oxssh_core::{ForwardEndpoint, ForwardSpec, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::Capabilities;
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, ExtensionNegotiateAnswer, HandshakeRacer,
    OxControlReply, OxQuicServerConfig, OxServerAuth, OxServerEvent, UnifiedAuthConfig,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

type GateRx = mpsc::UnboundedReceiver<oneshot::Sender<OxControlReply>>;

async fn start_server() -> (ConnectParams, DualServer, watch::Sender<bool>, GateRx) {
    let user_key = HostKeyPair::generate_ed25519("fwd-race-user").unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("fwd-race.local").unwrap());
    let mut ox_cfg =
        OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
    ox_cfg.capabilities = Capabilities::all();
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = false;
    cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (gate_tx, gate_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                _ = stop_rx.changed() => break,
                ev = backends.ox_quic_rx.recv() => match ev { Some(e) => e, None => break },
            };
            match ev {
                OxServerEvent::ExtensionNegotiate { reply, .. } => {
                    let _ = reply.send(ExtensionNegotiateAnswer {
                        supported: Vec::new(), max_rx_ram_bytes: 0, max_datagram_bytes: 0,
                    });
                }
                OxServerEvent::ReverseTcpListen { reply, .. } => { let _ = gate_tx.send(reply); }
                OxServerEvent::ReverseTcpCancel { reply, .. } => {
                    let _ = reply.send(OxControlReply { ok: true, bound_port: None, message: String::new() });
                }
                _ => {}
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
    (p, server, stop_tx, gate_rx)
}

async fn dial(p: &ConnectParams) -> OxQuicClient {
    HandshakeRacer::connect(p.clone()).await.unwrap().into_ox_quic().unwrap()
}

fn spawn_reg(
    c: &OxQuicClient,
) -> (ForwardRegistryHandle, watch::Sender<ClientTransport>, watch::Receiver<ClientTransport>) {
    let reg = ForwardRegistryActor::spawn(
        ForwardConnector::Transport(Box::new(ClientTransport::OxQuic(c.clone()))),
        ForwardOptions::default(),
    );
    let (tx, rx) = watch::channel(ClientTransport::OxQuic(c.clone()));
    reg.set_account_transport_tx(tx.clone());
    (reg, tx, rx)
}

async fn assert_closed(c: &OxQuicClient, msg: &str) {
    timeout(Duration::from_secs(3), c.connection().closed()).await.expect(msg);
}

fn assert_active(account_tx: &watch::Sender<ClientTransport>, registry: &ForwardRegistryHandle, client: &OxQuicClient) {
    let want = client.connection().stable_id();
    assert_eq!(account_tx.borrow().as_ox_quic().unwrap().connection().stable_id(), want);
    assert_eq!(registry.current_ox_quic().unwrap().connection().stable_id(), want);
}

async fn recv_gate(rx: &mut GateRx) -> oneshot::Sender<OxControlReply> {
    timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap()
}

fn ok_listen(reply: oneshot::Sender<OxControlReply>) {
    let _ = reply.send(OxControlReply { ok: true, bound_port: Some(12345), message: String::new() });
}

async fn finish(reg: ForwardRegistryHandle, server: DualServer, stop: watch::Sender<bool>, clients: &[&OxQuicClient]) {
    let _ = reg.shutdown().await;
    for c in clients { c.close(); }
    let _ = stop.send(true);
    server.shutdown().await;
}

#[tokio::test]
async fn concurrent_shell_publish_during_supervise_replacement_keeps_active_shell_client_open() {
    let (params, server, srv_stop, _gate) = start_server().await;
    let (old_indep, shell_client, newly_dialed) =
        (dial(&params).await, dial(&params).await, dial(&params).await);
    let (registry, account_tx, mut account_rx) = spawn_reg(&old_indep);

    registry.replace_transport(ClientTransport::OxQuic(shell_client.clone())).await.unwrap();
    registry.publish_account_transport(ClientTransport::OxQuic(shell_client.clone()));

    assert!(
        !try_publish_replacement(&old_indep, newly_dialed.clone(), true, &account_tx, &mut account_rx, &registry).await,
        "stale replacement must abort when account moved to shell transport"
    );
    assert_closed(&newly_dialed, "superseded candidate must close").await;
    assert_closed(&old_indep, "old independent client must retire").await;
    assert!(shell_client.connection().close_reason().is_none());
    shell_client.ping().await.unwrap();
    assert_active(&account_tx, &registry, &shell_client);

    let next_cand = dial(&params).await;
    assert!(try_publish_replacement(&shell_client, next_cand.clone(), true, &account_tx, &mut account_rx, &registry).await);
    assert_closed(&shell_client, "superseded old client must close on publish").await;
    next_cand.ping().await.unwrap();
    finish(registry, server, srv_stop, &[&next_cand]).await;
}

#[tokio::test]
async fn shell_publish_after_try_publish_replacement_retires_stored_independent_client() {
    let (params, server, srv_stop, _gate) = start_server().await;
    let (initial, indep_1, shell_1) = (dial(&params).await, dial(&params).await, dial(&params).await);
    let (registry, account_tx, mut account_rx) = spawn_reg(&initial);

    assert!(try_publish_replacement(&initial, indep_1.clone(), false, &account_tx, &mut account_rx, &registry).await);
    let mut independent_client = Some(indep_1.clone());
    let (nm_tx, nm_rx) = watch::channel(false);
    let mut netmon_stop = Some(nm_tx);

    assert!(!reconcile_independent_before_wait(&mut independent_client, &mut account_rx, &registry, &mut netmon_stop).await);
    assert!(independent_client.is_some() && indep_1.connection().close_reason().is_none());

    registry.publish_account_transport(ClientTransport::OxQuic(shell_1.clone()));
    assert!(reconcile_independent_before_wait(&mut independent_client, &mut account_rx, &registry, &mut netmon_stop).await);
    assert!(independent_client.is_none() && netmon_stop.is_none() && *nm_rx.borrow());
    assert_closed(&indep_1, "stored indep_1 must close").await;
    shell_1.ping().await.unwrap();
    assert_active(&account_tx, &registry, &shell_1);

    let (indep_2, shell_2) = (dial(&params).await, dial(&params).await);
    assert!(try_publish_replacement(&shell_1, indep_2.clone(), false, &account_tx, &mut account_rx, &registry).await);
    let mut independent_client = Some(indep_2.clone());
    registry.replace_transport(ClientTransport::OxQuic(shell_2.clone())).await.unwrap();
    registry.publish_account_transport(ClientTransport::OxQuic(shell_2.clone()));

    assert!(reconcile_independent_before_wait(&mut independent_client, &mut account_rx, &registry, &mut netmon_stop).await);
    assert!(independent_client.is_none());
    assert_closed(&indep_2, "stored indep_2 must close").await;
    shell_2.ping().await.unwrap();
    assert_active(&account_tx, &registry, &shell_2);
    finish(registry, server, srv_stop, &[&initial, &shell_1, &shell_2]).await;
}

#[tokio::test]
async fn upgrade_probe_rx_drop_and_stop_shutdown_close_superseded_clients() {
    let (params, server, srv_stop, _gate) = start_server().await;

    let (buffered, rejected) = (dial(&params).await, dial(&params).await);
    let (tx, rx) = mpsc::channel(1);
    let guard = UpgradeProbeRx::new(rx);
    tx.send(CloseOnDrop::new(buffered.clone())).await.unwrap();
    drop(guard);
    assert_closed(&buffered, "UpgradeProbeRx drop must close buffered client").await;
    send_probed_client(&tx, rejected.clone()).await;
    assert_closed(&rejected, "send_probed_client failure must close client").await;

    let (c_a, c_b) = (dial(&params).await, dial(&params).await);
    let (acc_tx, _) = watch::channel(ClientTransport::OxQuic(c_a.clone()));
    let mut slot = Some(c_a.clone());
    close_superseded_on_shutdown(&mut slot, &acc_tx);
    assert!(slot.is_none() && c_a.connection().close_reason().is_none());
    acc_tx.send_replace(ClientTransport::OxQuic(c_b.clone()));
    slot = Some(c_a.clone());
    close_superseded_on_shutdown(&mut slot, &acc_tx);
    assert_closed(&c_a, "superseded indep must close on shutdown").await;
    assert!(c_b.connection().close_reason().is_none());

    let c_init = dial(&params).await;
    let (registry, account_tx, _) = spawn_reg(&c_init);
    registry.add_forward(ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 0 },
        target: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 9999 },
    }).await.unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    supervise(params.clone(), vec![], registry.clone(), account_tx.clone(), stop_rx);
    c_init.close();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let indep = loop {
        if let Some(cur) = registry.current_ox_quic()
            && cur.connection().stable_id() != c_init.connection().stable_id()
            && !registry.reconnecting.load(Ordering::Acquire) { break cur; }
        assert!(tokio::time::Instant::now() < deadline, "independent dial timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let shell_final = dial(&params).await;
    account_tx.send_replace(ClientTransport::OxQuic(shell_final.clone()));
    let _ = stop_tx.send(true);
    assert_closed(&indep, "stop.changed() must close superseded independent_client").await;
    shell_final.ping().await.unwrap();
    finish(registry, server, srv_stop, &[&c_b, &shell_final]).await;
}

#[tokio::test]
async fn back_to_back_shell_publish_during_try_publish_replacement_reaches_s2() {
    let (params, server, srv_stop, mut gate_rx) = start_server().await;
    let (old_1, cand_1, s1, s2) =
        (dial(&params).await, dial(&params).await, dial(&params).await, dial(&params).await);
    let (registry, account_tx, mut account_rx) = spawn_reg(&old_1);

    let reg = registry.clone();
    let add_task = tokio::spawn(async move {
        reg.add_forward(ForwardSpec::Remote {
            bind: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 0 },
            target: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 9999 },
        }).await
    });
    ok_listen(recv_gate(&mut gate_rx).await);
    add_task.await.unwrap().unwrap();

    // Part A: Post-claim rollback installs S1 while S2 publishes concurrently -> must reach S2.
    let (o, c, a, r) = (old_1.clone(), cand_1.clone(), account_tx.clone(), registry.clone());
    let pub_task = tokio::spawn(async move {
        (try_publish_replacement(&o, c, true, &a, &mut account_rx, &r).await, account_rx)
    });
    let cand_reply = recv_gate(&mut gate_rx).await;
    registry.publish_account_transport(ClientTransport::OxQuic(s1.clone()));
    ok_listen(cand_reply);
    let s1_reply = recv_gate(&mut gate_rx).await;
    registry.publish_account_transport(ClientTransport::OxQuic(s2.clone()));
    ok_listen(s1_reply);
    ok_listen(recv_gate(&mut gate_rx).await);
    let (published, mut account_rx) = pub_task.await.unwrap();
    assert!(!published);
    assert_closed(&cand_1, "cand_1 must close").await;
    assert_closed(&old_1, "old_1 must close").await;
    s2.ping().await.unwrap();
    assert_active(&account_tx, &registry, &s2);

    // Part B: `!claimed` with busy actor where `ReplaceTransport(s4)` runs before stale `s3`.
    let (cand_2, s3, s4) = (dial(&params).await, dial(&params).await, dial(&params).await);
    let (r, t) = (registry.clone(), ClientTransport::OxQuic(s2.clone()));
    let busy_task = tokio::spawn(async move { r.replace_transport(t).await });
    let busy_reply = recv_gate(&mut gate_rx).await;
    registry.publish_account_transport(ClientTransport::OxQuic(s3.clone()));
    let (r, t) = (registry.clone(), ClientTransport::OxQuic(s4.clone()));
    let s4_replace = tokio::spawn(async move { r.replace_transport(t).await });
    tokio::task::yield_now().await;
    let (o, c, a, r) = (s2.clone(), cand_2.clone(), account_tx.clone(), registry.clone());
    let pub2 = tokio::spawn(async move {
        try_publish_replacement(&o, c, true, &a, &mut account_rx, &r).await
    });
    assert_closed(&cand_2, "cand_2 closes right before pub2 enqueues stale s3").await;
    ok_listen(busy_reply);
    busy_task.await.unwrap().unwrap();
    ok_listen(recv_gate(&mut gate_rx).await);
    s4_replace.await.unwrap().unwrap();
    registry.publish_account_transport(ClientTransport::OxQuic(s4.clone()));
    let stale_s3_reply = recv_gate(&mut gate_rx).await;
    assert_eq!(registry.current_ox_quic().unwrap().connection().stable_id(), s3.connection().stable_id());
    ok_listen(stale_s3_reply);
    ok_listen(recv_gate(&mut gate_rx).await);
    assert!(!pub2.await.unwrap());
    assert_closed(&s2, "s2 must close").await;
    s4.ping().await.unwrap();
    assert_active(&account_tx, &registry, &s4);
    finish(registry, server, srv_stop, &[&s1, &s3, &s4]).await;
}
