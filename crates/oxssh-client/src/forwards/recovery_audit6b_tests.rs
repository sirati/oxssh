//! Deterministic regression tests for Audit 6B Findings #1 and #2:
//! - #1: `forward_recovery::supervise` does not swallow a late `S2` publish via
//!   `borrow_and_update()`, and `reconcile_before_wait_tracked` reconciles a mismatched
//!   `account` transport into `registry` even when `has_changed()` is `false`.
//! - #2: Cancelling `adopt_account_transport` (via `stop.changed()`) or
//!   `try_publish_replacement_tracked` (during `replace_transport` or
//!   `sync_registry_from_account`) closes the superseded `OxQuicClient`.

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
    let user_key = HostKeyPair::generate_ed25519("audit6b-user").unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit6b.local").unwrap());
    let mut ox_cfg =
        OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
    ox_cfg.capabilities = Capabilities::all();
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), host_key, Some(ox_cfg), None, None,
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

async fn add_gated_remote(reg: &ForwardRegistryHandle, gate_rx: &mut GateRx) {
    let r = reg.clone();
    let task = tokio::spawn(async move {
        r.add_forward(ForwardSpec::Remote {
            bind: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 0 },
            target: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 9999 },
        }).await
    });
    ok_listen(recv_gate(gate_rx).await);
    task.await.unwrap().unwrap();
}

async fn recv_gate(rx: &mut GateRx) -> oneshot::Sender<OxControlReply> {
    timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap()
}

fn ok_listen(reply: oneshot::Sender<OxControlReply>) {
    let _ = reply.send(OxControlReply { ok: true, bound_port: Some(12345), message: String::new() });
}

async fn assert_closed(c: &OxQuicClient, msg: &str) {
    timeout(Duration::from_secs(3), c.connection().closed()).await.expect(msg);
    assert!(c.connection().close_reason().is_some(), "{msg}");
}

async fn wait_registry_id(reg: &ForwardRegistryHandle, want: usize, msg: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if reg.current_ox_quic().is_some_and(|c| c.connection().stable_id() == want) { return; }
        assert!(tokio::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_independent_dial(reg: &ForwardRegistryHandle, old_id: usize, gate_rx: &mut GateRx) -> OxQuicClient {
    ok_listen(recv_gate(gate_rx).await);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(cur) = reg.current_ox_quic()
            && cur.connection().stable_id() != old_id
            && !reg.reconnecting.load(Ordering::Acquire) { return cur; }
        assert!(tokio::time::Instant::now() < deadline, "independent dial timed out");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn spawn_cancellable_publish(
    old: &OxQuicClient,
    cand: &OxQuicClient,
    acc: &watch::Sender<ClientTransport>,
    reg: &ForwardRegistryHandle,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let (o, c, a, r) = (old.clone(), cand.clone(), acc.clone(), reg.clone());
    let mut rx = acc.subscribe();
    let task = tokio::spawn(async move {
        tokio::select! {
            _ = cancel_rx => {}
            _ = try_publish_replacement_tracked(&o, c, false, &a, &mut rx, &r) => {}
        }
    });
    (cancel_tx, task)
}

#[tokio::test]
async fn audit6b_reconcile_and_supervise_sync_late_s2_publish() {
    let (params, server, srv_stop, mut gate_rx) = start_server().await;

    // Part A: `reconcile_before_wait_tracked` reconciles mismatched `account` even when
    // `account_rx.has_changed()` is already `false`.
    let (s1, s2, stale_indep) = (dial(&params).await, dial(&params).await, dial(&params).await);
    let (reg_a, _acc_a, mut rx_a) = spawn_reg(&s1);
    reg_a.publish_account_transport(ClientTransport::OxQuic(s2.clone()));
    let _ = rx_a.borrow_and_update();
    assert!(!rx_a.has_changed().unwrap(), "seen bit must be clear before reconcile check");

    let mut indep = None;
    let mut netmon_stop = None;
    let mut last_restored = Some(s1.connection().stable_id());
    reconcile_before_wait_tracked(&mut indep, &mut rx_a, &reg_a, &mut netmon_stop, &mut last_restored).await;
    assert_eq!(reg_a.current_ox_quic().unwrap().connection().stable_id(), s2.connection().stable_id());
    assert_eq!(last_restored, Some(s2.connection().stable_id()));

    // Also verifies `independent_client` mismatch is retired even if `has_changed()` is `false`.
    let mut indep_slot = Some(stale_indep.clone());
    assert!(!rx_a.has_changed().unwrap());
    assert!(
        reconcile_before_wait_tracked(
            &mut indep_slot, &mut rx_a, &reg_a, &mut netmon_stop, &mut last_restored,
        ).await
    );
    assert!(indep_slot.is_none());
    assert_closed(&stale_indep, "mismatched independent client must retire").await;
    let _ = reg_a.shutdown().await;

    // Part B: `supervise` restores S1 (setting `last_restored_id = Some(S1)`), then a late S2
    // publish on `account` wakes `account_rx.changed()` and syncs S2 into `registry`.
    let (c_init, s1_live, s2_live) = (dial(&params).await, dial(&params).await, dial(&params).await);
    let (registry, account_tx, _rx) = spawn_reg(&c_init);
    add_gated_remote(&registry, &mut gate_rx).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    supervise(params.clone(), vec![], registry.clone(), account_tx.clone(), stop_rx);

    c_init.close();
    let indep_c = wait_independent_dial(&registry, c_init.connection().stable_id(), &mut gate_rx).await;
    account_tx.send_replace(ClientTransport::OxQuic(s1_live.clone()));
    ok_listen(recv_gate(&mut gate_rx).await);
    assert_closed(&indep_c, "indep must close when adopting s1").await;
    wait_registry_id(&registry, s1_live.connection().stable_id(), "registry must hold s1").await;

    // Publish S2 while S1 is still open so only `account_rx.changed()` can wake `supervise`.
    account_tx.send_replace(ClientTransport::OxQuic(s2_live.clone()));
    let s2_reply = recv_gate(&mut gate_rx).await;
    s1_live.close();
    ok_listen(s2_reply);
    wait_registry_id(&registry, s2_live.connection().stable_id(), "supervise must sync late s2").await;
    s2_live.ping().await.unwrap();
    assert_eq!(
        account_tx.borrow().as_ox_quic().unwrap().connection().stable_id(),
        s2_live.connection().stable_id(),
    );

    let _ = stop_tx.send(true);
    let _ = registry.shutdown().await;
    for c in [&s1, &s2, &s1_live, &s2_live] { c.close(); }
    let _ = srv_stop.send(true);
    server.shutdown().await;
}

#[tokio::test]
async fn audit6b_stop_mid_adopt_and_try_publish_closes_superseded_clients() {
    let (params, server, srv_stop, mut gate_rx) = start_server().await;

    // Part A: `stop.changed()` mid-`adopt_account_transport` (while awaiting `replace_transport`)
    // must keep `independent_client` populated so shutdown closes `indep`.
    let (c_init, s1) = (dial(&params).await, dial(&params).await);
    let (reg_a, acc_a, _rx_a) = spawn_reg(&c_init);
    add_gated_remote(&reg_a, &mut gate_rx).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    supervise(params.clone(), vec![], reg_a.clone(), acc_a.clone(), stop_rx);

    c_init.close();
    let indep = wait_independent_dial(&reg_a, c_init.connection().stable_id(), &mut gate_rx).await;
    acc_a.send_replace(ClientTransport::OxQuic(s1.clone()));
    let s1_reply = recv_gate(&mut gate_rx).await;
    assert!(indep.connection().close_reason().is_none());

    let _ = stop_tx.send(true);
    assert_closed(&indep, "stop.changed() mid-adopt_account_transport must close indep").await;
    assert!(s1.connection().close_reason().is_none());
    ok_listen(s1_reply);
    timeout(Duration::from_secs(3), s1.ping()).await.unwrap().unwrap();
    let _ = reg_a.shutdown().await;

    // Part B: Cancel mid-`try_publish_replacement_tracked` during `registry.replace_transport`:
    // closes `cand_1` when `account` moved to `s2`, preserves `cand_keep` when `account` kept it.
    let (old_1, cand_1, s2, cand_keep) = (
        dial(&params).await, dial(&params).await, dial(&params).await, dial(&params).await,
    );
    let (reg_b, acc_b, _rx_b) = spawn_reg(&old_1);
    add_gated_remote(&reg_b, &mut gate_rx).await;

    let (cancel_tx, task_b1) = spawn_cancellable_publish(&old_1, &cand_1, &acc_b, &reg_b);
    let cand1_reply = recv_gate(&mut gate_rx).await;
    reg_b.publish_account_transport(ClientTransport::OxQuic(s2.clone()));
    let _ = cancel_tx.send(());
    task_b1.await.unwrap();
    assert_closed(&cand_1, "cancel mid-replace_transport must close superseded candidate").await;
    s2.ping().await.unwrap();
    ok_listen(cand1_reply);

    // Sync registry to `s2`, then cancel while `account` still points to `cand_keep`.
    let (r, t) = (reg_b.clone(), ClientTransport::OxQuic(s2.clone()));
    let sync_s2 = tokio::spawn(async move { r.replace_transport(t).await });
    ok_listen(recv_gate(&mut gate_rx).await);
    sync_s2.await.unwrap().unwrap();

    let (cancel_tx, task_b2) = spawn_cancellable_publish(&s2, &cand_keep, &acc_b, &reg_b);
    let keep_reply = recv_gate(&mut gate_rx).await;
    let _ = cancel_tx.send(());
    task_b2.await.unwrap();
    ok_listen(keep_reply);
    assert!(cand_keep.connection().close_reason().is_none(), "active candidate must stay open");
    cand_keep.ping().await.unwrap();

    // Part C: Cancel mid-`try_publish_replacement_tracked` during `sync_registry_from_account`:
    // `cand_2` must already be closed before awaiting `sync_registry_from_account`.
    let (cand_2, s3) = (dial(&params).await, dial(&params).await);
    let (cancel_tx, task_c) = spawn_cancellable_publish(&cand_keep, &cand_2, &acc_b, &reg_b);
    let cand2_reply = recv_gate(&mut gate_rx).await;
    reg_b.publish_account_transport(ClientTransport::OxQuic(s3.clone()));
    ok_listen(cand2_reply);
    let s3_reply = recv_gate(&mut gate_rx).await;
    let _ = cancel_tx.send(());
    task_c.await.unwrap();
    assert_closed(&cand_2, "cancel mid-sync_registry_from_account must close candidate").await;
    assert!(s3.connection().close_reason().is_none());
    ok_listen(s3_reply);
    timeout(Duration::from_secs(3), s3.ping()).await.unwrap().unwrap();

    let _ = reg_b.shutdown().await;
    for c in [&s1, &old_1, &s2, &cand_keep, &s3] { c.close(); }
    let _ = srv_stop.send(true);
    server.shutdown().await;
}
