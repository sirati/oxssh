//! Deterministic regression tests for Audit 2B Findings #10 and #12:
//! - #10: `forward_recovery::supervise` honors 300ms coalesce grace when forwards exist, closes
//!   superseded independent `OxQuicClient` connections when `account_rx` adopts a new transport,
//!   and never leaves `registry.reconnecting` stuck `true`.
//! - #12: `wait_for_loss` distinguishes clean close (`false`) from direct-UDP blackhole stall
//!   (`true`), `initial_reconnect_via_tcp` skips dead UDP after a UDP stall, and headless `-N`
//!   notice formatting surfaces Error/Warning notices while ignoring Info notices.

use super::*;
use crate::forwards::{ForwardConnector, ForwardOptions, ForwardRegistryActor};
use oxssh_config::TcpCompanionMode;
use oxssh_core::{ForwardEndpoint, ForwardSpec, ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::Capabilities;
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig, OxServerAuth,
    OxServerEvent, UnifiedAuthConfig, unrestricted_permissions,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn spawn_counting_server() -> (u16, Arc<AtomicUsize>, DualServer, watch::Sender<bool>) {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("fwd-rec.local").unwrap());
    let auth = OxServerAuth::authorized_keys(AuthorizedKeysVerifier::default())
        .with_password_verifier(Arc::new(|user, pass, _peer| {
            let ok = user == "alice" && pass.as_str() == "secret";
            Box::pin(async move { Ok(ok.then(unrestricted_permissions)) })
        }));
    let mut ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), auth);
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
    let (server, mut backends) = DualServer::start(cfg).await.expect("start DualServer");
    let port = server.local_addr().port();
    let auth_count = Arc::new(AtomicUsize::new(0));
    let count_bg = Arc::clone(&auth_count);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    if matches!(ev, OxServerEvent::Authenticated { .. }) {
                        count_bg.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });
    (port, auth_count, server, stop_tx)
}

fn test_params(port: u16) -> ConnectParams {
    let mut auth = UnifiedAuthConfig::new("alice");
    auth.pubkey_auth = false;
    auth.try_agent = false;
    auth.identity_files.clear();
    auth.password_auth = true;
    auth.kbd_interactive_auth = false;
    auth.password_provider = Some(Arc::new(|_, _| {
        Box::pin(async { Some(zeroize::Zeroizing::new("secret".to_owned())) })
    }));
    let mut p = ConnectParams::new("localhost", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(5);
    p
}

fn test_key_params(port: u16, key_pair: &HostKeyPair) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", key_pair.private_key().clone()),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(5);
    p
}

#[tokio::test]
async fn supervise_honors_coalesce_grace_retires_superseded_client_and_clears_reconnecting() {
    let user_key = HostKeyPair::generate_ed25519("fwd-rec-user").unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("fwd-rec-key.local").unwrap());
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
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
    let port = server.local_addr().port();
    let auth_count = Arc::new(AtomicUsize::new(0));
    let count_bg = Arc::clone(&auth_count);
    let (srv_stop, mut srv_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_stop_rx.changed() => break,
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    if matches!(ev, OxServerEvent::Authenticated { .. }) {
                        count_bg.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });

    let params = test_key_params(port, &user_key);
    let c1 = HandshakeRacer::connect(params.clone()).await.unwrap().into_ox_quic().unwrap();
    let c2 = HandshakeRacer::connect(params.clone()).await.unwrap().into_ox_quic().unwrap();
    assert_eq!(auth_count.load(Ordering::SeqCst), 2);

    let registry = ForwardRegistryActor::spawn(
        ForwardConnector::Transport(Box::new(ClientTransport::OxQuic(c1.clone()))),
        ForwardOptions::default(),
    );
    // Register a real active local forward (previously caused `wait_for_demand()` to skip grace!).
    registry
        .add_forward(ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 0 },
            target: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 9999 },
        })
        .await
        .unwrap();
    registry.set_forward_grant(Some((SessionId([0x11; 16]), ResumeSecret([0x22; 32]))));

    let (account_tx, _account_rx) = watch::channel(ClientTransport::OxQuic(c1.clone()));
    let (stop_tx, stop_rx) = watch::channel(false);
    supervise(params.clone(), vec![], registry.clone(), account_tx.clone(), stop_rx);

    // 1) Coalesce grace: close c1 and publish c2 after 100ms (< 300ms grace).
    //    `supervise` MUST adopt c2 without opening a duplicate 3rd connection!
    c1.close();
    tokio::time::sleep(Duration::from_millis(100)).await;
    registry.replace_transport(ClientTransport::OxQuic(c2.clone())).await.unwrap();
    account_tx.send_replace(ClientTransport::OxQuic(c2.clone()));
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        auth_count.load(Ordering::SeqCst),
        2,
        "300ms coalesce grace must prevent duplicate dial when forwards exist"
    );
    assert!(!registry.reconnecting.load(Ordering::Acquire));

    // 2) Independent dial & retirement: close c2 with no shell publish -> supervise dials c3.
    //    Then publish c4 on account_tx -> superseded independent c3 MUST be closed!
    c2.close();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let c3 = loop {
        if let Some(cur) = registry.current_ox_quic()
            && cur.connection().stable_id() != c2.connection().stable_id()
            && !registry.reconnecting.load(Ordering::Acquire)
        {
            break cur;
        }
        assert!(tokio::time::Instant::now() < deadline, "independent dial did not complete");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(c3.connection().close_reason().is_none());

    let c4 = HandshakeRacer::connect(params).await.unwrap().into_ox_quic().unwrap();
    account_tx.send_replace(ClientTransport::OxQuic(c4.clone()));
    timeout(Duration::from_secs(3), c3.connection().closed())
        .await
        .expect("superseded independent OxQuicClient must be closed when account_rx adopts c4");
    assert!(!registry.reconnecting.load(Ordering::Acquire));
    assert_eq!(
        registry.current_ox_quic().unwrap().connection().stable_id(),
        c4.connection().stable_id()
    );

    let _ = stop_tx.send(true);
    let _ = registry.shutdown().await;
    c4.close();
    let _ = srv_stop.send(true);
    server.shutdown().await;
}

#[tokio::test]
async fn wait_for_loss_and_initial_reconnect_via_tcp_and_notice_formatting() {
    // 1. Truth table for Finding 12 `initial_reconnect_via_tcp`.
    assert!(initial_reconnect_via_tcp(false, true, true));
    assert!(!initial_reconnect_via_tcp(false, true, false));
    assert!(!initial_reconnect_via_tcp(false, false, true));
    assert!(initial_reconnect_via_tcp(true, false, false));

    // 2. Headless `-N` notice formatting surfaces Error/Warning and drops Info.
    let err_line = format_client_notice_stderr(&ClientNotice::error("Auth failed", "denied"));
    assert_eq!(err_line.as_deref(), Some("oxssh: Auth failed: denied\r\n"));
    let warn_line = format_client_notice_stderr(&ClientNotice::warning("Bind", "port busy"));
    assert_eq!(warn_line.as_deref(), Some("oxssh: Bind: port busy\r\n"));
    assert_eq!(format_client_notice_stderr(&ClientNotice::info("Ok", "ready")), None);

    // 3. `wait_for_loss`: clean close -> false; UDP blackhole stall -> true!
    let (port, _cnt, server, srv_stop) = spawn_counting_server().await;
    let c_clean = HandshakeRacer::connect(test_params(port)).await.unwrap().into_ox_quic().unwrap();
    let c_close = c_clean.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        c_close.close();
    });
    assert!(
        !timeout(Duration::from_secs(3), wait_for_loss(&c_clean)).await.unwrap(),
        "clean close must return was_udp_stall = false"
    );

    // UDP blackhole proxy for stall detection test.
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_port = front.local_addr().unwrap().port();
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
    let drop_udp = Arc::new(AtomicBool::new(false));
    let (p_stop, mut p_stop_rx) = watch::channel(false);
    let (peer_tx, peer_rx) = watch::channel::<Option<SocketAddr>>(None);
    let (f2, b2, d2, mut s2) =
        (Arc::clone(&front), Arc::clone(&back), Arc::clone(&drop_udp), p_stop_rx.clone());
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 65_536];
        loop {
            let got = tokio::select! { _ = s2.changed() => break, r = b2.recv(&mut rbuf) => r };
            let Ok(m) = got else { break };
            let peer = *peer_rx.borrow();
            if !d2.load(Ordering::SeqCst)
                && let Some(p) = peer
            {
                let _ = f2.send_to(&rbuf[..m], p).await;
            }
        }
    });
    let d1 = Arc::clone(&drop_udp);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let got = tokio::select! { _ = p_stop_rx.changed() => break, r = front.recv_from(&mut buf) => r };
            let Ok((n, p)) = got else { break };
            peer_tx.send_replace(Some(p));
            if !d1.load(Ordering::SeqCst) {
                let _ = back.send(&buf[..n]).await;
            }
        }
    });

    let c_stall =
        HandshakeRacer::connect(test_params(proxy_port)).await.unwrap().into_ox_quic().unwrap();
    drop_udp.store(true, Ordering::SeqCst);
    let stalled = timeout(Duration::from_secs(6), wait_for_loss(&c_stall)).await.unwrap();
    assert!(stalled, "UDP blackhole must return was_udp_stall = true");
    assert!(c_stall.connection().close_reason().is_some());

    let _ = p_stop.send(true);
    let _ = srv_stop.send(true);
    server.shutdown().await;
}
