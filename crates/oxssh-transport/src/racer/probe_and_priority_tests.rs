//! Deterministic unit and loopback regression tests for initial Auto fallback delay,
//! `ProbeGatedTcpMuxConnector` semaphore gating and slot-0 probe lifecycle, and `error_priority`.

use super::*;
use crate::{DualServer, DualServerConfig, OxMultipathHub, OxQuicServerConfig, OxServerAuth};
use oxssh_config::MaxStartups;
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn gen_user_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

async fn spawn_qmux_server(max_startups: MaxStartups) -> (PrivateKey, DualServer) {
    let user_key = gen_user_key();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("probe-unit").unwrap());
    let ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier))
        .with_multipath_hub(OxMultipathHub::spawn_default());
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), host_key, Some(ox_cfg), None, None,
    );
    cfg.ddos.penalties.enabled = false;
    cfg.ddos.max_startups = max_startups;
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    tokio::spawn(async move { while backends.ox_quic_rx.recv().await.is_some() {} });
    (user_key, server)
}

fn make_params(port: u16, user_key: PrivateKey) -> ConnectParams {
    let mut p = ConnectParams::new("localhost", port, UnifiedAuthConfig::with_private_key("alice", user_key));
    p.connect_host = Some("127.0.0.1".to_owned());
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

#[test]
fn initial_auto_tcp_fallback_delay_clamps_within_connect_timeout() {
    use handshake_racer_race_auto::{initial_auto_tcp_fallback_delay, silent_udp_qmux_delay};

    assert_eq!(initial_auto_tcp_fallback_delay(Duration::from_secs(10)), Duration::from_millis(300));
    assert_eq!(initial_auto_tcp_fallback_delay(Duration::from_millis(600)), Duration::from_millis(200));
    assert_eq!(initial_auto_tcp_fallback_delay(Duration::from_millis(100)), Duration::from_millis(50));
    assert_eq!(initial_auto_tcp_fallback_delay(Duration::from_millis(20)), Duration::from_millis(20));
    assert_eq!(initial_auto_tcp_fallback_delay(Duration::ZERO), Duration::ZERO);
    // Mid-session / direct-holder failover delay stays on FAILOVER_STALL (2s).
    assert_eq!(silent_udp_qmux_delay(Duration::from_secs(10)), FAILOVER_STALL);
}

#[test]
fn error_priority_deprioritizes_qmux_probe_rejections_below_real_errors() {
    let qmux_err = || OxError::Protocol("peer at 127.0.0.1:22 rejected QMUX during QUIC handshake".into());
    for probe_msg in [
        "peer at 127.0.0.1:22 did not accept QMUX",
        "peer at 127.0.0.1:22 rejected QMUX during QUIC handshake",
        "QMUX rejected by peer",
        "QMUX probe cancelled",
        "QMUX connect gate closed",
    ] {
        assert_eq!(error_priority(&OxError::Protocol(probe_msg.into())), 0);
    }

    // Real post-TLS / wire protocol errors mentioning QMUX stay at priority 1 (never demoted).
    let alpn_err = OxError::Protocol("QMUX server negotiated unsupported ALPN: Some(\"h3\")".into());
    assert_eq!(error_priority(&alpn_err), 1);
    assert!(matches!(merge_race_error(Some(qmux_err()), alpn_err), Some(OxError::Protocol(ref m)) if m.contains("unsupported ALPN")));
    assert!(matches!(merge_race_error(None, qmux_err()), Some(OxError::Protocol(ref m)) if m.contains("QMUX")));

    // Superseded by real I/O, timeout, transport, non-QMUX protocol, and auth errors.
    let io_err = OxError::Io(io::Error::from(io::ErrorKind::ConnectionRefused));
    assert!(matches!(merge_race_error(Some(qmux_err()), io_err), Some(OxError::Io(_))));
    assert!(matches!(merge_race_error(Some(qmux_err()), OxError::Timeout("connect timed out".into())), Some(OxError::Timeout(_))));
    assert!(matches!(merge_race_error(Some(qmux_err()), OxError::Transport("handshake failed".into())), Some(OxError::Transport(_))));
    assert!(matches!(
        merge_race_error(Some(qmux_err()), OxError::Protocol("missing required oxssh host key binding extension".into())),
        Some(OxError::Protocol(ref m)) if !m.contains("QMUX")
    ));
    assert!(matches!(merge_race_error(Some(qmux_err()), OxError::AuthFailed("Permission denied (publickey)".into())), Some(OxError::AuthFailed(_))));

    // A later QMUX error must never overwrite an existing real error.
    let existing = OxError::Io(io::Error::from(io::ErrorKind::ConnectionRefused));
    assert!(matches!(merge_race_error(Some(existing), qmux_err()), Some(OxError::Io(_))));
}

#[tokio::test]
async fn probe_gated_connector_fast_fails_unconfirmed_slot0_on_connrefused_and_rst() {
    let user_key = gen_user_key();

    // Closed TCP port (ECONNREFUSED) with 10s connect_timeout must fail fast (<1s).
    let closed_addr = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let started = Instant::now();
    let err = dial_quic_over_mux_tls_only(closed_addr, make_params(closed_addr.port(), user_key.clone()), vec![ALPN_OXSSH_V1.to_vec()], 4)
        .await.err().expect("closed TCP port must fail QMUX probe");
    assert!(started.elapsed() < Duration::from_secs(1), "unconfirmed slot-0 ECONNREFUSED hung for {:?}", started.elapsed());
    assert!(matches!(err, OxError::Protocol(ref m) if m.contains("QMUX")));

    // Peer that accepts TCP and sends immediate RST must also fail fast instead of spinning.
    let rst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rst_addr = rst_listener.local_addr().unwrap();
    let rst_task = tokio::spawn(async move {
        if let Ok((stream, _)) = rst_listener.accept().await {
            let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            drop(stream);
        }
    });
    let started = Instant::now();
    let rst_err = dial_quic_over_mux_tls_only(rst_addr, make_params(rst_addr.port(), user_key), vec![ALPN_OXSSH_V1.to_vec()], 4)
        .await.err().expect("RST peer must fail QMUX probe");
    assert!(started.elapsed() < Duration::from_secs(1), "unconfirmed slot-0 RST hung for {:?}", started.elapsed());
    assert!(matches!(rst_err, OxError::Protocol(ref m) if m.contains("QMUX")));
    let _ = rst_task.await;
}

fn test_probe_connector(
    addr: SocketAddr,
    probe_state: Arc<QmuxProbeState>,
    expand_links_rx: watch::Receiver<bool>,
) -> Arc<ProbeGatedTcpMuxConnector> {
    Arc::new(ProbeGatedTcpMuxConnector {
        addr,
        session_token: random_session_token(),
        total_slots: 4,
        connect_timeout: Duration::from_secs(2),
        connect_sem: Arc::new(Semaphore::new(8)),
        probe_state,
        expand_links_rx,
    })
}

#[tokio::test]
async fn probe_gated_connector_confirmed_slot0_reconnect_does_not_brick_pool() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = oxssh_udpmux::read_hello(&mut s1).await;
        drop(s1);

        let (mut s2, _) = listener.accept().await.unwrap();
        assert_eq!(oxssh_udpmux::read_hello(&mut s2).await.unwrap().slot_idx, 0);
        s2.write_all(b"OKAY").await.unwrap();

        let (mut s3, _) = listener.accept().await.unwrap();
        assert_eq!(oxssh_udpmux::read_hello(&mut s3).await.unwrap().slot_idx, 1);
        s3.write_all(b"SLOT").await.unwrap();
    });

    let (expand_tx, expand_rx) = watch::channel(false);
    let (probe_state, rejected_rx) = QmuxProbeState::new();
    probe_state.confirm(); // Confirmed while expand_tx stays false!
    let connector = test_probe_connector(addr, Arc::clone(&probe_state), expand_rx);

    // Slot-0 reconnect hits immediate 0-byte EOF -> must NOT reject QMUX.
    let (mut rd1, _wr1) = connector.connect_slot(0).await.unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(rd1.read(&mut buf).await.unwrap(), 0);
    assert!(!probe_state.is_rejected() && !*rejected_rx.borrow(), "confirmed slot-0 EOF must NOT reject");

    // Slot 1 stays gated while expand_tx == false (warm standby preserved).
    assert!(tokio::time::timeout(Duration::from_millis(80), connector.connect_slot(1)).await.is_err());

    // Subsequent slot-0 reconnect succeeds cleanly, then expand_tx releases slot 1.
    let (mut rd2, _wr2) = connector.connect_slot(0).await.unwrap();
    rd2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"OKAY");
    expand_tx.send_replace(true);
    let (mut rd3, _wr3) = tokio::time::timeout(Duration::from_secs(2), connector.connect_slot(1))
        .await
        .unwrap()
        .unwrap();
    rd3.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"SLOT");

    // Transient ECONNREFUSED on a confirmed connector must never reject QMUX.
    let closed_addr = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let closed_connector = test_probe_connector(closed_addr, Arc::clone(&probe_state), expand_tx.subscribe());
    assert!(closed_connector.connect_slot(0).await.is_err());
    assert!(probe_state.is_confirmed() && !probe_state.is_rejected() && !*rejected_rx.borrow());

    srv.await.unwrap();
}

#[tokio::test]
async fn qmux_probe_read_does_not_reject_after_qmux_confirmed() {
    struct ErrRead;
    impl AsyncRead for ErrRead {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
        }
    }

    let (probe_state, rejected_rx) = QmuxProbeState::new();
    let (eof_rd, eof_wr) = tokio::io::duplex(16);
    let mut probe_eof = QmuxProbeRead::new(Box::new(eof_rd), Arc::clone(&probe_state));
    let mut probe_err = QmuxProbeRead::new(Box::new(ErrRead), Arc::clone(&probe_state));

    // Confirm AFTER creating QmuxProbeRead, then deliver EOF and read error.
    probe_state.confirm();
    drop(eof_wr);
    let mut buf = [0u8; 8];
    assert_eq!(probe_eof.read(&mut buf).await.unwrap(), 0);
    assert!(probe_err.read(&mut buf).await.is_err());
    assert!(probe_state.is_confirmed() && !probe_state.is_rejected() && !*rejected_rx.borrow());

    // Control: while still probing, EOF transitions to rejected.
    let (u_state, u_rx) = QmuxProbeState::new();
    let mut unconfirmed = QmuxProbeRead::new(Box::new(tokio::io::empty()), Arc::clone(&u_state));
    assert_eq!(unconfirmed.read(&mut buf).await.unwrap(), 0);
    assert!(u_state.is_rejected() && *u_rx.borrow());
}

#[tokio::test]
async fn qmux_probe_state_confirm_and_reject_races_are_linearizable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = oxssh_udpmux::read_hello(&mut s).await.unwrap();
            s.write_all(b"GOOD").await.unwrap();
        }
    });

    // 1. try_reject() after confirm() (plus stale watch notify) never rejects connect_slot.
    let (expand_tx, expand_rx) = watch::channel(false);
    let (state1, rx1) = QmuxProbeState::new();
    state1.confirm();
    state1.try_reject();
    assert!(state1.is_confirmed() && !state1.is_rejected() && !*rx1.borrow());
    let conn1 = test_probe_connector(addr, Arc::clone(&state1), expand_rx);
    let slot1 = tokio::spawn({
        let c = Arc::clone(&conn1);
        async move { c.connect_slot(1).await }
    });
    tokio::task::yield_now().await;
    state1.simulate_stale_reject_notify(); // Preempted try_reject sending true after confirm().
    assert!(state1.is_confirmed() && !state1.is_rejected());
    let (mut rd, _wr) = conn1.connect_slot(0).await.unwrap();
    let mut buf = [0u8; 4];
    rd.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"GOOD");
    expand_tx.send_replace(true);
    let (mut rd1, _wr1) = tokio::time::timeout(Duration::from_secs(2), slot1)
        .await.unwrap().unwrap().unwrap();
    rd1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"GOOD");

    // 2. confirm() overrides prior try_reject() (e.g. slot-0 blip during slow HostKeyPolicy::Ask).
    let (_expand_tx2, expand_rx2) = watch::channel(false);
    let (state2, rx2) = QmuxProbeState::new();
    let conn2 = test_probe_connector(addr, Arc::clone(&state2), expand_rx2);
    state2.try_reject();
    assert!(state2.is_rejected() && !state2.is_confirmed() && *rx2.borrow());
    assert!(conn2.connect_slot(0).await.is_err());
    state2.confirm();
    assert!(state2.is_confirmed() && !state2.is_rejected() && !*rx2.borrow());
    let (mut rd2, _wr2) = conn2.connect_slot(0).await.unwrap();
    rd2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"GOOD");

    srv.await.unwrap();
}

#[tokio::test]
async fn probe_gated_connector_scales_to_twenty_links_without_semaphore_deadlock() {
    let (user_key, server) = spawn_qmux_server(MaxStartups { start: 32, rate: 0, full: 64 }).await;
    let params = make_params(server.local_addr().port(), user_key);
    let started = Instant::now();
    let raw = dial_quic_over_mux_tls_only(server.local_addr(), params, vec![ALPN_OXSSH_V1.to_vec()], 20)
        .await
        .expect("20-link ProbeGatedTcpMuxConnector must not deadlock on Semaphore(8)");
    assert!(started.elapsed() < Duration::from_secs(3), "20-link dial stalled for {:?}", started.elapsed());
    assert_eq!(raw.pool.up_count(), 1, "slots 1..20 stay gated until expand");

    raw.expand_links_tx.send_replace(true);
    assert_eq!(raw.pool.wait_for_links(20, Duration::from_secs(5)).await, 20);
    raw.conn.close(0u32.into(), b"done");
    drop(raw);
    server.shutdown().await;
}
