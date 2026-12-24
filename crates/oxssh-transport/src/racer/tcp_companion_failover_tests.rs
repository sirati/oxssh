//! Deterministic unit & loopback regression tests for Finding 1:
//! shutting down the companion TCP `QMUX` `MuxPool` (dropping `stats_tx`) must NOT cause
//! a 100% CPU spin loop or starve the UDP stall probe arm in either `spawn_standby_scale_monitor`
//! or `spawn_auto_ondemand_tcp_failover`.

use super::*;
use crate::{DualServer, DualServerConfig, OxMultipathHub, OxQuicServerConfig, OxServerAuth};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::{TcpListener, UdpSocket};

async fn spawn_test_server(tcp_enabled: bool) -> (PrivateKey, DualServer, OxMultipathHub) {
    let mut rng = UnwrapErr(SysRng);
    let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("failover-unit").unwrap());
    let hub = OxMultipathHub::spawn_default();
    let ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    )
    .with_multipath_hub(hub.clone());
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = tcp_enabled;
    cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    tokio::spawn(async move {
        while let Some(_ev) = backends.ox_quic_rx.recv().await {}
    });
    (user_key, server, hub)
}

fn quic_params(port: u16, user_key: PrivateKey) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.tcp_companion_links = 1;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(5);
    p
}

async fn spawn_udp_blackhole_tcp_proxy(
    upstream: SocketAddr,
) -> (SocketAddr, Arc<AtomicBool>, watch::Sender<bool>) {
    let (tcp_l, udp_s) = loop {
        let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = t.local_addr().unwrap();
        if let Ok(u) = UdpSocket::bind(a).await {
            break (t, Arc::new(u));
        }
    };
    let proxy_addr = tcp_l.local_addr().unwrap();
    let drop_udp = Arc::new(AtomicBool::new(false));
    let (stop_tx, stop_rx) = watch::channel(false);

    let mut tcp_stop = stop_rx.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = tcp_stop.changed() => break,
                r = tcp_l.accept() => r,
            };
            let Ok((mut c, _)) = accepted else {
                break;
            };
            let mut s_stop = tcp_stop.clone();
            tokio::spawn(async move {
                let Ok(mut s) = TcpStream::connect(upstream).await else { return };
                tokio::select! {
                    _ = s_stop.changed() => {}
                    _ = tokio::io::copy_bidirectional(&mut c, &mut s) => {}
                }
            });
        }
    });

    let drop_bg = Arc::clone(&drop_udp);
    let mut udp_stop = stop_rx;
    tokio::spawn(async move {
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(upstream).await.unwrap();
        let (peer_tx, peer_rx) = watch::channel::<Option<SocketAddr>>(None);
        let (b2, f2, d2, mut s2) =
            (Arc::clone(&back), Arc::clone(&udp_s), Arc::clone(&drop_bg), udp_stop.clone());
        tokio::spawn(async move {
            let mut rbuf = vec![0u8; 65_536];
            loop {
                let got = tokio::select! {
                    _ = s2.changed() => break,
                    r = b2.recv(&mut rbuf) => r,
                };
                let Ok(m) = got else {
                    break;
                };
                let peer = *peer_rx.borrow();
                if !d2.load(Ordering::SeqCst)
                    && let Some(p) = peer
                {
                    let _ = f2.send_to(&rbuf[..m], p).await;
                }
            }
        });
        let mut buf = vec![0u8; 65_536];
        loop {
            let got = tokio::select! {
                _ = udp_stop.changed() => break,
                r = udp_s.recv_from(&mut buf) => r,
            };
            let Ok((n, p)) = got else {
                break;
            };
            peer_tx.send_replace(Some(p));
            if !drop_bg.load(Ordering::SeqCst) {
                let _ = back.send(&buf[..n]).await;
            }
        }
    });

    (proxy_addr, drop_udp, stop_tx)
}

#[tokio::test]
async fn standby_scale_monitor_exits_cleanly_without_spinning_when_pool_shuts_down() {
    let (user_key, server, _hub) = spawn_test_server(false).await;
    let client = HandshakeRacer::connect(quic_params(server.local_addr().port(), user_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (_gid, _secret, primary_pid) = client.request_multipath_group().await.unwrap();

    let (pool, _frames_rx) = MuxPool::spawn(MuxPoolConfig::default()).unwrap();
    let expand_links_tx = Arc::new(watch::channel(false).0);
    spawn_standby_scale_monitor(
        client.clone(),
        primary_pid,
        PathId(99),
        pool.clone(),
        Arc::clone(&expand_links_tx),
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(Arc::strong_count(&expand_links_tx), 2);

    // Dropping `stats_tx` via `pool.shutdown()` must exit cleanly when no companion is attached.
    pool.shutdown().await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while Arc::strong_count(&expand_links_tx) > 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "standby scale monitor leaked/spun after MuxPool shutdown"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    client.close();
    server.shutdown().await;
}

#[tokio::test]
async fn standby_scale_monitor_keeps_probing_after_pool_shutdown_while_sibling_present() {
    let (user_key, server, _hub) = spawn_test_server(false).await;
    let (proxy_addr, drop_udp, stop_tx) = spawn_udp_blackhole_tcp_proxy(server.local_addr()).await;
    let params = quic_params(proxy_addr.port(), user_key);
    let client = HandshakeRacer::connect(params.clone())
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (group_id, group_secret, primary_pid) = client.request_multipath_group().await.unwrap();
    let sib_pid = client.allocate_sibling_path_id();
    let raw = dial_quic_tls_only(
        server.local_addr(),
        params,
        vec![ALPN_OXSSH_V1.to_vec()],
        false,
    )
    .await
    .unwrap();
    let raw_conn = raw.conn.clone();
    client
        .attach_sibling_path_with_meta(
            raw.conn,
            Some(raw.endpoint),
            None,
            sib_pid,
            group_id,
            group_secret,
            crate::oxssh_quic::TCP_COMPANION_ATTEMPT_IDX,
            None,
            true,
            Some(1),
        )
        .await
        .unwrap();
    assert!(client.has_tcp_companion());

    let (pool, _frames_rx) = MuxPool::spawn(MuxPoolConfig::default()).unwrap();
    let expand_links_tx = Arc::new(watch::channel(false).0);
    let mut expand_rx = expand_links_tx.subscribe();
    spawn_standby_scale_monitor(
        client.clone(),
        primary_pid,
        sib_pid,
        pool.clone(),
        Arc::clone(&expand_links_tx),
    );
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Shut down pool -> `pool_stats_rx` closes, arm disables (zero spin) and probe arm stays alive.
    pool.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(Arc::strong_count(&expand_links_tx), 2);

    // Blackhole UDP while primary connection stays open: probe arm MUST still wake and trip!
    drop_udp.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(6), expand_rx.wait_for(|v| *v))
        .await
        .expect("probe arm must not be starved after pool_stats_rx closes")
        .unwrap();

    let _ = stop_tx.send(true);
    raw_conn.close(0u32.into(), b"done");
    client.close();
    server.shutdown().await;
}

#[tokio::test]
async fn auto_ondemand_failover_clears_shutdown_pool_and_redials_while_udp_stalled() {
    let (user_key, server, hub) = spawn_test_server(true).await;
    let (proxy_addr, drop_udp, stop_tx) = spawn_udp_blackhole_tcp_proxy(server.local_addr()).await;
    let params = quic_params(proxy_addr.port(), user_key);
    let client = HandshakeRacer::connect(params.clone())
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    // Establish multipath group BEFORE blackholing UDP so on-demand monitor is armed.
    let (srv_gid, _, _) = client.request_multipath_group().await.unwrap();
    spawn_auto_ondemand_tcp_failover(client.clone(), proxy_addr, params);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1) Blackhole UDP -> on-demand TCP QMUX opens with path_id `first_pid`.
    drop_udp.store(true, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while !client.has_tcp_companion() {
        assert!(tokio::time::Instant::now() < deadline, "initial auto failover did not attach");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let first_pid = client.bonded_sibling_paths()[0].path_id;

    // 2) Server detaches `first_pid` -> sibling EOF -> client drops UdpMuxGuard & shuts down
    //    MuxPool (`stats_tx` dropped!) while UDP is STILL blackholed.
    //    `spawn_auto_ondemand_tcp_failover` MUST clear `active = None`, NOT spin, and redial!
    hub.get_bond(srv_gid).await.unwrap().remove_path(first_pid).await.unwrap();

    let redial_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(p) = client.bonded_sibling_paths().first()
            && p.path_id != first_pid
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < redial_deadline,
            "Auto failover spun/starved instead of clearing closed pool and redialing TCP QMUX"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3) Restore UDP -> redialed TCP QMUX tears down cleanly.
    drop_udp.store(false, Ordering::SeqCst);
    let rec_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while client.has_tcp_companion() {
        assert!(tokio::time::Instant::now() < rec_deadline, "UDP recovery stalled");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = stop_tx.send(true);
    client.close();
    server.shutdown().await;
}
