//! Deterministic E2E regression tests for Audit 2B Findings #1 (Auto recovery on sibling drop),
//! #7 (multipath sibling attach/detach churn cleanup), and #8 (Auto >75ms WAN RTT zero TCP QMUX
//! dials + direct holder Auto grace).

use super::*;
use oxssh_config::TcpCompanionMode;
use oxssh_transport::{DirectHolderConnectParams, SessionHandoffInfo};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use tcp_companion_policy_proxy::spawn_policy_server;

/// UDP-delaying + TCP-QMUX-counting loopback proxy (simulates a healthy WAN link with >75ms RTT
/// on UDP while TCP accepts immediately on loopback).
struct DelayedUdpTcpSpyProxy {
    addr: SocketAddr,
    qmux_tcp_accepts: Arc<AtomicUsize>,
    total_tcp_accepts: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

impl DelayedUdpTcpSpyProxy {
    async fn start(upstream: SocketAddr, udp_one_way_delay: Duration) -> Self {
        let (tcp_listener, udp_socket) = loop {
            let tcp = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr).await {
                break (tcp, Arc::new(udp));
            }
        };
        let addr = tcp_listener.local_addr().unwrap();
        let qmux_tcp_accepts = Arc::new(AtomicUsize::new(0));
        let total_tcp_accepts = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);

        let qmux = Arc::clone(&qmux_tcp_accepts);
        let total = Arc::clone(&total_tcp_accepts);
        let mut tcp_stop = stop_rx.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = tcp_stop.changed() => break,
                    r = tcp_listener.accept() => r,
                };
                let Ok((mut c, _)) = accepted else { break };
                total.fetch_add(1, Ordering::SeqCst);
                let qmux = Arc::clone(&qmux);
                let mut conn_stop = tcp_stop.clone();
                tokio::spawn(async move {
                    let mut magic = [0u8; 4];
                    let got = tokio::select! {
                        biased;
                        _ = conn_stop.changed() => return,
                        r = tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut magic)) => r,
                    };
                    if got.is_err() || got.unwrap().is_err() {
                        return;
                    }
                    if &magic == oxssh_core::TCP_MAGIC_QMUX {
                        qmux.fetch_add(1, Ordering::SeqCst);
                    }
                    let Ok(mut s) = TcpStream::connect(upstream).await else { return };
                    if s.write_all(&magic).await.is_err() {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = conn_stop.changed() => {}
                        _ = tokio::io::copy_bidirectional(&mut c, &mut s) => {}
                    }
                });
            }
        });

        let mut udp_stop = stop_rx;
        tokio::spawn(async move {
            let mut nat: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 65_536];
            loop {
                let got = tokio::select! {
                    biased;
                    _ = udp_stop.changed() => break,
                    r = udp_socket.recv_from(&mut buf) => r,
                };
                let Ok((n, client_addr)) = got else { break };
                let pkt = buf[..n].to_vec();
                let back = if let Some(b) = nat.get(&client_addr) {
                    Arc::clone(b)
                } else {
                    let Ok(sock) =
                        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
                    else {
                        continue;
                    };
                    if sock.connect(upstream).await.is_err() {
                        continue;
                    }
                    let back = Arc::new(sock);
                    let back_rx = Arc::clone(&back);
                    let front_tx = Arc::clone(&udp_socket);
                    let mut rx_stop = udp_stop.clone();
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_536];
                        loop {
                            let res = tokio::select! {
                                biased;
                                _ = rx_stop.changed() => break,
                                r = back_rx.recv(&mut rbuf) => r,
                            };
                            let Ok(m) = res else { break };
                            let reply = rbuf[..m].to_vec();
                            let front = Arc::clone(&front_tx);
                            tokio::spawn(async move {
                                tokio::time::sleep(udp_one_way_delay).await;
                                let _ = front.send_to(&reply, client_addr).await;
                            });
                        }
                    });
                    nat.insert(client_addr, Arc::clone(&back));
                    back
                };
                tokio::spawn(async move {
                    tokio::time::sleep(udp_one_way_delay).await;
                    let _ = back.send(&pkt).await;
                });
            }
        });

        Self {
            addr,
            qmux_tcp_accepts,
            total_tcp_accepts,
            stop_tx,
        }
    }

    fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

#[tokio::test]
async fn auto_mode_healthy_wan_rtt_over_75ms_opens_zero_tcp_qmux_dials() {
    let key = gen_ed25519_key();
    let (server, _hub) = spawn_policy_server(&key).await;
    // 55ms one-way = 110ms RTT (> 60ms old grace, > 75ms WAN RTT audit scenario).
    let proxy = DelayedUdpTcpSpyProxy::start(server.local_addr(), Duration::from_millis(55)).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key.clone(), TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Auto;
    params.tcp_companion_links = 4;

    let client = HandshakeRacer::connect(params.clone())
        .await
        .expect("Auto WAN handshake must succeed over direct UDP")
        .into_ox_quic()
        .expect("must negotiate OxQuic");
    assert!(!client.is_tcp_qmux(), "healthy >75ms WAN UDP must win over TCP");
    assert_eq!(
        proxy.qmux_tcp_accepts.load(Ordering::SeqCst),
        0,
        "Auto on healthy >75ms WAN link must dial ZERO TCP QMUX sockets"
    );
    client.close();

    // Also verify `connect_direct_holder` under Auto waits past 60ms (~2s FAILOVER_STALL)
    // and does NOT dial TCP QMUX prematurely while UDP is silent for 400ms!
    let tcp_spy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spy_port = tcp_spy.local_addr().unwrap().port();
    let _udp_hole = UdpSocket::bind(("127.0.0.1", spy_port)).await.ok();
    let holder_tcp_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&holder_tcp_accepts);
    let spy_task = tokio::spawn(async move {
        while let Ok((_s, _)) = tcp_spy.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
        }
    });
    let handoff = SessionHandoffInfo {
        session_id: SessionId([0x33; 16]),
        direct_udp_port: spy_port,
        direct_tcp_port: spy_port,
        holder_cert_sha256: [0x22; 32],
    };
    let mut hp = DirectHolderConnectParams::from_connect_params(
        &params,
        handoff,
        ResumeSecret([0x44; 32]),
    );
    hp.connect_timeout = Duration::from_secs(10);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(400),
            HandshakeRacer::connect_direct_holder(hp),
        )
        .await
        .is_err(),
        "direct holder must still be waiting on silent UDP at 400ms"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        holder_tcp_accepts.load(Ordering::SeqCst),
        0,
        "direct holder Auto must NOT dial TCP QMUX at 60ms (waits for FAILOVER_STALL)"
    );
    spy_task.abort();
    assert_eq!(proxy.total_tcp_accepts.load(Ordering::SeqCst) - proxy.qmux_tcp_accepts.load(Ordering::SeqCst), proxy.total_tcp_accepts.load(Ordering::SeqCst));
    proxy.stop();
    server.shutdown().await;
}

#[tokio::test]
async fn multipath_sibling_attach_detach_churn_reclaims_bond_paths_on_client_and_server() {
    let key = gen_ed25519_key();
    let (server, hub) = spawn_policy_server(&key).await;

    let mut params = make_connect_params(server.local_addr().port(), "alice", key, TransportMode::Quic);
    params.tcp_companion = TcpCompanionMode::No;
    let client = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();

    let (group_id, group_secret, _primary_pid) = client.request_multipath_group().await.unwrap();
    let cli_bond = client.multipath_bond().await.unwrap().unwrap();
    let srv_bond = hub.get_bond(group_id).await.unwrap();

    for cycle in 0..8u8 {
        let (sib_conn, sib_ep, _sock) = dial_raw_quic_for_test(server.local_addr()).await;
        let pid = client.allocate_sibling_path_id();
        client
            .attach_sibling_path_with_meta(
                sib_conn.clone(),
                Some(sib_ep),
                None,
                pid,
                group_id,
                group_secret,
                cycle + 2,
                None,
                false,
                None,
            )
            .await
            .expect("attach sibling");

        assert_eq!(cli_bond.snapshot().await.unwrap().paths.len(), 2);
        assert_eq!(srv_bond.snapshot().await.unwrap().paths.len(), 2);

        sib_conn.close(0u32.into(), b"churn detach");

        // Wait until BOTH client and server bonds remove the detached path entry completely.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let c_len = cli_bond.snapshot().await.unwrap().paths.len();
            let s_len = srv_bond.snapshot().await.unwrap().paths.len();
            if c_len == 1 && s_len == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cycle {cycle}: dead sibling path leaked (client={c_len}, server={s_len})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    assert_eq!(cli_bond.snapshot().await.unwrap().paths.len(), 1);
    assert_eq!(srv_bond.snapshot().await.unwrap().paths.len(), 1);

    client.close();
    server.shutdown().await;
}
