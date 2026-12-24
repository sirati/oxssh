//! Zero-lock loopback fixtures for Audit 10 racer regression tests.

use super::*;
use oxssh_core::ALPN_OXSSH_V1;
use oxssh_proto::OXSSH_PROTO_VERSION;
use oxssh_transport::oxssh_transport_config;
use oxssh_udpmux::{MuxServerBridge, MuxServerConfig};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) async fn bind_shared_unspecified_tcp_udp() -> (TcpListener, UdpSocket, u16) {
    for _ in 0..64 {
        let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
            .await
            .unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await {
            return (tcp, udp, port);
        }
    }
    panic!("failed to bind shared 0.0.0.0 TCP+UDP port");
}

pub(super) async fn start_audit10_dual_server_with_vault(
    tag: &'static str,
) -> (
    DualServer,
    oxssh_crypto::ServerChallengePoolHandle,
    Arc<HostKeyPair>,
    PrivateKey,
    std::path::PathBuf,
) {
    let host_key = Arc::new(HostKeyPair::generate_ed25519(tag).unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);
    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig { data_dir: None, ..Default::default() },
    )
    .unwrap();
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_challenge_pool(pool.clone())
    .with_multipath_hub(OxMultipathHub::spawn_default());
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let ssh2_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_key, Ssh2ServerAuth::authorized_keys(verifier));
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        Arc::clone(&host_key),
        Some(ox_cfg),
        None,
        Some(ssh2_cfg),
    );
    srv_cfg.ddos.exempt_list = vec!["127.0.0.0/8".into()];
    let (server, backends) = DualServer::start(srv_cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, tag, None);

    let cli_dir =
        std::env::temp_dir().join(format!("oxssh-audit10-{tag}-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&cli_dir).unwrap();
    let mut vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());
    let issued = pool
        .issue_challenges("alice", user_key.public_key().to_openssh().unwrap(), binding, 8)
        .await
        .unwrap();
    vault
        .store_challenges_plain(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            issued,
            16,
        )
        .unwrap();
    (server, pool, host_key, user_key, cli_dir)
}

pub(super) async fn spawn_qmux_bridge_listener(
    udp_target: SocketAddr,
    mut stop_rx: watch::Receiver<bool>,
) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let bridge = MuxServerBridge::spawn(MuxServerConfig::new(udp_target));
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let b = bridge.clone();
            tokio::spawn(async move {
                let mut magic = [0u8; 4];
                if stream.read_exact(&mut magic).await.is_ok() && &magic == b"QMUX" {
                    let _ = b.accept_after_magic(stream).await;
                }
            });
        }
        let _ = bridge.shutdown().await;
    });
    addr
}

pub(super) async fn spawn_counting_tcp_sink(
    mut stop_rx: watch::Receiver<bool>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _)) = accepted else { break };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (addr, accepts)
}

/// Mock QUIC endpoint where the first connection rejects replay immediately and any sibling
/// connection stalls until `stop_tx` fires (proving `race_dual_quic` aborts immediately).
pub(super) async fn spawn_replay_plus_stall_quic_server(
    host_key: Arc<HostKeyPair>,
) -> (SocketAddr, watch::Sender<bool>) {
    let server_tls = build_server_tls_config(
        &host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let srv_cfg =
        build_server_config(server_tls, Arc::new(oxssh_transport_config(false, 30, 5))).unwrap();
    let sock = AdaptiveRedundancySocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RedundancyConfig::server(),
    )
    .unwrap();
    let ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        Some(srv_cfg),
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let conn_seq = Arc::new(AtomicUsize::new(0));

    tokio::spawn(async move {
        let _keep_sock = sock;
        loop {
            let incoming = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                inc = ep.accept() => inc,
            };
            let Some(inc) = incoming else { break };
            let idx = conn_seq.fetch_add(1, Ordering::SeqCst);
            let mut conn_stop = stop_rx.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                if read_message(&mut recv).await.is_err() {
                    return;
                }
                if idx == 0 {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: false,
                            duplicate_winner: false,
                            capabilities: Capabilities::default(),
                            server_time_ms: now_unix_ms(),
                            banner: Some("0-RTT challenge replay rejected".into()),
                            resumed_session: None,
                        },
                    )
                    .await;
                    let _ = send.finish();
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
                } else {
                    let _ = conn_stop.changed().await;
                }
            });
        }
        ep.close(0u32.into(), b"shutdown");
    });
    (addr, stop_tx)
}

/// UDP front-end that forwards only the first client source port to `upstream` and blackholes
/// every sibling client source port (for testing immediate abort in `race_dual_quic`).
pub(super) async fn spawn_first_client_only_udp_proxy(
    upstream: SocketAddr,
) -> (SocketAddr, watch::Sender<bool>) {
    let front = Arc::new(UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap());
    let addr = front.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut first_client: Option<(SocketAddr, Arc<UdpSocket>)> = None;
        let mut buf = vec![0u8; 65_536];
        loop {
            let recv = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                r = front.recv_from(&mut buf) => r,
            };
            let Ok((n, client_addr)) = recv else { break };
            let back = match &first_client {
                Some((first, sock)) if *first == client_addr => Arc::clone(sock),
                Some(_) => continue, // Blackhole the sibling UDP attempt.
                None => {
                    let s = Arc::new(
                        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                            .await
                            .unwrap(),
                    );
                    s.connect(upstream).await.unwrap();
                    let (back_rx, front_tx, mut rx_stop) =
                        (Arc::clone(&s), Arc::clone(&front), stop_rx.clone());
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_536];
                        loop {
                            let got = tokio::select! {
                                biased;
                                _ = rx_stop.changed() => break,
                                r = back_rx.recv(&mut rbuf) => r,
                            };
                            let Ok(m) = got else { break };
                            let _ = front_tx.send_to(&rbuf[..m], client_addr).await;
                        }
                    });
                    first_client = Some((client_addr, Arc::clone(&s)));
                    s
                }
            };
            let _ = back.send(&buf[..n]).await;
        }
    });
    (addr, stop_tx)
}
