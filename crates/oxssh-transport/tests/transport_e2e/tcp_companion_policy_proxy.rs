//! Zero-lock UDP-blackhole + TCP-QMUX-counting proxy fixture for `tcp_companion_policy_tests`.

use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(super) struct UdpBlackholeTcpSpyProxy {
    pub(super) addr: SocketAddr,
    drop_udp: Arc<AtomicBool>,
    qmux_tcp_accepts: Arc<AtomicUsize>,
    total_tcp_accepts: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

impl UdpBlackholeTcpSpyProxy {
    pub(super) async fn start(upstream: SocketAddr, initial_drop_udp: bool) -> Self {
        let (tcp_listener, udp_socket) = bind_shared_loopback().await;
        let addr = tcp_listener.local_addr().unwrap();
        let drop_udp = Arc::new(AtomicBool::new(initial_drop_udp));
        let qmux_tcp_accepts = Arc::new(AtomicUsize::new(0));
        let total_tcp_accepts = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);

        spawn_tcp_spy(
            tcp_listener,
            upstream,
            Arc::clone(&qmux_tcp_accepts),
            Arc::clone(&total_tcp_accepts),
            stop_rx.clone(),
        );
        spawn_udp_blackhole(udp_socket, upstream, Arc::clone(&drop_udp), stop_rx);

        Self {
            addr,
            drop_udp,
            qmux_tcp_accepts,
            total_tcp_accepts,
            stop_tx,
        }
    }

    pub(super) fn set_drop_udp(&self, drop: bool) {
        self.drop_udp.store(drop, Ordering::SeqCst);
    }

    pub(super) fn qmux_tcp_accepts(&self) -> usize {
        self.qmux_tcp_accepts.load(Ordering::SeqCst)
    }

    #[allow(dead_code)]
    pub(super) fn total_tcp_accepts(&self) -> usize {
        self.total_tcp_accepts.load(Ordering::SeqCst)
    }

    pub(super) fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

async fn bind_shared_loopback() -> (TcpListener, Arc<UdpSocket>) {
    for _ in 0..64 {
        let tcp = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr).await {
            return (tcp, Arc::new(udp));
        }
    }
    panic!("failed to bind shared TCP+UDP loopback port for test proxy");
}

fn spawn_tcp_spy(
    listener: TcpListener,
    upstream: SocketAddr,
    qmux_accepts: Arc<AtomicUsize>,
    total_accepts: Arc<AtomicUsize>,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((mut client_stream, _)) = accepted else {
                break;
            };
            total_accepts.fetch_add(1, Ordering::SeqCst);
            let qmux_accepts = Arc::clone(&qmux_accepts);
            let mut conn_stop = stop_rx.clone();
            tokio::spawn(async move {
                let _ = client_stream.set_nodelay(true);
                let mut magic = [0u8; 4];
                let read_magic = tokio::select! {
                    biased;
                    _ = conn_stop.changed() => return,
                    r = tokio::time::timeout(Duration::from_secs(2), client_stream.read_exact(&mut magic)) => r,
                };
                if read_magic.is_err() || read_magic.unwrap().is_err() {
                    return;
                }
                if &magic == oxssh_core::TCP_MAGIC_QMUX {
                    qmux_accepts.fetch_add(1, Ordering::SeqCst);
                }
                let Ok(mut server_stream) = TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = server_stream.set_nodelay(true);
                if server_stream.write_all(&magic).await.is_err() {
                    return;
                }
                tokio::select! {
                    biased;
                    _ = conn_stop.changed() => {}
                    _ = tokio::io::copy_bidirectional(&mut client_stream, &mut server_stream) => {}
                }
            });
        }
    });
}

fn spawn_udp_blackhole(
    front: Arc<UdpSocket>,
    upstream: SocketAddr,
    drop_udp: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut nat: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 65_536];
        loop {
            let recv = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = front.recv_from(&mut buf) => res,
            };
            let Ok((n, client_addr)) = recv else {
                break;
            };
            if drop_udp.load(Ordering::SeqCst) {
                continue;
            }
            let back = if let Some(existing) = nat.get(&client_addr) {
                Arc::clone(existing)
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
                let front_tx = Arc::clone(&front);
                let drop_flag = Arc::clone(&drop_udp);
                let mut rx_stop = stop_rx.clone();
                tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65_536];
                    loop {
                        let got = tokio::select! {
                            biased;
                            _ = rx_stop.changed() => break,
                            res = back_rx.recv(&mut rbuf) => res,
                        };
                        let Ok(m) = got else {
                            break;
                        };
                        if !drop_flag.load(Ordering::SeqCst) {
                            let _ = front_tx.send_to(&rbuf[..m], client_addr).await;
                        }
                    }
                });
                nat.insert(client_addr, Arc::clone(&back));
                back
            };
            let _ = back.send(&buf[..n]).await;
        }
    });
}

pub(super) async fn spawn_policy_server(user_key: &PrivateKey) -> (DualServer, OxMultipathHub) {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("tcp-companion-policy").unwrap());
    let hub = OxMultipathHub::spawn_default();
    let verifier = verifier_for_keys(&[user_key]);
    let ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_multipath_hub(hub.clone());
    let ssh2_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_key, Ssh2ServerAuth::authorized_keys(verifier));
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        Some(ssh2_cfg),
    );
    cfg.ddos.penalties.enabled = false;
    cfg.ddos.max_startups = MaxStartups {
        start: 16,
        rate: 0,
        full: 64,
    };
    let (server, backends) = DualServer::start(cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, "policy", None);
    (server, hub)
}

pub(super) async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition did not become true within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub(super) async fn send_and_expect_stripes(
    client: &oxssh_transport::OxQuicClient,
    srv_delivered: &mut mpsc::Receiver<oxssh_multipath::DeliveredFrame>,
    stream_id: u32,
    prefix: &str,
    count: u32,
    alternate_class: bool,
) {
    for i in 0..count {
        let class = if alternate_class && i % 2 == 1 {
            TrafficClass::Bulk
        } else {
            TrafficClass::Interactive
        };
        let payload = Bytes::from(format!("{prefix}-{i}"));
        client
            .send_multipath_stripe(stream_id, class, payload.clone())
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(3), srv_delivered.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.payload, payload);
    }
}

pub(super) async fn path_frames_and_bytes_sent(
    bond: &oxssh_multipath::MultipathBondHandle,
    path_id: PathId,
) -> (u64, u64) {
    let snap = bond.snapshot().await.unwrap();
    let stats = snap
        .paths
        .iter()
        .find(|p| p.path_id == path_id)
        .expect("standby companion path present");
    (stats.frames_sent, stats.bytes_sent)
}
