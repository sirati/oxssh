//! Zero-lock fault-injecting loopback proxy for `racer_fallback_and_qmux_tests`:
//! - TCP accept #0: relays until `drop_first_tcp()` closes it mid-session.
//! - TCP accept #1: drains the QMUX `Hello`, then closes with clean 0-byte EOF (simulates transient slot-0 reconnect EOF).
//! - TCP accepts #2+: relay normally to upstream.
//! - UDP: forwards normally until `set_drop_udp(true)`.

use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(super) struct Slot0FaultInjectProxy {
    pub(super) addr: SocketAddr,
    drop_udp: Arc<AtomicBool>,
    tcp_accepts: Arc<AtomicUsize>,
    drop_first_tx: watch::Sender<bool>,
    stop_tx: watch::Sender<bool>,
}

impl Slot0FaultInjectProxy {
    pub(super) async fn start(upstream: SocketAddr) -> Self {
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
        let drop_udp = Arc::new(AtomicBool::new(false));
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let (drop_first_tx, drop_first_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(false);

        spawn_fault_tcp(
            tcp_listener,
            upstream,
            Arc::clone(&tcp_accepts),
            drop_first_rx,
            stop_rx.clone(),
        );
        spawn_toggle_udp(udp_socket, upstream, Arc::clone(&drop_udp), stop_rx);

        Self {
            addr,
            drop_udp,
            tcp_accepts,
            drop_first_tx,
            stop_tx,
        }
    }

    pub(super) fn tcp_accepts(&self) -> usize {
        self.tcp_accepts.load(Ordering::SeqCst)
    }

    pub(super) fn drop_first_tcp(&self) {
        let _ = self.drop_first_tx.send(true);
    }

    pub(super) fn set_drop_udp(&self, drop: bool) {
        self.drop_udp.store(drop, Ordering::SeqCst);
    }

    pub(super) fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

fn spawn_fault_tcp(
    listener: TcpListener,
    upstream: SocketAddr,
    tcp_accepts: Arc<AtomicUsize>,
    drop_first_rx: watch::Receiver<bool>,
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
            let seq = tcp_accepts.fetch_add(1, Ordering::SeqCst);
            let mut conn_stop = stop_rx.clone();
            let mut drop_first = drop_first_rx.clone();
            tokio::spawn(async move {
                let _ = client_stream.set_nodelay(true);
                if seq == 1 {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1),
                        oxssh_udpmux::read_hello(&mut client_stream),
                    )
                    .await;
                    drop(client_stream);
                    return;
                }
                let Ok(mut server_stream) = TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = server_stream.set_nodelay(true);
                if seq == 0 {
                    tokio::select! {
                        biased;
                        _ = conn_stop.changed() => {}
                        _ = async {
                            while !*drop_first.borrow() {
                                if drop_first.changed().await.is_err() {
                                    break;
                                }
                            }
                        } => {}
                        _ = tokio::io::copy_bidirectional(&mut client_stream, &mut server_stream) => {}
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = conn_stop.changed() => {}
                        _ = tokio::io::copy_bidirectional(&mut client_stream, &mut server_stream) => {}
                    }
                }
            });
        }
    });
}

fn spawn_toggle_udp(
    front: Arc<UdpSocket>,
    upstream: SocketAddr,
    drop_udp: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut nat: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 65_536];
        loop {
            let got = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = front.recv_from(&mut buf) => res,
            };
            let Ok((n, client_addr)) = got else { break };
            if drop_udp.load(Ordering::SeqCst) {
                continue;
            }
            let back = if let Some(b) = nat.get(&client_addr) {
                Arc::clone(b)
            } else {
                let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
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
                        let res = tokio::select! {
                            biased;
                            _ = rx_stop.changed() => break,
                            r = back_rx.recv(&mut rbuf) => r,
                        };
                        let Ok(m) = res else { break };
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
