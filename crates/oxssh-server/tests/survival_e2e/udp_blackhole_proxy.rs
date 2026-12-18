use super::*;

impl UdpBlackholeProxy {
    pub(super) async fn start(upstream_addr: SocketAddr, initial_drop_udp: bool) -> Self {
        let mut bound = None;
        for _ in 0..16 {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind proxy tcp");
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                bound = Some((tcp, udp, port));
                break;
            }
        }
        let (tcp_listener, front_udp, proxy_port) = bound.expect("bind matched TCP+UDP proxy port");
        let drop_udp = Arc::new(AtomicBool::new(initial_drop_udp));
        let (stop_tx, stop_rx) = watch::channel(false);

        // TCP forwarder loop (always passes TCP transparently).
        {
            let mut stop_tcp = stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_tcp.changed() => {
                            if res.is_err() || *stop_tcp.borrow() {
                                break;
                            }
                        }
                        accepted = tcp_listener.accept() => {
                            let Ok((mut inbound, _)) = accepted else {
                                break;
                            };
                            let _ = inbound.set_nodelay(true);
                            tokio::spawn(async move {
                                if let Ok(mut outbound) = TcpStream::connect(upstream_addr).await {
                                    let _ = outbound.set_nodelay(true);
                                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                }
                            });
                        }
                    }
                }
            });
        }

        // Single-owner UDP NAT/forwarder loop (zero locks!). Drops all UDP when `drop_udp` is true.
        {
            let front_udp = Arc::new(front_udp);
            let drop_flag = Arc::clone(&drop_udp);
            let mut stop_udp = stop_rx;
            tokio::spawn(async move {
                let mut peers: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
                let mut buf = vec![0u8; 65_535];
                loop {
                    tokio::select! {
                        biased;
                        res = stop_udp.changed() => {
                            if res.is_err() || *stop_udp.borrow() {
                                break;
                            }
                        }
                        recv = front_udp.recv_from(&mut buf) => {
                            let Ok((n, client_addr)) = recv else {
                                break;
                            };
                            if drop_flag.load(Ordering::Relaxed) {
                                continue;
                            }
                            let upstream_sock = if let Some(s) = peers.get(&client_addr) {
                                Arc::clone(s)
                            } else {
                                let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                                    continue;
                                };
                                if sock.connect(upstream_addr).await.is_err() {
                                    continue;
                                }
                                let sock = Arc::new(sock);
                                let rev_sock = Arc::clone(&sock);
                                let rev_front = Arc::clone(&front_udp);
                                let rev_drop = Arc::clone(&drop_flag);
                                let mut rev_stop = stop_udp.clone();
                                tokio::spawn(async move {
                                    let mut rbuf = vec![0u8; 65_535];
                                    loop {
                                        tokio::select! {
                                            biased;
                                            res = rev_stop.changed() => {
                                                if res.is_err() || *rev_stop.borrow() {
                                                    break;
                                                }
                                            }
                                            res = rev_sock.recv(&mut rbuf) => {
                                                let Ok(rn) = res else {
                                                    break;
                                                };
                                                if !rev_drop.load(Ordering::Relaxed) {
                                                    let _ = rev_front.send_to(&rbuf[..rn], client_addr).await;
                                                }
                                            }
                                        }
                                    }
                                });
                                peers.insert(client_addr, Arc::clone(&sock));
                                sock
                            };
                            let _ = upstream_sock.send(&buf[..n]).await;
                        }
                    }
                }
            });
        }

        Self {
            proxy_port,
            drop_udp,
            stop_tx,
        }
    }

    pub(super) fn port(&self) -> u16 {
        self.proxy_port
    }

    pub(super) fn set_drop_udp(&self, drop_udp: bool) {
        self.drop_udp.store(drop_udp, Ordering::Relaxed);
    }
}

impl Drop for UdpBlackholeProxy {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}
