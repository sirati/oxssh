use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_local_udp_nat_actor(
    local_sock: Arc<UdpSocket>,
    target_host: String,
    target_port: u16,
    mut conn_rx: watch::Receiver<ForwardConnector>,
    mut stop_rx: watch::Receiver<bool>,
    active_conns: Arc<AtomicUsize>,
    idle_timeout: Duration,
    gc_interval: Duration,
) {
    let mut peers: HashMap<SocketAddr, LocalUdpNatEntry> = HashMap::new();
    let mut recv_buf = vec![0u8; 65_535];
    let mut gc_tick = tokio::time::interval(gc_interval.max(Duration::from_millis(100)));
    gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    gc_tick.tick().await;

    loop {
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            changed = conn_rx.changed() => {
                if changed.is_err() { break; }
                peers.clear();
                active_conns.store(0,Ordering::Relaxed);
            }
            _ = gc_tick.tick() => {
                let now = Instant::now();
                peers.retain(|_, entry| {
                    !entry.tx.is_closed() && now.duration_since(entry.last_seen) < idle_timeout
                });
                active_conns.store(peers.len(), Ordering::Relaxed);
            }
            recv_res = local_sock.recv_from(&mut recv_buf) => {
                let (n, peer) = match recv_res {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(error = %e, "local UDP forward socket recv_from failed");
                        break;
                    }
                };
                let payload = recv_buf[..n].to_vec();
                let now = Instant::now();

                if let Some(entry) = peers.get_mut(&peer)
                    && !entry.tx.is_closed()
                {
                    entry.last_seen = now;
                    let _ = entry.tx.try_send(payload);
                    continue;
                }

                // Evict oldest peer if NAT table is full.
                if peers.len() >= MAX_UDP_NAT_PEERS
                    && let Some(oldest_peer) = peers
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen)
                        .map(|(k, _)| *k)
                {
                    peers.remove(&oldest_peer);
                }

                let connector = conn_rx.borrow().clone();
                match connector.open_direct_udp(&target_host, target_port).await {
                    Ok(remote_ch) => {
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(128);
                        let _ = tx.try_send(payload);
                        let sock_clone = Arc::clone(&local_sock);
                        tokio::spawn(pump_single_local_udp_peer(sock_clone, peer, remote_ch, rx));
                        peers.insert(peer, LocalUdpNatEntry { tx, last_seen: now });
                        active_conns.store(peers.len(), Ordering::Relaxed);
                    }
                    Err(e) => {
                        debug!(peer = %peer, error = %e, "open_direct_udp failed for local UDP peer");
                    }
                }
            }
        }
    }
    peers.clear();
    active_conns.store(0, Ordering::Relaxed);
}

pub(super) async fn pump_single_local_udp_peer(
    local_sock: Arc<UdpSocket>,
    peer: SocketAddr,
    remote_ch: RemoteUdpChannel,
    mut from_local_rx: mpsc::Receiver<Vec<u8>>,
) {
    match remote_ch {
        RemoteUdpChannel::OxQuic(ch) => {
            let (sender, mut receiver) = ch.split();
            let peer_str = peer.to_string();
            loop {
                tokio::select! {
                    biased;
                    maybe_out = from_local_rx.recv() => {
                        let Some(pkt) = maybe_out else { break; };
                        if sender.send(peer_str.clone(), pkt).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = receiver.recv() => {
                        let Some((_, pkt)) = maybe_in else { break; };
                        if local_sock.send_to(&pkt, peer).await.is_err() {
                            break;
                        }
                    }
                }
            }
            receiver.close();
        }
        RemoteUdpChannel::Ssh3(ch) => {
            let (sender, mut receiver) = ch.split();
            loop {
                tokio::select! {
                    biased;
                    maybe_out = from_local_rx.recv() => {
                        let Some(pkt) = maybe_out else { break; };
                        if sender.send(&pkt).is_err() {
                            break;
                        }
                    }
                    maybe_in = receiver.recv() => {
                        let Some(pkt) = maybe_in else { break; };
                        if local_sock.send_to(&pkt, peer).await.is_err() {
                            break;
                        }
                    }
                }
            }
            receiver.close();
        }
        RemoteUdpChannel::DirectLocal(udp) => {
            let mut buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    biased;
                    maybe_out = from_local_rx.recv() => {
                        let Some(pkt) = maybe_out else { break; };
                        if udp.send(&pkt).await.is_err() {
                            break;
                        }
                    }
                    recv_res = udp.recv(&mut buf) => {
                        match recv_res {
                            Ok(n) => {
                                if local_sock.send_to(&buf[..n], peer).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
}
