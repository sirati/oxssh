use super::*;

pub(super) async fn run_remote_udp_nat_actor(
    udp_ch: OxUdpChannel,
    target_host: String,
    target_port: u16,
    mut stop_rx: watch::Receiver<bool>,
    active_conns: Arc<AtomicUsize>,
    idle_timeout: Duration,
    gc_interval: Duration,
) {
    let (sender, mut receiver) = udp_ch.split();
    let mut peers: HashMap<String, RemoteUdpNatEntry> = HashMap::new();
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
            _ = gc_tick.tick() => {
                let now = Instant::now();
                peers.retain(|_, entry| {
                    !entry.tx.is_closed() && now.duration_since(entry.last_seen) < idle_timeout
                });
                active_conns.store(peers.len(), Ordering::Relaxed);
            }
            maybe_in = receiver.recv() => {
                let Some((peer_addr, payload)) = maybe_in else { break; };
                let now = Instant::now();

                if let Some(entry) = peers.get_mut(&peer_addr)
                    && !entry.tx.is_closed()
                {
                    entry.last_seen = now;
                    let _ = entry.tx.try_send(payload);
                    continue;
                }

                if peers.len() >= MAX_UDP_NAT_PEERS
                    && let Some(oldest_key) = peers
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen)
                        .map(|(k, _)| k.clone())
                {
                    peers.remove(&oldest_key);
                }

                let Ok(mut addrs) = tokio::net::lookup_host((target_host.as_str(), target_port)).await else {
                    continue;
                };
                let Some(target_addr) = addrs.next() else {
                    continue;
                };
                let bind = if target_addr.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let Ok(local_udp) = UdpSocket::bind(bind).await else {
                    continue;
                };
                if local_udp.connect(target_addr).await.is_err() {
                    continue;
                }

                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
                let _ = tx.try_send(payload);
                let sender_clone = sender.clone();
                let peer_key = peer_addr.clone();

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        tokio::select! {
                            biased;
                            maybe_out = rx.recv() => {
                                let Some(pkt) = maybe_out else { break; };
                                if local_udp.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                            recv_res = local_udp.recv(&mut buf) => {
                                match recv_res {
                                    Ok(n) => {
                                        if sender_clone.send(peer_key.clone(), buf[..n].to_vec()).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                });

                peers.insert(peer_addr, RemoteUdpNatEntry { tx, last_seen: now });
                active_conns.store(peers.len(), Ordering::Relaxed);
            }
        }
    }
    peers.clear();
    active_conns.store(0, Ordering::Relaxed);
    receiver.close();
}

// ============================================================================
// Formatting & Internal Utilities
// ============================================================================

/// Format active forwards in an OpenSSH-style `~#` listing.
pub fn format_active_forwards(entries: &[ActiveForwardEntry]) -> String {
    if entries.is_empty() {
        return "No active forwarded connections.\r\n".to_owned();
    }
    let mut out = String::from("The following connections are open:\r\n");
    for e in entries {
        let kind = match &e.spec {
            ForwardSpec::Local { .. } => "local",
            ForwardSpec::Remote { .. } => "remote",
            ForwardSpec::DynamicSocks { .. } => "dynamic-socks",
            ForwardSpec::ReverseDynamicSocks { .. } => "reverse-socks",
            ForwardSpec::Stdio { .. } => "stdio",
        };
        out.push_str(&format!(
            "  #{} [{}] {} (bound: {}, active: {})\r\n",
            e.id,
            kind,
            format_forward_spec(&e.spec),
            e.bound_addr,
            e.active_connections
        ));
    }
    out
}

impl ActiveConnGuard {
    pub(super) fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) async fn pump_reverse_target(
    remote: impl Into<RegistryStream>,
    target: ForwardEndpoint,
) {
    match target {
        ForwardEndpoint::Tcp { host, port } => {
            match TcpStream::connect((host.as_str(), port)).await {
                Ok(local) => {
                    let _ = local.set_nodelay(true);
                    let _ = pump_registry_stream(local, remote).await;
                }
                Err(e) => {
                    debug!(host = %host, port, error = %e, "reverse TCP forward local connect failed");
                }
            }
        }
        ForwardEndpoint::Unix(path) => {
            #[cfg(unix)]
            {
                match tokio::net::UnixStream::connect(&path).await {
                    Ok(local) => {
                        let _ = pump_registry_stream(local, remote).await;
                    }
                    Err(e) => {
                        debug!(path = %path.display(), error = %e, "reverse Unix forward local connect failed");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (path, remote);
            }
        }
        ForwardEndpoint::Udp { .. } => {}
    }
}

pub(super) async fn dial_local_tcp_for_reverse_socks(
    target_host: String,
    target_port: u16,
    _peer: SocketAddr,
) -> Result<ForwardedStream> {
    let local = TcpStream::connect((target_host.as_str(), target_port)).await?;
    let _ = local.set_nodelay(true);
    Ok(ForwardedStream::DirectTcp(local))
}

pub(super) fn wrap_bind_io_error(addr: SocketAddr, err: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        err.kind(),
        format!("bind [{}]:{}: {err}", addr.ip(), addr.port()),
    )
}

pub(super) async fn bind_tcp_listener(host: &str, port: u16) -> Result<TcpListener> {
    let bind_host = normalize_socket_bind_host(host);
    if let Ok(ip) = bind_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return TcpListener::bind(addr)
            .await
            .map_err(|e| OxError::Io(wrap_bind_io_error(addr, e)));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bind_host.as_str(), port))
        .await?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e) => last_err = Some(wrap_bind_io_error(addr, e)),
        }
    }
    Err(OxError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("bind [{host}]:{port}: no bindable address resolved"),
        )
    })))
}

pub(super) async fn bind_udp_socket(host: &str, port: u16) -> Result<UdpSocket> {
    let bind_host = normalize_socket_bind_host(host);
    if let Ok(ip) = bind_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return UdpSocket::bind(addr)
            .await
            .map_err(|e| OxError::Io(wrap_bind_io_error(addr, e)));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bind_host.as_str(), port))
        .await?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        match UdpSocket::bind(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(wrap_bind_io_error(addr, e)),
        }
    }
    Err(OxError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("bind [{host}]:{port}: no bindable UDP address resolved"),
        )
    })))
}

pub(super) fn normalize_socket_bind_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed == "*" {
        "0.0.0.0".to_owned()
    } else if trimmed.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_owned()
    } else {
        trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed)
            .to_owned()
    }
}

pub(super) fn parse_peer_sockaddr(host: &str, port: u16) -> SocketAddr {
    host.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, port))
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}
