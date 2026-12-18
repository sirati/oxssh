use super::*;

impl MuxRawUdpBridge {
    /// Spawn a client-side raw UDP bridge binding local UDP listener(s) and
    /// relaying datagrams bidirectionally over `pool`.
    pub async fn spawn_client(
        pool: MuxPoolHandle,
        mut inbound_rx: mpsc::Receiver<Frame>,
        config: RawUdpClientConfig,
    ) -> Result<Self> {
        validate_port_count(config.bind_addrs.len())?;

        let mut sockets: Vec<Arc<UdpSocket>> = Vec::new();
        let mut local_addrs: Vec<SocketAddr> = Vec::with_capacity(config.bind_addrs.len());
        let mut sock_specs: Vec<(usize, u8, bool)> = Vec::new();

        for (idx, &bind) in config.bind_addrs.iter().enumerate() {
            let port_idx = idx as u8;
            let sock = Arc::new(UdpSocket::bind(bind).await?);
            let actual = sock.local_addr()?;
            local_addrs.push(actual);
            let slot = sockets.len();
            sockets.push(sock);
            sock_specs.push((slot, port_idx, actual.is_ipv6()));

            if config.dual_stack_loopback
                && bind.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
                && actual.port() != 0
            {
                let v6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), actual.port());
                match UdpSocket::bind(v6_bind).await {
                    Ok(v6_sock) => {
                        let v6_slot = sockets.len();
                        sockets.push(Arc::new(v6_sock));
                        sock_specs.push((v6_slot, port_idx, true));
                    }
                    Err(e) => {
                        debug!(%v6_bind, error = %e, "optional IPv6 loopback sibling bind skipped");
                    }
                }
            }
        }

        let (stop_tx, _) = watch::channel(false);
        let (route_tx, mut route_rx) = mpsc::channel::<(u8, PeerRoute)>(1024);
        let mut tasks = Vec::with_capacity(sockets.len() + 1);

        // Outbound tasks: local UDP -> MuxPool.
        for (sock_slot, port_idx, from_v6) in sock_specs {
            let sock = sockets[sock_slot].clone();
            let pool_out = pool.clone();
            let r_tx = route_tx.clone();
            let mut stop_rx = stop_tx.subscribe();

            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_PAYLOAD];
                let mut last_peer: Option<SocketAddr> = None;
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        recv_res = sock.recv_from(&mut buf) => {
                            match recv_res {
                                Ok((n, from)) => {
                                    if last_peer != Some(from) {
                                        // Never forward a request if its return route was dropped.
                                        if r_tx.try_send((
                                            port_idx,
                                            PeerRoute { peer: from, sock_slot },
                                        )).is_err() {
                                            continue;
                                        }
                                        last_peer = Some(from);
                                    }
                                    let frame = Frame::data(
                                        port_idx,
                                        Bytes::copy_from_slice(&buf[..n]),
                                        from_v6,
                                    );
                                    if pool_out.try_send_frame(frame).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    warn!(port_idx, error = %e, "raw UDP client recv_from failed");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        }
        drop(route_tx);

        // Single-owner inbound router actor: owns per-port return routes with zero locks.
        let num_ports = config.bind_addrs.len();
        let mut stop_rx_in = stop_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            let mut routes: Vec<Option<PeerRoute>> = vec![None; num_ports];
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_in.changed() => {
                        if res.is_err() || *stop_rx_in.borrow() {
                            break;
                        }
                    }
                    Some((port_idx, route)) = route_rx.recv() => {
                        if let Some(entry) = routes.get_mut(port_idx as usize) {
                            *entry = Some(route);
                        }
                    }
                    maybe_frame = inbound_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match kind_of(frame.kind) {
                            KIND_DATA => {
                                // Drain any pending peer-route updates first so the very first
                                // reply never races a freshly seen peer address.
                                while let Ok((p_idx, route)) = route_rx.try_recv() {
                                    if let Some(entry) = routes.get_mut(p_idx as usize) {
                                        *entry = Some(route);
                                    }
                                }
                                let Some(Some(route)) = routes.get(frame.port_idx as usize) else {
                                    continue;
                                };
                                let sock = &sockets[route.sock_slot];
                                if let Err(e) = sock.send_to(&frame.payload, route.peer).await {
                                    debug!(
                                        port_idx = frame.port_idx,
                                        peer = %route.peer,
                                        error = %e,
                                        "raw UDP client send_to failed"
                                    );
                                }
                            }
                            KIND_SHUTDOWN => break,
                            KIND_KEEPALIVE | KIND_TELEMETRY => {}
                            _ => {}
                        }
                    }
                }
            }
        }));

        Ok(Self {
            pool,
            local_addrs,
            stop_tx,
            tasks,
        })
    }
}
