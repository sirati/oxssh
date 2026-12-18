use super::*;

impl MuxRawUdpBridge {
    /// Spawn a server-side raw UDP bridge forwarding muxed frames to configured
    /// target UDP endpoints and relaying replies back into `pool`.
    pub async fn spawn_server(
        pool: MuxPoolHandle,
        mut inbound_rx: mpsc::Receiver<Frame>,
        config: RawUdpServerConfig,
    ) -> Result<Self> {
        validate_port_count(config.targets.len())?;

        struct TargetSlot {
            v4: Option<(Arc<UdpSocket>, SocketAddr)>,
            v6: Option<(Arc<UdpSocket>, SocketAddr)>,
        }

        let mut target_slots: Vec<TargetSlot> = Vec::with_capacity(config.targets.len());
        let mut local_addrs: Vec<SocketAddr> = Vec::with_capacity(config.targets.len());

        for &target in &config.targets {
            let target = crate::virtual_udp::normalize_local_target(target);
            let mut v4 = None;
            let mut v6 = None;

            if target.is_ipv4() {
                let bind = if target.ip().is_loopback() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let sock = Arc::new(UdpSocket::bind(bind).await?);
                local_addrs.push(sock.local_addr()?);
                v4 = Some((sock, target));

                if config.dual_stack_loopback
                    && target.ip().is_loopback()
                    && let Ok(sock6) =
                        UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await
                {
                    v6 = Some((
                        Arc::new(sock6),
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), target.port()),
                    ));
                }
            } else {
                let bind = if target.ip().is_loopback() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                };
                let sock = Arc::new(UdpSocket::bind(bind).await?);
                local_addrs.push(sock.local_addr()?);
                v6 = Some((sock, target));

                if config.dual_stack_loopback
                    && target.ip().is_loopback()
                    && let Ok(sock4) =
                        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
                {
                    v4 = Some((
                        Arc::new(sock4),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target.port()),
                    ));
                }
            }

            target_slots.push(TargetSlot { v4, v6 });
        }

        let target_slots = Arc::new(target_slots);
        let (stop_tx, _) = watch::channel(false);
        let mut tasks = Vec::new();

        // Outbound reply tasks: target UDP socket -> MuxPool.
        for (idx, slot) in target_slots.iter().enumerate() {
            let port_idx = idx as u8;
            for (maybe_pair, from_v6) in [(&slot.v4, false), (&slot.v6, true)] {
                let Some((sock, target)) = maybe_pair else {
                    continue;
                };
                let target = *target;
                let sock = sock.clone();
                let pool_out = pool.clone();
                let mut stop_rx = stop_tx.subscribe();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_PAYLOAD];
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
                                        if from != target {
                                            continue;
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
                                        warn!(port_idx, error = %e, "raw UDP server recv_from failed");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
        }

        // Inbound task: MuxPool -> target UDP service.
        let targets_in = target_slots.clone();
        let mut stop_rx_in = stop_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_in.changed() => {
                        if res.is_err() || *stop_rx_in.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match kind_of(frame.kind) {
                            KIND_DATA => {
                                let Some(slot) = targets_in.get(frame.port_idx as usize) else {
                                    warn!(port_idx = frame.port_idx, "raw UDP frame for unknown port_idx");
                                    continue;
                                };
                                let chosen = match (is_v6(frame.kind), &slot.v6, &slot.v4) {
                                    (true, Some(p), _) => Some(p),
                                    (false, _, Some(p)) => Some(p),
                                    (true, None, Some(p)) => Some(p),
                                    (false, Some(p), None) => Some(p),
                                    (_, None, None) => None,
                                };
                                if let Some((sock, dest)) = chosen
                                    && let Err(e) = sock.send_to(&frame.payload, *dest).await
                                {
                                    debug!(port_idx = frame.port_idx, %dest, error = %e, "raw UDP server send_to failed");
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

    /// Primary bound local UDP addresses (one per configured port index).
    #[inline]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Underlying [`MuxPoolHandle`].
    #[inline]
    pub fn pool(&self) -> &MuxPoolHandle {
        &self.pool
    }

    /// Signal all bridge tasks to stop and wait for clean completion.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for MuxRawUdpBridge {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}
