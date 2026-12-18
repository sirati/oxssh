use super::*;

impl MuxServerBridgeActor {
    pub(super) async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<BridgeCmd>,
        mut ev_rx: mpsc::Receiver<BridgeInternalEvent>,
    ) {
        let sweep_period = (self.config.idle_timeout / 4)
            .clamp(Duration::from_millis(500), Duration::from_secs(30));
        let mut sweep_timer = tokio::time::interval_at(Instant::now() + sweep_period, sweep_period);
        sweep_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(BridgeCmd::Shutdown) | None => break,
                        Some(cmd) => self.handle_cmd(cmd).await,
                    }
                }

                Some(ev) = ev_rx.recv() => {
                    match ev {
                        BridgeInternalEvent::ClientRequestedShutdown { token, stopped } => {
                            // A token may have been reused after this session was removed.
                            if *stopped.borrow() {
                                continue;
                            }
                            if let Some(session) = self.sessions.remove(&token) {
                                debug!("client requested QMUX session shutdown");
                                session.close().await;
                            }
                        }
                    }
                }

                _ = sweep_timer.tick() => {
                    self.reap_idle_sessions().await;
                }
            }
        }

        for (_, session) in self.sessions.drain() {
            session.close().await;
        }
    }

    pub(super) async fn handle_cmd(&mut self, cmd: BridgeCmd) {
        match cmd {
            BridgeCmd::AttachLink {
                hello,
                reader,
                writer,
                reply,
            } => {
                let res = self.attach_link(hello, reader, writer).await;
                let _ = reply.send(res);
            }
            BridgeCmd::ActiveSessions(reply) => {
                let _ = reply.send(self.sessions.len());
            }
            BridgeCmd::SessionStats { token, reply } => {
                let stats = match self.sessions.get(&token) {
                    Some(s) => s
                        .pool
                        .flush_stats()
                        .await
                        .ok()
                        .or_else(|| Some(s.pool.stats())),
                    None => None,
                };
                let _ = reply.send(stats);
            }
            BridgeCmd::SessionUdpAddr { token, reply } => {
                let addr = self.sessions.get(&token).map(|s| s.udp_local_addr);
                let _ = reply.send(addr);
            }
            BridgeCmd::RemoveSession { token, reply } => {
                let removed = if let Some(session) = self.sessions.remove(&token) {
                    session.close().await;
                    true
                } else {
                    false
                };
                let _ = reply.send(removed);
            }
            BridgeCmd::Shutdown => {}
        }
    }

    pub(super) async fn attach_link(
        &mut self,
        hello: Hello,
        reader: BoxRead,
        writer: BoxWrite,
    ) -> Result<()> {
        let token = hello.session_token;
        let total_slots = hello.total_slots as usize;
        let slot_idx = hello.slot_idx as usize;

        if let Some(session) = self.sessions.get_mut(&token) {
            if session.total_slots != total_slots {
                return Err(OxError::Protocol(format!(
                    "mismatched total_slots for existing QMUX session (got {total_slots}, expected {})",
                    session.total_slots
                )));
            }
            session.last_activity = Instant::now();
            let _down_rx = session.pool.install_link(slot_idx, reader, writer).await?;
            return Ok(());
        }

        if self.sessions.len() >= self.config.max_sessions {
            return Err(OxError::RateLimited(format!(
                "QMUX server bridge session limit ({}) reached",
                self.config.max_sessions
            )));
        }

        // Normalize target address for sending on loopback if the QUIC server bound unspecified.
        let target_send_addr = normalize_local_target(self.config.quic_udp_target);
        let loopback_bind = if target_send_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };

        // Dedicated ephemeral loopback UDP socket for this client session so the
        // local QUIC endpoint sees each muxed client as a distinct UDP peer.
        let std_udp = bind_loopback_udp_std(loopback_bind)?;
        let udp_sock = Arc::new(UdpSocket::from_std(std_udp)?);
        let udp_local_addr = udp_sock.local_addr()?;

        let mut pool_cfg = self.config.pool_config.clone();
        pool_cfg.num_links = total_slots;
        let (pool, inbound_rx) = MuxPool::spawn(pool_cfg)?;
        let mut inbound_rx = crate::reorder::Reorder::new(inbound_rx);
        let sequence = pool.sequence();

        let (stop_tx, mut stop_rx_in) = watch::channel(false);
        let mut stop_rx_out = stop_tx.subscribe();

        // Task 1: Mux inbound frames -> local QUIC UDP listener.
        let udp_in = udp_sock.clone();
        let ev_tx = self.ev_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_in.changed() => {
                        if res.is_err() || *stop_rx_in.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv(&sequence, true) => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match kind_of(frame.kind) {
                            KIND_DATA => {
                                if let Err(e) = udp_in.send_to(&frame.payload, target_send_addr).await {
                                    debug!(%target_send_addr, error = %e, "server bridge UDP send_to failed");
                                }
                            }
                            KIND_SHUTDOWN => {
                                let _ = ev_tx.send(BridgeInternalEvent::ClientRequestedShutdown {
                                    token,
                                    stopped: stop_rx_in,
                                }).await;
                                break;
                            }
                            KIND_KEEPALIVE | KIND_TELEMETRY => {}
                            _ => {}
                        }
                    }
                }
            }
        });

        // Task 2: Local QUIC UDP replies -> Mux pool outbound.
        let pool_out = pool.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_PAYLOAD];
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_out.changed() => {
                        if res.is_err() || *stop_rx_out.borrow() {
                            break;
                        }
                    }
                    recv_res = udp_sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((n, from)) => {
                                if from != target_send_addr {
                                    continue;
                                }
                                let frame = Frame::data(
                                    crate::bulk_dcid::queue_port(&buf[..n]),
                                    Bytes::copy_from_slice(&buf[..n]),
                                    from.is_ipv6(),
                                );
                                if pool_out.try_send_frame(frame).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                debug!(error = %e, "server bridge UDP recv_from failed");
                                break;
                            }
                        }
                    }
                }
            }
        });

        let _down_rx = pool.install_link(slot_idx, reader, writer).await?;

        self.sessions.insert(
            token,
            ServerClientSession {
                pool,
                total_slots,
                udp_local_addr,
                stop_tx,
                last_rx_any: 0,
                last_activity: Instant::now(),
            },
        );
        Ok(())
    }

    pub(super) async fn reap_idle_sessions(&mut self) {
        if self.config.idle_timeout.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut expired = Vec::new();
        for (&token, session) in &mut self.sessions {
            let rx_any = session.pool.stats().rx_any;
            if rx_any != session.last_rx_any {
                session.last_rx_any = rx_any;
                session.last_activity = now;
            } else if now.duration_since(session.last_activity) >= self.config.idle_timeout {
                expired.push(token);
            }
        }
        for token in expired {
            if let Some(session) = self.sessions.remove(&token) {
                debug!("reaping idle QMUX client session");
                session.close().await;
            }
        }
    }
}
