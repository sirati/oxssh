use super::*;

impl OxQuicClient {
    /// Authenticate and bond an already-established sibling QUIC connection (UDP or TCP `QMUX`)
    /// onto this client's multipath group with optional `QMUX` TCP link-count metadata.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_sibling_path_with_meta(
        &self,
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        path_id: PathId,
        group_id: MultipathGroupId,
        group_secret: [u8; 32],
        attempt_idx: u8,
        extra_guard: Option<Arc<dyn Any + Send + Sync>>,
        is_tcp_companion: bool,
        qmux_links: Option<usize>,
    ) -> Result<u16> {
        require_primary_alpn(&conn)?;
        let (mut send, mut recv) = tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| {
                OxError::Timeout("timed out opening sibling multipath control stream".into())
            })?
            .map_err(|e| {
                OxError::Transport(format!(
                    "failed to open sibling multipath control stream: {e}"
                ))
            })?;
        set_stream_priority(&send, StreamPriority::Control);

        let pkt = MultipathJoinPacket::sign(
            &group_secret,
            self.handshake_id,
            group_id,
            path_id,
            attempt_idx,
            now_unix_ms(),
        );
        let join_msg = OxMessage::MultipathJoin {
            handshake_id: pkt.handshake_id,
            group_id: pkt.group_id.0,
            path_id: pkt.path_id.0,
            attempt_idx: pkt.attempt_idx,
            timestamp_ms: pkt.timestamp_ms,
            join_mac: pkt.join_mac,
        };
        tokio::time::timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            write_message(&mut send, &join_msg),
        )
        .await
        .map_err(|_| OxError::Timeout("timed out writing MultipathJoin".into()))??;

        let ack = tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading MultipathJoinAck".into()))??;

        let active_paths = match ack {
            OxMessage::MultipathJoinAck {
                accepted: true,
                group_id: ack_gid,
                path_id: ack_pid,
                active_paths,
                ..
            } => {
                if ack_gid != group_id.0 || ack_pid != path_id.0 {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                        b"multipath join ack mismatch",
                    );
                    return Err(OxError::Protocol(
                        "server MultipathJoinAck group_id/path_id mismatch".into(),
                    ));
                }
                active_paths
            }
            OxMessage::MultipathJoinAck {
                accepted: false,
                message,
                ..
            } => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"multipath join rejected",
                );
                let lower = message.to_ascii_lowercase();
                if lower.contains("replay") || lower.contains("expired") {
                    return Err(OxError::ReplayRejected(message));
                }
                return Err(OxError::AuthFailed(message));
            }
            other => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"unexpected multipath join reply",
                );
                return Err(OxError::Protocol(format!(
                    "expected MultipathJoinAck, got {other:?}"
                )));
            }
        };

        let loss_feeder = adaptive_socket
            .as_ref()
            .map(|sock| spawn_quinn_loss_feeder(conn.clone(), Arc::clone(sock)));
        let (path_out_tx, mut path_out_rx) = mpsc::channel::<StripeFrame>(256);
        let keep_alive: Arc<dyn Any + Send + Sync> =
            Arc::new((endpoint.clone(), adaptive_socket.clone(), extra_guard));
        let metrics = quinn_path_metrics(&conn);

        let stats = conn.stats();
        let sibling_info = BondedPathInfo {
            path_id,
            transport_kind: if is_tcp_companion || qmux_links.is_some() {
                OxTransportKind::TcpQmux
            } else {
                OxTransportKind::DirectUdp
            },
            remote_addr: conn.remote_address(),
            is_tcp_companion,
            qmux_links,
            rtt_ms: stats.path.rtt.as_millis() as u64,
            lost_packets: stats.path.lost_packets,
            tx_datagrams: stats.udp_tx.datagrams,
            rx_datagrams: stats.udp_rx.datagrams,
        };
        let sibling_conn_for_snapshot = conn.clone();

        let (bond, inbound_tx) = ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::RegisterSiblingPath {
                path_id,
                metrics,
                out_tx: path_out_tx,
                keep_alive,
                info: sibling_info,
                socket: adaptive_socket,
                endpoint,
                conn: sibling_conn_for_snapshot,
                reply,
            }
        })
        .await??;

        let ctrl_tx = self.ctrl_tx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let metrics_task = spawn_multipath_metrics_feeder(
            conn.clone(),
            bond,
            path_id,
            self.shutdown_tx.subscribe(),
        );

        tokio::spawn(async move {
            let (mut sib_in_rx, sib_reader_task) = spawn_ox_message_reader(recv);
            let (pong_tx, mut pong_rx) = mpsc::channel::<(u64, u64)>(16);
            let (writer_done_tx, mut writer_done_rx) = watch::channel(false);
            let mut writer_shutdown = shutdown_rx.clone();
            let writer_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = writer_shutdown.changed() => {
                            if res.is_err() || *writer_shutdown.borrow() {
                                break;
                            }
                        }
                        Some((id, sent_ms)) = pong_rx.recv() => {
                            if write_message(&mut send, &OxMessage::Pong { id, sent_ms }).await.is_err() {
                                break;
                            }
                        }
                        maybe_out = path_out_rx.recv() => {
                            let Some(frame) = maybe_out else { break; };
                            let wire = OxMessage::MultipathStripe {
                                group_id: group_id.0,
                                stripe_seq: frame.stripe_seq,
                                stream_id: frame.stream_id,
                                flags: frame.flags,
                                payload: frame.payload.to_vec(),
                            };
                            if write_message(&mut send, &wire).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = send.finish();
                let _ = writer_done_tx.send(true);
            });
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = writer_done_rx.changed() => {
                        if res.is_err() || *writer_done_rx.borrow() {
                            break;
                        }
                    }
                    maybe_inbound = sib_in_rx.recv() => {
                        let Some(inbound) = maybe_inbound else { break; };
                        match inbound {
                            Ok(OxMessage::MultipathStripe {
                                group_id: msg_gid,
                                stripe_seq,
                                stream_id,
                                flags,
                                payload,
                            }) if msg_gid == group_id.0 => {
                                let _ = inbound_tx.try_send((
                                    path_id,
                                    StripeFrame {
                                        stripe_seq,
                                        stream_id,
                                        flags,
                                        payload: Bytes::from(payload),
                                    },
                                ));
                            }
                            Ok(OxMessage::MultipathStripeAck {
                                group_id: msg_gid,
                                acked_seq,
                                missing_seqs,
                                ..
                            }) if msg_gid == group_id.0 => {
                                let frame =
                                    stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                                let _ = inbound_tx.try_send((path_id, frame));
                            }
                            Ok(OxMessage::Ping { id, sent_ms }) => {
                                let _ = pong_tx.try_send((id, sent_ms));
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
            writer_task.abort();
            sib_reader_task.abort();
            metrics_task.abort();
            if let Some(feeder) = loss_feeder {
                feeder.abort();
            }
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
                b"sibling path closed",
            );
            let _ = ctrl_tx
                .send(ClientControlCmd::SiblingClosed { path_id })
                .await;
        });

        Ok(active_paths)
    }

    /// Return the active client-side [`MultipathBondHandle`] if a multipath group has been granted.
    pub async fn multipath_bond(&self) -> Result<Option<MultipathBondHandle>> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::GetMultipathBond {
            reply,
        })
        .await
    }

    /// Capture a live telemetry snapshot of the client's bonded multipath scheduler.
    pub async fn multipath_snapshot(&self) -> Result<Option<MultipathBondSnapshot>> {
        match self.multipath_bond().await? {
            Some(bond) => Ok(Some(bond.snapshot().await?)),
            None => Ok(None),
        }
    }

    /// Send an ordered data frame across the bonded multipath paths (adaptive split-tunneling
    /// with 0-RTT failover across primary + siblings).
    pub async fn send_multipath_stripe(
        &self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
    ) -> Result<u64> {
        let bond = self.multipath_bond().await?.ok_or_else(|| {
            OxError::Protocol("multipath group not established on this client".into())
        })?;
        bond.send(stream_id, class, payload).await
    }
}
