use super::*;

mod extensions;

impl OxQuicServer {
    /// Drive a single accepted `quinn::Connection` with an optional reference to the server's
    /// [`AdaptiveRedundancySocket`] so unreliable UDP tunnel datagrams suppress outer duplication.
    pub async fn handle_connection_with_socket(
        &self,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    ) -> Result<()> {
        let now = tokio::time::Instant::now();
        self.handle_connection_with_socket_since(conn, ddos, permit, event_tx, adaptive_socket, now)
            .await
    }

    /// Drive a single accepted `quinn::Connection`, charging `login_grace_time` from `accepted_at`.
    pub async fn handle_connection_with_socket_since(
        &self,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        accepted_at: tokio::time::Instant,
    ) -> Result<()> {
        require_primary_alpn(&conn)?;
        let (_sock_tx, sock_rx) = watch::channel(adaptive_socket);
        let sock_rx_opt = Some(sock_rx);
        let peer_addr = conn.remote_address();
        let peer_ip = peer_addr.ip();
        let conn_id = OxConnectionId(self.next_conn_id.fetch_add(1, Ordering::Relaxed));

        let pre_auth = if self.config.login_grace_time == Duration::MAX {
            Ok(self.run_pre_auth(&conn, peer_addr, &ddos, &event_tx).await)
        } else {
            let remaining = self
                .config
                .login_grace_time
                .checked_sub(accepted_at.elapsed())
                .filter(|d| !d.is_zero());
            match remaining {
                Some(rem) => {
                    tokio::time::timeout(rem, self.run_pre_auth(&conn, peer_addr, &ddos, &event_tx))
                        .await
                        .map_err(|_| ())
                }
                None => Err(()),
            }
        };

        let auth_ok = match pre_auth {
            Ok(Ok(PreAuthOutcome::Primary(ok))) => *ok,
            Ok(Ok(PreAuthOutcome::MultipathSibling {
                group_id,
                path_id,
                ctrl_send,
                ctrl_recv,
            })) => {
                // Authenticated sibling path: release StartupPermit immediately and drive
                // multipath stripe forwarding + RTT/loss telemetry until closed!
                if let Some(p) = permit {
                    p.release();
                }
                self.drive_multipath_sibling(
                    conn, peer_addr, group_id, path_id, ctrl_send, ctrl_recv,
                )
                .await;
                return Ok(());
            }
            Ok(Err(OxError::DuplicateHandshake)) => {
                // Benign redundant UDP handshake attempt: ZERO DDoS penalty!
                drop(permit);
                return Ok(());
            }
            Ok(Err(e)) => {
                drop(permit);
                return Err(e);
            }
            Err(_) => {
                let _ = ddos.record_grace_timeout(peer_ip).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"login grace timeout",
                );
                drop(permit);
                return Err(OxError::Timeout("oxssh/1 login grace time expired".into()));
            }
        };

        // Authentication succeeded: release pre-auth startup slot immediately!
        if let Some(p) = permit {
            p.release();
        }

        let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::channel::<OxMessage>(128);
        let (shutdown_tx, mut shutdown_rx_w) = watch::channel(false);
        let demux = DatagramDemuxHandle::spawn(conn.clone(), shutdown_tx.subscribe());

        let auth_key_algorithm = auth_ok
            .authed_pubkey_openssh
            .as_deref()
            .and_then(|s| s.split_whitespace().next())
            .map(str::to_owned);
        let conn_handle = OxServerConnectionHandle {
            lease_handler: watch::channel(None).0,
            relay_bytes: Arc::new(AtomicU64::new(0)),
            relay_registry: self.relay_registry.clone(),
            conn_id,
            username: auth_ok.username.clone(),
            peer_addr,
            capabilities: auth_ok.capabilities,
            permissions: auth_ok.permissions,
            scoped_session_id: auth_ok.scoped_session_id,
            auth_key_algorithm,
            conn: conn.clone(),
            ctrl_out_tx: ctrl_out_tx.clone(),
            multipath_hub: self.multipath_hub.clone(),
        };

        let _ = event_tx
            .send(OxServerEvent::Authenticated {
                conn: conn_handle.clone(),
                zero_rtt_fresh: auth_ok.zero_rtt_fresh,
                resumed_session: auth_ok.resumed_session,
            })
            .await;

        // Spawn single-owner control stream writer actor.
        let mut ctrl_send = auth_ok.ctrl_send;
        let mut notice_rx = self.notice_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx_w.changed() => {
                        if res.is_err() || *shutdown_rx_w.borrow() {
                            break;
                        }
                    }
                    maybe_notice = notice_rx.recv() => {
                        match maybe_notice {
                            Ok(ev) => {
                                let msg = OxMessage::SystemNotice {
                                    kind: ev.kind,
                                    message: ev.message,
                                    scheduled_unix_secs: ev.scheduled_unix_secs,
                                };
                                if write_message(&mut ctrl_send, &msg).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    maybe_msg = ctrl_out_rx.recv() => {
                        let Some(msg) = maybe_msg else { break; };
                        if write_message(&mut ctrl_send, &msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ctrl_send.finish();
        });

        // Drive inbound control messages and client-initiated streams concurrently in one owner loop.
        let (mut ctrl_in_rx, ctrl_reader_task) = spawn_ox_message_reader(auth_ok.ctrl_recv);
        let primary_handshake_id = auth_ok.handshake_id;
        let primary_attempt_idx = auth_ok.attempt_idx;
        let authed_pubkey_openssh = auth_ok.authed_pubkey_openssh;
        let _authed_pubkey_fingerprint = auth_ok.authed_pubkey_fingerprint;
        let mut primary_mp: Option<PrimaryServerMultipath> = None;
        let max_channels = self.config.max_channels_per_conn;
        let active_channels = Arc::new(AtomicU32::new(0));

        loop {
            tokio::select! {
                biased;

                maybe_ctrl = ctrl_in_rx.recv() => {
                    let Some(ctrl_msg) = maybe_ctrl else { break; };
                    match ctrl_msg {
                        Ok(msg) => {
                            self.dispatch_control_msg(
                                msg,
                                &conn_handle,
                                primary_handshake_id,
                                primary_attempt_idx,
                                authed_pubkey_openssh.as_deref(),
                                &mut primary_mp,
                                &shutdown_tx,
                                &ctrl_out_tx,
                                &event_tx,
                            )
                            .await;
                        }
                        Err(_) => break,
                    }
                }

                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    if active_channels.load(Ordering::Relaxed) as usize >= max_channels {
                        let _ = write_message(&mut send, &OxMessage::ChannelResponse {
                            ok: false,
                            bound_port: None,
                            message: "max channels per connection reached".into(),
                        }).await;
                        let _ = send.finish();
                        continue;
                    }
                    let this = self.clone();
                    let conn_h = conn_handle.clone();
                    let bulk_shutdown = shutdown_tx.subscribe();
                    let ev_tx = event_tx.clone();
                    let demux_c = demux.clone();
                    let conn_c = conn.clone();
                    let active_c = Arc::clone(&active_channels);
                    let sock_rx_c = sock_rx_opt.clone();
                    active_c.fetch_add(1, Ordering::Relaxed);

                    tokio::spawn(async move {
                        use oxssh_proto::StreamHeader::{Lease, Message};
                        let res = tokio::time::timeout(
                            Duration::from_secs(10),
                            oxssh_proto::read_stream_header(&mut recv),
                        ).await;
                        match res {
                            Ok(Ok(Message(OxMessage::ZeroRttSessionChallengeRequest {
                                session_id,
                                resume_secret,
                                client_device_binding,
                                requested_count,
                            }))) => {
                                this.handle_session_zero_rtt_challenge_request(
                                    &conn_h, session_id, resume_secret,
                                    client_device_binding, requested_count, send, &ev_tx,
                                )
                                .await;
                            }
                            Ok(Ok(Message(OxMessage::ExtensionNegotiate { extensions }))) => {
                                this.negotiate_stream_extensions(
                                    &conn_h,
                                    &conn_c,
                                    primary_handshake_id,
                                    bulk_shutdown,
                                    &ev_tx,
                                    extensions,
                                    send,
                                ).await;
                            }
                            Ok(Ok(Lease(request))) => {
                                set_stream_priority(&send, StreamPriority::Forward);
                                conn_h.dispatch_lease(request, OxByteStream::new(send, recv)).await;
                            }
                            Ok(Ok(Message(hdr))) => {
                                dispatch_stream_open(
                                    hdr, conn_h, conn_c, demux_c, send, recv, ev_tx, sock_rx_c,
                                )
                                .await;
                            }
                            _ => {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        active_c.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }

        ctrl_reader_task.abort();
        let _ = shutdown_tx.send(true);
        self.bulk_registry.revoke_connection(conn_id).await;
        if let Some(mp) = primary_mp.take() {
            mp.outbound_pump.abort();
            mp.metrics_task.abort();
            self.multipath_hub
                .detach_path(mp.group_id, mp.path_id)
                .await;
        }
        let _ = event_tx
            .send(OxServerEvent::Disconnected {
                conn_id,
                username: auth_ok.username,
                peer_addr,
            })
            .await;
        Ok(())
    }
}
