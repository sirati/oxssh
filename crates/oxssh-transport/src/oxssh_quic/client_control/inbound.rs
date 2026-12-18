use super::*;

impl ControlState {
    pub(super) async fn inbound(&mut self, inbound: Result<OxMessage>) -> ControlFlow<()> {
        match inbound {
            Ok(OxMessage::Pong { id, .. }) => {
                if let Some((started, reply)) = self.pending_pings.remove(&id) {
                    let _ = reply.send(Ok(started.elapsed()));
                }
            }
            Ok(OxMessage::Ping { id, sent_ms }) => {
                let _ = write_message(&mut self.ctrl_send, &OxMessage::Pong { id, sent_ms }).await;
            }
            Ok(OxMessage::RedundancyFeedback {
                raw_loss_ppm,
                recommended_factor,
            }) => {
                if let Some(ref sock) = self.adaptive_socket {
                    let loss = (raw_loss_ppm as f64) / 1_000_000.0;
                    sock.feed_quic_path_sample(Some(self.conn.remote_address()), loss, 0.0);
                    if recommended_factor >= 1 {
                        sock.set_redundancy_factor(recommended_factor);
                    }
                }
            }
            Ok(OxMessage::GracefulRestartNotice { retry_after_ms }) => {
                self.restart_tx.send_replace(Some(retry_after_ms));
            }
            Ok(OxMessage::SystemNotice {
                kind,
                message,
                scheduled_unix_secs,
            }) => {
                let _ = self.system_notice_tx.send(SystemNoticeEvent {
                    kind,
                    message,
                    scheduled_unix_secs,
                });
            }
            Ok(OxMessage::SessionHandoff {
                session_id,
                direct_udp_port,
                direct_tcp_port,
                holder_cert_sha256,
            }) => {
                let info = SessionHandoffInfo {
                    session_id,
                    direct_udp_port,
                    direct_tcp_port,
                    holder_cert_sha256,
                };
                self.handoffs_map.insert(session_id, info);
                self.handoffs_tx
                    .send_replace(Arc::new(self.handoffs_map.clone()));
                self.handoff_tx.send_replace(Some(info));
            }
            Ok(OxMessage::KeystrokeChaff { .. }) => {}
            Ok(OxMessage::SessionListResponse { sessions }) => {
                if let Some(PendingControlRpc::ListSessions(reply)) = self.pending_rpcs.pop_front()
                {
                    let _ = reply.send(Ok(sessions));
                }
            }
            Ok(OxMessage::ChannelResponse {
                ok,
                bound_port,
                message,
            }) => {
                if let Some(PendingControlRpc::ChannelResponse(reply)) =
                    self.pending_rpcs.pop_front()
                {
                    let _ = reply.send(Ok((ok, bound_port, message)));
                }
            }
            Ok(OxMessage::MultipathGroupGrant {
                group_id,
                group_secret,
                primary_path_id,
            }) => {
                let gid = MultipathGroupId(group_id);
                let primary_pid = PathId(primary_path_id);
                if self.multipath.is_none() {
                    let bond_cfg = MultipathBondConfig {
                        policy: self.current_policy.clone(),
                        ..MultipathBondConfig::default()
                    };
                    let (bond, delivered_rx) = MultipathBond::spawn(bond_cfg);
                    if let Some(inbound_tx) = bond.inbound_sender() {
                        let (primary_out_tx, primary_out_rx) = mpsc::channel::<StripeFrame>(256);
                        let _ = bond
                            .add_path(primary_pid, quinn_path_metrics(&self.conn), primary_out_tx)
                            .await;
                        let primary_metrics_task = spawn_multipath_metrics_feeder(
                            self.conn.clone(),
                            bond.clone(),
                            primary_pid,
                            self.shutdown_tx.subscribe(),
                        );
                        self.group_id_tx.send_replace(Some(gid));
                        self.multipath = Some(ClientMultipathState {
                            group_id: gid,
                            group_secret,
                            primary_path_id: primary_pid,
                            bond,
                            inbound_tx,
                            delivered_rx: Some(delivered_rx),
                            primary_out_rx,
                            primary_metrics_task,
                            active_siblings: HashMap::new(),
                        });
                    }
                }
                if let Some(PendingControlRpc::MultipathGroupGrant(reply)) =
                    self.pending_rpcs.pop_front()
                {
                    if let Some(ref mp) = self.multipath {
                        let _ = reply.send(Ok((mp.group_id, mp.group_secret, mp.primary_path_id)));
                    } else {
                        let _ = reply.send(Err(OxError::Protocol(
                            "failed to initialize client multipath bond".into(),
                        )));
                    }
                }
            }
            Ok(OxMessage::MultipathStripe {
                group_id,
                stripe_seq,
                stream_id,
                flags,
                payload,
            }) => {
                if let Some(ref mp) = self.multipath
                    && mp.group_id.0 == group_id
                {
                    let _ = mp.inbound_tx.try_send((
                        mp.primary_path_id,
                        StripeFrame {
                            stripe_seq,
                            stream_id,
                            flags,
                            payload: Bytes::from(payload),
                        },
                    ));
                }
            }
            Ok(OxMessage::MultipathStripeAck {
                group_id,
                acked_seq,
                missing_seqs,
                path_id,
                ..
            }) => {
                if let Some(ref mp) = self.multipath
                    && mp.group_id.0 == group_id
                {
                    let frame = stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                    let _ = mp.inbound_tx.try_send((PathId(path_id), frame));
                }
            }
            Ok(OxMessage::ZeroRttChallengeReplenish {
                host_key_fingerprint,
                challenges,
            }) => {
                if let Some(PendingControlRpc::ZeroRttChallengeReplenish(reply)) =
                    self.pending_rpcs.pop_front()
                {
                    let _ = reply.send(Ok((host_key_fingerprint, challenges)));
                }
            }
            Ok(OxMessage::ErrorNotice { code, message }) => {
                if let Some(pending) = self.pending_rpcs.pop_front() {
                    debug!(
                        code,
                        %message,
                        "received ErrorNotice for pending oxssh/1 control RPC"
                    );
                    let err = OxError::Protocol(format!("server error {code}: {message}"));
                    match pending {
                        PendingControlRpc::ListSessions(r) => {
                            let _ = r.send(Err(err));
                        }
                        PendingControlRpc::ChannelResponse(r) => {
                            let _ = r.send(Err(err));
                        }
                        PendingControlRpc::MultipathGroupGrant(r) => {
                            let _ = r.send(Err(err));
                        }
                        PendingControlRpc::ZeroRttChallengeReplenish(r) => {
                            let _ = r.send(Err(err));
                        }
                    }
                } else {
                    error!(
                        code,
                        %message,
                        "received unsolicited ErrorNotice from oxssh/1 server"
                    );
                }
            }
            Ok(_) => {}
            Err(_) => return ControlFlow::Break(()),
        }
        ControlFlow::Continue(())
    }
}
