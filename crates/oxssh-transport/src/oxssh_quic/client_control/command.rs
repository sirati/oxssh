use super::*;

impl ControlState {
    pub(super) async fn command(&mut self, cmd: ClientControlCmd) -> ControlFlow<()> {
        match cmd {
            ClientControlCmd::Ping { reply } => {
                self.pending_pings.retain(|_, (_, tx)| !tx.is_closed());
                let id = self.next_ping_id;
                self.next_ping_id = self.next_ping_id.wrapping_add(1);
                let msg = OxMessage::Ping {
                    id,
                    sent_ms: now_unix_ms(),
                };
                if let Err(e) = write_message(&mut self.ctrl_send, &msg).await {
                    let _ = reply.send(Err(e));
                    return ControlFlow::Break(());
                }
                self.pending_pings.insert(id, (Instant::now(), reply));
            }
            ClientControlCmd::SendRedundancyFeedback {
                raw_loss_ppm,
                recommended_factor,
            } => {
                let msg = OxMessage::RedundancyFeedback {
                    raw_loss_ppm,
                    recommended_factor,
                };
                if write_message(&mut self.ctrl_send, &msg).await.is_err() {
                    return ControlFlow::Break(());
                }
            }
            ClientControlCmd::SendKeystrokeChaff { padding } => {
                let msg = OxMessage::KeystrokeChaff { padding };
                if write_message(&mut self.ctrl_send, &msg).await.is_err() {
                    return ControlFlow::Break(());
                }
            }
            ClientControlCmd::ListSessions { reply } => {
                if let Err(e) =
                    write_message(&mut self.ctrl_send, &OxMessage::SessionListRequest).await
                {
                    let _ = reply.send(Err(e));
                    return ControlFlow::Break(());
                }
                self.pending_rpcs
                    .push_back(PendingControlRpc::ListSessions(reply));
            }
            ClientControlCmd::EndSession { session_id, reply } => {
                let res =
                    write_message(&mut self.ctrl_send, &OxMessage::SessionEnd { session_id }).await;
                let failed = res.is_err();
                let _ = reply.send(res);
                if failed {
                    return ControlFlow::Break(());
                }
            }
            ClientControlCmd::ChannelRpc { msg, reply } => {
                if let Err(e) = write_message(&mut self.ctrl_send, &msg).await {
                    let _ = reply.send(Err(e));
                    return ControlFlow::Break(());
                }
                self.pending_rpcs
                    .push_back(PendingControlRpc::ChannelResponse(reply));
            }
            ClientControlCmd::MigrateSocket { new_addr, reply } => {
                let res = match (&self.endpoint, &self.adaptive_socket) {
                    (Some(ep), Some(prev)) => match migrate_adaptive_endpoint(ep, new_addr, prev) {
                        Ok(new_sock) => {
                            if let Some(old_feeder) = self.loss_feeder.take() {
                                old_feeder.abort();
                            }
                            self.loss_feeder = Some(spawn_quinn_loss_feeder(
                                self.conn.clone(),
                                Arc::clone(&new_sock),
                            ));
                            self.sock_metrics_rx = Some(new_sock.subscribe_metrics());
                            self.metrics_tx.send_replace(new_sock.metrics());
                            let bound = new_sock.local_addr().unwrap_or(new_addr);
                            self.adaptive_socket = Some(Arc::clone(&new_sock));
                            self.socket_watch_tx.send_replace(Some(new_sock));
                            Ok(bound)
                        }
                        Err(e) => Err(OxError::Io(e)),
                    },
                    (Some(ep), None) => {
                        match quinn_flaky::rebind_endpoint_for_migration(ep, new_addr) {
                            Ok(()) => Ok(ep.local_addr().unwrap_or(new_addr)),
                            Err(e) => Err(OxError::Io(e)),
                        }
                    }
                    (None, _) => Err(OxError::Unsupported(
                        "cannot migrate socket: endpoint is not owned by client".into(),
                    )),
                };
                let _ = reply.send(res);
            }
            ClientControlCmd::RequestMultipathGroup { reply } => {
                if let Some(ref mp) = self.multipath {
                    let _ = reply.send(Ok((mp.group_id, mp.group_secret, mp.primary_path_id)));
                } else {
                    if let Err(e) = write_message(
                        &mut self.ctrl_send,
                        &OxMessage::MultipathGroupRequest {
                            handshake_id: self.handshake_id,
                        },
                    )
                    .await
                    {
                        let _ = reply.send(Err(e));
                        return ControlFlow::Break(());
                    }
                    self.pending_rpcs
                        .push_back(PendingControlRpc::MultipathGroupGrant(reply));
                }
            }
            ClientControlCmd::RegisterSiblingPath {
                path_id,
                metrics,
                out_tx,
                keep_alive,
                info,
                socket: sibling_socket,
                endpoint: sibling_endpoint,
                conn: sibling_conn,
                reply,
            } => {
                if let Some(ref mut mp) = self.multipath {
                    let add_res = if info.is_tcp_companion {
                        mp.bond.add_standby_path(path_id, metrics, out_tx).await
                    } else {
                        mp.bond.add_path(path_id, metrics, out_tx).await
                    };
                    match add_res {
                        Ok(()) => {
                            mp.active_siblings.insert(
                                path_id,
                                ActiveSibling {
                                    _keep_alive: keep_alive,
                                    snapshot: BondedPathSnapshot {
                                        info,
                                        socket: sibling_socket,
                                        endpoint: sibling_endpoint,
                                        conn: sibling_conn,
                                    },
                                },
                            );
                            self.bonded_paths_tx
                                .send_replace(1 + mp.active_siblings.len());
                            publish_bonded_siblings(
                                &mp.active_siblings,
                                &self.bonded_sibling_paths_tx,
                            );
                            let has_tcp = mp
                                .active_siblings
                                .values()
                                .any(|sib| sib.snapshot.info.is_tcp_companion);
                            self.tcp_companion_tx.send_replace(has_tcp);
                            let _ = reply.send(Ok((mp.bond.clone(), mp.inbound_tx.clone())));
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                } else {
                    let _ = reply.send(Err(OxError::Protocol(
                        "multipath group must be requested before attaching sibling paths".into(),
                    )));
                }
            }
            ClientControlCmd::SiblingClosed { path_id } => {
                if let Some(ref mut mp) = self.multipath {
                    mp.active_siblings.remove(&path_id);
                    self.bonded_paths_tx
                        .send_replace(1 + mp.active_siblings.len());
                    publish_bonded_siblings(&mp.active_siblings, &self.bonded_sibling_paths_tx);
                    let has_tcp = mp
                        .active_siblings
                        .values()
                        .any(|sib| sib.snapshot.info.is_tcp_companion);
                    self.tcp_companion_tx.send_replace(has_tcp);
                    let _ = mp.bond.remove_path(path_id).await;
                }
            }
            ClientControlCmd::UpdateSiblingQmuxLinks { path_id, links } => {
                if let Some(ref mut mp) = self.multipath
                    && let Some(sib) = mp.active_siblings.get_mut(&path_id)
                    && sib.snapshot.info.qmux_links != Some(links)
                {
                    sib.snapshot.info.qmux_links = Some(links);
                    publish_bonded_siblings(&mp.active_siblings, &self.bonded_sibling_paths_tx);
                }
            }
            ClientControlCmd::SetMultipathPolicy { policy, reply } => {
                self.current_policy = policy.clone();
                self.policy_tx.send_replace(policy.clone());
                let res = if let Some(ref mp) = self.multipath {
                    mp.bond.set_policy(policy).await
                } else {
                    Ok(())
                };
                let _ = reply.send(res);
            }
            ClientControlCmd::GetMultipathBond { reply } => {
                let _ = reply.send(self.multipath.as_ref().map(|mp| mp.bond.clone()));
            }
            ClientControlCmd::TakeMultipathReceiver { reply } => {
                let _ = reply.send(
                    self.multipath
                        .as_mut()
                        .and_then(|mp| mp.delivered_rx.take()),
                );
            }
            ClientControlCmd::RequestZeroRttChallenges {
                client_device_binding,
                count,
                reply,
            } => {
                let msg = OxMessage::ZeroRttDeviceRegister {
                    client_device_binding,
                    requested_count: count,
                };
                if let Err(e) = write_message(&mut self.ctrl_send, &msg).await {
                    let _ = reply.send(Err(e));
                    return ControlFlow::Break(());
                }
                self.pending_rpcs
                    .push_back(PendingControlRpc::ZeroRttChallengeReplenish(reply));
            }
            ClientControlCmd::AttachKeepAlive { guard } => {
                self.keep_alives.push(guard);
            }
            ClientControlCmd::Shutdown => {
                let _ = self.ctrl_send.finish();
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }
}
