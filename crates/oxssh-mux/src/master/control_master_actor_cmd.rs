use super::*;

impl<B: MuxBackend> ControlMasterActor<B> {
    pub(super) fn handle_cmd(
        &mut self,
        cmd: MasterCmd,
    ) -> Option<(MasterExitReason, Option<oneshot::Receiver<()>>)> {
        match cmd {
            MasterCmd::Status { reply } => {
                let _ = reply.send(MasterStatus {
                    master_pid: self.master_pid,
                    control_path: self.config.control_path.clone(),
                    primary_attached: self.primary_attached,
                    active_sessions: self.active_sessions.len(),
                    active_forwards: self
                        .forward_snapshot
                        .as_ref()
                        .map_or_else(|| self.active_forwards.len(), |view| view().len()),
                    stopping: self.stopping,
                });
            }
            MasterCmd::AttachPrimary { reply } => {
                if self.stopping || self.exiting {
                    let _ =
                        reply.send(Err(OxError::Transport("control master is stopping".into())));
                } else {
                    self.primary_attached = true;
                    self.had_any_session = true;
                    let _ = reply.send(Ok(()));
                }
            }
            MasterCmd::DetachPrimary { reply } => {
                self.primary_attached = false;
                let _ = reply.send(());
            }
            MasterCmd::RegisterSession { reply } => {
                if self.stopping || self.exiting {
                    let _ = reply.send(Err(OxError::Transport(
                        "control master is no longer accepting new sessions".into(),
                    )));
                } else {
                    let id = self.next_session_id;
                    self.next_session_id += 1;
                    self.active_sessions.insert(id);
                    self.had_any_session = true;
                    let _ = reply.send(Ok((id, self.force_exit_tx.subscribe())));
                }
            }
            MasterCmd::SessionClosed { session_id } => {
                self.active_sessions.remove(&session_id);
            }
            MasterCmd::AddForward { spec, reply } => {
                if self.stopping || self.exiting {
                    let _ =
                        reply.send(Err(OxError::Transport("control master is stopping".into())));
                } else {
                    let id = self.next_forward_id;
                    self.next_forward_id += 1;
                    self.pending_forwards += 1;

                    let backend = self.backend.clone();
                    let cmd_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let res = backend.add_forward(id, spec.clone()).await;
                        let _ = cmd_tx
                            .send(MasterCmd::AddForwardCompleted {
                                id,
                                spec,
                                res,
                                reply,
                            })
                            .await;
                    });
                }
            }
            MasterCmd::AddForwardCompleted {
                id,
                spec,
                res,
                reply,
            } => {
                self.pending_forwards = self.pending_forwards.saturating_sub(1);
                match res {
                    Ok(bound_addr) if !self.exiting => {
                        let info = ActiveForwardInfo {
                            id,
                            spec,
                            bound_addr,
                        };
                        self.active_forwards.insert(id, info.clone());
                        let _ = reply.send(Ok(info));
                    }
                    Ok(_) => {
                        let backend = self.backend.clone();
                        tokio::spawn(async move {
                            let _ = backend.cancel_forward(id, spec).await;
                        });
                        let _ = reply.send(Err(OxError::ActorClosed(
                            "control master exited before forward completed".into(),
                        )));
                    }
                    Err(err) => {
                        let _ = reply.send(Err(err));
                    }
                }
            }
            MasterCmd::CancelForward { spec, reply } => {
                let matching_id = self
                    .active_forwards
                    .iter()
                    .find_map(|(&id, info)| (info.spec == spec).then_some(id));

                let Some(id) = matching_id else {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "no matching active forward found".into(),
                    )));
                    return None;
                };

                let info = self.active_forwards.remove(&id).unwrap();
                self.pending_forwards += 1;

                let backend = self.backend.clone();
                let cmd_tx = self.cmd_tx.clone();
                tokio::spawn(async move {
                    let res = backend.cancel_forward(info.id, info.spec.clone()).await;
                    let _ = cmd_tx
                        .send(MasterCmd::CancelForwardCompleted { info, res, reply })
                        .await;
                });
            }
            MasterCmd::CancelForwardCompleted { info, res, reply } => {
                self.pending_forwards = self.pending_forwards.saturating_sub(1);
                match res {
                    Ok(()) => {
                        let _ = reply.send(Ok(()));
                    }
                    Err(err) => {
                        if !self.exiting {
                            self.active_forwards.insert(info.id, info);
                        }
                        let _ = reply.send(Err(err));
                    }
                }
            }
            MasterCmd::ListForwards { reply } => {
                let mut list: Vec<ActiveForwardInfo> = self.forward_snapshot.as_ref().map_or_else(
                    || self.active_forwards.values().cloned().collect(),
                    |view| view(),
                );
                list.sort_by_key(|f| f.id);
                let _ = reply.send(list);
            }
            MasterCmd::Stop { ack_rx, reply } => {
                self.stopping = true;
                // Stop accepting new clients immediately and unlink the socket.
                self.listener = None;
                let _ = reply.send(Ok(()));
                if !self.primary_attached && self.active_sessions.is_empty() {
                    return Some((MasterExitReason::StopCommand, ack_rx));
                }
            }
            MasterCmd::Exit { ack_rx, reply } => {
                self.exiting = true;
                self.stopping = true;
                self.listener = None;
                let _ = self.force_exit_tx.send(true);
                let _ = reply.send(Ok(()));
                return Some((MasterExitReason::ExitCommand, ack_rx));
            }
        }

        None
    }

    pub(super) async fn shutdown_cleanup(
        &mut self,
        reason: MasterExitReason,
        pending_ack: Option<oneshot::Receiver<()>>,
    ) {
        self.exiting = true;
        self.stopping = true;
        self.listener = None;
        let _ = self.force_exit_tx.send(true);

        // Give the `-O exit`/`-O stop` handler a short window to flush `MuxResponse::Ack`.
        if let Some(ack_rx) = pending_ack {
            let _ = tokio::time::timeout(ACK_FLUSH_TIMEOUT, ack_rx).await;
        }

        // Best-effort cancel of any remaining forwards + backend shutdown notice.
        let forwards: Vec<ActiveForwardInfo> =
            self.active_forwards.drain().map(|(_, v)| v).collect();
        let backend = self.backend.clone();
        let _ = tokio::time::timeout(SHUTDOWN_CLEANUP_TIMEOUT, async move {
            for fwd in forwards {
                let _ = backend.cancel_forward(fwd.id, fwd.spec).await;
            }
            backend.shutdown().await;
        })
        .await;

        let _ = self.state_tx.send(MasterLifecycleState::Exited(reason));
    }
}
