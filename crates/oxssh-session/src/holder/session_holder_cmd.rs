use super::*;

impl SessionHolder {
    /// Returns `false` if the actor loop should terminate.
    pub(super) async fn handle_cmd(
        &mut self,
        cmd: HolderCmd,
        stdin_tx: &mpsc::Sender<Vec<u8>>,
        control: &ProcessControl,
    ) -> bool {
        match cmd {
            HolderCmd::GetInfo { reply } => {
                let _ = reply.send(self.info());
                true
            }
            HolderCmd::SetDirectEndpoint { endpoint, reply } => {
                self.direct_endpoint = endpoint;
                let _ = reply.send(());
                true
            }
            HolderCmd::VerifySecret {
                resume_secret,
                reply,
            } => {
                let ok = resume_secret == self.config.resume_secret;
                let _ = reply.send(ok);
                true
            }
            HolderCmd::Attach {
                auth,
                last_acked_offset,
                reply,
            } => {
                let _ = reply.send(self.attach_client(auth, last_acked_offset));
                true
            }
            HolderCmd::Detach { client_id, reply } => {
                let mut finish_now = false;
                if let Some(client) = self.attached.remove(&client_id) {
                    if self.attached.is_empty() {
                        finish_now = self.exit_announced
                            && client.exit_delivered
                            && client.acked_offset >= self.ring.next_offset();
                        self.pending_frame_deadline = None;
                        self.detached_since = Some(Instant::now());
                    } else if !self.has_screen_diff_client() {
                        self.pending_frame_deadline = None;
                    }
                }
                if let Some(r) = reply {
                    let _ = r.send(());
                }
                !finish_now
            }
            HolderCmd::Input {
                client_id,
                seq,
                payload,
                reply,
            } => {
                let Some(client) = self.attached.get_mut(&client_id) else {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                };
                if client.uses_session_input_seq {
                    if let Some(last) = self.last_input_seq
                        && seq <= last
                    {
                        // Duplicate or stale retried keystroke across reconnect/upgrade: ignore!
                        let _ = reply.send(Ok(false));
                        return true;
                    }
                    client.last_input_seq = Some(seq);
                    self.last_input_seq = Some(seq);
                } else {
                    if let Some(last) = client.last_input_seq
                        && seq <= last
                    {
                        let _ = reply.send(Ok(false));
                        return true;
                    }
                    client.last_input_seq = Some(seq);
                    self.last_input_seq =
                        Some(self.last_input_seq.map_or(seq, |prev| prev.max(seq)));
                }
                if payload.is_empty() {
                    let _ = reply.send(Ok(true));
                    return true;
                }
                // Interactive input (especially Ctrl+C) immediately breaks flood throttling.
                if let Some(ref mut coalescer) = self.frame_coalescer {
                    let should_flush = coalescer.on_user_input(&payload);
                    if should_flush && self.has_screen_diff_client() {
                        self.pending_frame_deadline = None;
                        self.flush_pending_screen_diff(Instant::now());
                    }
                }
                let res = stdin_tx.send(payload).await.map(|()| true).map_err(|_| {
                    OxError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "session process stdin closed",
                    ))
                });
                let _ = reply.send(res);
                true
            }
            HolderCmd::RawInput {
                client_id,
                payload,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                if payload.is_empty() {
                    let _ = reply.send(Ok(()));
                    return true;
                }
                let res = stdin_tx.send(payload).await.map_err(|_| {
                    OxError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "session process stdin closed",
                    ))
                });
                let _ = reply.send(res);
                true
            }
            HolderCmd::SetScreenDiff {
                client_id,
                enabled,
                request_full_resync,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                if enabled && self.screen_engine.is_none() {
                    let _ = reply.send(Err(OxError::Unsupported(
                        "screen_diff is only supported on PTY sessions".to_owned(),
                    )));
                    return true;
                }
                if enabled {
                    let other_screen_diff = self
                        .attached
                        .values()
                        .any(|c| c.client_id != client_id && c.screen_diff);
                    if other_screen_diff {
                        // Sync already-attached screen_diff clients to the current mirror snapshot
                        // BEFORE advancing the baseline with `client_id`'s full resync!
                        self.pending_frame_deadline = None;
                        self.flush_pending_screen_diff(Instant::now());
                    }
                    if let Some(client) = self.attached.get_mut(&client_id) {
                        client.screen_diff = true;
                    }
                    self.pending_frame_deadline = None;
                    if request_full_resync {
                        self.emit_full_resync_screen_diff_to_client(client_id);
                    } else if !other_screen_diff {
                        self.flush_pending_screen_diff(Instant::now());
                    }
                } else {
                    if let Some(client) = self.attached.get_mut(&client_id) {
                        client.screen_diff = false;
                    }
                    if !self.has_screen_diff_client() {
                        self.pending_frame_deadline = None;
                    }
                }
                let _ = reply.send(Ok(()));
                true
            }
            HolderCmd::SetProbeSuppression {
                client_id,
                active,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                let was_any_suppressed = self.has_probe_suppressed_client();
                if !was_any_suppressed
                    && active
                    && self.has_screen_diff_client()
                    && self.pending_frame_deadline.take().is_some()
                {
                    self.flush_pending_screen_diff(Instant::now());
                }
                if let Some(client) = self.attached.get_mut(&client_id) {
                    client.probe_suppressed = active;
                }
                let now_any_suppressed = self.has_probe_suppressed_client();
                if was_any_suppressed && !now_any_suppressed && self.has_screen_diff_client() {
                    self.pending_frame_deadline = None;
                    self.flush_pending_screen_diff(Instant::now());
                }
                let _ = reply.send(Ok(()));
                true
            }
            HolderCmd::ForegroundProcessInfo { reply } => {
                let info = control.foreground_process_info().await;
                let _ = reply.send(info);
                true
            }
            HolderCmd::SnapshotTerminal { reply } => {
                let snap = self
                    .screen_engine
                    .as_ref()
                    .map(|engine| engine.mirror().snapshot());
                let _ = reply.send(snap);
                true
            }
            HolderCmd::Ack {
                client_id,
                acked_offset,
                reply,
            } => {
                if let Some(client) = self.attached.get_mut(&client_id) {
                    if acked_offset > client.acked_offset {
                        client.acked_offset = acked_offset.min(self.ring.next_offset());
                    }
                    let _ = reply.send(Ok(()));
                } else {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                }
                true
            }
            HolderCmd::Resize {
                client_id,
                size,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                let res = control.resize(size).await;
                if res.is_ok()
                    && let Some(ref mut engine) = self.screen_engine
                {
                    engine.resize(size);
                    let rows = engine.mirror().rows();
                    if let Some(ref mut coalescer) = self.frame_coalescer {
                        coalescer.on_resize(rows);
                    }
                    self.pending_frame_deadline = None;
                    if self.has_screen_diff_client() {
                        self.emit_full_resync_screen_diff();
                    }
                }
                let _ = reply.send(res);
                true
            }
            HolderCmd::Signal {
                client_id,
                signal,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                let res = control.send_signal(&signal).await;
                let _ = reply.send(res);
                true
            }
            HolderCmd::Terminate { reply } => {
                let res = control.shutdown().await;
                let _ = reply.send(res);
                false
            }
            other => {
                self.handle_nested_cmd(other);
                true
            }
        }
    }
}
