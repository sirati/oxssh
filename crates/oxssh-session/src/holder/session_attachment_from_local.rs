use super::*;

impl SessionAttachment {
    pub(super) fn from_local(ok: LocalAttachSuccess, tx: mpsc::Sender<HolderCmd>) -> Self {
        Self {
            session_id: ok.session_id,
            replay_from_offset: ok.replay_from_offset,
            truncated: ok.truncated,
            last_input_seq: ok.last_input_seq,
            replay_queue: VecDeque::from(ok.replay_chunks),
            pending_already_exited: ok.already_exited,
            already_exited: ok.already_exited,
            events_rx: ok.events_rx,
            backend: AttachmentBackend::Local {
                client_id: ok.client_id,
                tx,
            },
            detached: false,
            nested_sock_bound: ok.nested_sock_bound,
        }
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn replay_from_offset(&self) -> u64 {
        self.replay_from_offset
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn last_input_seq(&self) -> Option<u64> {
        self.last_input_seq
    }

    pub fn already_exited(&self) -> Option<i32> {
        self.already_exited
    }

    /// Take all initial replay chunks at once (if the caller prefers sending
    /// replay explicitly before entering a live event loop).
    pub fn take_replay_chunks(&mut self) -> Vec<SessionDataChunk> {
        self.replay_queue.drain(..).collect()
    }

    /// Receive the next live event (after replay chunks have been drained via
    /// [`SessionAttachment::take_replay_chunks`]).
    pub async fn recv_live_event(&mut self) -> Option<SessionEvent> {
        self.events_rx.recv().await
    }

    /// Unified event stream: yields every replayed [`SessionDataChunk`] in exact
    /// offset order, then `ExitStatus` if the process had already exited while
    /// detached, and then live [`SessionEvent`]s seamlessly with zero gap or overlap.
    pub async fn next_event(&mut self) -> Option<SessionEvent> {
        if let Some(chunk) = self.replay_queue.pop_front() {
            return Some(SessionEvent::Data(chunk));
        }
        if let Some(code) = self.pending_already_exited.take() {
            return Some(SessionEvent::ExitStatus(code));
        }
        self.events_rx.recv().await
    }

    /// Send sequence-numbered client input (`SessionInput { seq, payload }`).
    ///
    /// Returns `Ok(true)` if the input was accepted and written to the session,
    /// or `Ok(false)` if `seq` was already processed earlier (duplicate retried
    /// keystroke cleanly ignored).
    pub async fn send_input(&self, seq: u64, payload: Vec<u8>) -> Result<bool> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Input {
                    client_id: *client_id,
                    seq,
                    payload,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Input {
                    seq,
                    payload,
                    reply,
                })
                .await?
            }
        }
    }

    /// Write raw bytes directly to the session PTY/stdin without advancing or
    /// colliding with the client's monotonic `SessionInput` sequence counter
    /// (used by server-side opt-in shell probers).
    pub async fn send_raw_pty_input(&self, payload: Vec<u8>) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::RawInput {
                    client_id: *client_id,
                    payload,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::RawInput {
                    payload,
                    reply,
                })
                .await?
            }
        }
    }

    /// Enable or disable double-sided 2D motion-compensated screen diffs
    /// (`SessionEvent::ScreenDiff`) for this attachment.
    ///
    /// Defaults strictly to `false` (raw byte-exact passthrough). When
    /// `enabled == true` and `request_full_resync == true`, immediately queues a
    /// self-contained `full_resync` [`oxssh_term::MotionDiffFrame`] reflecting the
    /// live server-side terminal mirror.
    pub async fn set_screen_diff(&self, enabled: bool, request_full_resync: bool) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::SetScreenDiff {
                    client_id: *client_id,
                    enabled,
                    request_full_resync,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SetScreenDiff {
                    enabled,
                    request_full_resync,
                    reply,
                })
                .await?
            }
        }
    }

    /// Enable or disable transient PTY output suppression while an opt-in server-side
    /// `PtyShellProber` step is executing.
    pub async fn set_probe_suppression(&self, active: bool) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::SetProbeSuppression {
                    client_id: *client_id,
                    active,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SetProbeSuppression {
                    active,
                    reply,
                })
                .await?
            }
        }
    }

    /// Inspect live metadata about the PTY's foreground process group leader.
    pub async fn foreground_process_info(&self) -> Result<Option<ForegroundProcessInfo>> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::ForegroundProcessInfo { reply }).await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::ForegroundProcessInfo {
                    reply,
                })
                .await?
            }
        }
    }

    /// Inspect a live immutable [`ScreenSnapshot`] of the session's server-side
    /// terminal mirror (`None` for non-PTY piped sessions).
    pub async fn snapshot_terminal(&self) -> Result<Option<ScreenSnapshot>> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::SnapshotTerminal { reply }).await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SnapshotTerminal { reply }).await?
            }
        }
    }

    /// Acknowledge all session output bytes strictly before `acked_offset`.
    pub async fn send_ack(&self, acked_offset: u64) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Ack {
                    client_id: *client_id,
                    acked_offset,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Ack {
                    acked_offset,
                    reply,
                })
                .await?
            }
        }
    }

    /// Resize the session's PTY (`WindowChange`).
    pub async fn resize(&self, size: WindowSize) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Resize {
                    client_id: *client_id,
                    size,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Resize { size, reply }).await?
            }
        }
    }

    /// Send a named signal (`SignalRequest`, e.g. `"INT"`, `"TERM"`, `"HUP"`).
    pub async fn send_signal(&self, signal: &str) -> Result<()> {
        let signal = signal.to_owned();
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Signal {
                    client_id: *client_id,
                    signal,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Signal { signal, reply }).await?
            }
        }
    }

    /// Cleanly detach from the session while leaving the session running.
    pub async fn detach(mut self) -> Result<()> {
        self.detached = true;
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(HolderCmd::Detach {
                        client_id: *client_id,
                        reply: Some(reply_tx),
                    })
                    .await;
                let _ = reply_rx.await;
                Ok(())
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                let _ = actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Detach { reply }).await;
                Ok(())
            }
        }
    }
}

impl SessionAttachment {
    /// Explicitly terminate the underlying session and its child process.
    pub async fn terminate(mut self) -> Result<()> {
        self.detached = true;
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::Terminate { reply }).await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Terminate { reply }).await?
            }
        }
    }
}
