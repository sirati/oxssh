use super::*;

impl SessionHolder {
    pub(super) fn info(&self) -> SessionInfo {
        let idle_secs = if !self.attached.is_empty() {
            0
        } else {
            self.detached_since
                .map_or(0, |since| since.elapsed().as_secs())
        };
        SessionInfo {
            owner: self.config.owner.clone(),
            session_id: self.config.session_id,
            name: self.config.name.clone(),
            attached: !self.attached.is_empty(),
            idle_secs,
            command: self.config.command_label.clone(),
            current_offset: self.ring.next_offset(),
            ring_base_offset: self.ring.base_offset(),
            last_input_seq: self.last_input_seq,
            exited: if self.exit_announced {
                self.child_exit_code
            } else {
                None
            },
            ipc_path: self.ipc_path.clone(),
            direct_endpoint: self.direct_endpoint,
        }
    }

    pub(super) fn emit_motion_frame(&mut self, offset: u64, frame: MotionDiffFrame) {
        self.screen_diff_generation = self.screen_diff_generation.saturating_add(1);
        let chunk = ScreenDiffChunk {
            offset,
            generation: self.screen_diff_generation,
            full_resync: frame.full_resync,
            payload: frame.encode(),
        };
        self.push_event_matching(SessionEvent::ScreenDiff(chunk), |c| c.screen_diff);
    }

    pub(super) fn emit_motion_frame_to_client(
        &mut self,
        client_id: u64,
        offset: u64,
        frame: MotionDiffFrame,
    ) {
        self.screen_diff_generation = self.screen_diff_generation.saturating_add(1);
        let chunk = ScreenDiffChunk {
            offset,
            generation: self.screen_diff_generation,
            full_resync: frame.full_resync,
            payload: frame.encode(),
        };
        self.push_event_matching(SessionEvent::ScreenDiff(chunk), |c| {
            c.client_id == client_id && c.screen_diff
        });
    }

    pub(super) fn emit_full_resync_screen_diff(&mut self) {
        if !self.has_screen_diff_client() {
            return;
        }
        let Some(ref mut engine) = self.screen_engine else {
            return;
        };
        let frame = engine.render_full_resync_motion_frame();
        if let Some(ref mut coalescer) = self.frame_coalescer {
            coalescer.on_flush_at(Instant::now());
        }
        let offset = self.ring.next_offset();
        self.emit_motion_frame(offset, frame);
    }

    pub(super) fn emit_full_resync_screen_diff_to_client(&mut self, client_id: u64) {
        if !self.attached.get(&client_id).is_some_and(|c| c.screen_diff) {
            return;
        }
        let Some(ref mut engine) = self.screen_engine else {
            return;
        };
        let frame = engine.render_full_resync_motion_frame();
        if let Some(ref mut coalescer) = self.frame_coalescer {
            coalescer.on_flush_at(Instant::now());
        }
        let offset = self.ring.next_offset();
        self.emit_motion_frame_to_client(client_id, offset, frame);
    }

    pub(super) fn flush_pending_screen_diff(&mut self, now: Instant) {
        if !self.has_screen_diff_client() {
            return;
        }
        let frame = self
            .screen_engine
            .as_mut()
            .and_then(ScreenDiffEngine::render_motion_frame);
        if let Some(ref mut coalescer) = self.frame_coalescer {
            coalescer.on_flush_at(now);
        }
        if let Some(frame) = frame {
            let offset = self.ring.next_offset();
            self.emit_motion_frame(offset, frame);
        }
    }

    pub(super) fn on_process_output(
        &mut self,
        is_stderr: bool,
        data: Vec<u8>,
        stdin_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        if data.is_empty() {
            return;
        }
        let probe_suppressed = !is_stderr && self.has_probe_suppressed_client();
        if probe_suppressed {
            // Keep the server virtual terminal mirror up to date while hiding transient probe
            // bytes from `OutputRingBuffer` / `stderr_spans` and from client terminals,
            // delivering raw bytes solely to probing `ShellAssistController` attachments.
            if let Some(ref mut engine) = self.screen_engine {
                engine.feed_pty_output(&data);
                let _ = engine.take_oxssh_ext_bytes();
            }
            self.pending_frame_deadline = None;
            self.push_event_matching(SessionEvent::ProbePtyBytes(data), |c| c.probe_suppressed);
            return;
        }

        let start = self.ring.push(&data);
        let end = self.ring.next_offset();

        // Trim evicted stderr spans.
        let base = self.ring.base_offset();
        while let Some(&(s_start, s_end)) = self.stderr_spans.front() {
            if s_end <= base {
                self.stderr_spans.pop_front();
            } else if s_start < base {
                if let Some(front) = self.stderr_spans.front_mut() {
                    front.0 = base;
                }
                break;
            } else {
                break;
            }
        }
        if is_stderr {
            if let Some(back) = self.stderr_spans.back_mut()
                && back.1 == start
            {
                back.1 = end;
            } else {
                self.stderr_spans.push_back((start, end));
            }
        }

        let any_screen_diff = !is_stderr && self.has_screen_diff_client();
        let any_raw = is_stderr || self.has_raw_client();
        let auto_reply_decrqm = !is_stderr && (self.attached.is_empty() || !self.has_raw_client());

        if !is_stderr && self.screen_engine.is_some() {
            let now = Instant::now();
            let (decision, decrqm_reply) = match self.frame_coalescer.as_mut() {
                Some(coalescer) => {
                    let d = coalescer.on_chunk_at(now, &data);
                    let r = coalescer.take_decrqm_2026_reply();
                    (d, r)
                }
                None => (FrameDecision::EmitNow, None),
            };

            if auto_reply_decrqm && let Some(reply) = decrqm_reply {
                let _ = stdin_tx.try_send(reply.to_vec());
            }

            match decision {
                FrameDecision::FlushPrevThenHold(wait) => {
                    // Flush the completed PREVIOUS frame before feeding the new frame's chunk!
                    if any_screen_diff {
                        let prev_frame = self
                            .screen_engine
                            .as_mut()
                            .and_then(ScreenDiffEngine::render_motion_frame);
                        if let Some(frame) = prev_frame {
                            self.emit_motion_frame(start, frame);
                        }
                    }
                    if let Some(ref mut engine) = self.screen_engine {
                        engine.feed_pty_output(&data);
                    }
                    self.pending_frame_deadline = if self.has_screen_diff_client() {
                        Some(tokio::time::Instant::from_std(now) + wait)
                    } else {
                        None
                    };
                }
                FrameDecision::EmitNow => {
                    if let Some(ref mut engine) = self.screen_engine {
                        engine.feed_pty_output(&data);
                    }
                    self.pending_frame_deadline = None;
                    if any_screen_diff {
                        self.flush_pending_screen_diff(now);
                    }
                }
                FrameDecision::HoldUntil(wait) => {
                    if let Some(ref mut engine) = self.screen_engine {
                        engine.feed_pty_output(&data);
                    }
                    self.pending_frame_deadline = if self.has_screen_diff_client() {
                        Some(tokio::time::Instant::from_std(now) + wait)
                    } else {
                        None
                    };
                }
            }

            if let Some(ref mut engine) = self.screen_engine {
                let oxssh_ext = engine.take_oxssh_ext_bytes();
                if !oxssh_ext.is_empty() && any_screen_diff {
                    self.push_event_matching(SessionEvent::ProbePtyBytes(oxssh_ext), |c| {
                        c.screen_diff && !c.probe_suppressed
                    });
                }
            }
        }

        if any_raw {
            // Default-OFF raw byte-exact passthrough delivered to non-screen_diff clients
            // (and stderr delivered to all attached clients).
            let chunk = SessionDataChunk {
                offset: start,
                is_stderr,
                payload: data,
            };
            self.push_event_matching(SessionEvent::Data(chunk), |c| is_stderr || !c.screen_diff);
        }
    }

    pub(super) fn announce_exit(&mut self) {
        self.exit_announced = true;
        if let Some(code) = self.child_exit_code {
            let delivered_ids = self.push_event_matching(SessionEvent::ExitStatus(code), |_| true);
            for cid in delivered_ids {
                if let Some(client) = self.attached.get_mut(&cid) {
                    client.exit_delivered = true;
                }
            }
        }
    }
}
