use super::*;

impl InteractiveEnhanceState {
    pub(super) async fn on_ox_stream_ready(
        &mut self,
        client: &OxQuicClient,
        stream: &mut OxSessionStream,
        opts: &PrimarySessionOptions,
        is_reconnect_or_resume: bool,
    ) {
        if !opts.allocate_pty {
            return;
        }
        let caps = client.capabilities();

        // 1. Opt-in double-sided terminal ScreenDiff negotiation (honoring live user toggles!).
        if self.screen_diff_mode != ScreenDiffMode::No && caps.screen_diff {
            let should_enable = match self.screen_diff_mode {
                ScreenDiffMode::No => false,
                ScreenDiffMode::Yes => true,
                ScreenDiffMode::Auto => {
                    if self.screen_diff_active {
                        true
                    } else {
                        let m = *client.flaky_metrics().borrow();
                        m.srtt_ms >= SCREEN_DIFF_AUTO_RTT_MS
                            || m.raw_loss_rate >= SCREEN_DIFF_AUTO_LOSS_RATE
                    }
                }
            };
            if should_enable {
                if self.screen_decoder.is_none() {
                    self.screen_decoder = Some(ClientScreenDecoder::new(
                        local_window_size().unwrap_or_default(),
                    ));
                }
                if stream
                    .send_screen_diff_control(true, is_reconnect_or_resume)
                    .await
                    .is_ok()
                {
                    self.screen_diff_active = true;
                    if let Some(ref mut rl) = self.local_readline {
                        rl.set_screen_diff_active(true);
                    }
                }
            }
        } else {
            self.screen_diff_active = false;
        }

        // 2. Opt-in Bash/Zsh ShellAssist & NestedTerminalPassthrough configuration
        //    (honoring live user toggles across reconnects!).
        if self.shell_assist_enabled || self.nested_passthrough_enabled {
            let max_history = self.shell_assist_max_history.min(u32::MAX as usize) as u32;
            let _ = stream
                .send_shell_assist_config(
                    self.shell_assist_enabled,
                    self.nested_passthrough_enabled,
                    max_history,
                )
                .await;

            if let Some(ref mut rl) = self.local_readline
                && caps.shell_assist
            {
                rl.set_server_confirmed(true);
            }
        }

        // 3. Emit nested `ClientBeacon` once when explicitly opted into NestedTerminalPassthrough
        //    on an interactive stdout TTY.
        if self.nested_passthrough_enabled && !self.beacon_sent && io::stdout().is_terminal() {
            let sz = local_window_size().unwrap_or_default();
            let beacon = AnsiExtMessage::ClientBeacon {
                protocol_version: ANSI_EXT_PROTOCOL_VERSION,
                session_nonce: self.nested_session_nonce,
                advertised_cols: sz.cols.clamp(1, u32::from(u16::MAX)) as u16,
                advertised_rows: sz.rows.clamp(1, u32::from(u16::MAX)) as u16,
                shell_assist_opt_in: self.shell_assist_enabled,
                nested_passthrough_opt_in: true,
                hop_depth: 1,
            };
            if let Ok(frame) = encode_nested_frame(&beacon, self.is_tmux) {
                let _ = write_local_stdout(&frame);
                self.beacon_sent = true;
            }
        }

        let yn = |b: bool| if b { "yes" } else { "no" };
        if self.screen_diff_mode != ScreenDiffMode::No
            || self.predict_mode != PredictiveEchoConfigMode::No
            || self.shell_assist_enabled
            || self.nested_passthrough_enabled
        {
            diag_debug1!(
                "Interactive enhancements: ScreenDiff={} (active={}), PredictiveEcho={}, ShellAssist={} (server={}), NestedPassthrough={}.",
                self.screen_diff_mode,
                yn(self.screen_diff_active),
                self.predict_mode,
                yn(self.shell_assist_enabled),
                yn(caps.shell_assist),
                yn(self.nested_passthrough_enabled)
            );
        } else {
            diag_debug2!(
                "Interactive enhancements: ScreenDiff=no, PredictiveEcho=no, ShellAssist=no (default passthrough)."
            );
        }
    }

    pub(super) fn on_resize(&mut self, size: WindowSize) {
        if let Some(ref mut dec) = self.screen_decoder {
            dec.resize(size);
        }
        if let Some(ref mut pred) = self.predictor {
            pred.on_resize(size);
        }
        if let Some(ref mut rl) = self.local_readline {
            rl.set_term_cols(size.cols.clamp(1, u32::from(u16::MAX)) as u16);
        }
        if let Some(ref mut mirror) = self.shell_mirror {
            mirror.resize(size);
        }
    }

    pub(super) fn on_remote_stdout(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if let Some(ref mut mirror) = self.shell_mirror {
            mirror.feed(bytes);
            self.shell_mirror_has_output = true;
            if let Some(ref mut rl) = self.local_readline {
                let snap = mirror.snapshot();
                rl.sync_from_snapshot(&snap);
            }
        }
        if let Some(ref mut pred) = self.predictor {
            let out = pred.on_server_output(bytes);
            if !out.is_empty() {
                write_local_stdout(&out)?;
            }
        } else {
            write_local_stdout(bytes)?;
        }
        Ok(())
    }

    pub(super) fn on_screen_diff_bytes(&mut self, raw: &[u8]) -> Result<bool> {
        let dec = self.screen_decoder.get_or_insert_with(|| {
            ClientScreenDecoder::new(local_window_size().unwrap_or_default())
        });
        let rendered = match dec.decode_bytes(raw) {
            Ok(bytes) => bytes,
            Err(e) => {
                warn!(error = %e, "failed to decode ScreenDiffFrame; requesting full resync");
                return Ok(false);
            }
        };
        let re_overlay = if let Some(ref mut rl) = self.local_readline {
            rl.sync_from_snapshot(dec.snapshot());
            if !rendered.is_empty() {
                rl.render_overlay_after_remote_diff()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if !rendered.is_empty() {
            if let Some(ref mut pred) = self.predictor {
                let out = pred.on_server_output(&rendered);
                if !out.is_empty() {
                    write_local_stdout(&out)?;
                }
            } else {
                write_local_stdout(&rendered)?;
            }
        }
        if self.has_active_overlay() {
            self.sync_overlay_cleanup_flags();
        }
        if !re_overlay.is_empty() {
            self.write_local_readline_render(&re_overlay)?;
        }
        Ok(true)
    }

    pub(super) fn write_local_readline_render(&mut self, render: &[u8]) -> Result<()> {
        if render.is_empty() {
            return Ok(());
        }
        let to_write = if let Some(ref mut pred) = self.predictor {
            pred.on_local_passthrough(render)
        } else {
            render.to_vec()
        };
        if let Some(ref mut dec) = self.screen_decoder {
            dec.note_local_output(&to_write);
        }
        write_local_stdout(&to_write)?;
        Ok(())
    }

    /// Write a formatted broadcast system notice to stderr without corrupting cursor state
    /// when `--screen-diff`, `--predict`, or `--shell-assist` is active on a shared TTY.
    pub(super) fn write_system_notice_stderr(&mut self, notice_bytes: &[u8]) -> Result<()> {
        if notice_bytes.is_empty() {
            return Ok(());
        }
        if self.active_overlay_kind() == Some(OverlayKind::HelpModal) {
            let _ = self.dismiss_floating_overlay();
        }
        if io::stderr().is_terminal() {
            let to_write = if let Some(ref mut pred) = self.predictor {
                pred.on_local_passthrough(notice_bytes)
            } else {
                notice_bytes.to_vec()
            };
            if let Some(ref mut dec) = self.screen_decoder {
                dec.note_local_output(&to_write);
            }
            if let Some(ref mut mirror) = self.shell_mirror {
                mirror.feed(&to_write);
                self.shell_mirror_has_output = true;
            }
            write_local_stderr(&to_write)?;
        } else {
            write_local_stderr(notice_bytes)?;
        }
        Ok(())
    }

    pub(super) fn has_pending_tab(&self) -> bool {
        self.local_readline
            .as_ref()
            .is_some_and(LocalReadline::has_pending_tab)
    }

    pub(super) fn fallback_pending_tab_to_remote(&mut self) -> Result<Vec<u8>> {
        let Some(ref mut rl) = self.local_readline else {
            return Ok(Vec::new());
        };
        let action = rl.fallback_pending_tab_to_remote(!self.screen_diff_active);
        if !action.local_render.is_empty() {
            self.write_local_readline_render(&action.local_render)?;
        }
        Ok(action.wire_bytes)
    }
}
