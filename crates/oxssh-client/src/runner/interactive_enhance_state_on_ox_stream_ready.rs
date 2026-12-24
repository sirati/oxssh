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
        let sz = local_window_size().unwrap_or_default();
        self.prepare_nested_host_before_launch(client, opts, sz)
            .await;

        if is_reconnect_or_resume || !self.initial_stream_configured {
            self.send_stream_controls(client, stream, opts, is_reconnect_or_resume)
                .await;
        }

        // Fallback APC beacon (strictly when OXSSH_NESTED_SOCK is absent and --nested-passthrough is on).
        if self.nested_client.is_probe_enabled()
            && !self.nested_client.has_socket()
            && io::stdout().is_terminal()
        {
            let frame = self.nested_client.emit_beacon_frame(
                sz,
                self.shell_assist_enabled && caps.shell_assist,
                self.nested_passthrough_enabled,
            );
            if !frame.is_empty() {
                let _ = write_local_stdout(&frame);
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
        let telemetry = self.nested_client.on_resize(size);
        if !telemetry.is_empty() {
            let _ = write_local_stdout(&telemetry);
        }
        if let Some(ref mut mirror) = self.local_viewport_mirror {
            mirror.resize(size);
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
        self.overlay_drag.reset();
        let had_active_overlay = self.has_active_overlay();
        if !self.screen_diff_active {
            if let Some(ref mirror) = self.local_viewport_mirror {
                if had_active_overlay && let Some(ref mut dec) = self.screen_decoder {
                    let ansi = dec.apply_local_snapshot_update(
                        mirror.snapshot(),
                        Vec::new(),
                        false,
                        false,
                        !mirror.primary_relative_mode(),
                        &[],
                    );
                    let _ = self.write_overlay_ansi(&ansi);
                } else if self.screen_decoder.is_some() {
                    self.screen_decoder = Some(mirror.to_screen_decoder());
                }
            } else if let Some(ref mut dec) = self.screen_decoder {
                dec.resize(size);
            }
        } else if let Some(ref mut dec) = self.screen_decoder {
            dec.resize(size);
        }
        if had_active_overlay && !self.has_active_overlay() {
            self.clear_dropped_overlay_state();
        }
        self.sync_overlay_cleanup_flags();
    }

    pub(super) fn on_remote_stdout(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let clean_owned;
        let clean: &[u8] = if let Some(ref mut sanitizer) = self.stdout_sanitizer {
            let (stripped, _spoofed) = sanitizer.feed(bytes);
            clean_owned = stripped;
            &clean_owned
        } else {
            bytes
        };
        if clean.is_empty() {
            return Ok(());
        }
        if let Some(ref mut mirror) = self.shell_mirror {
            mirror.feed(clean);
            self.shell_mirror_has_output = true;
            if let Some(ref mut rl) = self.local_readline {
                let snap = mirror.snapshot();
                rl.sync_from_snapshot(&snap);
            }
        }
        if !self.screen_diff_active && self.has_active_overlay() {
            let ansi = if let (Some(mirror), Some(dec)) = (
                self.local_viewport_mirror.as_mut(),
                self.screen_decoder.as_mut(),
            ) {
                mirror.feed_with_overlay(clean, dec)
            } else {
                Vec::new()
            };
            if let Some(ref mut pred) = self.predictor {
                let out = pred.on_server_output_with_overlay(clean, &ansi);
                if !out.is_empty() {
                    write_local_stdout(&out)?;
                }
            } else if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
            if !self.has_active_overlay() {
                self.clear_dropped_overlay_state();
            }
            self.sync_overlay_cleanup_flags();
        } else {
            if let Some(ref mut mirror) = self.local_viewport_mirror {
                mirror.feed(clean);
            }
            if let Some(ref mut pred) = self.predictor {
                let out = pred.on_server_output(clean);
                if !out.is_empty() {
                    write_local_stdout(&out)?;
                }
            } else {
                write_local_stdout(clean)?;
            }
        }
        let telemetry = self.nested_client.on_target_output(clean);
        if !telemetry.is_empty() {
            write_local_stdout(&telemetry)?;
        }
        Ok(())
    }

    pub(super) fn sanitize_remote_stderr(&mut self, bytes: &[u8]) -> Vec<u8> {
        if let Some(ref mut sanitizer) = self.stderr_sanitizer {
            sanitizer.feed(bytes).0
        } else {
            bytes.to_vec()
        }
    }

    pub(super) fn on_remote_stderr(&mut self, bytes: &[u8]) -> Result<()> {
        let clean = self.sanitize_remote_stderr(bytes);
        if !clean.is_empty() {
            write_local_stderr(&clean)?;
        }
        Ok(())
    }

    pub(super) fn on_screen_diff_bytes(&mut self, raw: &[u8]) -> Result<bool> {
        let overlay_was_active = self.has_active_overlay();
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
        let overlay_active = overlay_was_active || dec.has_active_overlay();
        let clean_snap = overlay_active.then(|| dec.snapshot().clone());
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
        if let Some(ref mut pred) = self.predictor {
            let out = if let Some(ref snap) = clean_snap {
                pred.on_server_snapshot_with_overlay(snap, &rendered)
            } else if !rendered.is_empty() {
                pred.on_server_output(&rendered)
            } else {
                Vec::new()
            };
            if !out.is_empty() {
                write_local_stdout(&out)?;
            }
        } else if !rendered.is_empty() {
            write_local_stdout(&rendered)?;
        }
        if self.nested_client.is_hosted()
            && let Some(ref dec) = self.screen_decoder
            && dec.is_initialized()
        {
            let telemetry = self.nested_client.on_target_snapshot(dec.snapshot());
            if !telemetry.is_empty() {
                write_local_stdout(&telemetry)?;
            }
        }
        if overlay_was_active && !self.has_active_overlay() {
            self.clear_dropped_overlay_state();
            self.sync_overlay_cleanup_flags();
        } else if self.has_active_overlay() {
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
            if let Some(ref mut mirror) = self.local_viewport_mirror {
                mirror.feed(&to_write);
            }
            write_local_stderr(&to_write)?;
        } else {
            write_local_stderr(notice_bytes)?;
        }
        Ok(())
    }
}
