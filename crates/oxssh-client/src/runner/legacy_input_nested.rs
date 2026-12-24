//! Nested-hop socket, timer, resize, and stdout sanitization helpers for [`Keyboard`].

use super::legacy_input::{Channel, InputOutcome, Keyboard};
use super::*;

impl Keyboard<'_> {
    pub(super) async fn init_nested(&mut self) {
        if !self.opts.allocate_pty {
            return;
        }
        let size = local_window_size().unwrap_or_default();
        let sock_res = self
            .nested
            .connect_socket_and_handshake(size, false, self.opts.nested_terminal_passthrough)
            .await;
        let _ = self.apply_nested_result(&sock_res);
        if self.nested.is_probe_enabled() && !self.nested.has_socket() && io::stdout().is_terminal()
        {
            let frame =
                self.nested
                    .emit_beacon_frame(size, false, self.opts.nested_terminal_passthrough);
            if !frame.is_empty() {
                let _ = write_local_stdout(&frame);
            }
        }
    }

    pub(super) const fn has_nested_socket(&self) -> bool {
        self.nested.has_socket()
    }

    pub(super) async fn recv_nested_socket_msg(&mut self) -> Option<AnsiExtMessage> {
        self.nested.recv_socket_msg().await
    }

    pub(super) fn handle_nested_socket_msg(&mut self, msg: AnsiExtMessage) -> Result<()> {
        let res = self.nested.handle_socket_message(msg);
        self.apply_nested_result(&res)
    }

    pub(super) fn next_nested_timer_deadline(&self) -> Option<Instant> {
        let nested_dl = self.nested.next_timer_deadline();
        let alert_dl = self
            .legacy_alert
            .as_ref()
            .and_then(crate::overlay_input::LegacyAlertState::next_deadline);
        [nested_dl, alert_dl].into_iter().flatten().min()
    }

    pub(super) async fn poll_nested_timers(
        &mut self,
        stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
        bytes_sent: &mut u64,
    ) -> Result<InputOutcome> {
        if let Some(ref mut alert) = self.legacy_alert {
            let res = alert.poll_timers_with_fallback(Instant::now(), self.predictor.as_mut());
            if !res.stdout_ansi.is_empty() {
                write_local_stdout(&res.stdout_ansi)?;
            }
            if !res.stderr_fallback.is_empty() {
                write_local_stderr(&res.stderr_fallback)?;
            }
            if res.reset_line_start {
                self.escapes.reset_line_start();
                if let Some(ctrl) = self.control {
                    ctrl.reset_line_start.store(true, Ordering::Release);
                }
            }
        }
        let out = self.nested.poll_timers();
        if !out.stdout_frames.is_empty() {
            write_local_stdout(&out.stdout_frames)?;
        }
        if !out.flushed_stdin.is_empty() {
            return self
                .process_clean_bytes(&out.flushed_stdin, stdin_rx, bytes_sent)
                .await;
        }
        Ok(InputOutcome::Continue)
    }

    pub(super) fn dismiss_alert_and_flash(&mut self) {
        if let Some(ref mut alert) = self.legacy_alert {
            let ansi = alert.dismiss(self.predictor.as_mut());
            if !ansi.is_empty() {
                let _ = write_local_stdout(&ansi);
            }
            if let Some(revert) = alert.revert_flash() {
                let _ = write_local_stdout(revert);
            }
        }
    }

    pub(super) fn finish_nested(&mut self) {
        self.dismiss_alert_and_flash();
        let frame = self.nested.take_session_end_frame();
        if !frame.is_empty() {
            let _ = write_local_stdout(&frame);
        }
    }

    pub(super) fn apply_nested_result(&mut self, res: &NestedStdinResult) -> Result<()> {
        if res.newly_hosted {
            self.dismiss_alert_and_flash();
            if let Some(pred) = self.predictor.as_mut() {
                let clear = pred.clear_predictions();
                if !clear.is_empty() {
                    write_local_stdout(&clear)?;
                }
            }
            self.predictor = None;
        }
        if !res.stdout_frames.is_empty() {
            write_local_stdout(&res.stdout_frames)?;
        }
        Ok(())
    }

    pub(super) fn on_resize(&mut self, size: WindowSize) {
        let telemetry = self.nested.on_resize(size);
        if !telemetry.is_empty() {
            let _ = write_local_stdout(&telemetry);
        }
        if let Some(pred) = &mut self.predictor {
            pred.on_resize(size);
        }
        if let Some(ref mut alert) = self.legacy_alert {
            let ansi = alert.on_resize(size, self.predictor.as_mut());
            if !ansi.is_empty() {
                let _ = write_local_stdout(&ansi);
            }
        }
    }

    pub(super) fn on_client_alert(&mut self, notice: &crate::forwards::ClientNotice) -> Result<()> {
        let title = sanitize_alert_text(&notice.title);
        let body = sanitize_alert_text(&notice.message);
        if self.nested.is_hosted() && self.nested.send_nested_alert(title.clone(), body.clone()) {
            return Ok(());
        }
        let allow_overlay =
            self.opts.allocate_pty && io::stdout().is_terminal() && !self.nested.is_hosted();
        let (stdout_ansi, stderr_fallback) = route_legacy_client_alert(
            allow_overlay,
            self.legacy_alert.as_mut(),
            self.predictor.as_mut(),
            title,
            body,
            Instant::now(),
        );
        if !stdout_ansi.is_empty() {
            write_local_stdout(&stdout_ansi)?;
        }
        if !stderr_fallback.is_empty() {
            write_local_stderr(&stderr_fallback)?;
        }
        Ok(())
    }

    pub(super) fn on_wire_input_sent(&mut self, bytes: &[u8]) {
        if matches!(self.channel, Channel::Ssh2(..)) {
            self.nested.on_target_input_sent_bytes(bytes);
        }
    }

    pub(super) fn on_stdout(&mut self, data: &[u8]) -> Result<()> {
        let clean_owned;
        let clean: &[u8] = if let Some(ref mut sanitizer) = self.stdout_sanitizer {
            let (stripped, _spoofed) = sanitizer.feed(data);
            clean_owned = stripped;
            &clean_owned
        } else {
            data
        };
        if clean.is_empty() {
            return Ok(());
        }
        if let Some(ref mut alert) = self.legacy_alert {
            let out = alert.on_stdout(clean, self.predictor.as_mut());
            if !out.is_empty() {
                write_local_stdout(&out)?;
            }
        } else if let Some(pred) = &mut self.predictor {
            let out = pred.on_server_output(clean);
            if !out.is_empty() {
                write_local_stdout(&out)?;
            }
        } else {
            write_local_stdout(clean)?;
        }
        let telemetry = self.nested.on_target_output(clean);
        if !telemetry.is_empty() {
            write_local_stdout(&telemetry)?;
        }
        Ok(())
    }

    pub(crate) fn sanitize_stderr_bytes(&mut self, data: &[u8]) -> Vec<u8> {
        if let Some(ref mut sanitizer) = self.stderr_sanitizer {
            sanitizer.feed(data).0
        } else {
            data.to_vec()
        }
    }

    pub(super) fn on_stderr(&mut self, data: &[u8]) -> Result<()> {
        let clean = self.sanitize_stderr_bytes(data);
        if !clean.is_empty() {
            write_local_stderr(&clean)?;
        }
        Ok(())
    }
}

pub(super) fn route_legacy_client_alert(
    allow_overlay: bool,
    legacy_alert: Option<&mut crate::overlay_input::LegacyAlertState>,
    predictor: Option<&mut LocalEchoPredictor>,
    title: String,
    body: String,
    now: Instant,
) -> (Vec<u8>, Vec<u8>) {
    if allow_overlay
        && let Some(alert) = legacy_alert
        && alert.can_render()
    {
        let ansi = alert.open_alert(title.clone(), body.clone(), true, now, predictor);
        if alert.has_active_or_pending() {
            return (ansi, Vec::new());
        }
        return (ansi, format!("\r\n[oxssh: {title}: {body}]\r\n").into_bytes());
    }
    (
        Vec::new(),
        format!("\r\n[oxssh: {title}: {body}]\r\n").into_bytes(),
    )
}
