//! Slave-side terminal input and local ControlMaster escape commands.

use super::*;

pub(super) struct MuxKeyboard<'a> {
    pub(super) client: &'a ControlClient,
    pub(super) control_path: &'a Path,
    pub(super) host: &'a str,
    pub(super) escape_char: EscapeChar,
    pub(super) control: Option<&'a Arc<StdinEscapeControl>>,
    pub(super) escapes: &'a mut EscapeProcessor,
    pub(super) writer: &'a mut oxssh_mux::MuxSessionWriter,
}

fn raw_passthrough_notice() {
    let _ = write_local_stderr(
        b"\r\n[oxssh: multiplexed ControlMaster channel already uses raw passthrough]\r\n",
    );
}

impl MuxKeyboard<'_> {
    async fn print_status(&self, with_help: bool) {
        let check = tokio::time::timeout(Duration::from_millis(300), self.client.check())
            .await
            .ok()
            .and_then(|r| r.ok());
        let mut text = if with_help {
            format_escape_help(self.escape_char)
        } else {
            String::new()
        };
        text.push_str(&format_mux_slave_connection_status(
            self.host,
            self.control_path,
            check.as_ref(),
        ));
        let _ = write_local_stderr(text.as_bytes());
    }

    async fn list_forwards(&self) {
        let list = tokio::time::timeout(Duration::from_secs(2), self.client.list_forwards())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let mut out = if list.is_empty() {
            "No active forwarded connections.\r\n".to_owned()
        } else {
            "Master active forwards:\r\n".to_owned()
        };
        for item in list {
            out.push_str(&format!(
                "  #{} {} (bound: {})\r\n",
                item.id,
                format_forward_spec(&item.spec),
                item.bound_addr
            ));
        }
        let _ = write_local_stderr(out.as_bytes());
    }

    async fn send(&mut self, data: Vec<u8>, bytes_sent: &mut u64) -> InputOutcome {
        *bytes_sent = bytes_sent.saturating_add(data.len() as u64);
        if self.writer.send_stdin(data).await.is_err() {
            InputOutcome::WriteFailed
        } else {
            InputOutcome::Continue
        }
    }

    pub(super) async fn handle(
        &mut self,
        bytes: Vec<u8>,
        allocate_pty: bool,
        stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
        bytes_sent: &mut u64,
    ) -> InputOutcome {
        if !allocate_pty {
            return self.send(bytes, bytes_sent).await;
        }
        for event in self.escapes.feed(&bytes) {
            match event {
                EscapeEvent::ForwardBytes(data) => {
                    if let outcome @ InputOutcome::WriteFailed = self.send(data, bytes_sent).await {
                        return outcome;
                    }
                }
                EscapeEvent::Disconnect => {
                    let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                    let _ =
                        tokio::time::timeout(Duration::from_millis(150), self.writer.close()).await;
                    return InputOutcome::Disconnect;
                }
                EscapeEvent::PrintHelp => self.print_status(true).await,
                EscapeEvent::ToggleStatsOverlay => self.print_status(false).await,
                EscapeEvent::ToggleScreenDiff
                | EscapeEvent::TogglePredictiveEcho
                | EscapeEvent::ToggleShellAssist
                | EscapeEvent::DisableAllEnhancements => raw_passthrough_notice(),
                EscapeEvent::ListForwards => self.list_forwards().await,
                EscapeEvent::Suspend => {
                    {
                        let _pause = self.control.map(|ctrl| EscapePauseGuard::enter(ctrl));
                        suspend_client_tty();
                    }
                    self.escapes.reset_line_start();
                    if let Ok(size) = local_window_size() {
                        let _ = self.writer.resize(size).await;
                    }
                }
                EscapeEvent::OpenCommandLine => {
                    if handle_escape_command_line(
                        stdin_rx,
                        CommandTarget::ControlClient(self.client),
                        self.control,
                    )
                    .await
                    .is_some()
                    {
                        raw_passthrough_notice();
                    }
                    self.escapes.reset_line_start();
                }
            }
        }
        InputOutcome::Continue
    }
}
