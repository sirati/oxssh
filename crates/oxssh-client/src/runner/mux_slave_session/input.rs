//! Slave-side terminal input, nested coordination, stdout sanitization, and ControlMaster escapes.

use super::*;

pub(super) struct MuxKeyboard<'a> {
    pub(super) client: &'a ControlClient,
    pub(super) control_path: &'a Path,
    pub(super) host: &'a str,
    pub(super) escape_char: EscapeChar,
    pub(super) control: Option<&'a Arc<StdinEscapeControl>>,
    pub(super) escapes: &'a mut EscapeProcessor,
    pub(super) writer: &'a mut oxssh_mux::MuxSessionWriter,
    pub(super) nested: &'a mut NestedHopClient,
}

fn raw_passthrough_notice() {
    let _ = write_local_stderr(
        b"\r\n[oxssh: multiplexed ControlMaster channel already uses raw passthrough]\r\n",
    );
}

pub(crate) fn sanitize_mux_stdout_bytes(
    data: &[u8],
    sanitizer: &mut Option<AnsiExtStreamParser>,
    nested: &mut NestedHopClient,
) -> (Vec<u8>, Vec<u8>) {
    let clean = if let Some(san) = sanitizer.as_mut() {
        let (stripped, _spoofed) = san.feed(data);
        stripped
    } else {
        data.to_vec()
    };
    if clean.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let telemetry = nested.on_target_output(&clean);
    (clean, telemetry)
}

pub(crate) fn new_mux_sanitizers(
    allocate_pty: bool,
) -> (Option<AnsiExtStreamParser>, Option<AnsiExtStreamParser>) {
    (
        (allocate_pty || io::stdout().is_terminal()).then(|| AnsiExtStreamParser::new(true)),
        (allocate_pty || io::stderr().is_terminal()).then(|| AnsiExtStreamParser::new(true)),
    )
}

pub(crate) fn sanitize_mux_stderr_bytes(
    data: &[u8],
    sanitizer: &mut Option<AnsiExtStreamParser>,
) -> Vec<u8> {
    if let Some(san) = sanitizer.as_mut() {
        san.feed(data).0
    } else {
        data.to_vec()
    }
}

pub(super) fn sanitize_and_emit_mux_stderr(
    data: &[u8],
    sanitizer: &mut Option<AnsiExtStreamParser>,
) -> Result<()> {
    let clean = sanitize_mux_stderr_bytes(data, sanitizer);
    if !clean.is_empty() {
        write_local_stderr(&clean)?;
    }
    Ok(())
}

pub(super) fn sanitize_and_emit_mux_stdout(
    data: &[u8],
    sanitizer: &mut Option<AnsiExtStreamParser>,
    nested: &mut NestedHopClient,
) -> Result<()> {
    let (clean, telemetry) = sanitize_mux_stdout_bytes(data, sanitizer, nested);
    if !clean.is_empty() {
        write_local_stdout(&clean)?;
    }
    if !telemetry.is_empty() {
        write_local_stdout(&telemetry)?;
    }
    Ok(())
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
        if with_help {
            self.list_forwards().await;
        }
    }

    async fn list_forwards(&self) {
        let Ok(Ok(list)) =
            tokio::time::timeout(Duration::from_millis(300), self.client.list_forwards()).await
        else {
            let _ = write_local_stderr(b"Master forwards unavailable\r\n");
            return;
        };
        let mut out = format!("Master forwards ({})\r\n", list.len());
        for item in list {
            out.push_str(&forward_line(item.id, &item.spec, &item.bound_addr, None));
        }
        let _ = write_local_stderr(out.as_bytes());
    }

    async fn send(&mut self, data: Vec<u8>, allocate_pty: bool, bytes_sent: &mut u64) -> InputOutcome {
        if allocate_pty {
            self.nested.on_target_input_sent_bytes(&data);
        }
        *bytes_sent = bytes_sent.saturating_add(data.len() as u64);
        if self.writer.send_stdin(data).await.is_err() {
            InputOutcome::WriteFailed
        } else {
            InputOutcome::Continue
        }
    }

    pub(super) async fn handle_clean(
        &mut self,
        clean_bytes: &[u8],
        stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
        bytes_sent: &mut u64,
    ) -> InputOutcome {
        for event in self.escapes.feed(clean_bytes) {
            match event {
                EscapeEvent::ForwardBytes(data) => {
                    if let outcome @ InputOutcome::WriteFailed =
                        self.send(data, true, bytes_sent).await
                    {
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
                        let telemetry = self.nested.on_resize(size);
                        if !telemetry.is_empty() {
                            let _ = write_local_stdout(&telemetry);
                        }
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

    pub(super) async fn handle(
        &mut self,
        bytes: Vec<u8>,
        allocate_pty: bool,
        stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
        bytes_sent: &mut u64,
    ) -> InputOutcome {
        if !allocate_pty {
            return self.send(bytes, false, bytes_sent).await;
        }
        let filtered = self.nested.filter_stdin(&bytes);
        if !filtered.stdout_frames.is_empty() {
            let _ = write_local_stdout(&filtered.stdout_frames);
        }
        if filtered.consumed_control_frame && filtered.clean_bytes.is_empty() {
            if self.escapes.at_line_start()
                && let Some(ctrl) = self.control
            {
                ctrl.reset_line_start.store(true, Ordering::Release);
            }
            return InputOutcome::Continue;
        }
        self.handle_clean(&filtered.clean_bytes, stdin_rx, bytes_sent)
            .await
    }
}

pub(super) async fn run_mux_subsystem_transfer(
    session: oxssh_mux::MuxSessionStream,
    stdin_null: bool,
) -> Result<i32> {
    let (mut writer, mut reader) = session.split();
    let upload = async {
        if !stdin_null {
            let mut rx = spawn_stdin_reader(EscapeChar::None).rx;
            while let Some(StdinChunk::Data(bytes)) = rx.recv().await {
                writer.send_stdin(bytes).await?;
            }
        }
        writer.send_stdin_eof().await
    };
    let download = async {
        use tokio::io::AsyncWriteExt;
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let mut err_san = io::stderr().is_terminal().then(|| AnsiExtStreamParser::new(true));
        let mut code = 0;
        while let Some(frame) = reader.recv().await? {
            match frame {
                MuxServerFrame::Stdout(data) => {
                    stdout.write_all(&data).await?;
                    stdout.flush().await?;
                }
                MuxServerFrame::Stderr(data) => {
                    let clean = sanitize_mux_stderr_bytes(&data, &mut err_san);
                    if !clean.is_empty() {
                        stderr.write_all(&clean).await?;
                        stderr.flush().await?;
                    }
                }
                MuxServerFrame::ExitStatus { code: c } => code = c,
                MuxServerFrame::ExitSignal { signal, .. } => code = signal_exit_code(&signal),
                MuxServerFrame::Error { message } => return Err(OxError::Transport(message)),
                MuxServerFrame::Eof => {
                    if let Some(tail) = err_san.as_mut().map(AnsiExtStreamParser::flush_pending_if_unconfirmed)
                        && !tail.is_empty()
                    {
                        stderr.write_all(&tail).await?;
                        stderr.flush().await?;
                    }
                    return Ok(code);
                }
            }
        }
        Err(OxError::Transport("control master closed during subsystem transfer".into()))
    };
    tokio::pin!(download);
    tokio::select! {
        result = &mut download => result,
        result = upload => { result?; download.await }
    }
}

pub(super) async fn init_mux_nested(
    nested: &mut NestedHopClient,
    allocate_pty: bool,
    init_size: WindowSize,
    nested_passthrough: bool,
) {
    if !allocate_pty {
        return;
    }
    let sock_res = nested
        .connect_socket_and_handshake(init_size, false, nested_passthrough)
        .await;
    if !sock_res.stdout_frames.is_empty() {
        let _ = write_local_stdout(&sock_res.stdout_frames);
    }
    if nested.is_probe_enabled() && !nested.has_socket() && io::stdout().is_terminal() {
        let frame = nested.emit_beacon_frame(init_size, false, nested_passthrough);
        if !frame.is_empty() {
            let _ = write_local_stdout(&frame);
        }
    }
}
