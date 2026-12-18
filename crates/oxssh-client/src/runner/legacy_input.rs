//! Interactive keyboard handling shared by the SSH2 and SSH3 session loops.

use super::*;

pub(super) enum Channel<'a> {
    Ssh2(&'a Ssh2Client, &'a oxssh_ssh2::Ssh2SessionWriter),
    Ssh3(&'a Ssh3Client, &'a oxssh_ssh3::Ssh3SessionWriter),
}

impl Channel<'_> {
    async fn write(&self, data: Vec<u8>) -> Result<()> {
        match self {
            Self::Ssh2(_, writer) => writer.write_stdin(data).await,
            Self::Ssh3(_, writer) => writer.send_stdin(Bytes::from(data)).await,
        }
    }

    fn rtt_ms(&self) -> f64 {
        match self {
            Self::Ssh2(..) => 0.0,
            Self::Ssh3(client, _) => client.connection().rtt().as_secs_f64() * 1000.0,
        }
    }
}

pub(super) enum InputOutcome {
    Continue,
    WriteFailed,
    Disconnect,
}

pub(super) struct Keyboard<'a> {
    channel: Channel<'a>,
    opts: &'a PrimarySessionOptions,
    jumps: &'a [JumpConnectSpec],
    forwards: &'a ForwardRegistryHandle,
    control: Option<&'a Arc<StdinEscapeControl>>,
    chaff: Option<mpsc::Sender<Vec<u8>>>,
    escapes: EscapeProcessor,
    predictor: Option<LocalEchoPredictor>,
    input_seq: u64,
}

impl<'a> Keyboard<'a> {
    pub(super) fn new(
        channel: Channel<'a>,
        opts: &'a PrimarySessionOptions,
        jumps: &'a [JumpConnectSpec],
        forwards: &'a ForwardRegistryHandle,
        control: Option<&'a Arc<StdinEscapeControl>>,
        chaff: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Self {
        let size = if opts.allocate_pty {
            local_window_size().unwrap_or_default()
        } else {
            WindowSize::default()
        };
        Self {
            channel,
            opts,
            jumps,
            forwards,
            control,
            chaff,
            escapes: EscapeProcessor::new(opts.escape_char),
            predictor: build_local_echo_predictor(opts, size),
            input_seq: 1,
        }
    }

    pub(super) fn on_resize(&mut self, size: WindowSize) {
        if let Some(pred) = &mut self.predictor {
            pred.on_resize(size);
        }
    }

    pub(super) fn on_stdout(&mut self, data: &[u8]) -> Result<()> {
        if let Some(pred) = &mut self.predictor {
            let out = pred.on_server_output(data);
            if !out.is_empty() {
                write_local_stdout(&out)?;
            }
        } else {
            write_local_stdout(data)?;
        }
        Ok(())
    }

    fn status(&self) -> String {
        let active = self.predictor.is_some();
        match self.channel {
            Channel::Ssh2(client, _) => {
                format_ssh2_connection_status(client, self.opts, self.jumps, active)
            }
            Channel::Ssh3(client, _) => {
                format_ssh3_connection_status(client, self.opts, self.jumps, active)
            }
        }
    }

    fn toggle(&mut self, feature: EscapeFeature, enabled: Option<bool>) {
        let msg = toggle_predictor_only(&mut self.predictor, self.opts, feature, enabled);
        let _ = write_local_stderr(msg.as_bytes());
    }

    async fn suspend(&mut self) {
        {
            let _pause = self.control.map(|ctrl| EscapePauseGuard::enter(ctrl));
            suspend_client_tty();
        }
        self.escapes.reset_line_start();
        if let Ok(size) = local_window_size() {
            match self.channel {
                Channel::Ssh2(_, writer) => {
                    self.on_resize(size);
                    let _ = writer.window_change(size).await;
                }
                Channel::Ssh3(_, writer) => {
                    let _ = writer.window_change(size).await;
                }
            }
        }
    }

    pub(super) async fn handle(
        &mut self,
        bytes: Vec<u8>,
        stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
        bytes_sent: &mut u64,
    ) -> Result<InputOutcome> {
        if !self.opts.allocate_pty {
            *bytes_sent = bytes_sent.saturating_add(bytes.len() as u64);
            return Ok(if self.channel.write(bytes).await.is_err() {
                InputOutcome::WriteFailed
            } else {
                InputOutcome::Continue
            });
        }
        for event in self.escapes.feed(&bytes) {
            match event {
                EscapeEvent::ForwardBytes(data) => {
                    if let Some(pred) = &mut self.predictor {
                        let overlay =
                            pred.on_user_input(self.input_seq, &data, self.channel.rtt_ms(), 0.0);
                        self.input_seq = self.input_seq.saturating_add(1);
                        if !overlay.is_empty() {
                            write_local_stdout(&overlay)?;
                        }
                    }
                    if let Some(tx) = &self.chaff {
                        let _ = tx.send(data).await;
                    } else {
                        *bytes_sent = bytes_sent.saturating_add(data.len() as u64);
                        if self.channel.write(data).await.is_err() {
                            return Ok(InputOutcome::WriteFailed);
                        }
                    }
                }
                EscapeEvent::Disconnect => {
                    let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                    if let Channel::Ssh2(_, writer) = self.channel {
                        let _ =
                            tokio::time::timeout(Duration::from_millis(150), writer.close()).await;
                    }
                    return Ok(InputOutcome::Disconnect);
                }
                EscapeEvent::PrintHelp => {
                    let mut help = format_escape_help(self.opts.escape_char);
                    help.push_str(&self.status());
                    let _ = write_local_stderr(help.as_bytes());
                }
                EscapeEvent::ToggleStatsOverlay => {
                    let _ = write_local_stderr(self.status().as_bytes());
                }
                EscapeEvent::ToggleScreenDiff => self.toggle(EscapeFeature::ScreenDiff, None),
                EscapeEvent::TogglePredictiveEcho => {
                    self.toggle(EscapeFeature::PredictiveEcho, None)
                }
                EscapeEvent::ToggleShellAssist => self.toggle(EscapeFeature::ShellAssist, None),
                EscapeEvent::DisableAllEnhancements => self.toggle(EscapeFeature::All, Some(false)),
                EscapeEvent::ListForwards => {
                    let list =
                        tokio::time::timeout(Duration::from_secs(2), self.forwards.list_forwards())
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .unwrap_or_default();
                    let _ = write_local_stderr(format_active_forwards(&list).as_bytes());
                }
                EscapeEvent::Suspend => self.suspend().await,
                EscapeEvent::OpenCommandLine => {
                    if let Some((feature, enabled)) = handle_escape_command_line(
                        stdin_rx,
                        CommandTarget::Registry(self.forwards),
                        self.control,
                    )
                    .await
                    {
                        self.toggle(feature, enabled);
                    }
                    self.escapes.reset_line_start();
                }
            }
        }
        Ok(InputOutcome::Continue)
    }
}
