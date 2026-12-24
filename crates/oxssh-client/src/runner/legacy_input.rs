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
    pub(super) channel: Channel<'a>,
    pub(super) opts: &'a PrimarySessionOptions,
    jumps: &'a [JumpConnectSpec],
    forwards: &'a ForwardRegistryHandle,
    pub(super) control: Option<&'a Arc<StdinEscapeControl>>,
    chaff: Option<mpsc::Sender<Vec<u8>>>,
    pub(super) escapes: EscapeProcessor,
    pub(super) predictor: Option<LocalEchoPredictor>,
    pub(super) nested: NestedHopClient,
    pub(super) legacy_alert: Option<crate::overlay_input::LegacyAlertState>,
    pub(super) stdout_sanitizer: Option<AnsiExtStreamParser>,
    pub(super) stderr_sanitizer: Option<AnsiExtStreamParser>,
    input_seq: u64,
}

impl<'a> Keyboard<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        channel: Channel<'a>,
        opts: &'a PrimarySessionOptions,
        jumps: &'a [JumpConnectSpec],
        forwards: &'a ForwardRegistryHandle,
        control: Option<&'a Arc<StdinEscapeControl>>,
        chaff: Option<mpsc::Sender<Vec<u8>>>,
        initial_rtt_ms: Option<u32>,
        end_guard: Arc<NestedEndGuard>,
        overlay_cleanup: Arc<OverlayCleanupFlags>,
    ) -> Self {
        let size = if opts.allocate_pty {
            local_window_size().unwrap_or_default()
        } else {
            WindowSize::default()
        };
        let probe_enabled =
            should_probe_nested_apc(opts.allocate_pty, opts.nested_terminal_passthrough);
        let is_tmux = std::env::var_os("TMUX").is_some();
        let stdout_sanitizer = (opts.allocate_pty || io::stdout().is_terminal())
            .then(|| AnsiExtStreamParser::new(true));
        let stderr_sanitizer = (opts.allocate_pty || io::stderr().is_terminal())
            .then(|| AnsiExtStreamParser::new(true));
        let legacy_alert = opts
            .allocate_pty
            .then(|| crate::overlay_input::LegacyAlertState::new(size, overlay_cleanup));
        Self {
            channel,
            opts,
            jumps,
            forwards,
            control,
            chaff,
            escapes: EscapeProcessor::new(opts.escape_char),
            predictor: build_local_echo_predictor(opts, size),
            nested: NestedHopClient::new(probe_enabled, is_tmux, size, initial_rtt_ms, end_guard),
            legacy_alert,
            stdout_sanitizer,
            stderr_sanitizer,
            input_seq: 1,
        }
    }

    fn status(&self) -> String {
        let active = self.predictor.is_some();
        let hosted = self.nested.is_hosted();
        match self.channel {
            Channel::Ssh2(client, _) => {
                format_ssh2_connection_status(client, self.opts, self.jumps, active, hosted)
            }
            Channel::Ssh3(client, _) => {
                format_ssh3_connection_status(client, self.opts, self.jumps, active, hosted)
            }
        }
    }

    fn toggle(&mut self, feature: EscapeFeature, enabled: Option<bool>) {
        if self.nested.is_hosted()
            && feature == EscapeFeature::PredictiveEcho
            && enabled != Some(false)
        {
            let _ = write_local_stderr(
                b"\r\n[oxssh: predictive local echo is delegated to outer OxSSH client]\r\n",
            );
            return;
        }
        let msg = toggle_predictor_only(&mut self.predictor, self.opts, feature, enabled);
        let _ = write_local_stderr(msg.as_bytes());
    }

    async fn suspend(&mut self) {
        self.dismiss_alert_and_flash();
        {
            let _pause = self.control.map(|ctrl| EscapePauseGuard::enter(ctrl));
            suspend_client_tty();
        }
        self.escapes.reset_line_start();
        if let Ok(size) = local_window_size() {
            self.on_resize(size);
            match self.channel {
                Channel::Ssh2(_, writer) => {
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
        let filtered = self.nested.filter_stdin(&bytes);
        self.apply_nested_result(&filtered)?;
        if filtered.consumed_control_frame && filtered.clean_bytes.is_empty() {
            if self.escapes.at_line_start()
                && let Some(ctrl) = self.control
            {
                ctrl.reset_line_start.store(true, Ordering::Release);
            }
            return Ok(InputOutcome::Continue);
        }
        let clean_bytes = if let Some(ref mut alert) = self.legacy_alert
            && alert.has_active_or_pending()
        {
            let routed =
                alert.filter_input(&filtered.clean_bytes, Instant::now(), self.predictor.as_mut());
            if !routed.stdout_ansi.is_empty() {
                write_local_stdout(&routed.stdout_ansi)?;
            }
            if !routed.stderr_fallback.is_empty() {
                write_local_stderr(&routed.stderr_fallback)?;
            }
            if routed.reset_escape_line_start {
                self.escapes.reset_line_start();
                if let Some(ctrl) = self.control {
                    ctrl.reset_line_start.store(true, Ordering::Release);
                }
            }
            routed.remaining
        } else {
            filtered.clean_bytes
        };
        self.process_clean_bytes(&clean_bytes, stdin_rx, bytes_sent)
            .await
    }

    pub(super) async fn process_clean_bytes(
        &mut self,
        clean_bytes: &[u8],
        stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
        bytes_sent: &mut u64,
    ) -> Result<InputOutcome> {
        for event in self.escapes.feed(clean_bytes) {
            match event {
                EscapeEvent::ForwardBytes(data) => {
                    if !self.nested.should_defer_local_predict()
                        && let Some(pred) = &mut self.predictor
                    {
                        let overlay =
                            pred.on_user_input(self.input_seq, &data, self.channel.rtt_ms(), 0.0);
                        self.input_seq = self.input_seq.saturating_add(1);
                        if !overlay.is_empty() {
                            write_local_stdout(&overlay)?;
                        }
                    }
                    if let Channel::Ssh3(..) = self.channel {
                        let rtt_ms = self.channel.rtt_ms().round().clamp(0.0, 10_000.0) as u32;
                        let frame = self.nested.on_transport_metrics(rtt_ms, 0);
                        if !frame.is_empty() {
                            write_local_stdout(&frame)?;
                        }
                    }
                    if let Some(tx) = &self.chaff {
                        let _ = tx.send(data).await;
                    } else {
                        self.on_wire_input_sent(&data);
                        *bytes_sent = bytes_sent.saturating_add(data.len() as u64);
                        if self.channel.write(data).await.is_err() {
                            return Ok(InputOutcome::WriteFailed);
                        }
                    }
                }
                EscapeEvent::Disconnect => {
                    self.dismiss_alert_and_flash();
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
                    help.push_str(&forward_help(self.forwards, self.opts));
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
                    let _ = write_local_stderr(forward_help(self.forwards, self.opts).as_bytes());
                }
                EscapeEvent::Suspend => self.suspend().await,
                EscapeEvent::OpenCommandLine => {
                    self.dismiss_alert_and_flash();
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
