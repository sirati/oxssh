use super::*;

impl Ssh3Session {
    pub(super) fn spawn(
        channel_id: u64,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) -> Self {
        let (write_tx, mut write_rx) = mpsc::channel::<SessionWriteCmd>(128);
        let (event_tx, event_rx) = mpsc::channel::<Ssh3SessionEvent>(256);
        let (exit_tx, exit_rx) = watch::channel::<Option<Ssh3ExitInfo>>(None);

        // Single-owner outbound writer actor.
        tokio::spawn(async move {
            while let Some(cmd) = write_rx.recv().await {
                match cmd {
                    SessionWriteCmd::Message { msg, ack } => {
                        let res = match msg.encode_to_bytes() {
                            Ok(bytes) => send.write_all(&bytes).await.map_err(|e| {
                                OxError::Transport(format!("SSH3 session write failed: {e}"))
                            }),
                            Err(e) => Err(e),
                        };
                        let ok = res.is_ok();
                        let _ = ack.send(res);
                        if !ok {
                            break;
                        }
                    }
                    SessionWriteCmd::Eof { ack } => {
                        let res = send.finish().map_err(|e| {
                            OxError::Transport(format!("SSH3 session finish failed: {e}"))
                        });
                        let _ = ack.send(res);
                        break;
                    }
                }
            }
        });

        // Single-owner inbound reader actor.
        tokio::spawn(async move {
            loop {
                match Ssh3ChannelMessage::read_async(&mut recv).await {
                    Ok(Some(Ssh3ChannelMessage::Data(data))) => {
                        if event_tx.send(Ssh3SessionEvent::Stdout(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ssh3ChannelMessage::ExtendedData { data_type, data })) => {
                        let ev = if data_type == SSH3_EXTENDED_DATA_STDERR {
                            Ssh3SessionEvent::Stderr(data)
                        } else {
                            Ssh3SessionEvent::Stdout(data)
                        };
                        if event_tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ssh3ChannelMessage::Request { request, .. })) => match request {
                        Ssh3ChannelRequest::ExitStatus { exit_status } => {
                            let _ = exit_tx.send(Some(Ssh3ExitInfo::Status(exit_status)));
                            if event_tx
                                .send(Ssh3SessionEvent::ExitStatus(exit_status))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ssh3ChannelRequest::ExitSignal {
                            signal_name,
                            core_dumped,
                            error_message,
                            language_tag,
                        } => {
                            let _ = exit_tx.send(Some(Ssh3ExitInfo::Signal {
                                signal_name: signal_name.clone(),
                                core_dumped,
                                error_message: error_message.clone(),
                                language_tag: language_tag.clone(),
                            }));
                            if event_tx
                                .send(Ssh3SessionEvent::ExitSignal {
                                    signal_name,
                                    core_dumped,
                                    error_message,
                                    language_tag,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => {}
                    },
                    Ok(None) => {
                        let _ = event_tx.send(Ssh3SessionEvent::Eof).await;
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, channel_id, "SSH3 session read ended");
                        let _ = event_tx.send(Ssh3SessionEvent::Eof).await;
                        break;
                    }
                }
            }
        });

        Self {
            writer: Ssh3SessionWriter {
                channel_id,
                tx: write_tx,
            },
            reader: Ssh3SessionReader {
                channel_id,
                event_rx,
                exit_rx,
            },
        }
    }

    pub fn channel_id(&self) -> u64 {
        self.writer.channel_id
    }

    pub async fn request_pty(&self, term: &str, size: WindowSize, modes: Bytes) -> Result<()> {
        self.writer.request_pty(term, size, modes).await
    }

    pub async fn request_shell(&self) -> Result<()> {
        self.writer.request_shell().await
    }

    pub async fn request_exec(&self, command: &str) -> Result<()> {
        self.writer.request_exec(command).await
    }

    pub async fn request_subsystem(&self, name: &str) -> Result<()> {
        self.writer.request_subsystem(name).await
    }

    pub async fn set_env(&self, name: &str, value: &str) -> Result<()> {
        self.writer.set_env(name, value).await
    }

    pub async fn window_change(&self, size: WindowSize) -> Result<()> {
        self.writer.window_change(size).await
    }

    pub async fn send_signal(&self, signal_name: &str) -> Result<()> {
        self.writer.send_signal(signal_name).await
    }

    pub async fn request_agent_forwarding(&self) -> Result<()> {
        self.writer.request_agent_forwarding().await
    }

    pub async fn send_stdin(&self, data: Bytes) -> Result<()> {
        self.writer.send_stdin(data).await
    }

    pub async fn send_eof(&self) -> Result<()> {
        self.writer.send_eof().await
    }

    pub async fn recv_event(&mut self) -> Option<Ssh3SessionEvent> {
        self.reader.recv_event().await
    }

    pub fn exit_info(&self) -> Option<Ssh3ExitInfo> {
        self.reader.exit_info()
    }

    /// Split into independent lock-free writer (cloneable) and reader halves.
    pub fn split(self) -> (Ssh3SessionWriter, Ssh3SessionReader) {
        (self.writer, self.reader)
    }
}
