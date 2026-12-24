use super::*;

impl OxSessionWriter {
    pub fn set_priority(&self, priority: StreamPriority) {
        set_stream_priority(&self.send, priority);
    }

    pub async fn write_message(&mut self, msg: &OxMessage) -> Result<()> {
        write_message(&mut self.send, msg).await
    }

    pub async fn request_pty(
        &mut self,
        term: &str,
        size: WindowSize,
        modes: Vec<u8>,
    ) -> Result<()> {
        self.write_message(&OxMessage::PtyRequest {
            term: term.to_owned(),
            size,
            modes,
        })
        .await
    }

    pub async fn request_shell(&mut self) -> Result<()> {
        self.write_message(&OxMessage::ShellRequest).await
    }

    pub async fn request_exec(&mut self, command: &str) -> Result<()> {
        self.write_message(&OxMessage::ExecRequest {
            command: command.to_owned(),
        })
        .await
    }

    pub async fn request_subsystem(&mut self, name: &str) -> Result<()> {
        if name.eq_ignore_ascii_case("sftp") {
            self.set_priority(StreamPriority::Bulk);
        }
        self.write_message(&OxMessage::SubsystemRequest {
            name: name.to_owned(),
        })
        .await
    }

    pub async fn set_env(&mut self, key: &str, value: &str) -> Result<()> {
        self.write_message(&OxMessage::EnvRequest {
            key: key.to_owned(),
            value: value.to_owned(),
        })
        .await
    }

    pub async fn window_change(&mut self, size: WindowSize) -> Result<()> {
        self.write_message(&OxMessage::WindowChange { size }).await
    }

    pub async fn send_signal(&mut self, signal: &str) -> Result<()> {
        self.write_message(&OxMessage::SignalRequest {
            signal: signal.to_owned(),
        })
        .await
    }

    pub async fn send_input(&mut self, seq: u64, payload: Vec<u8>) -> Result<()> {
        self.write_message(&OxMessage::SessionInput { seq, payload })
            .await
    }

    pub async fn send_ack(&mut self, acked_offset: u64) -> Result<()> {
        self.write_message(&OxMessage::SessionAck { acked_offset })
            .await
    }

    /// Enable/disable opt-in virtual terminal screen-diff mode or request a full screen resync.
    pub async fn send_screen_diff_control(
        &mut self,
        enabled: bool,
        request_full_resync: bool,
    ) -> Result<()> {
        self.write_message(&OxMessage::ScreenDiffControl {
            enabled,
            request_full_resync,
        })
        .await
    }

    /// Configure opt-in remote shell completion / history assist (and nested passthrough).
    pub async fn send_shell_assist_config(
        &mut self,
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    ) -> Result<()> {
        self.write_message(&OxMessage::ShellAssistConfig {
            enabled,
            nested_passthrough,
            max_history,
        })
        .await
    }

    /// Request bounded on-demand shell/filesystem completion prefetch candidates from the server.
    pub async fn send_shell_assist_prefetch(
        &mut self,
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    ) -> Result<()> {
        self.write_message(&OxMessage::ShellAssistPrefetch {
            prefix,
            is_filepath,
            max_candidates,
            max_depth,
        })
        .await
    }

    /// Send an opaque `ShellAssistPayload` (e.g. `HistoryPageRequest` or `LinkMetricsHint`).
    pub async fn send_shell_assist_payload(
        &mut self,
        compressed_zstd: bool,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.write_message(&OxMessage::ShellAssistPayload {
            compressed_zstd,
            payload,
        })
        .await
    }

    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("session stream finish failed: {e}")))
    }

    /// Wait until the peer stops reading (`Ok(Some(code))`), finishes acknowledging a closed
    /// send half (`Ok(None)`), or the QUIC connection is lost (`Err(_)`).
    pub async fn stopped(
        &self,
    ) -> std::result::Result<Option<quinn::VarInt>, quinn::StoppedError> {
        self.send.stopped().await
    }

    /// Returns the peer's QUIC `STOP_SENDING` application error code when a stream
    /// write failed specifically because the peer stopped reading the send half.
    pub fn stopped_by_peer_code(err: &OxError) -> Option<quinn::VarInt> {
        let OxError::Io(io_err) = err else {
            return None;
        };
        match io_err
            .get_ref()
            .and_then(|source| source.downcast_ref::<quinn::WriteError>())
        {
            Some(quinn::WriteError::Stopped(code)) => Some(*code),
            _ => None,
        }
    }

    pub fn into_send_stream(self) -> quinn::SendStream {
        self.send
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_by_peer_code_matches_only_quinn_write_stopped() {
        let stopped_zero = OxError::Io(io::Error::from(quinn::WriteError::Stopped(
            quinn::VarInt::from_u32(0),
        )));
        assert_eq!(
            OxSessionWriter::stopped_by_peer_code(&stopped_zero),
            Some(quinn::VarInt::from_u32(0))
        );

        let stopped_seven = OxError::Io(io::Error::from(quinn::WriteError::Stopped(
            quinn::VarInt::from_u32(7),
        )));
        assert_eq!(
            OxSessionWriter::stopped_by_peer_code(&stopped_seven),
            Some(quinn::VarInt::from_u32(7))
        );

        let closed = OxError::Io(io::Error::from(quinn::WriteError::ClosedStream));
        assert_eq!(OxSessionWriter::stopped_by_peer_code(&closed), None);

        let lost = OxError::Io(io::Error::from(quinn::WriteError::ConnectionLost(
            quinn::ConnectionError::TimedOut,
        )));
        assert_eq!(OxSessionWriter::stopped_by_peer_code(&lost), None);

        let zero_rtt = OxError::Io(io::Error::from(quinn::WriteError::ZeroRttRejected));
        assert_eq!(OxSessionWriter::stopped_by_peer_code(&zero_rtt), None);

        assert_eq!(
            OxSessionWriter::stopped_by_peer_code(&OxError::Timeout("timeout".into())),
            None
        );
    }
}
