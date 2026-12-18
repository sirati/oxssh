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

    pub fn into_send_stream(self) -> quinn::SendStream {
        self.send
    }
}
