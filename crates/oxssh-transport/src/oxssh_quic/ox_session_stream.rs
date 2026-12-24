use super::*;

impl OxSessionStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            writer: OxSessionWriter { send },
            reader: OxSessionReader { recv },
        }
    }

    pub fn set_priority(&self, priority: StreamPriority) {
        self.writer.set_priority(priority);
    }

    pub async fn write_message(&mut self, msg: &OxMessage) -> Result<()> {
        self.writer.write_message(msg).await
    }

    pub async fn recv_message(&mut self) -> Result<Option<OxMessage>> {
        self.reader.recv_message().await
    }

    pub async fn request_pty(
        &mut self,
        term: &str,
        size: WindowSize,
        modes: Vec<u8>,
    ) -> Result<()> {
        self.writer.request_pty(term, size, modes).await
    }

    pub async fn request_shell(&mut self) -> Result<()> {
        self.writer.request_shell().await
    }

    pub async fn request_exec(&mut self, command: &str) -> Result<()> {
        self.writer.request_exec(command).await
    }

    pub async fn request_subsystem(&mut self, name: &str) -> Result<()> {
        self.writer.request_subsystem(name).await
    }

    pub async fn set_env(&mut self, key: &str, value: &str) -> Result<()> {
        self.writer.set_env(key, value).await
    }

    pub async fn window_change(&mut self, size: WindowSize) -> Result<()> {
        self.writer.window_change(size).await
    }

    pub async fn send_signal(&mut self, signal: &str) -> Result<()> {
        self.writer.send_signal(signal).await
    }

    pub async fn send_input(&mut self, seq: u64, payload: Vec<u8>) -> Result<()> {
        self.writer.send_input(seq, payload).await
    }

    pub async fn send_ack(&mut self, acked_offset: u64) -> Result<()> {
        self.writer.send_ack(acked_offset).await
    }

    /// Enable/disable opt-in virtual terminal screen-diff mode or request a full screen resync.
    pub async fn send_screen_diff_control(
        &mut self,
        enabled: bool,
        request_full_resync: bool,
    ) -> Result<()> {
        self.writer
            .send_screen_diff_control(enabled, request_full_resync)
            .await
    }

    /// Configure opt-in remote shell completion / history assist (and nested passthrough).
    pub async fn send_shell_assist_config(
        &mut self,
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    ) -> Result<()> {
        self.writer
            .send_shell_assist_config(enabled, nested_passthrough, max_history)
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
        self.writer
            .send_shell_assist_prefetch(prefix, is_filepath, max_candidates, max_depth)
            .await
    }

    /// Send an opaque `ShellAssistPayload` (e.g. `NestedHostConfig`, `HistoryPageRequest`, or `LinkMetricsHint`).
    pub async fn send_shell_assist_payload(
        &mut self,
        compressed_zstd: bool,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.writer
            .send_shell_assist_payload(compressed_zstd, payload)
            .await
    }

    pub fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }

    /// Split into independent lock-free writer and reader halves.
    pub fn split(self) -> (OxSessionWriter, OxSessionReader) {
        (self.writer, self.reader)
    }

    /// Unwrap into raw QUIC streams (e.g. for direct SFTP byte-stream subsystems).
    pub fn into_raw_streams(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.writer.send, self.reader.recv)
    }
}

/// Incoming reverse-forwarded TCP stream accepted from the server (`-R`).
#[derive(Debug)]
pub struct OxReverseTcpStream {
    pub bound_host: String,
    pub bound_port: u16,
    pub peer_host: String,
    pub peer_port: u16,
    pub stream: OxByteStream,
}

impl OxReverseTcpListener {
    pub fn bind_host(&self) -> &str {
        &self.bind_host
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    pub async fn accept(&mut self) -> Option<OxReverseTcpStream> {
        self.rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<OxReverseTcpStream> {
        self.rx
    }

    pub async fn cancel(self) -> Result<()> {
        self.client
            .cancel_reverse_tcp(&self.bind_host, self.bound_port)
            .await
    }
}
