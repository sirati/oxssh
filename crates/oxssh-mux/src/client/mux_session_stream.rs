use super::*;

impl MuxSessionStream {
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Whether the master accepted and attached the requested `app_transport_sock`.
    pub fn rich_accepted(&self) -> bool {
        self.rich_accepted
    }

    /// Split into independent write (stdin/resize/signal) and read (stdout/stderr/exit) halves.
    pub fn split(self) -> (MuxSessionWriter, MuxSessionReader) {
        (self.writer, self.reader)
    }

    pub async fn send_stdin(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        self.writer.send_stdin(data).await
    }

    pub async fn send_stdin_eof(&mut self) -> Result<()> {
        self.writer.send_stdin_eof().await
    }

    pub async fn resize(&mut self, size: WindowSize) -> Result<()> {
        self.writer.resize(size).await
    }

    pub async fn send_signal(&mut self, signal: impl Into<String>) -> Result<()> {
        self.writer.send_signal(signal).await
    }

    pub async fn close(&mut self) -> Result<()> {
        self.writer.close().await
    }

    pub async fn recv(&mut self) -> Result<Option<MuxServerFrame>> {
        self.reader.recv().await
    }
}
