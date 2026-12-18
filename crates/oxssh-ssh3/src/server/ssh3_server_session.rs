use super::*;

impl Ssh3ServerSession {
    pub(crate) fn new(
        channel_id: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        lease: Option<Arc<ChannelLease>>,
    ) -> Self {
        Self {
            writer: Ssh3ServerSessionWriter {
                channel_id,
                send,
                _lease: lease.clone(),
            },
            reader: Ssh3ServerSessionReader {
                channel_id,
                recv,
                _lease: lease,
            },
        }
    }

    pub fn channel_id(&self) -> u64 {
        self.writer.channel_id
    }

    pub async fn recv_message(&mut self) -> Result<Option<Ssh3ChannelMessage>> {
        self.reader.recv_message().await
    }

    pub async fn send_stdout(&mut self, data: Bytes) -> Result<()> {
        self.writer.send_stdout(data).await
    }

    pub async fn send_stderr(&mut self, data: Bytes) -> Result<()> {
        self.writer.send_stderr(data).await
    }

    pub async fn send_exit_status(&mut self, exit_status: u32) -> Result<()> {
        self.writer.send_exit_status(exit_status).await
    }

    pub async fn send_exit_signal(
        &mut self,
        signal_name: &str,
        core_dumped: bool,
        error_message: &str,
        language_tag: &str,
    ) -> Result<()> {
        self.writer
            .send_exit_signal(signal_name, core_dumped, error_message, language_tag)
            .await
    }

    pub fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }

    /// Split into independent lock-free writer and reader halves.
    pub fn split(self) -> (Ssh3ServerSessionWriter, Ssh3ServerSessionReader) {
        (self.writer, self.reader)
    }
}
