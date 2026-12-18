use super::*;

impl Ssh3TcpStream {
    pub(crate) fn new(channel_id: u64, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::with_lease(channel_id, send, recv, None)
    }

    pub(crate) fn with_lease(
        channel_id: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        lease: Option<Arc<ChannelLease>>,
    ) -> Self {
        Self {
            writer: Ssh3TcpWriter {
                channel_id,
                send,
                _lease: lease.clone(),
            },
            reader: Ssh3TcpReader {
                channel_id,
                recv,
                _lease: lease,
            },
        }
    }

    pub fn channel_id(&self) -> u64 {
        self.writer.channel_id
    }

    /// Send payload bytes framed as `SSH3_CHANNEL_DATA`.
    pub async fn send(&mut self, data: Bytes) -> Result<()> {
        self.writer.send(data).await
    }

    /// Receive the next payload chunk, or `Ok(None)` on clean EOF.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        self.reader.recv().await
    }

    /// Gracefully finish the outbound stream (sends QUIC FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }

    /// Split into independent lock-free writer and reader halves for full-duplex proxying.
    pub fn split(self) -> (Ssh3TcpWriter, Ssh3TcpReader) {
        (self.writer, self.reader)
    }
}
