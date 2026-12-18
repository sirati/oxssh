use super::*;

impl OxTunnelChannel {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }

    pub async fn send_packet(&mut self, payload: Vec<u8>) -> Result<()> {
        write_message(&mut self.send, &OxMessage::TunnelPacket { payload }).await
    }

    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>> {
        match read_message(&mut self.recv).await {
            Ok(OxMessage::TunnelPacket { payload }) => Ok(Some(payload)),
            Ok(_) => Ok(None),
            Err(OxError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}
