use super::*;

impl OxUdpSender {
    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    /// Send a UDP datagram payload (optionally tagged with `peer_addr`), choosing QUIC datagram
    /// or reliable stream fallback automatically based on `conn.max_datagram_size()`.
    ///
    /// Unreliable QUIC datagrams explicitly suppress outer redundancy duplication (`1x` only)
    /// so UDP tunnels let the tunneled UDP protocol handle its own drops without wasted duplication.
    pub async fn send(&self, peer_addr: impl Into<String>, payload: Vec<u8>) -> Result<()> {
        let msg = OxMessage::UdpDatagram {
            channel_id: self.channel_id,
            peer_addr: peer_addr.into(),
            payload,
        };
        let encoded = encode_payload(&msg)?;
        if let Some(max_dgram) = self.conn.max_datagram_size()
            && encoded.len() <= max_dgram
        {
            if let Some(ref sock_rx) = self.adaptive_socket
                && let Some(sock) = sock_rx.borrow().as_ref()
            {
                sock.suppress_next_datagram_duplication(encoded.len());
            }
            match self.conn.send_datagram(Bytes::from(encoded)) {
                Ok(()) => return Ok(()),
                Err(quinn::SendDatagramError::TooLarge)
                | Err(quinn::SendDatagramError::UnsupportedByPeer)
                | Err(quinn::SendDatagramError::Disabled) => {
                    // Fall through to reliable stream fallback.
                }
                Err(quinn::SendDatagramError::ConnectionLost(e)) => {
                    return Err(OxError::Transport(format!("QUIC connection lost: {e}")));
                }
            }
        }
        self.fallback_tx
            .send(msg)
            .await
            .map_err(|_| OxError::Transport("UDP fallback stream closed".into()))
    }
}
