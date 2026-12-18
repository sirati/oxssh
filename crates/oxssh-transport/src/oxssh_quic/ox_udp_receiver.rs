use super::*;

impl OxUdpReceiver {
    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    /// Receive the next `(peer_addr, payload)` datagram from either QUIC datagrams or stream fallback.
    pub async fn recv(&mut self) -> Option<(String, Vec<u8>)> {
        self.rx.recv().await
    }

    pub fn close(&self) {
        let _ = self.stop_tx.send(true);
        self.demux.unregister_nonblocking(self.channel_id);
    }
}

impl Drop for OxUdpReceiver {
    fn drop(&mut self) {
        self.close();
    }
}
