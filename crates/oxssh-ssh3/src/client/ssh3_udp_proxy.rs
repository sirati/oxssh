use super::*;

impl Ssh3UdpProxy {
    /// Local loopback UDP socket address to dial from the second-hop QUIC/SSH3 client.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Underlying SSH3 `direct-udp` QUIC channel ID.
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Stop the UDP ProxyJump bridge cleanly.
    pub fn shutdown(self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for Ssh3UdpProxy {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}
