use super::*;

impl DualServer {
    /// Immediately stop accepting new TCP and UDP connections and release listening sockets so a
    /// successor `oxsshd` can bind the exact same port right away, WITHOUT disconnecting already
    /// active SSHv2 sessions.
    pub async fn stop_accepting(&mut self) {
        let _ = self.stop_accept_tx.send(true);
        if let Some(ep) = self.quic_endpoint.take() {
            ep.close(0u32.into(), b"server stopping listeners");
        }
        self.adaptive_socket = None;
        if let Some(bridge) = self.mux_bridge.take() {
            let _ = bridge.shutdown().await;
        }
        for t in self.accept_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }

    /// Stop accepting new connections immediately (freeing listening ports), allow active SSHv2
    /// sessions up to `ssh2_drain_timeout` to finish cleanly without resetting their TCP streams,
    /// and then cleanly disconnect any remaining sessions and shut down.
    pub async fn shutdown_with_ssh2_drain(mut self, ssh2_drain_timeout: Duration) {
        self.stop_accepting().await;

        if !ssh2_drain_timeout.is_zero() && self.active_ssh2_connections() > 0 {
            let mut rx = self.active_ssh2_rx.clone();
            let _ = tokio::time::timeout(ssh2_drain_timeout, async {
                while *rx.borrow() > 0 {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }

        let _ = self.force_disconnect_tx.send(true);
        for t in self.aux_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.ddos.shutdown().await;
    }

    /// Gracefully shut down UDP/TCP listeners, QUIC endpoint, `MuxServerBridge`, and `DdosActor`.
    pub async fn shutdown(self) {
        self.shutdown_with_ssh2_drain(Duration::ZERO).await;
    }
}

impl Drop for DualServer {
    fn drop(&mut self) {
        let _ = self.stop_accept_tx.send(true);
        let _ = self.force_disconnect_tx.send(true);
        if let Some(ref ep) = self.quic_endpoint {
            ep.close(0u32.into(), b"server dropped");
        }
    }
}
