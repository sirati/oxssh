use super::*;

impl Drop for UdpMuxGuard {
    fn drop(&mut self) {
        self.supervisors.stop();
        let pool = self.pool.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = pool.shutdown().await;
            });
        }
    }
}
