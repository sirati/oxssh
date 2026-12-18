use super::*;

impl StartupPermit {
    /// The peer bucket (`IPv4 /32` or `IPv6 /64`) this startup belongs to.
    #[inline]
    pub fn bucket(&self) -> PeerBucket {
        self.bucket
    }

    /// Explicitly release this startup slot (e.g. immediately after authentication succeeds).
    pub fn release(mut self) {
        self.release_inner();
    }

    pub(super) fn release_inner(&mut self) {
        if !self.released {
            self.released = true;
            let mut cur = self.active_global.load(Ordering::Acquire);
            while cur > 0 {
                match self.active_global.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            let _ = self.release_tx.send(self.bucket);
        }
    }
}

impl Drop for StartupPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}
