//! Lock-free latest-slot handoff for resumable forwarding leases.
//!
//! Delivers a replacement stream immediately to a parked waiter or retains only
//! the newest pending stream so rapid multi-generation reattachments never drop
//! the latest stream.

use tokio::sync::oneshot;

pub(super) struct LatestSlot<T> {
    waiter: Option<oneshot::Sender<T>>,
    pending: Option<T>,
}

impl<T> Default for LatestSlot<T> {
    fn default() -> Self {
        Self {
            waiter: None,
            pending: None,
        }
    }
}

impl<T> LatestSlot<T> {
    pub(super) fn new(initial: Option<T>) -> Self {
        Self {
            waiter: None,
            pending: initial,
        }
    }

    pub(super) fn deliver(&mut self, value: T) -> Option<T> {
        if let Some(waiter) = self.waiter.take() {
            match waiter.send(value) {
                Ok(()) => return None,
                Err(unsent) => return self.pending.replace(unsent),
            }
        }
        self.pending.replace(value)
    }

    pub(super) fn await_next(&mut self, reply: oneshot::Sender<T>) {
        if let Some(value) = self.pending.take() {
            if let Err(unsent) = reply.send(value) {
                self.pending = Some(unsent);
            }
        } else {
            self.waiter = Some(reply);
        }
    }

    pub(super) fn take_pending(&mut self) -> Option<T> {
        self.pending.take()
    }
}
