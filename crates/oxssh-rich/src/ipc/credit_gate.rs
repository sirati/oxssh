use super::*;

impl CreditGate {
    /// Create a new `CreditGate`.
    ///
    /// If `max_credit > 0`, `available` is clamped to `max_credit` on every grant.
    /// If `max_credit == 0`, no local cap is applied beyond the peer's explicit grants.
    pub fn new(initial_credit: u64, max_credit: u64) -> Self {
        let clamped = if max_credit > 0 {
            initial_credit.min(max_credit)
        } else {
            initial_credit
        };
        Self {
            available: clamped,
            max_credit,
            total_granted: clamped,
            total_consumed: 0,
        }
    }

    /// Add `add_bytes` of credit granted by the peer, returning the updated balance.
    pub fn add_credit(&mut self, add_bytes: u64) -> u64 {
        self.total_granted = self.total_granted.saturating_add(add_bytes);
        let next = self.available.saturating_add(add_bytes);
        self.available = if self.max_credit > 0 {
            next.min(self.max_credit)
        } else {
            next
        };
        self.available
    }

    /// Returns `true` if `bytes` can currently be consumed without waiting for more credit.
    pub fn can_consume(&self, bytes: u64) -> bool {
        bytes <= self.available
    }

    /// Attempt to consume `bytes` of TX credit.
    pub fn try_consume(&mut self, bytes: u64) -> Result<()> {
        if bytes > self.available {
            return Err(RichError::InsufficientCredit {
                requested: bytes,
                available: self.available,
            });
        }
        self.available -= bytes;
        self.total_consumed = self.total_consumed.saturating_add(bytes);
        Ok(())
    }

    /// Currently available TX credit bytes.
    pub fn available(&self) -> u64 {
        self.available
    }

    /// Cumulative bytes granted over the lifetime of this gate.
    pub fn total_granted(&self) -> u64 {
        self.total_granted
    }

    /// Cumulative bytes consumed over the lifetime of this gate.
    pub fn total_consumed(&self) -> u64 {
        self.total_consumed
    }

    /// Capture an immutable [`CreditSnapshot`].
    pub fn snapshot(&self) -> CreditSnapshot {
        CreditSnapshot {
            available_bytes: self.available,
            total_granted_bytes: self.total_granted,
            total_consumed_bytes: self.total_consumed,
        }
    }
}
