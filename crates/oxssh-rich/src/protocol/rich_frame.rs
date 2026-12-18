use super::*;

impl RichFrame {
    /// Construct a version-1 frame with `flags = 0`.
    pub fn new(seq: u64, record: RichRecord) -> Self {
        Self {
            version: APP_TRANSPORT_VERSION,
            flags: 0,
            seq,
            record,
        }
    }

    /// Construct a version-1 frame with explicit flags.
    pub fn with_flags(seq: u64, flags: u16, record: RichRecord) -> Self {
        Self {
            version: APP_TRANSPORT_VERSION,
            flags,
            seq,
            record,
        }
    }
}
