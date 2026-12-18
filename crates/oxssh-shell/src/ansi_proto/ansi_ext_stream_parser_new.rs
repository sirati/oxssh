use super::*;

impl Default for AnsiExtStreamParser {
    fn default() -> Self {
        Self::new(false)
    }
}

impl AnsiExtStreamParser {
    /// Create a new streaming parser. Interception is disabled unless `intercept_enabled == true`.
    #[must_use]
    pub fn new(intercept_enabled: bool) -> Self {
        Self {
            intercept_enabled,
            state: ParserState::Ground,
            pending_raw: Vec::new(),
            dcs_inner: Vec::new(),
            dcs_confirmed_oxssh: false,
            malformed_frames: 0,
            oversized_frames: 0,
        }
    }

    /// Returns whether APC frame interception is currently enabled.
    #[must_use]
    pub const fn intercept_enabled(&self) -> bool {
        self.intercept_enabled
    }

    /// Enable or disable APC interception, flushing any buffered partial bytes
    /// if disabling mid-sequence.
    pub fn set_intercept_enabled(&mut self, enabled: bool) -> Vec<u8> {
        self.intercept_enabled = enabled;
        if !enabled {
            self.flush_pending()
        } else {
            Vec::new()
        }
    }

    /// Flush any incomplete buffered candidate bytes as clean terminal output
    /// and reset the parser to `ParserState::Ground`.
    pub fn flush_pending(&mut self) -> Vec<u8> {
        self.state = ParserState::Ground;
        self.dcs_inner.clear();
        self.dcs_confirmed_oxssh = false;
        std::mem::take(&mut self.pending_raw)
    }

    /// Number of malformed or CRC-failed OXSSH frames rejected so far.
    #[must_use]
    pub const fn malformed_frames(&self) -> u64 {
        self.malformed_frames
    }

    /// Number of oversized OXSSH frames aborted so far.
    #[must_use]
    pub const fn oversized_frames(&self) -> u64 {
        self.oversized_frames
    }

    /// Feed a chunk of terminal bytes, returning `(clean_terminal_bytes, decoded_messages)`.
    ///
    /// When `intercept_enabled == false`, returns `(input.to_vec(), Vec::new())` untouched.
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<AnsiExtMessage>) {
        if !self.intercept_enabled {
            if self.pending_raw.is_empty() {
                return (input.to_vec(), Vec::new());
            }
            let mut out = self.flush_pending();
            out.extend_from_slice(input);
            return (out, Vec::new());
        }

        let mut clean = Vec::with_capacity(input.len());
        let mut messages = Vec::new();

        for &byte in input {
            self.step(byte, &mut clean, &mut messages);
        }

        (clean, messages)
    }

    pub(super) fn reset_discard(&mut self) {
        self.pending_raw.clear();
        self.dcs_inner.clear();
        self.dcs_confirmed_oxssh = false;
        self.state = ParserState::Ground;
    }

    pub(super) fn flush_to_clean(&mut self, clean: &mut Vec<u8>) {
        clean.extend_from_slice(&self.pending_raw);
        self.reset_discard();
    }
}
