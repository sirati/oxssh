use super::*;

impl Default for StreamingSignalScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSignalScanner {
    /// Construct a fresh streaming scanner in ground state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: 0,
            buf: [0; 16],
            len: 0,
            osc_len: 0,
            sync_mode_2026: false,
        }
    }

    /// Current authoritative DEC Mode 2026 boolean state (used for `DECRQM ?2026$p` replies).
    #[must_use]
    pub const fn is_sync_mode_2026_active(&self) -> bool {
        self.sync_mode_2026
    }

    /// Returns the exact `DECRQM` reply bytes (`\x1b[?2026;1$y` when active, `\x1b[?2026;2$y` when idle).
    #[must_use]
    pub const fn decrqm_2026_reply(&self) -> &'static [u8] {
        if self.sync_mode_2026 {
            DECRQM_2026_ACTIVE_REPLY
        } else {
            DECRQM_2026_IDLE_REPLY
        }
    }

    /// Scan `bytes` in a single linear pass, updating internal parser state for split sequences.
    pub fn scan(&mut self, bytes: &[u8]) -> ChunkSignals {
        let mut sig = ChunkSignals {
            min_cup_row: u16::MAX,
            ..Default::default()
        };

        for &b in bytes {
            match self.state {
                0 => {
                    if b == 0x1b {
                        self.state = 1;
                    }
                }
                1 => {
                    if b == b'[' {
                        self.state = 2;
                        self.len = 0;
                    } else if b == b'P' {
                        // DCS (used by iTerm2 Synchronized Updates `\x1bP=1s\x1b\\` / `=2s`).
                        self.state = 3;
                        self.len = 0;
                    } else if b == b']' {
                        // OSC (e.g. prompt window title `\x1b]0;user@host: path\x07`).
                        self.state = 5;
                        self.osc_len = 0;
                    } else if b == 0x1b {
                        self.state = 1;
                    } else {
                        self.state = 0;
                    }
                }
                2 => {
                    if (0x40..=0x7e).contains(&b) {
                        let params = &self.buf[..usize::from(self.len)];
                        sig.csi_count += 1;
                        classify_csi(params, b, &mut self.sync_mode_2026, &mut sig);
                        self.state = 0;
                        self.len = 0;
                    } else if b == 0x1b {
                        self.state = 1;
                        self.len = 0;
                    } else if usize::from(self.len) < self.buf.len() {
                        self.buf[usize::from(self.len)] = b;
                        self.len += 1;
                    } else {
                        self.state = 0;
                        self.len = 0;
                    }
                }
                3 => {
                    if b == 0x1b {
                        self.state = 4;
                    } else if b == 0x07 {
                        self.classify_dcs(&mut sig);
                        self.state = 0;
                        self.len = 0;
                    } else if usize::from(self.len) < self.buf.len() {
                        self.buf[usize::from(self.len)] = b;
                        self.len += 1;
                    }
                }
                4 => {
                    // State 4: ESC inside DCS; expect `\` (ST) to complete DCS.
                    if b == b'\\' {
                        self.classify_dcs(&mut sig);
                        self.state = 0;
                        self.len = 0;
                    } else if b == b'[' {
                        self.state = 2;
                        self.len = 0;
                    } else if b == b']' {
                        self.state = 5;
                        self.osc_len = 0;
                    } else if b == 0x1b {
                        self.state = 1;
                        self.len = 0;
                    } else {
                        self.state = 0;
                        self.len = 0;
                    }
                }
                5 => {
                    // State 5: OSC body; terminated by BEL (`\x07`), ST (`\x1b\\`), CAN/SUB, or cap.
                    if b == 0x07 || b == 0x18 || b == 0x1a {
                        self.state = 0;
                        self.osc_len = 0;
                    } else if b == 0x1b {
                        self.state = 6;
                    } else if self.osc_len < MAX_OSC_TRACK_LEN {
                        self.osc_len += 1;
                    } else {
                        self.state = 0;
                        self.osc_len = 0;
                    }
                }
                _ => {
                    // State 6: ESC inside OSC; expect `\` (ST) to complete OSC.
                    self.osc_len = 0;
                    if b == b'\\' {
                        self.state = 0;
                    } else if b == b'[' {
                        self.state = 2;
                        self.len = 0;
                    } else if b == b'P' {
                        self.state = 3;
                        self.len = 0;
                    } else if b == b']' {
                        self.state = 5;
                    } else if b == 0x1b {
                        self.state = 1;
                    } else {
                        self.state = 0;
                    }
                }
            }
        }

        sig.sync_active_at_end = self.sync_mode_2026;
        sig.has_incomplete_tail = self.state != 0 || ends_with_incomplete_utf8(bytes);
        sig
    }

    #[inline]
    pub(super) fn classify_dcs(&mut self, sig: &mut ChunkSignals) {
        let body = &self.buf[..usize::from(self.len)];
        if body == b"=1s" {
            sig.has_sync_begin = true;
            self.sync_mode_2026 = true;
        } else if body == b"=2s" {
            sig.has_sync_end = true;
            self.sync_mode_2026 = false;
        }
    }
}
