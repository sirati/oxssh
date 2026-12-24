use super::*;

impl Default for AnsiPassthroughExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl AnsiPassthroughExtractor {
    /// Construct a fresh passthrough extractor in ground state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ParserState::Ground,
            seq_buf: Vec::new(),
            seq_overflow: false,
            pending: Vec::new(),
            oxssh_ext_frames: Vec::new(),
            active_private_modes: BTreeMap::new(),
            active_ansi_modes: BTreeMap::new(),
            modify_other_keys: None,
        }
    }

    /// Returns `true` when extracted passthrough bytes are queued for the next emitted frame.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Drain all queued passthrough bytes for inclusion in the current frame.
    pub fn take_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }

    /// Render all currently active custom private/ANSI modes and `modifyOtherKeys` state
    /// (plus any queued passthrough bytes) for inclusion in a full resync / reconnect frame.
    pub fn render_resync_and_take_pending(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        for (&mode, &enabled) in &self.active_private_modes {
            if enabled {
                let mut seq = String::with_capacity(12);
                let _ = write!(seq, "\x1b[?{mode}h");
                out.extend_from_slice(seq.as_bytes());
            }
        }
        for (&mode, &enabled) in &self.active_ansi_modes {
            if enabled {
                let mut seq = String::with_capacity(10);
                let _ = write!(seq, "\x1b[{mode}h");
                out.extend_from_slice(seq.as_bytes());
            }
        }
        if let Some(level) = self.modify_other_keys
            && level > 0
        {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[>4;{level}m");
            out.extend_from_slice(seq.as_bytes());
        }
        if !self.pending.is_empty() {
            let pending = std::mem::take(&mut self.pending);
            append_capped(&mut out, &pending);
        }
        out
    }

    /// Borrow currently active custom DEC private modes.
    #[must_use]
    pub const fn active_private_modes(&self) -> &BTreeMap<u16, bool> {
        &self.active_private_modes
    }

    /// Borrow currently active custom ANSI modes.
    #[must_use]
    pub const fn active_ansi_modes(&self) -> &BTreeMap<u16, bool> {
        &self.active_ansi_modes
    }

    /// Feed raw PTY bytes into the streaming state machine.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.advance_byte(b);
        }
    }

    pub(super) fn advance_byte(&mut self, b: u8) {
        match self.state {
            ParserState::Ground => match b {
                0x07 => self.push_pending(&[0x07]),
                0x1b => self.state = ParserState::Esc,
                _ => {}
            },
            ParserState::Esc => match b {
                b'[' => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Csi;
                }
                b']' => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Osc;
                }
                b'P' => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::StringSeq(StringKind::Dcs);
                }
                b'_' => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::StringSeq(StringKind::Apc);
                }
                b'^' => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::StringSeq(StringKind::Pm);
                }
                b'X' => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::StringSeq(StringKind::Sos);
                }
                b'Z' => {
                    // DECID primary device attributes query.
                    self.push_pending(b"\x1bZ");
                    self.state = ParserState::Ground;
                }
                b'c' => {
                    // RIS full terminal reset.
                    self.reset_tracked_modes();
                    self.state = ParserState::Ground;
                }
                0x20..=0x2f => {
                    self.state = ParserState::EscIntermediate;
                }
                0x1b => {
                    self.state = ParserState::Esc;
                }
                _ => {
                    self.state = ParserState::Ground;
                }
            },
            ParserState::EscIntermediate => match b {
                0x30..=0x7e | 0x18 | 0x1a => self.state = ParserState::Ground,
                0x1b => self.state = ParserState::Esc,
                _ => {}
            },
            ParserState::Csi => match b {
                0x40..=0x7e => {
                    if !self.seq_overflow {
                        let params = std::mem::take(&mut self.seq_buf);
                        self.handle_csi(&params, b);
                        self.seq_buf = params;
                        self.seq_buf.clear();
                    }
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                }
                0x20..=0x3f => {
                    if self.seq_buf.len() < MAX_CSI_PARAMS_BYTES {
                        self.seq_buf.push(b);
                    } else {
                        self.seq_overflow = true;
                    }
                }
                0x07 => {
                    // VT500 executes BEL even when embedded inside CSI.
                    self.push_pending(&[0x07]);
                }
                0x18 | 0x1a => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                }
                0x1b => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Esc;
                }
                _ => {}
            },
            ParserState::Osc => match b {
                0x07 => {
                    if !self.seq_overflow {
                        let body = std::mem::take(&mut self.seq_buf);
                        self.handle_osc(&body, b"\x07");
                        self.seq_buf = body;
                        self.seq_buf.clear();
                    }
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                }
                0x1b => {
                    self.state = ParserState::OscEsc;
                }
                0x18 | 0x1a => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                }
                _ => {
                    if self.seq_buf.len() < MAX_STRING_SEQ_BYTES {
                        self.seq_buf.push(b);
                    } else {
                        self.seq_overflow = true;
                    }
                }
            },
            ParserState::OscEsc => {
                if b == b'\\' {
                    if !self.seq_overflow {
                        let body = std::mem::take(&mut self.seq_buf);
                        self.handle_osc(&body, b"\x1b\\");
                        self.seq_buf = body;
                        self.seq_buf.clear();
                    }
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                } else {
                    // Aborted OSC; re-interpret this byte as following ESC.
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Esc;
                    self.advance_byte(b);
                }
            }
            ParserState::StringSeq(kind) => match b {
                0x1b => {
                    self.state = ParserState::StringEsc(kind);
                }
                0x18 | 0x1a => {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                }
                _ => {
                    if self.seq_buf.len() < MAX_STRING_SEQ_BYTES {
                        self.seq_buf.push(b);
                    } else {
                        self.seq_overflow = true;
                    }
                }
            },
            ParserState::StringEsc(kind) => {
                if b == b'\\' {
                    if !self.seq_overflow {
                        let body = std::mem::take(&mut self.seq_buf);
                        self.handle_string_seq(kind, &body);
                        self.seq_buf = body;
                        self.seq_buf.clear();
                    }
                    self.seq_overflow = false;
                    self.state = ParserState::Ground;
                } else if kind == StringKind::Dcs && b == 0x1b && self.seq_buf.starts_with(b"tmux;")
                {
                    // Tmux DCS passthrough doubles ESC (`\x1b\x1b`) inside its payload.
                    if self.seq_buf.len() + 2 <= MAX_STRING_SEQ_BYTES {
                        self.seq_buf.push(0x1b);
                        self.seq_buf.push(0x1b);
                    } else {
                        self.seq_overflow = true;
                    }
                    self.state = ParserState::StringSeq(kind);
                } else {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Esc;
                    self.advance_byte(b);
                }
            }
        }
    }

    pub(super) fn reset_tracked_modes(&mut self) {
        self.active_private_modes.clear();
        self.active_ansi_modes.clear();
        self.modify_other_keys = None;
    }

    pub(super) fn push_pending(&mut self, bytes: &[u8]) {
        append_capped(&mut self.pending, bytes);
    }
}
