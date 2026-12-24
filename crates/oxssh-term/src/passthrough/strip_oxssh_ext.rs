//! Streaming sanitizer stripping private OxSSH APC (`\x1b_OXSSH1;...\x1b\\`)
//! and tmux DCS passthrough-wrapped `OXSSH1` frames from untrusted terminal
//! byte streams (e.g. `MotionDiffFrame.passthrough_ansi`).

const APC_PREFIX: &[u8] = b"\x1b_OXSSH1;";
const TMUX_DCS_PREFIX: &[u8] = b"\x1bPtmux;";
pub(super) const MAX_FRAME_BYTES: usize = 256 * 1024;
const MAX_TMUX_WRAP_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TmuxMatch {
    Confirmed,
    Partial,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StripState {
    Ground,
    Esc,
    ApcPrefix,
    ApcBody,
    ApcEsc,
    ApcDrain,
    ApcDrainEsc,
    DcsPrefix,
    DcsBody,
    DcsEsc,
    DcsPass,
    DcsPassEsc,
    DcsDrain,
    DcsDrainEsc,
    DcsDrainAfterEsc,
}

#[derive(Debug, Clone)]
pub(crate) struct OxsshExtStripper {
    pub(super) state: StripState,
    pub(super) pending_raw: Vec<u8>,
    pub(super) dcs_inner: Vec<u8>,
    pub(super) dcs_confirmed: bool,
}

impl Default for OxsshExtStripper {
    fn default() -> Self {
        Self::new()
    }
}

impl OxsshExtStripper {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            state: StripState::Ground,
            pending_raw: Vec::new(),
            dcs_inner: Vec::new(),
            dcs_confirmed: false,
        }
    }

    pub(crate) fn feed_into(&mut self, input: &[u8], out: &mut Vec<u8>) {
        out.reserve(input.len());
        for &byte in input {
            self.step(byte, out);
        }
    }

    pub(super) fn reset(&mut self) {
        self.pending_raw.clear();
        self.dcs_inner.clear();
        self.dcs_confirmed = false;
        self.state = StripState::Ground;
    }

    pub(super) fn flush_to(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.pending_raw);
        self.reset();
    }

    pub(super) fn enter_dcs_pass(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.pending_raw);
        self.pending_raw.clear();
        self.dcs_inner.clear();
        self.dcs_confirmed = false;
        self.state = StripState::DcsPass;
    }

    pub(super) fn abort_reprocess_esc(&mut self, byte: u8, out: &mut Vec<u8>) {
        self.reset();
        self.pending_raw.push(0x1b);
        self.state = StripState::Esc;
        self.step(byte, out);
    }

    pub(super) fn classify_dcs(&mut self, out: &mut Vec<u8>) {
        if !self.dcs_confirmed {
            match classify_tmux_inner(&self.dcs_inner, 0) {
                TmuxMatch::Confirmed => self.dcs_confirmed = true,
                TmuxMatch::Partial => {}
                TmuxMatch::Mismatch => self.enter_dcs_pass(out),
            }
        }
    }

    pub(super) fn step(&mut self, byte: u8, out: &mut Vec<u8>) {
        match self.state {
            StripState::Ground if byte == 0x1b => {
                self.pending_raw.clear();
                self.pending_raw.push(0x1b);
                self.state = StripState::Esc;
            }
            StripState::Ground => out.push(byte),
            StripState::Esc => match byte {
                b'_' => {
                    self.pending_raw.push(b'_');
                    self.state = StripState::ApcPrefix;
                }
                b'P' => {
                    self.pending_raw.push(b'P');
                    self.state = StripState::DcsPrefix;
                }
                0x1b => out.push(0x1b),
                other => {
                    out.extend_from_slice(&[0x1b, other]);
                    self.reset();
                }
            },
            StripState::ApcPrefix => {
                let idx = self.pending_raw.len();
                if idx < APC_PREFIX.len() && byte == APC_PREFIX[idx] {
                    self.pending_raw.push(byte);
                    if self.pending_raw.len() == APC_PREFIX.len() {
                        self.state = StripState::ApcBody;
                    }
                } else {
                    self.flush_to(out);
                    self.step(byte, out);
                }
            }
            StripState::ApcBody => {
                if byte == 0x1b {
                    self.pending_raw.push(0x1b);
                    self.state = StripState::ApcEsc;
                } else if !is_apc_byte(byte) {
                    self.reset();
                    self.step(byte, out);
                } else if self.pending_raw.len() + 3 > MAX_FRAME_BYTES {
                    self.pending_raw.clear();
                    self.state = StripState::ApcDrain;
                } else {
                    self.pending_raw.push(byte);
                }
            }
            StripState::ApcEsc if byte == b'\\' => self.reset(),
            StripState::ApcEsc => self.abort_reprocess_esc(byte, out),
            StripState::ApcDrain if byte == 0x1b => self.state = StripState::ApcDrainEsc,
            StripState::ApcDrain if !is_apc_byte(byte) => {
                self.reset();
                self.step(byte, out);
            }
            StripState::ApcDrain => {}
            StripState::ApcDrainEsc if byte == b'\\' => self.reset(),
            StripState::ApcDrainEsc => self.abort_reprocess_esc(byte, out),
            StripState::DcsPrefix => {
                let idx = self.pending_raw.len();
                if idx < TMUX_DCS_PREFIX.len() && byte == TMUX_DCS_PREFIX[idx] {
                    self.pending_raw.push(byte);
                    if self.pending_raw.len() == TMUX_DCS_PREFIX.len() {
                        self.dcs_inner.clear();
                        self.dcs_confirmed = false;
                        self.state = StripState::DcsBody;
                    }
                } else {
                    self.flush_to(out);
                    self.step(byte, out);
                }
            }
            StripState::DcsBody => self.step_dcs_body(byte, out),
            StripState::DcsEsc => self.step_dcs_esc(byte, out),
            StripState::DcsPass => {
                out.push(byte);
                if byte == 0x1b {
                    self.state = StripState::DcsPassEsc;
                } else if byte == 0x18 || byte == 0x1a {
                    self.state = StripState::Ground;
                }
            }
            StripState::DcsPassEsc => {
                out.push(byte);
                self.state = if byte == b'\\' || byte == 0x18 || byte == 0x1a {
                    StripState::Ground
                } else {
                    StripState::DcsPass
                };
            }
            StripState::DcsDrain if byte == 0x1b => self.state = StripState::DcsDrainEsc,
            StripState::DcsDrain if !is_apc_byte(byte) => {
                self.reset();
                self.step(byte, out);
            }
            StripState::DcsDrain => {}
            StripState::DcsDrainEsc if byte == 0x1b => self.state = StripState::DcsDrainAfterEsc,
            StripState::DcsDrainEsc if byte == b'\\' => self.reset(),
            StripState::DcsDrainEsc => self.abort_reprocess_esc(byte, out),
            StripState::DcsDrainAfterEsc if byte == b'\\' || is_apc_byte(byte) => {
                self.state = StripState::DcsDrain;
            }
            StripState::DcsDrainAfterEsc if byte == 0x1b => self.state = StripState::DcsDrainEsc,
            StripState::DcsDrainAfterEsc => {
                self.reset();
                self.step(byte, out);
            }
        }
    }
}

#[inline]
const fn is_apc_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b';'
}

fn classify_tmux_inner(inner: &[u8], depth: usize) -> TmuxMatch {
    if inner.is_empty() || (inner.len() < APC_PREFIX.len() && APC_PREFIX.starts_with(inner)) {
        return TmuxMatch::Partial;
    }
    if inner.starts_with(APC_PREFIX) {
        return TmuxMatch::Confirmed;
    }
    if depth >= MAX_TMUX_WRAP_DEPTH {
        return TmuxMatch::Mismatch;
    }
    if inner.len() < TMUX_DCS_PREFIX.len() && TMUX_DCS_PREFIX.starts_with(inner) {
        return TmuxMatch::Partial;
    }
    let Some(rest) = inner.strip_prefix(TMUX_DCS_PREFIX) else {
        return TmuxMatch::Mismatch;
    };
    let mut nested = Vec::with_capacity(rest.len());
    let mut i = 0;
    while i < rest.len() {
        match (rest[i], rest.get(i + 1).copied()) {
            (0x1b, None) => {
                nested.push(0x1b);
                break;
            }
            (0x1b, Some(0x1b)) => {
                nested.push(0x1b);
                i += 2;
            }
            (0x1b, Some(b'\\')) => break,
            (0x1b, Some(_)) => return TmuxMatch::Mismatch,
            (b, _) => {
                nested.push(b);
                i += 1;
            }
        }
    }
    classify_tmux_inner(&nested, depth + 1)
}
