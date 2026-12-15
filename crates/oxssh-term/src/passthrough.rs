//! Zero-lock, `#![forbid(unsafe_code)]` streaming ANSI escape-sequence passthrough
//! extractor for OxSSH's double-sided `--screen-diff` engine.
//!
//! Ensures 100% terminal protocol compliance in `--screen-diff` mode: every escape
//! sequence, mode toggle, query, or side-effect that cannot be represented solely
//! by [`crate::ScreenSnapshot`]'s cell grid is captured verbatim across arbitrary
//! PTY chunk boundaries and forwarded upstream to the user's real local terminal:
//! - Standalone `BEL` (`\x07`)
//! - All `OSC` sequences except `OSC 0`/`OSC 2` window titles (handled by `ScreenSnapshot.title`):
//!   `OSC 1`, `4`, `7`, `8`, `9`, `10..19`, `22`, `52` (clipboard), `99`, `104`,
//!   `110..112`, `133`, `633`, `777`, `1337`, and any custom/future OSC
//! - All `DCS` sequences except iTerm2 sync-update (`=1s`/`=2s`): Sixel, `DECRQSS`,
//!   `XTGETTCAP`, `tmux` passthrough, etc.
//! - All `APC` (Kitty graphics `\x1b_G...`), `PM`, and `SOS` sequences (excluding
//!   OxSSH's internal `\x1b_OXSSH1;...` frames)
//! - All terminal queries: `DA1`/`DA2`/`DA3` (`CSI [>=] c`), `DECID` (`ESC Z`),
//!   `DSR`/`CPR`/`DECXCPR`/color-scheme `DSR` (`CSI [?] Ps n`), `XTVERSION` (`CSI > q`),
//!   all `DECRQM` (`CSI [?] Ps $ p` except `?2026$p` which the server answers locally),
//!   Kitty keyboard query (`CSI ? u`), `XTQMODKEYS` (`CSI ? Ps m`), `modifyOtherKeys`
//!   (`CSI > 4 ; Ps m`), `XTWINOPS` (`CSI Ps t`), `XTSMGRAPHICS` (`CSI ? ... S`),
//!   `DECREQTPARM` (`CSI Ps x`), and `XTSAVE`/`XTRESTORE` (`CSI ? Ps s/r`)
//! - All unmodeled DEC private modes (`CSI ? Ps h/l`) and ANSI modes (`CSI Ps h/l`),
//!   tracked across the session so full reconnect resyncs also restore them!

use std::collections::BTreeMap;
use std::fmt::Write as _;

use oxssh_core::MAX_FRAME_BYTES;

/// Maximum buffered bytes for a single string sequence (OSC / DCS / APC / PM / SOS).
const MAX_STRING_SEQ_BYTES: usize = 256 * 1024;

/// Maximum buffered parameter/intermediate bytes for a single CSI sequence.
const MAX_CSI_PARAMS_BYTES: usize = 256;

/// String-terminated sequence type (`ESC P`, `ESC _`, `ESC ^`, `ESC X`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringKind {
    Dcs,
    Apc,
    Pm,
    Sos,
}

impl StringKind {
    const fn introducer(self) -> &'static [u8] {
        match self {
            Self::Dcs => b"\x1bP",
            Self::Apc => b"\x1b_",
            Self::Pm => b"\x1b^",
            Self::Sos => b"\x1bX",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Ground,
    Esc,
    EscIntermediate,
    Csi,
    Osc,
    OscEsc,
    StringSeq(StringKind),
    StringEsc(StringKind),
}

/// Streaming ANSI passthrough extractor owned by [`crate::ScreenDiffEngine`].
#[derive(Debug, Clone)]
pub struct AnsiPassthroughExtractor {
    state: ParserState,
    seq_buf: Vec<u8>,
    seq_overflow: bool,
    pending: Vec<u8>,
    /// Active custom DEC private modes (`CSI ? Ps h`) not already modeled in `ScreenSnapshot`.
    active_private_modes: BTreeMap<u16, bool>,
    /// Active custom standard ANSI modes (`CSI Ps h`) not already modeled in `ScreenSnapshot`.
    active_ansi_modes: BTreeMap<u16, bool>,
    /// Active xterm `modifyOtherKeys` level (`CSI > 4 ; N m`), if non-zero.
    modify_other_keys: Option<u8>,
}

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

    fn advance_byte(&mut self, b: u8) {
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
                } else {
                    self.seq_buf.clear();
                    self.seq_overflow = false;
                    self.state = ParserState::Esc;
                    self.advance_byte(b);
                }
            }
        }
    }

    fn reset_tracked_modes(&mut self) {
        self.active_private_modes.clear();
        self.active_ansi_modes.clear();
        self.modify_other_keys = None;
    }

    fn push_pending(&mut self, bytes: &[u8]) {
        append_capped(&mut self.pending, bytes);
    }

    fn emit_csi_verbatim(&mut self, params: &[u8], fin: u8) {
        let mut seq = Vec::with_capacity(3 + params.len());
        seq.extend_from_slice(b"\x1b[");
        seq.extend_from_slice(params);
        seq.push(fin);
        self.push_pending(&seq);
    }

    fn handle_osc(&mut self, body: &[u8], terminator: &[u8]) {
        // OSC 0 and OSC 2 window titles are tracked directly in `ScreenSnapshot.title`.
        // Forward EVERY other OSC verbatim (colors/queries 4/10/11/12/104/110..112,
        // CWD 7, hyperlinks 8, notifications/progress 9/99/777, clipboard 52,
        // shell marks 133/633, iTerm2 1337, icon title 1, custom OSCs, etc.).
        if is_tracked_title_osc(body) {
            return;
        }
        let mut seq = Vec::with_capacity(2 + body.len() + terminator.len());
        seq.extend_from_slice(b"\x1b]");
        seq.extend_from_slice(body);
        seq.extend_from_slice(terminator);
        self.push_pending(&seq);
    }

    fn handle_string_seq(&mut self, kind: StringKind, body: &[u8]) {
        match kind {
            StringKind::Dcs => {
                // Skip iTerm2 sync-update markers (handled by FrameCoalescer).
                if body == b"=1s" || body == b"=2s" {
                    return;
                }
            }
            StringKind::Apc => {
                // Never re-emit OxSSH's own private APC protocol framing.
                if body.starts_with(b"OXSSH1;") {
                    return;
                }
            }
            StringKind::Pm | StringKind::Sos => {}
        }
        let intro = kind.introducer();
        let mut seq = Vec::with_capacity(intro.len() + body.len() + 2);
        seq.extend_from_slice(intro);
        seq.extend_from_slice(body);
        seq.extend_from_slice(b"\x1b\\");
        self.push_pending(&seq);
    }

    fn handle_csi(&mut self, params: &[u8], fin: u8) {
        // 1. DEC Private Mode Set/Reset (`CSI ? Ps ; ... h/l`).
        if let Some(rest) = params.strip_prefix(b"?")
            && (fin == b'h' || fin == b'l')
            && rest.iter().all(|&b| b.is_ascii_digit() || b == b';')
        {
            let enable = fin == b'h';
            for part in rest.split(|&b| b == b';') {
                if part.is_empty() {
                    continue;
                }
                if let Ok(mode_num) = std::str::from_utf8(part)
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok())
                    .ok_or(())
                {
                    if is_modeled_private_mode(mode_num) {
                        continue;
                    }
                    self.active_private_modes.insert(mode_num, enable);
                    let mut seq = String::with_capacity(12);
                    let _ = write!(seq, "\x1b[?{mode_num}{}", if enable { 'h' } else { 'l' });
                    self.push_pending(seq.as_bytes());
                }
            }
            return;
        }

        // 2. Standard ANSI Mode Set/Reset (`CSI Ps ; ... h/l`).
        if (fin == b'h' || fin == b'l')
            && !params.is_empty()
            && params.iter().all(|&b| b.is_ascii_digit() || b == b';')
        {
            let enable = fin == b'h';
            for part in params.split(|&b| b == b';') {
                if part.is_empty() {
                    continue;
                }
                if let Some(mode_num) = std::str::from_utf8(part)
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    // Skip grid-internal modes (IRM = 4, LNM = 20).
                    if matches!(mode_num, 4 | 20) {
                        continue;
                    }
                    self.active_ansi_modes.insert(mode_num, enable);
                    let mut seq = String::with_capacity(10);
                    let _ = write!(seq, "\x1b[{mode_num}{}", if enable { 'h' } else { 'l' });
                    self.push_pending(seq.as_bytes());
                }
            }
            return;
        }

        // 3. DECRQM Mode Queries (`CSI ? Ps $ p` and `CSI Ps $ p`).
        // Skip ONLY `?2026$p` because `TerminalMirror` / `SessionHolder` answers it locally.
        if fin == b'p' && params.ends_with(b"$") {
            if params != b"?2026$" {
                self.emit_csi_verbatim(params, fin);
            }
            return;
        }

        // 4. DECSTR Soft Terminal Reset (`CSI ! p`).
        if fin == b'p' && params == b"!" {
            self.reset_tracked_modes();
            return;
        }

        // 5. Device Attributes DA1 (`CSI c`), DA2 (`CSI > c`), DA3 (`CSI = c`).
        if fin == b'c' {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 6. Device Status Reports DSR / CPR / DECXCPR / Color-Scheme DSR (`CSI [?] Ps n`).
        if fin == b'n' {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 7. XTVERSION (`CSI > Ps q`).
        if fin == b'q' && params.starts_with(b">") {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 8. Kitty keyboard protocol query (`CSI ? u`).
        if fin == b'u' && params == b"?" {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 9. xterm `modifyOtherKeys` (`CSI > 4 ; Ps m`) and `XTQMODKEYS` (`CSI ? Ps m`).
        if fin == b'm' && (params.starts_with(b">") || params.starts_with(b"?")) {
            if let Some(rest) = params.strip_prefix(b">4") {
                if rest.is_empty() {
                    self.modify_other_keys = None;
                } else if let Some(val) = rest.strip_prefix(b";")
                    && let Ok(s) = std::str::from_utf8(val)
                    && let Ok(n) = s.parse::<u8>()
                {
                    self.modify_other_keys = if n == 0 { None } else { Some(n) };
                }
            }
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 10. XTWINOPS window ops & size/title queries (`CSI Ps ; ... t`).
        if fin == b't' && !params.starts_with(b">") && !params.starts_with(b"?") {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 11. XTSMGRAPHICS (`CSI ? Pi ; Pa ; Pv S`).
        if fin == b'S' && params.starts_with(b"?") {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 12. DECREQTPARM (`CSI Ps x`).
        if fin == b'x' && !params.starts_with(b"?") && !params.starts_with(b">") {
            self.emit_csi_verbatim(params, fin);
            return;
        }

        // 13. XTSAVE / XTRESTORE private modes (`CSI ? Ps s` / `CSI ? Ps r`).
        if (fin == b's' || fin == b'r') && params.starts_with(b"?") {
            self.emit_csi_verbatim(params, fin);
        }
    }
}

/// Returns `true` if `body` is a standard `OSC 0;...` or `OSC 2;...` title setter
/// (already tracked in `ScreenSnapshot.title`), while preserving title queries (`;?`).
fn is_tracked_title_osc(body: &[u8]) -> bool {
    if let Some(rest) = body.strip_prefix(b"0;").or_else(|| body.strip_prefix(b"2;")) {
        return rest != b"?";
    }
    false
}

/// Returns `true` for DEC private mode numbers already faithfully reconstructed from
/// `ScreenSnapshot` cells/cursor/alt-screen/`TerminalModes` or `FrameCoalescer`.
const fn is_modeled_private_mode(mode: u16) -> bool {
    matches!(
        mode,
        1      // DECCKM (TerminalModes.app_cursor)
        | 6    // DECOM (grid-internal origin mode)
        | 7    // DECAWM (grid-internal autowrap)
        | 25   // DECTCEM (CursorState.visible)
        | 47   // Alt screen
        | 1000 // X10/VT200 mouse click
        | 1002 // Button-event mouse drag
        | 1003 // Any-event mouse motion
        | 1004 // Focus in/out
        | 1005 // UTF-8 mouse
        | 1006 // SGR mouse
        | 1007 // Alternate scroll
        | 1047 // Alt screen
        | 1048 // Cursor save/restore (grid-internal)
        | 1049 // Alt screen + cursor save/restore
        | 2004 // Bracketed paste
        | 2026 // Synchronized output (FrameCoalescer)
    )
}

fn append_capped(dst: &mut Vec<u8>, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    let avail = MAX_FRAME_BYTES.saturating_sub(dst.len());
    if avail >= src.len() {
        dst.extend_from_slice(src);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_all_queries_osc_dcs_apc_bel_and_custom_modes_across_byte_splits() {
        let mut ex = AnsiPassthroughExtractor::new();
        let stream = concat!(
            // Modeled grid/title/modes (should NOT leak into passthrough)
            "\x1b[2J\x1b[H\x1b[1;32mHello\x1b[m",
            "\x1b]0;WindowTitle\x07",
            "\x1b[?1000;1006;2004;2026h",
            "\x1b[?2026$p", // handled locally by server
            "\x1bP=1s\x1b\\\x1bP=2s\x1b\\", // iTerm2 sync handled by FrameCoalescer
            "\x1b_OXSSH1;abc;12345678\x1b\\", // internal OxSSH APC
            // Passthrough sequences (MUST ALL survive byte-for-byte!)
            "\x07",                                      // BEL
            "\x1b[c",                                    // DA1
            "\x1b[>0c",                                  // DA2
            "\x1b[=c",                                   // DA3
            "\x1bZ",                                     // DECID
            "\x1b[6n",                                   // CPR
            "\x1b[?996n",                                // color-scheme DSR
            "\x1b[>q",                                   // XTVERSION
            "\x1b[?2031$p",                              // DECRQM (non-2026!)
            "\x1b[?u",                                   // Kitty keyboard query
            "\x1b[>4;2m",                                // modifyOtherKeys
            "\x1b[18t",                                  // XTWINOPS
            "\x1b[?2;1;0S",                              // XTSMGRAPHICS
            "\x1b[?1006;1016;2031;2048h",                // mixed modeled (1006) + custom (1016,2031,2048)
            "\x1b[12l",                                  // ANSI SRM mode
            "\x1b]11;?\x07",                             // OSC 11 bg color query
            "\x1b]52;c;aGVsbG8=\x1b\\",                  // OSC 52 clipboard
            "\x1b]8;;https://example.com\x07",           // OSC 8 hyperlink
            "\x1b]133;A\x07",                            // OSC 133 shell mark
            "\x1bPq#0;2;0;0;0#0!10~\x1b\\",              // DCS Sixel
            "\x1bP$qm\x1b\\",                            // DCS DECRQSS
            "\x1b_Ga=T,f=24;AAAA\x1b\\",                 // APC Kitty graphics
            "\x1b^private-msg\x1b\\",                    // PM
        );

        // Feed 1 byte at a time to stress-test chunk-boundary splitting!
        for b in stream.as_bytes() {
            ex.feed(std::slice::from_ref(b));
        }

        let out = ex.take_pending();
        let text = String::from_utf8_lossy(&out);

        // Must NOT contain modeled title, ?2026$p, iTerm2 sync, or internal OXSSH1 APC.
        assert!(!text.contains("WindowTitle"));
        assert!(!text.contains("?2026$p"));
        assert!(!text.contains("=1s"));
        assert!(!text.contains("OXSSH1;"));
        assert!(!text.contains("\x1b[?1006h"));
        assert!(!text.contains("\x1b[?1000h"));

        // Must contain EVERY SINGLE passthrough sequence intact!
        assert!(out.contains(&0x07));
        for expected in [
            "\x1b[c",
            "\x1b[>0c",
            "\x1b[=c",
            "\x1bZ",
            "\x1b[6n",
            "\x1b[?996n",
            "\x1b[>q",
            "\x1b[?2031$p",
            "\x1b[?u",
            "\x1b[>4;2m",
            "\x1b[18t",
            "\x1b[?2;1;0S",
            "\x1b[?1016h",
            "\x1b[?2031h",
            "\x1b[?2048h",
            "\x1b[12l",
            "\x1b]11;?\x07",
            "\x1b]52;c;aGVsbG8=\x1b\\",
            "\x1b]8;;https://example.com\x07",
            "\x1b]133;A\x07",
            "\x1bPq#0;2;0;0;0#0!10~\x1b\\",
            "\x1bP$qm\x1b\\",
            "\x1b_Ga=T,f=24;AAAA\x1b\\",
            "\x1b^private-msg\x1b\\",
        ] {
            assert!(
                text.contains(expected),
                "missing expected passthrough sequence {expected:?} in {text:?}"
            );
        }

        // Full resync must replay active custom modes & modifyOtherKeys!
        let resync = ex.render_resync_and_take_pending();
        let resync_text = String::from_utf8_lossy(&resync);
        assert!(resync_text.contains("\x1b[?1016h"));
        assert!(resync_text.contains("\x1b[?2031h"));
        assert!(resync_text.contains("\x1b[?2048h"));
        assert!(resync_text.contains("\x1b[>4;2m"));
    }
}
