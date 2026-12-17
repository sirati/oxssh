//! Pure, zero-lock terminal mouse/CPR input splitter and floating-overlay interaction router
//! for `~?` modal popups and `~S` draggable connection statistics HUDs.

use std::sync::atomic::{AtomicBool, Ordering};

use oxssh_term::{OverlayHit, OverlayRect, TerminalModes};

/// Lock-free terminal teardown flags shared with the outer `Enter ~.` disconnect handler so
/// emergency disconnects never leave mouse tracking (`?1002`/`?1006`) or temporary alt-screen
/// (`?1049`) enabled on the user's local terminal.
pub struct OverlayCleanupFlags {
    disable_mouse_drag: AtomicBool,
    disable_sgr_mouse: AtomicBool,
    leave_alt_screen: AtomicBool,
    show_cursor: AtomicBool,
}

impl Default for OverlayCleanupFlags {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlayCleanupFlags {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            disable_mouse_drag: AtomicBool::new(false),
            disable_sgr_mouse: AtomicBool::new(false),
            leave_alt_screen: AtomicBool::new(false),
            show_cursor: AtomicBool::new(false),
        }
    }

    pub fn update(
        &self,
        disable_mouse_drag: bool,
        disable_sgr_mouse: bool,
        leave_alt_screen: bool,
        show_cursor: bool,
    ) {
        self.disable_mouse_drag
            .store(disable_mouse_drag, Ordering::Release);
        self.disable_sgr_mouse
            .store(disable_sgr_mouse, Ordering::Release);
        self.leave_alt_screen
            .store(leave_alt_screen, Ordering::Release);
        self.show_cursor.store(show_cursor, Ordering::Release);
    }

    pub fn clear(&self) {
        self.update(false, false, false, false);
    }

    /// Consume and format any required terminal teardown escape sequences.
    #[must_use]
    pub fn take_teardown_ansi(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.disable_mouse_drag.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?1002l");
        }
        if self.disable_sgr_mouse.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?1006l");
        }
        if self.leave_alt_screen.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?1049l");
        }
        if self.show_cursor.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?25h");
        }
        out
    }
}

/// Decoded SGR (`CSI < b;x;y M/m`) or legacy X10 (`CSI M cb cx cy`) mouse event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMouseEvent {
    pub btn: u16,
    /// 0-based viewport column.
    pub col: u16,
    /// 0-based viewport row.
    pub row: u16,
    pub is_release: bool,
    /// Exact original wire bytes for lossless click-through forwarding to remote apps.
    pub raw: Vec<u8>,
}

impl ParsedMouseEvent {
    #[inline]
    #[must_use]
    pub const fn is_wheel(&self) -> bool {
        (self.btn & 64) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_motion(&self) -> bool {
        (self.btn & 32) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_left_press(&self) -> bool {
        !self.is_release && !self.is_motion() && !self.is_wheel() && (self.btn & 0b11) == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_any_button_click(&self) -> bool {
        !self.is_release && !self.is_motion() && !self.is_wheel() && (self.btn & 0b11) != 3
    }
}

/// Token extracted by [`OverlayInputSplitter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputToken {
    /// Ordinary keyboard bytes (including lone `Esc`, arrows, typing, escape sequences).
    Keys(Vec<u8>),
    /// Parsed SGR or X10 mouse event.
    Mouse(ParsedMouseEvent),
    /// Focus in (`\x1b[I`) or focus out (`\x1b[O`).
    FocusEvent(Vec<u8>),
    /// Local terminal Cursor Position Report (`\x1b[row;colR`, converted to 0-based).
    CprReply { row: u16, col: u16, raw: Vec<u8> },
}

/// Streaming input splitter active only while a floating overlay is open or awaiting a local CPR.
///
/// Never delays a lone `0x1b` (`Esc`) keypress; only buffers genuinely incomplete `\x1b[<...`,
/// `\x1b[M...`, or awaited `\x1b[digits;digits` CPR sequences split across read boundaries.
#[derive(Debug, Default)]
pub struct OverlayInputSplitter {
    pending: Vec<u8>,
}

impl OverlayInputSplitter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// Feed a raw stdin chunk and emit parsed [`InputToken`]s in arrival order.
    pub fn feed(&mut self, chunk: &[u8], expect_cpr: bool) -> Vec<InputToken> {
        let mut buf = Vec::with_capacity(self.pending.len() + chunk.len());
        buf.extend_from_slice(&self.pending);
        buf.extend_from_slice(chunk);
        self.pending.clear();

        let mut tokens = Vec::new();
        let mut key_acc = Vec::new();
        let mut i = 0usize;

        let flush_keys = |key_acc: &mut Vec<u8>, tokens: &mut Vec<InputToken>| {
            if !key_acc.is_empty() {
                tokens.push(InputToken::Keys(std::mem::take(key_acc)));
            }
        };

        while i < buf.len() {
            if buf[i] != 0x1b {
                key_acc.push(buf[i]);
                i += 1;
                continue;
            }

            // Lone ESC at end of chunk: emit immediately so pressing Esc has 0 ms latency!
            if i + 1 >= buf.len() {
                key_acc.push(0x1b);
                i += 1;
                continue;
            }

            if buf[i + 1] != b'[' {
                key_acc.push(0x1b);
                i += 1;
                continue;
            }

            // CSI `\x1b[` starts at `i`.
            if i + 2 >= buf.len() {
                // Only buffer incomplete `\x1b[` if it could be a split mouse/CPR prefix;
                // flush immediately if already large.
                self.pending.extend_from_slice(&buf[i..]);
                break;
            }

            match buf[i + 2] {
                // Focus in/out (`\x1b[I` / `\x1b[O`).
                b'I' | b'O' => {
                    flush_keys(&mut key_acc, &mut tokens);
                    tokens.push(InputToken::FocusEvent(buf[i..i + 3].to_vec()));
                    i += 3;
                }
                // SGR extended mouse (`\x1b[<btn;col;rowM` or `m`).
                b'<' => {
                    match parse_sgr_mouse(&buf[i..]) {
                        SeqParse::Complete(ev, len) => {
                            flush_keys(&mut key_acc, &mut tokens);
                            tokens.push(InputToken::Mouse(ev));
                            i += len;
                        }
                        SeqParse::Incomplete => {
                            self.pending.extend_from_slice(&buf[i..]);
                            break;
                        }
                        SeqParse::Invalid => {
                            key_acc.push(buf[i]);
                            i += 1;
                        }
                    }
                }
                // Legacy X10 mouse (`\x1b[M<cb><cx><cy>`).
                b'M' => {
                    if i + 6 > buf.len() {
                        self.pending.extend_from_slice(&buf[i..]);
                        break;
                    }
                    let cb = buf[i + 3];
                    let cx = buf[i + 4];
                    let cy = buf[i + 5];
                    if cb >= 32 && cx >= 32 && cy >= 32 {
                        let btn = u16::from(cb - 32);
                        let col = u16::from(cx.saturating_sub(33));
                        let row = u16::from(cy.saturating_sub(33));
                        let is_release = (btn & 32) == 0 && (btn & 64) == 0 && (btn & 0b11) == 3;
                        flush_keys(&mut key_acc, &mut tokens);
                        tokens.push(InputToken::Mouse(ParsedMouseEvent {
                            btn,
                            col,
                            row,
                            is_release,
                            raw: buf[i..i + 6].to_vec(),
                        }));
                        i += 6;
                    } else {
                        key_acc.push(buf[i]);
                        i += 1;
                    }
                }
                // Possible Cursor Position Report (`\x1b[{row};{col}R`) when awaited.
                b'0'..=b'9' if expect_cpr => {
                    match parse_cpr_reply(&buf[i..]) {
                        SeqParse::Complete((row, col), len) => {
                            flush_keys(&mut key_acc, &mut tokens);
                            tokens.push(InputToken::CprReply {
                                row,
                                col,
                                raw: buf[i..i + len].to_vec(),
                            });
                            i += len;
                        }
                        SeqParse::Incomplete => {
                            self.pending.extend_from_slice(&buf[i..]);
                            break;
                        }
                        SeqParse::Invalid => {
                            key_acc.push(buf[i]);
                            i += 1;
                        }
                    }
                }
                _ => {
                    key_acc.push(buf[i]);
                    i += 1;
                }
            }
        }

        flush_keys(&mut key_acc, &mut tokens);
        tokens
    }
}

enum SeqParse<T> {
    Complete(T, usize),
    Incomplete,
    Invalid,
}

fn parse_sgr_mouse(slice: &[u8]) -> SeqParse<ParsedMouseEvent> {
    // Starts with `\x1b[<`
    let max_len = slice.len().min(32);
    let mut end_idx = None;
    for (idx, &b) in slice.iter().enumerate().take(max_len).skip(3) {
        if b == b'M' || b == b'm' {
            end_idx = Some(idx);
            break;
        }
        if !(b.is_ascii_digit() || b == b';') {
            return SeqParse::Invalid;
        }
    }
    let Some(end) = end_idx else {
        return if slice.len() >= 32 {
            SeqParse::Invalid
        } else {
            SeqParse::Incomplete
        };
    };
    let is_release = slice[end] == b'm';
    let body = match std::str::from_utf8(&slice[3..end]) {
        Ok(s) => s,
        Err(_) => return SeqParse::Invalid,
    };
    let mut parts = body.split(';');
    let (Some(b_s), Some(x_s), Some(y_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return SeqParse::Invalid;
    };
    let (Ok(btn), Ok(x1), Ok(y1)) = (b_s.parse::<u16>(), x_s.parse::<u16>(), y_s.parse::<u16>())
    else {
        return SeqParse::Invalid;
    };
    SeqParse::Complete(
        ParsedMouseEvent {
            btn,
            col: x1.saturating_sub(1),
            row: y1.saturating_sub(1),
            is_release,
            raw: slice[..=end].to_vec(),
        },
        end + 1,
    )
}

fn parse_cpr_reply(slice: &[u8]) -> SeqParse<(u16, u16)> {
    // Starts with `\x1b[` followed by digits `;` digits `R`
    let max_len = slice.len().min(20);
    let mut end_idx = None;
    for (idx, &b) in slice.iter().enumerate().take(max_len).skip(2) {
        if b == b'R' {
            end_idx = Some(idx);
            break;
        }
        if !(b.is_ascii_digit() || b == b';') {
            return SeqParse::Invalid;
        }
    }
    let Some(end) = end_idx else {
        return if slice.len() >= 20 {
            SeqParse::Invalid
        } else {
            SeqParse::Incomplete
        };
    };
    let body = match std::str::from_utf8(&slice[2..end]) {
        Ok(s) => s,
        Err(_) => return SeqParse::Invalid,
    };
    let mut parts = body.split(';');
    let (Some(r_s), Some(c_s), None) = (parts.next(), parts.next(), parts.next()) else {
        return SeqParse::Invalid;
    };
    let (Ok(r1), Ok(c1)) = (r_s.parse::<u16>(), c_s.parse::<u16>()) else {
        return SeqParse::Invalid;
    };
    SeqParse::Complete((r1.saturating_sub(1), c1.saturating_sub(1)), end + 1)
}

/// Action returned when routing a mouse event against an open draggable `StatsHud`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HudMouseAction {
    /// Clicked the `[x]` close button — dismiss the HUD immediately.
    Close,
    /// Dragged the HUD to a new 0-based screen top-left `(col, row)`.
    MoveTo { col: u16, row: u16 },
    /// Consumed by the HUD (body click, drag release, or mouse event over non-mouse shell).
    Consume,
    /// Outside the HUD on a mouse-aware remote app (`btop`/`htop`/`vim`) — forward verbatim.
    ForwardToRemote(Vec<u8>),
}

/// Drag & click-release state machine for the floating `StatsHud`.
#[derive(Debug, Default)]
pub struct OverlayDragState {
    /// Grab offset `(col - hud.col, row - hud.row)` while the user is dragging the HUD.
    dragging_offset: Option<(u16, u16)>,
    /// Suppress the matching button-up release right after closing via `[x]` so it doesn't leak.
    suppress_next_release: bool,
}

impl OverlayDragState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            dragging_offset: None,
            suppress_next_release: false,
        }
    }

    pub fn reset(&mut self) {
        self.dragging_offset = None;
        self.suppress_next_release = false;
    }

    #[must_use]
    pub const fn is_dragging(&self) -> bool {
        self.dragging_offset.is_some()
    }

    /// Route one parsed mouse event against an open `StatsHud` at screen-space `rect`.
    pub fn route_mouse(
        &mut self,
        ev: ParsedMouseEvent,
        rect: OverlayRect,
        remote_modes: TerminalModes,
    ) -> HudMouseAction {
        // Active drag takes precedence regardless of pointer location.
        if let Some((off_col, off_row)) = self.dragging_offset {
            if ev.is_release {
                self.dragging_offset = None;
                return HudMouseAction::Consume;
            }
            if ev.is_motion() {
                return HudMouseAction::MoveTo {
                    col: ev.col.saturating_sub(off_col),
                    row: ev.row.saturating_sub(off_row),
                };
            }
            return HudMouseAction::Consume;
        }

        if self.suppress_next_release && ev.is_release {
            self.suppress_next_release = false;
            return HudMouseAction::Consume;
        }

        match rect.hit_test(ev.col, ev.row) {
            OverlayHit::CloseButton => {
                if ev.is_left_press() {
                    self.suppress_next_release = true;
                    return HudMouseAction::Close;
                }
                HudMouseAction::Consume
            }
            OverlayHit::TitleBar | OverlayHit::Body => {
                if ev.is_left_press() {
                    self.dragging_offset = Some((
                        ev.col.saturating_sub(rect.col),
                        ev.row.saturating_sub(rect.row),
                    ));
                }
                HudMouseAction::Consume
            }
            OverlayHit::Outside => {
                if !remote_modes.any_mouse() {
                    // Remote shell (`bash`/`zsh`) did not ask for mouse reporting: swallow!
                    return HudMouseAction::Consume;
                }
                // If remote only asked for `?1000h` click/wheel (not `?1002h`/`?1003h`),
                // suppress bare motion events generated by our `?1002h` HUD drag mode.
                if ev.is_motion() && !remote_modes.mouse_drag && !remote_modes.mouse_motion {
                    return HudMouseAction::Consume;
                }
                HudMouseAction::ForwardToRemote(ev.raw)
            }
        }
    }
}

/// Decide whether incoming stdin tokens should dismiss the `~?` modal popup.
///
/// Dismisses on ANY keyboard keystroke or mouse button click (including `[x]`), while
/// ignoring bare mouse hover/motion, button releases, scroll wheel, and focus events so
/// moving the cursor in `btop`/`htop` never accidentally dismisses `~?`.
#[must_use]
pub fn should_dismiss_help_modal(tokens: &[InputToken]) -> bool {
    tokens.iter().any(|tok| match tok {
        InputToken::Keys(k) => !k.is_empty(),
        InputToken::Mouse(ev) => ev.is_any_button_click(),
        InputToken::FocusEvent(_) | InputToken::CprReply { .. } => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitter_parses_sgr_x10_cpr_focus_and_preserves_lone_esc() {
        let mut sp = OverlayInputSplitter::new();

        // Lone Esc is NEVER buffered or delayed.
        assert_eq!(sp.feed(b"\x1b", false), vec![InputToken::Keys(vec![0x1b])]);

        // Split SGR mouse event across two chunks.
        assert!(sp.feed(b"\x1b[<0;12;", false).is_empty());
        let toks = sp.feed(b"5Mabc\x1b[I", false);
        assert_eq!(toks.len(), 3);
        assert_eq!(
            toks[0],
            InputToken::Mouse(ParsedMouseEvent {
                btn: 0,
                col: 11,
                row: 4,
                is_release: false,
                raw: b"\x1b[<0;12;5M".to_vec(),
            })
        );
        assert_eq!(toks[1], InputToken::Keys(b"abc".to_vec()));
        assert_eq!(toks[2], InputToken::FocusEvent(b"\x1b[I".to_vec()));

        // CPR reply when expected.
        let cpr = sp.feed(b"\x1b[18;9R", true);
        assert_eq!(
            cpr,
            vec![InputToken::CprReply {
                row: 17,
                col: 8,
                raw: b"\x1b[18;9R".to_vec(),
            }]
        );

        // X10 legacy mouse press at 1-based (10, 4) -> 0-based (9, 3).
        let x10 = sp.feed(&[0x1b, b'[', b'M', 32, 32 + 10, 32 + 4], false);
        assert_eq!(
            x10,
            vec![InputToken::Mouse(ParsedMouseEvent {
                btn: 0,
                col: 9,
                row: 3,
                is_release: false,
                raw: vec![0x1b, b'[', b'M', 32, 42, 36],
            })]
        );
    }

    #[test]
    fn help_modal_dismisses_on_key_or_click_but_ignores_hover_and_focus() {
        let hover = vec![InputToken::Mouse(ParsedMouseEvent {
            btn: 35, // motion without button
            col: 10,
            row: 5,
            is_release: false,
            raw: b"\x1b[<35;11;6M".to_vec(),
        })];
        assert!(!should_dismiss_help_modal(&hover));
        assert!(!should_dismiss_help_modal(&[InputToken::FocusEvent(
            b"\x1b[I".to_vec()
        )]));

        let click = vec![InputToken::Mouse(ParsedMouseEvent {
            btn: 0,
            col: 10,
            row: 5,
            is_release: false,
            raw: b"\x1b[<0;11;6M".to_vec(),
        })];
        assert!(should_dismiss_help_modal(&click));
        assert!(should_dismiss_help_modal(&[InputToken::Keys(b" ".to_vec())]));
    }

    #[test]
    fn stats_hud_drag_close_and_click_through_routing() {
        let rect = OverlayRect {
            col: 40,
            row: 2,
            width: 30,
            height: 7,
            close_col_start: 65,
            close_col_end: 68,
            compact_single_line: false,
        };
        let mut drag = OverlayDragState::new();
        let bash_modes = TerminalModes::default();
        let btop_modes = TerminalModes {
            mouse_click: true,
            mouse_drag: true,
            sgr_mouse: true,
            ..TerminalModes::default()
        };

        // Click outside on plain bash is silently consumed (no garbage leaked).
        let outside_click = ParsedMouseEvent {
            btn: 0,
            col: 5,
            row: 10,
            is_release: false,
            raw: b"\x1b[<0;6;11M".to_vec(),
        };
        assert_eq!(
            drag.route_mouse(outside_click.clone(), rect, bash_modes),
            HudMouseAction::Consume
        );

        // Same click outside on mouse-aware btop forwards verbatim!
        assert_eq!(
            drag.route_mouse(outside_click.clone(), rect, btop_modes),
            HudMouseAction::ForwardToRemote(outside_click.raw)
        );

        // Grab HUD title bar at (45, 2) -> offset (5, 0), drag to (25, 8) -> MoveTo(20, 8), release.
        let grab = ParsedMouseEvent {
            btn: 0,
            col: 45,
            row: 2,
            is_release: false,
            raw: b"\x1b[<0;46;3M".to_vec(),
        };
        assert_eq!(
            drag.route_mouse(grab, rect, btop_modes),
            HudMouseAction::Consume
        );
        assert!(drag.is_dragging());

        let move_ev = ParsedMouseEvent {
            btn: 32,
            col: 25,
            row: 8,
            is_release: false,
            raw: b"\x1b[<32;26;9M".to_vec(),
        };
        assert_eq!(
            drag.route_mouse(move_ev, rect, btop_modes),
            HudMouseAction::MoveTo { col: 20, row: 8 }
        );

        let release = ParsedMouseEvent {
            btn: 0,
            col: 25,
            row: 8,
            is_release: true,
            raw: b"\x1b[<0;26;9m".to_vec(),
        };
        assert_eq!(
            drag.route_mouse(release, rect, btop_modes),
            HudMouseAction::Consume
        );
        assert!(!drag.is_dragging());

        // Click `[x]` at (66, 2) -> Close! And matching release is suppressed.
        let close_click = ParsedMouseEvent {
            btn: 0,
            col: 66,
            row: 2,
            is_release: false,
            raw: b"\x1b[<0;67;3M".to_vec(),
        };
        assert_eq!(
            drag.route_mouse(close_click, rect, btop_modes),
            HudMouseAction::Close
        );
        let close_release = ParsedMouseEvent {
            btn: 0,
            col: 66,
            row: 2,
            is_release: true,
            raw: b"\x1b[<0;67;3m".to_vec(),
        };
        assert_eq!(
            drag.route_mouse(close_release, rect, btop_modes),
            HudMouseAction::Consume
        );
    }
}
