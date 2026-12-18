use super::*;

/// Emit minimal incremental terminal input/mouse/scroll/keyboard mode deltas.
pub(super) fn emit_terminal_modes_diff(
    out: &mut Vec<u8>,
    prev: TerminalModes,
    curr: TerminalModes,
) {
    if prev == curr {
        return;
    }
    if prev.app_cursor != curr.app_cursor {
        out.extend_from_slice(if curr.app_cursor {
            b"\x1b[?1h"
        } else {
            b"\x1b[?1l"
        });
    }
    if prev.app_keypad != curr.app_keypad {
        out.extend_from_slice(if curr.app_keypad { b"\x1b=" } else { b"\x1b>" });
    }

    if (prev.mouse_click, prev.mouse_drag, prev.mouse_motion)
        != (curr.mouse_click, curr.mouse_drag, curr.mouse_motion)
    {
        if prev.mouse_click && !curr.mouse_click {
            out.extend_from_slice(b"\x1b[?1000l");
        }
        if prev.mouse_drag && !curr.mouse_drag {
            out.extend_from_slice(b"\x1b[?1002l");
        }
        if prev.mouse_motion && !curr.mouse_motion {
            out.extend_from_slice(b"\x1b[?1003l");
        }
        if curr.mouse_motion {
            out.extend_from_slice(b"\x1b[?1003h");
        } else if curr.mouse_drag {
            out.extend_from_slice(b"\x1b[?1002h");
        } else if curr.mouse_click {
            out.extend_from_slice(b"\x1b[?1000h");
        }
    }

    if (prev.sgr_mouse, prev.utf8_mouse) != (curr.sgr_mouse, curr.utf8_mouse) {
        if prev.sgr_mouse && !curr.sgr_mouse {
            out.extend_from_slice(b"\x1b[?1006l");
        }
        if prev.utf8_mouse && !curr.utf8_mouse {
            out.extend_from_slice(b"\x1b[?1005l");
        }
        if curr.sgr_mouse {
            out.extend_from_slice(b"\x1b[?1006h");
        } else if curr.utf8_mouse {
            out.extend_from_slice(b"\x1b[?1005h");
        }
    }

    if prev.focus_in_out != curr.focus_in_out {
        out.extend_from_slice(if curr.focus_in_out {
            b"\x1b[?1004h"
        } else {
            b"\x1b[?1004l"
        });
    }
    if prev.alternate_scroll != curr.alternate_scroll {
        out.extend_from_slice(if curr.alternate_scroll {
            b"\x1b[?1007h"
        } else {
            b"\x1b[?1007l"
        });
    }
    if prev.kitty_keyboard_flags != curr.kitty_keyboard_flags {
        let mut seq = String::with_capacity(12);
        let _ = write!(seq, "\x1b[={};1u", curr.kitty_keyboard_flags);
        out.extend_from_slice(seq.as_bytes());
    }
}

/// Render a standalone SGR escape sequence establishing `style` from reset.
#[must_use]
pub fn render_cell_style_sgr(style: CellStyle) -> Vec<u8> {
    build_sgr_from_reset(style).into_bytes()
}

/// Render cells `[start_col..end_col)` on `row` of `snap` into a self-contained ANSI
/// byte sequence preserving every cell's exact foreground/background color and SGR
/// attributes, followed by `\x1b[m` if any non-default style was active.
#[must_use]
pub fn render_snapshot_row_range_ansi(
    snap: &ScreenSnapshot,
    row: u16,
    start_col: u16,
    end_col: u16,
) -> Vec<u8> {
    let Some(cells) = snap.row_cells(row) else {
        return Vec::new();
    };
    let start = usize::from(start_col).min(cells.len());
    let end = usize::from(end_col).min(cells.len());
    if start >= end {
        return Vec::new();
    }

    let mut out = Vec::with_capacity((end - start) * 2 + 16);
    let mut cur_style: Option<CellStyle> = Some(CellStyle::default());
    for cell in &cells[start..end] {
        if cell.wide_spacer {
            continue;
        }
        emit_sgr_diff(&mut out, &mut cur_style, cell.style);
        emit_safe_char(&mut out, cell.ch);
    }
    if cur_style != Some(CellStyle::default()) {
        out.extend_from_slice(b"\x1b[m");
    }
    out
}

/// Emit the minimal SGR escape sequence transforming `cur_style` into `target`.
///
/// Compares an incremental SGR delta against a full reset (`\x1b[0;...m`) and
/// emits whichever is fewer bytes (or zero bytes if unchanged).
pub(crate) fn emit_sgr_diff(
    out: &mut Vec<u8>,
    cur_style: &mut Option<CellStyle>,
    target: CellStyle,
) {
    if *cur_style == Some(target) {
        return;
    }

    // Candidate 1: Reset from default + set target attributes.
    let reset_seq = build_sgr_from_reset(target);

    // Candidate 2: Incremental delta from known current style.
    let best = if let Some(prev) = *cur_style {
        let delta_seq = build_sgr_delta(prev, target);
        if delta_seq.len() < reset_seq.len() {
            delta_seq
        } else {
            reset_seq
        }
    } else {
        reset_seq
    };

    out.extend_from_slice(best.as_bytes());
    *cur_style = Some(target);
}

pub(super) fn push_sgr_param(buf: &mut String, param: &str) {
    if !buf.is_empty() {
        buf.push(';');
    }
    buf.push_str(param);
}

pub(super) fn push_sgr_color(buf: &mut String, color: TermColor, is_fg: bool) {
    if !buf.is_empty() {
        buf.push(';');
    }
    match color {
        TermColor::Default => buf.push_str(if is_fg { "39" } else { "49" }),
        TermColor::Named(n) if n < 8 => {
            let code = if is_fg { 30 + n } else { 40 + n };
            let _ = write!(buf, "{code}");
        }
        TermColor::Named(n) if n < 16 => {
            let code = if is_fg { 90 + (n - 8) } else { 100 + (n - 8) };
            let _ = write!(buf, "{code}");
        }
        TermColor::Named(n) | TermColor::Indexed(n) => {
            let prefix = if is_fg { 38 } else { 48 };
            let _ = write!(buf, "{prefix};5;{n}");
        }
        TermColor::Rgb(r, g, b) => {
            let prefix = if is_fg { 38 } else { 48 };
            let _ = write!(buf, "{prefix};2;{r};{g};{b}");
        }
    }
}

pub(super) fn build_sgr_from_reset(target: CellStyle) -> String {
    if target.is_default() {
        return "\x1b[m".to_owned();
    }

    let mut params = String::with_capacity(32);
    params.push('0');
    if target.bold {
        push_sgr_param(&mut params, "1");
    }
    if target.dim {
        push_sgr_param(&mut params, "2");
    }
    if target.italic {
        push_sgr_param(&mut params, "3");
    }
    if target.curly_underline {
        push_sgr_param(&mut params, "4:3");
    } else if target.double_underline {
        push_sgr_param(&mut params, "4:2");
    } else if target.underline {
        push_sgr_param(&mut params, "4");
    }
    if target.blink {
        push_sgr_param(&mut params, "5");
    }
    if target.inverse {
        push_sgr_param(&mut params, "7");
    }
    if target.hidden {
        push_sgr_param(&mut params, "8");
    }
    if target.strikeout {
        push_sgr_param(&mut params, "9");
    }
    if target.fg != TermColor::Default {
        push_sgr_color(&mut params, target.fg, true);
    }
    if target.bg != TermColor::Default {
        push_sgr_color(&mut params, target.bg, false);
    }

    format!("\x1b[{params}m")
}

pub(super) fn build_sgr_delta(prev: CellStyle, target: CellStyle) -> String {
    let mut params = String::with_capacity(32);

    // Use SGR 22 (CancelBoldDim) rather than SGR 21 (which means double-underline on xterm/kitty).
    if (prev.bold && !target.bold) || (prev.dim && !target.dim) {
        push_sgr_param(&mut params, "22");
        if target.bold {
            push_sgr_param(&mut params, "1");
        }
        if target.dim {
            push_sgr_param(&mut params, "2");
        }
    } else {
        if !prev.bold && target.bold {
            push_sgr_param(&mut params, "1");
        }
        if !prev.dim && target.dim {
            push_sgr_param(&mut params, "2");
        }
    }

    if prev.italic != target.italic {
        push_sgr_param(&mut params, if target.italic { "3" } else { "23" });
    }

    let prev_ul = (prev.underline, prev.double_underline, prev.curly_underline);
    let targ_ul = (
        target.underline,
        target.double_underline,
        target.curly_underline,
    );
    if prev_ul != targ_ul {
        if target.curly_underline {
            push_sgr_param(&mut params, "4:3");
        } else if target.double_underline {
            push_sgr_param(&mut params, "4:2");
        } else if target.underline {
            push_sgr_param(&mut params, "4");
        } else {
            push_sgr_param(&mut params, "24");
        }
    }

    if prev.blink != target.blink {
        push_sgr_param(&mut params, if target.blink { "5" } else { "25" });
    }
    if prev.inverse != target.inverse {
        push_sgr_param(&mut params, if target.inverse { "7" } else { "27" });
    }
    if prev.hidden != target.hidden {
        push_sgr_param(&mut params, if target.hidden { "8" } else { "28" });
    }
    if prev.strikeout != target.strikeout {
        push_sgr_param(&mut params, if target.strikeout { "9" } else { "29" });
    }

    if prev.fg != target.fg {
        push_sgr_color(&mut params, target.fg, true);
    }
    if prev.bg != target.bg {
        push_sgr_color(&mut params, target.bg, false);
    }

    format!("\x1b[{params}m")
}
