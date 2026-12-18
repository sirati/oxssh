use super::*;

/// Returns `true` if `body` is a standard `OSC 0;...` or `OSC 2;...` title setter
/// (already tracked in `ScreenSnapshot.title`), while preserving title queries (`;?`).
pub(super) fn is_tracked_title_osc(body: &[u8]) -> bool {
    if let Some(rest) = body
        .strip_prefix(b"0;")
        .or_else(|| body.strip_prefix(b"2;"))
    {
        return rest != b"?";
    }
    false
}

/// Returns `true` for DEC private mode numbers already faithfully reconstructed from
/// `ScreenSnapshot` cells/cursor/alt-screen/`TerminalModes` or `FrameCoalescer`.
pub(super) const fn is_modeled_private_mode(mode: u16) -> bool {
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

pub(super) fn append_capped(dst: &mut Vec<u8>, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    let avail = MAX_FRAME_BYTES.saturating_sub(dst.len());
    if avail >= src.len() {
        dst.extend_from_slice(src);
    }
}
