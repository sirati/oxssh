use super::*;

impl AnsiPassthroughExtractor {
    pub(super) fn emit_csi_verbatim(&mut self, params: &[u8], fin: u8) {
        let mut seq = Vec::with_capacity(3 + params.len());
        seq.extend_from_slice(b"\x1b[");
        seq.extend_from_slice(params);
        seq.push(fin);
        self.push_pending(&seq);
    }

    pub(super) fn handle_osc(&mut self, body: &[u8], terminator: &[u8]) {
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

    pub(super) fn handle_string_seq(&mut self, kind: StringKind, body: &[u8]) {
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

    pub(super) fn handle_csi(&mut self, params: &[u8], fin: u8) {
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
