//! Telemetry, cursor-hide debounce, timer flushing, and lifecycle emission helpers
//! for [`NestedHopClient`].

use std::fmt::Write as _;

use oxssh_shell::BandwidthTier;
use oxssh_term::ScreenSnapshot;

use super::*;

impl NestedHopClient {
    pub(super) fn on_resize(&mut self, size: WindowSize) -> Vec<u8> {
        if let Some(ref mut mirror) = self.term_mirror {
            mirror.resize(size);
        }
        if !self.hosted_by_outer {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(snap) = self.term_mirror.as_ref().map(TerminalMirror::snapshot) {
            self.emit_if_term_state_changed(&snap, &mut out);
        }
        out
    }

    /// Seed `term_mirror` from an initialized `ScreenDiff` snapshot when a hosted OxQuic
    /// hop transitions off `ScreenDiff` into raw passthrough.
    pub(super) fn seed_mirror_from_snapshot(&mut self, snap: &ScreenSnapshot) {
        let size = WindowSize {
            cols: u32::from(snap.cols),
            rows: u32::from(snap.rows),
            pixel_width: 0,
            pixel_height: 0,
        };
        let mirror = self
            .term_mirror
            .get_or_insert_with(|| TerminalMirror::new(size));
        mirror.resize(size);
        let mut seq = String::with_capacity(usize::from(snap.cols) * usize::from(snap.rows) + 64);
        if snap.alt_screen {
            seq.push_str("\x1b[?1049h");
        }
        seq.push_str("\x1b[0m\x1b[2J\x1b[?7l");
        for r in 0..snap.rows {
            let _ = write!(seq, "\x1b[{};1H", r + 1);
            if let Some(cells) = snap.row_cells(r) {
                for cell in cells {
                    if !cell.wide_spacer {
                        seq.push(cell.ch);
                    }
                }
            }
        }
        seq.push_str("\x1b[?7h");
        seq.push_str(if snap.cursor.visible {
            "\x1b[?25h"
        } else {
            "\x1b[?25l"
        });
        let _ = write!(seq, "\x1b[{};{}H", snap.cursor.row + 1, snap.cursor.col + 1);
        mirror.feed(seq.as_bytes());
    }

    /// Arm SSHv2 echo-latency sampling ONLY for single printable ASCII keystrokes while
    /// on a normal visible-cursor prompt; clear on Enter/control/paste so slow commands
    /// never poison RTT. Must NOT be called on SSH3 (which uses QUIC RTT directly).
    pub(super) fn on_target_input_sent_bytes(&mut self, bytes: &[u8]) {
        if !self.hosted_by_outer {
            self.pending_echo_sent_at = None;
            return;
        }
        let is_single_printable = bytes.len() == 1 && (0x20..=0x7e).contains(&bytes[0]);
        let current = self.last_term_state.or_else(|| {
            self.term_mirror
                .as_ref()
                .map(|m| ObservedTermState::from_snapshot(&m.snapshot()))
        });
        let safe_echo_prompt = current.is_none_or(|st| {
            !st.alt_screen && !st.password_prompt && !st.mouse_mode && st.cursor_visible
        });
        if is_single_printable && safe_echo_prompt {
            if self.pending_echo_sent_at.is_none() {
                self.pending_echo_sent_at = Some(Instant::now());
            }
        } else {
            self.pending_echo_sent_at = None;
        }
    }

    pub(super) fn on_target_output(&mut self, bytes: &[u8]) -> Vec<u8> {
        if (!self.probe_enabled && self.sock.is_none() && !self.hosted_by_outer) || bytes.is_empty()
        {
            return Vec::new();
        }
        if let Some(ref mut mirror) = self.term_mirror {
            mirror.feed(bytes);
        }
        if !self.hosted_by_outer {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(sent_at) = self.pending_echo_sent_at.take() {
            let elapsed = sent_at.elapsed().as_millis();
            if elapsed <= 2_000 {
                let sample = elapsed as u32;
                let ewma = match self.measured_rtt_ms {
                    Some(prev) => (prev.saturating_mul(3).saturating_add(sample)) / 4,
                    None => sample,
                };
                self.measured_rtt_ms = Some(ewma);
                self.push_metrics_frame(ewma, self.measured_loss_ppm, false, &mut out);
            }
        }
        if let Some(snap) = self.term_mirror.as_ref().map(TerminalMirror::snapshot) {
            self.emit_if_term_state_changed(&snap, &mut out);
        }
        out
    }

    pub(super) fn on_target_snapshot(&mut self, snap: &ScreenSnapshot) -> Vec<u8> {
        if !self.hosted_by_outer {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.emit_if_term_state_changed(snap, &mut out);
        out
    }

    pub(super) fn on_transport_metrics(&mut self, rtt_ms: u32, loss_ppm: u32) -> Vec<u8> {
        self.measured_rtt_ms = Some(rtt_ms);
        self.measured_loss_ppm = loss_ppm;
        if !self.hosted_by_outer {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.push_metrics_frame(rtt_ms, loss_ppm, false, &mut out);
        out
    }

    pub(super) fn force_emit_metrics(&mut self, rtt_ms: u32, loss_ppm: u32) -> Vec<u8> {
        self.measured_rtt_ms = Some(rtt_ms);
        self.measured_loss_ppm = loss_ppm;
        if !self.hosted_by_outer {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.push_metrics_frame(rtt_ms, loss_ppm, true, &mut out);
        out
    }

    /// Send an upstream coordination message over `OXSSH_NESTED_SOCK` (returning empty
    /// stdout bytes) or encode it as an APC/tmux frame in fallback mode.
    pub(super) fn send_upstream_msg(&mut self, msg: &AnsiExtMessage) -> Vec<u8> {
        if !self.hosted_by_outer {
            return Vec::new();
        }
        if let Some(ref sock) = self.sock {
            let _ = sock.try_send(msg.clone());
            return Vec::new();
        }
        encode_nested_frame(msg, self.is_tmux).unwrap_or_default()
    }

    /// Refresh the direct hop's `shell_assist_opt_in` flag over `OXSSH_NESTED_SOCK` when
    /// `NestedOuterFeatures` reconciliation changes whether deeper `ShellAssist` is active.
    pub(super) fn refresh_socket_beacon_opt_in(
        &mut self,
        size: WindowSize,
        shell_assist_opt_in: bool,
        nested_passthrough_opt_in: bool,
    ) -> bool {
        if !self.hosted_by_outer
            || self.session_nonce == 0
            || self.last_beacon_shell_assist_opt_in == shell_assist_opt_in
        {
            return false;
        }
        let Some(ref sock) = self.sock else { return false };
        let beacon = AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: self.session_nonce,
            advertised_cols: size.cols.clamp(1, u32::from(u16::MAX)) as u16,
            advertised_rows: size.rows.clamp(1, u32::from(u16::MAX)) as u16,
            shell_assist_opt_in,
            nested_passthrough_opt_in,
            hop_depth: 0,
        };
        let ok = sock.try_send(beacon);
        if ok {
            self.last_beacon_shell_assist_opt_in = shell_assist_opt_in;
        }
        ok
    }

    pub(super) fn take_session_end_frame(&mut self) -> Vec<u8> {
        if let Some(sock) = self.sock.take() {
            let nonce = self.end_guard.take_active_nonce();
            if nonce != 0 {
                let _ = sock.try_send(AnsiExtMessage::NestedSessionEnd {
                    session_nonce: nonce,
                });
            }
            return Vec::new();
        }
        self.end_guard.take_end_frame()
    }

    pub(super) fn emit_if_term_state_changed(&mut self, snap: &ScreenSnapshot, out: &mut Vec<u8>) {
        self.emit_if_term_state_changed_at(snap, Instant::now(), out);
    }

    pub(super) fn emit_if_term_state_changed_at(
        &mut self,
        snap: &ScreenSnapshot,
        now: Instant,
        out: &mut Vec<u8>,
    ) {
        let state = ObservedTermState::from_snapshot(snap);
        if state.cursor_visible {
            self.pending_cursor_hide_since = None;
            self.pending_cursor_hide_state = None;
            if self.last_term_state != Some(state) {
                self.last_term_state = Some(state);
                self.push_term_state_frame(state, out);
            }
            return;
        }
        let pure_cursor_hide = !state.alt_screen && !state.password_prompt && !state.mouse_mode;
        let prev_cursor_visible = self.last_term_state.is_none_or(|prev| prev.cursor_visible);
        if pure_cursor_hide && prev_cursor_visible {
            // Debounce transient cursor hides from syntax-highlighting shells (e.g. fish/zsh).
            self.pending_cursor_hide_since.get_or_insert(now);
            self.pending_cursor_hide_state = Some(state);
            return;
        }
        self.pending_cursor_hide_since = None;
        self.pending_cursor_hide_state = None;
        if self.last_term_state != Some(state) {
            self.last_term_state = Some(state);
            self.push_term_state_frame(state, out);
        }
    }

    pub(super) fn push_term_state_frame(&mut self, st: ObservedTermState, out: &mut Vec<u8>) {
        let msg = AnsiExtMessage::NestedTermState {
            session_nonce: self.session_nonce,
            alt_screen: st.alt_screen,
            password_prompt: st.password_prompt,
            cursor_visible: st.cursor_visible,
            mouse_mode: st.mouse_mode,
        };
        if let Some(ref sock) = self.sock {
            let _ = sock.try_send(msg);
        } else if let Ok(frame) = encode_nested_frame(&msg, self.is_tmux) {
            out.extend_from_slice(&frame);
        }
    }

    pub(super) fn push_metrics_frame(
        &mut self,
        rtt_ms: u32,
        loss_ppm: u32,
        force: bool,
        out: &mut Vec<u8>,
    ) {
        let now = Instant::now();
        if !force {
            let recently_sent = self.last_metrics_sent_at.is_some_and(|t| {
                now.saturating_duration_since(t) < Duration::from_millis(NESTED_METRICS_INTERVAL_MS)
            });
            let small_delta = self
                .last_sent_rtt_ms
                .is_some_and(|prev| prev.abs_diff(rtt_ms) < NESTED_METRICS_MIN_DELTA_MS)
                && self.last_sent_loss_ppm.abs_diff(loss_ppm) < 5_000;
            if recently_sent || small_delta {
                return;
            }
        }
        let msg = AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(self.session_nonce),
            rtt_ms,
            loss_ppm,
            bandwidth_tier: BandwidthTier::from_metrics(rtt_ms, loss_ppm),
        };
        let sent = if let Some(ref sock) = self.sock {
            sock.try_send(msg)
        } else if let Ok(frame) = encode_nested_frame(&msg, self.is_tmux) {
            out.extend_from_slice(&frame);
            true
        } else {
            false
        };
        if sent {
            self.last_metrics_sent_at = Some(now);
            self.last_sent_rtt_ms = Some(rtt_ms);
            self.last_sent_loss_ppm = loss_ppm;
        }
    }
}
