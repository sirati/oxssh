//! Pure, zero-lock interactive `AlertModal` driver for SSHv2 and SSH3 PTY sessions.
//!
//! Tracks visible terminal state via [`LocalViewportMirror`] and renders in-place alerts
//! without raw stderr TUI corruption, using deterministic `Instant`-based timers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oxssh_core::WindowSize;
use oxssh_term::{ClientScreenDecoder, FloatingOverlay, LocalEchoPredictor, LocalViewportMirror};

use super::{
    AlertInputAction, AlertMouseAction, AlertOverlayState, AlertTimerAction, InputToken,
    OverlayCleanupFlags, OverlayDragState, OverlayInputSplitter,
};

mod input;
pub use input::LegacyAlertTimerResult;

const CPR_TIMEOUT_MS: u64 = 35;

/// Result of routing clean stdin bytes through [`LegacyAlertState::filter_input`].
#[derive(Debug, Default)]
pub struct LegacyAlertInputResult {
    /// Bytes to forward onward to escape processing / the remote session.
    pub remaining: Vec<u8>,
    /// Local ANSI bytes (overlay redraw, dismissal, etc.) to emit to stdout.
    pub stdout_ansi: Vec<u8>,
    /// Fallback notice bytes to emit to stderr if a pending CPR alert could not be rendered.
    pub stderr_fallback: Vec<u8>,
    /// Whether the caller should reset escape-processor line-start state.
    pub reset_escape_line_start: bool,
}

/// Self-contained in-place `AlertModal` state for SSHv2/SSH3 interactive PTY sessions.
pub struct LegacyAlertState {
    pub(super) mirror: LocalViewportMirror,
    pub(super) decoder: Option<ClientScreenDecoder>,
    pub(super) alert: AlertOverlayState,
    pub(super) input: OverlayInputSplitter,
    pub(super) drag: OverlayDragState,
    pub(super) cleanup: Arc<OverlayCleanupFlags>,
    pub(super) pending_cpr_overlay: Option<FloatingOverlay>,
    pub(super) cpr_deadline: Option<Instant>,
    pub(super) idle_deadline: Option<(u64, Instant)>,
    pub(super) esc_deadline: Option<(u64, Instant)>,
    pub(super) flash_deadline: Option<(u64, Instant)>,
    pub(super) last_remote_mouse: bool,
}

impl LegacyAlertState {
    #[must_use]
    pub fn new(size: WindowSize, cleanup: Arc<OverlayCleanupFlags>) -> Self {
        Self {
            mirror: LocalViewportMirror::new(size),
            decoder: None,
            alert: AlertOverlayState::new(),
            input: OverlayInputSplitter::new(),
            drag: OverlayDragState::new(),
            cleanup,
            pending_cpr_overlay: None,
            cpr_deadline: None,
            idle_deadline: None,
            esc_deadline: None,
            flash_deadline: None,
            last_remote_mouse: false,
        }
    }

    #[must_use]
    pub fn has_active_overlay(&self) -> bool {
        self.decoder
            .as_ref()
            .is_some_and(ClientScreenDecoder::has_active_overlay)
    }

    #[must_use]
    pub fn has_active_or_pending(&self) -> bool {
        self.pending_cpr_overlay.is_some() || self.has_active_overlay()
    }

    #[must_use]
    pub const fn is_alert_active(&self) -> bool {
        self.alert.is_active()
    }

    /// Open a new `AlertModal` or stack onto an already-open alert, returning ANSI bytes for stdout.
    pub fn open_alert(
        &mut self,
        title: impl Into<String>,
        body: impl Into<String>,
        use_cpr: bool,
        now: Instant,
        mut predictor: Option<&mut LocalEchoPredictor>,
    ) -> Vec<u8> {
        if !self.can_render() {
            return Vec::new();
        }
        if !self.has_active_overlay() && self.pending_cpr_overlay.is_none() {
            self.decoder = Some(self.mirror.to_screen_decoder());
        }
        let modes = self.mirror.terminal_modes();
        self.last_remote_mouse = modes.any_mouse();
        let eff = self
            .alert
            .open_or_update(title, body, modes, now, &self.cleanup);
        let mut out = eff.attention_ansi;
        self.idle_deadline = Some((
            eff.arm_idle_timer.0,
            now + Duration::from_millis(eff.arm_idle_timer.1),
        ));
        if let Some((gen_id, ms)) = eff.arm_flash_timer {
            self.flash_deadline = Some((gen_id, now + Duration::from_millis(ms)));
        }
        if eff.was_already_open && self.has_active_overlay() {
            let ansi = self
                .decoder
                .as_mut()
                .map(|d| d.update_overlay(eff.overlay))
                .unwrap_or_default();
            append_wrapped(&mut out, &ansi, predictor.as_deref_mut());
            if !self.has_active_overlay() {
                self.clear_dropped_alert_state(&mut out);
            }
            self.sync_cleanup(predictor);
        } else if eff.was_already_open && self.pending_cpr_overlay.is_some() {
            self.pending_cpr_overlay = Some(eff.overlay);
        } else if use_cpr
            && self
                .decoder
                .as_ref()
                .is_some_and(ClientScreenDecoder::needs_cpr_for_overlay)
        {
            self.pending_cpr_overlay = Some(eff.overlay);
            self.cpr_deadline = Some(now + Duration::from_millis(CPR_TIMEOUT_MS));
            out.extend_from_slice(b"\x1b[6n");
        } else {
            let ansi = self.show_fresh_overlay(eff.overlay, None);
            append_wrapped(&mut out, &ansi, predictor.as_deref_mut());
            if !self.has_active_overlay() {
                self.clear_dropped_alert_state(&mut out);
            }
            self.sync_cleanup(predictor);
        }
        out
    }

    /// Feed clean remote stdout bytes, re-compositing behind any open `AlertModal`.
    pub fn on_stdout(
        &mut self,
        clean: &[u8],
        mut predictor: Option<&mut LocalEchoPredictor>,
    ) -> Vec<u8> {
        if clean.is_empty() {
            return Vec::new();
        }
        if self.has_active_overlay() {
            let mut ansi = if let Some(ref mut dec) = self.decoder {
                self.mirror.feed_with_overlay(clean, dec)
            } else {
                Vec::new()
            };
            let modes = self.mirror.terminal_modes();
            if modes.any_mouse() != self.last_remote_mouse && self.alert.is_active() {
                self.last_remote_mouse = modes.any_mouse();
                let updated = self.alert.build_overlay(modes);
                if let Some(ref mut dec) = self.decoder {
                    ansi.extend_from_slice(&dec.update_overlay(updated));
                }
            }
            let out = if let Some(pred) = predictor.as_deref_mut() {
                pred.on_server_output_with_overlay(clean, &ansi)
            } else {
                ansi
            };
            if !self.has_active_overlay() {
                let mut combined = out;
                self.clear_dropped_alert_state(&mut combined);
                self.sync_cleanup(predictor);
                return combined;
            }
            self.sync_cleanup(predictor);
            out
        } else {
            self.mirror.feed(clean);
            if let Some(pred) = predictor {
                pred.on_server_output(clean)
            } else {
                clean.to_vec()
            }
        }
    }

    /// Handle terminal resize cleanly without wiping visible content or panicking.
    pub fn on_resize(
        &mut self,
        size: WindowSize,
        mut predictor: Option<&mut LocalEchoPredictor>,
    ) -> Vec<u8> {
        self.mirror.resize(size);
        self.drag.reset();
        let had_active_overlay = self.has_active_overlay();
        let mut out = Vec::new();
        if had_active_overlay && let Some(ref mut dec) = self.decoder {
            let ansi = dec.apply_local_snapshot_update(
                self.mirror.snapshot(),
                Vec::new(),
                false,
                false,
                !self.mirror.primary_relative_mode(),
                &[],
            );
            append_wrapped(&mut out, &ansi, predictor.as_deref_mut());
        } else if self.decoder.is_some() {
            self.decoder = Some(self.mirror.to_screen_decoder());
        }
        if had_active_overlay && !self.has_active_overlay() {
            self.clear_dropped_alert_state(&mut out);
        }
        self.sync_cleanup(predictor);
        out
    }

    pub fn dismiss(&mut self, mut predictor: Option<&mut LocalEchoPredictor>) -> Vec<u8> {
        self.pending_cpr_overlay = None;
        self.cpr_deadline = None;
        self.idle_deadline = None;
        self.esc_deadline = None;
        self.drag.reset();
        self.input.clear();
        self.alert.dismiss();
        let ansi = if let Some(ref mut dec) = self.decoder
            && dec.has_active_overlay()
        {
            dec.dismiss_overlay()
        } else {
            Vec::new()
        };
        let mut out = Vec::new();
        append_wrapped(&mut out, &ansi, predictor.as_deref_mut());
        self.decoder = None;
        self.mirror.end_overlay_tracking();
        self.sync_cleanup(predictor);
        out
    }

    pub fn revert_flash(&mut self) -> Option<&'static [u8]> {
        self.flash_deadline = None;
        self.alert.revert_flash_ansi(&self.cleanup)
    }

    pub(super) fn show_fresh_overlay(
        &mut self,
        overlay: FloatingOverlay,
        cpr_row: Option<u16>,
    ) -> Vec<u8> {
        if !self.has_active_overlay() {
            self.decoder = Some(self.mirror.to_screen_decoder());
        }
        self.drag.reset();
        self.decoder
            .as_mut()
            .map(|d| d.show_overlay(overlay, cpr_row))
            .unwrap_or_default()
    }

    pub(super) fn sync_cleanup(&self, predictor: Option<&mut LocalEchoPredictor>) {
        let Some(dec) = self.decoder.as_ref().filter(|d| d.has_active_overlay()) else {
            self.cleanup.clear();
            if let Some(pred) = predictor {
                pred.set_overlay_mouse_only(false);
            }
            return;
        };
        let leave_alt = dec.overlay_uses_alt_screen_modal();
        let disable_drag = dec.overlay_enabled_mouse_drag();
        let disable_sgr = dec.overlay_enabled_sgr_mouse();
        self.cleanup.update(disable_drag, disable_sgr, leave_alt, false);
        if let Some(pred) = predictor {
            pred.set_overlay_mouse_only(
                (disable_drag || disable_sgr) && !dec.snapshot().modes.any_mouse(),
            );
        }
    }
}

use input::append_wrapped;
