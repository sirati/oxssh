use super::*;

/// Idle typing pause (ms) before an active `AlertModal` accepts any key to dismiss.
pub const ALERT_IDLE_DELAY_MS: u64 = 1_000;
/// Standalone/held `Esc` (`0x1b`) duration (ms) that dismisses an `AlertModal` during pass-through.
pub const ALERT_ESC_HOLD_DELAY_MS: u64 = 200;
/// Full-screen reverse-video (`\x1b[?5h`) flash duration (ms) before reverting (`\x1b[?5l`).
pub const ALERT_FLASH_DURATION_MS: u64 = 300;
/// Cooldown between consecutive reverse-video flashes so rapid alerts ring BEL without strobing.
pub const ALERT_FLASH_COOLDOWN: Duration = Duration::from_secs(10);

/// Exact footer guidance shown while typing is passed through uninterrupted.
pub const ALERT_PASSTHROUGH_FOOTER: &str = "Currently letting typing through to not interrupt you, stop for 1 second to let any key dismiss it, or press Escape for 200 ms";
/// Footer shown once idle when the remote app has mouse reporting enabled.
pub const ALERT_READY_MOUSE_FOOTER: &str =
    "Press any key or click [x] to dismiss (drag title to move)";
/// Footer shown once idle on non-mouse shells (preserving native terminal scrollback).
pub const ALERT_READY_PLAIN_FOOTER: &str = "Press any key to dismiss";

/// Terminal bell attention byte.
pub const ANSI_BEL: &[u8] = b"\x07";
/// Enable whole-screen reverse video (DECSCNM).
pub const ANSI_SCREEN_INVERT_ON: &[u8] = b"\x1b[?5h";
/// Revert whole-screen reverse video to normal video (DECSCNM).
pub const ANSI_SCREEN_INVERT_OFF: &[u8] = b"\x1b[?5l";

pub(super) const MAX_ALERT_LINES: usize = 12;
pub(super) const MAX_PENDING_ESC_BYTES: usize = 256;

/// Dismissal phase of an active interactive `AlertModal`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertDismissPhase {
    /// Letting normal typing pass through so active work is never interrupted.
    PassThrough,
    /// User stopped typing for 1 second; the next keystroke dismisses the alert cleanly.
    ReadyToDismiss,
}

/// Immediate side effects returned by [`AlertOverlayState::open_or_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertOpenEffect {
    /// Attention ANSI bytes to write immediately (`\x07`, plus `\x1b[?5h` when flash is armed).
    pub attention_ansi: Vec<u8>,
    /// `Some((gen_id, 300))` when a 300 ms reverse-video flash was started and needs a timer.
    pub arm_flash_timer: Option<(u64, u64)>,
    /// `(gen_id, 1000)` idle timer generation + delay (ms) for `PassThrough -> ReadyToDismiss`.
    pub arm_idle_timer: (u64, u64),
    /// Ready-to-render [`FloatingOverlay`] (`kind: OverlayKind::AlertModal`, `capture_mouse: false`).
    pub overlay: FloatingOverlay,
    /// `true` when updating an already-open alert; `false` when opening a fresh alert.
    pub was_already_open: bool,
}

/// Action returned by [`AlertOverlayState::on_key_bytes`] for keyboard input while open.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertInputAction {
    /// Input consumed with no new timer or remote write needed (e.g. empty input or repeated `0x1b`
    /// while the 200 ms Esc timer is already armed).
    Consumed,
    /// Buffered lone `0x1b` and armed a 200 ms timer (`on_esc_timer(gen_id)`).
    ArmEscTimer { gen_id: u64, delay_ms: u64 },
    /// Forward bytes intact to the remote session and arm a fresh 1000 ms idle timer.
    ForwardToRemote {
        bytes: Vec<u8>,
        idle_gen_id: u64,
        idle_delay_ms: u64,
    },
    /// Dismiss the alert and consume the triggering keystroke (`ReadyToDismiss`).
    Dismiss { reset_escape_line_start: bool },
}

/// Action returned when an alert idle or Esc hold timer expires.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertTimerAction {
    /// Stale generation or guard condition not met; ignore.
    Ignore,
    /// Transitioned to `ReadyToDismiss`; caller should re-render the overlay with this updated footer.
    UpdateOverlay(FloatingOverlay),
    /// 200 ms standalone/held `Esc` elapsed; caller should dismiss the floating overlay.
    Dismiss,
}

/// Action returned when routing a parsed mouse event against an open `AlertModal`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertMouseAction {
    /// Clicked `[x]` while remote mouse mode is active; dismiss the alert immediately.
    Close,
    /// Dragged the alert title bar to a new 0-based screen top-left `(col, row)`.
    MoveTo { col: u16, row: u16 },
    /// Consumed by the alert box (body click, drag start/release, suppressed close release).
    Consume,
    /// Outside the alert box on a mouse-aware remote app (or when not mouse-interactive): forward verbatim.
    ForwardToRemote(Vec<u8>),
}

/// Pure, deterministic, lock-free state machine for the non-destructive Interactive Alert Overlay.
#[derive(Debug)]
pub struct AlertOverlayState {
    pub(super) active: bool,
    pub(super) title: String,
    pub(super) messages: Vec<String>,
    pub(super) phase: AlertDismissPhase,
    pub(super) pending_esc: Vec<u8>,
    pub(super) esc_timer_active: bool,
    pub(super) esc_gen: u64,
    pub(super) idle_gen: u64,
    pub(super) flash_active: bool,
    pub(super) flash_gen: u64,
    pub(super) last_flash_at: Option<Instant>,
    pub(super) anchor: Option<(u16, u16)>,
}

impl Default for AlertOverlayState {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertOverlayState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            title: String::new(),
            messages: Vec::new(),
            phase: AlertDismissPhase::PassThrough,
            pending_esc: Vec::new(),
            esc_timer_active: false,
            esc_gen: 0,
            idle_gen: 0,
            flash_active: false,
            flash_gen: 0,
            last_flash_at: None,
            anchor: None,
        }
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[must_use]
    pub const fn phase(&self) -> AlertDismissPhase {
        self.phase
    }

    #[must_use]
    pub const fn is_flash_active(&self) -> bool {
        self.flash_active
    }

    /// Mouse interaction (`[x]` close and title-bar drag) is enabled strictly when the remote app
    /// already requests mouse reporting, so native terminal scrollback is never disabled on plain shells.
    #[inline]
    #[must_use]
    pub const fn is_mouse_interactive(remote_modes: TerminalModes) -> bool {
        remote_modes.any_mouse()
    }

    /// Active footer text for the current dismissal phase and remote mouse mode.
    #[must_use]
    pub const fn footer_text(&self, remote_modes: TerminalModes) -> &'static str {
        match self.phase {
            AlertDismissPhase::PassThrough => ALERT_PASSTHROUGH_FOOTER,
            AlertDismissPhase::ReadyToDismiss => {
                if Self::is_mouse_interactive(remote_modes) {
                    ALERT_READY_MOUSE_FOOTER
                } else {
                    ALERT_READY_PLAIN_FOOTER
                }
            }
        }
    }

    /// Record an explicit dragged top-left anchor so footer refreshes / stacked alerts stay put.
    pub fn set_anchor(&mut self, anchor: Option<(u16, u16)>) {
        self.anchor = anchor;
    }

    /// Build the declarative [`FloatingOverlay`] for the active alert (`capture_mouse` is always `false`).
    #[must_use]
    pub fn build_overlay(&self, remote_modes: TerminalModes) -> FloatingOverlay {
        let title = if self.title.is_empty() {
            "OxSSH Alert".to_owned()
        } else {
            self.title.clone()
        };
        let first_line = self
            .messages
            .iter()
            .find(|l| !l.trim().is_empty())
            .map(String::as_str)
            .unwrap_or("Alert");
        FloatingOverlay {
            kind: OverlayKind::AlertModal,
            title: title.clone(),
            lines: self.messages.clone(),
            footer: Some(self.footer_text(remote_modes).to_owned()),
            compact_line: Some(format!("{title}: {first_line}")),
            anchor: self.anchor,
            capture_mouse: false,
        }
    }

    /// Close the active alert and invalidate pending idle/Esc timers while preserving the
    /// 10-second flash cooldown and any in-flight 300 ms flash revert timer.
    pub fn dismiss(&mut self) {
        self.active = false;
        self.messages.clear();
        self.pending_esc.clear();
        self.esc_timer_active = false;
        self.esc_gen = self.esc_gen.wrapping_add(1);
        self.idle_gen = self.idle_gen.wrapping_add(1);
        self.phase = AlertDismissPhase::PassThrough;
        self.anchor = None;
    }
}

/// Format a plain stderr fallback notice for an [`OverlayKind::AlertModal`] when the terminal
/// is too narrow (`cols < MIN_OVERLAY_COLS`) to render it in place.
#[must_use]
pub fn format_alert_fallback_notice(overlay: &FloatingOverlay) -> String {
    let body = overlay.lines.join("\r\n");
    format!("\r\n[oxssh: {}: {body}]\r\n", overlay.title)
}

mod state;
