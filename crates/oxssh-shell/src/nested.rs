//! Nested OxSSH & tmux geometry / viewport discovery and dual-opt-in relay state.
//!
//! Supports:
//! - Tmux / pane detection via dimension comparison and CSI `18t` text-area reports,
//! - Deterministic full-width/height ASCII marker discovery grids scanned inside an
//!   outer [`oxssh_term::TerminalMirror`] to recover exact `(col, row, cols, rows)`
//!   coordinates even inside split tmux panes,
//! - Adaptive history caps based on link [`BandwidthTier`],
//! - Strict dual opt-in gating (`outer_opt_in && inner_opt_in`) before forwarding
//!   nested history, completion caches, or screen diffs upstream.
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oxssh_core::{OxError, Result};
use oxssh_term::{SYNC_OUTPUT_BEGIN, SYNC_OUTPUT_END, ScreenSnapshot, TerminalMirror};
use serde::{Deserialize, Serialize};

use crate::ansi_proto::{AnsiExtMessage, MAX_ANSI_FRAME_BYTES};

/// Maximum nested OxSSH relay hop depth to prevent routing loops.
pub const MAX_NESTED_HOP_DEPTH: u8 = 16;

/// CSI query asking the terminal emulator to report its visible text area size
/// in characters (`\x1b[8;<rows>;<cols>t`).
pub const CSI_REPORT_TEXT_AREA_SIZE: &[u8] = b"\x1b[18t";

/// Escape sequence restoring the inner terminal after a discovery grid probe completes.
pub const DISCOVERY_GRID_RESTORE: &[u8] = b"\x1b[?2026h\x1b[?1049l\x1b8\x1b[?2026l";

/// Coarse link quality tier used to adapt history sync limits and speculative probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthTier {
    /// High RTT (> 250 ms) or high loss (> 5%); cap initial history tightly.
    Slow,
    /// Moderate RTT (50..=250 ms) or moderate loss (1%..=5%).
    #[default]
    Medium,
    /// Low RTT (< 50 ms) and low loss (< 1%); allow full client-requested history.
    Fast,
}

impl BandwidthTier {
    /// Classify link quality from smoothed RTT (milliseconds) and packet loss
    /// (parts per million, where `10_000` = 1% and `50_000` = 5%).
    #[must_use]
    pub const fn from_metrics(rtt_ms: u32, loss_ppm: u32) -> Self {
        if rtt_ms > 250 || loss_ppm > 50_000 {
            Self::Slow
        } else if rtt_ms < 50 && loss_ppm < 10_000 {
            Self::Fast
        } else {
            Self::Medium
        }
    }
}

/// Compute the effective history limit given the current [`BandwidthTier`] and
/// the client's configured `client_max_history`.
#[must_use]
pub fn effective_history_limit(tier: BandwidthTier, client_max_history: usize) -> usize {
    match tier {
        BandwidthTier::Slow => client_max_history.min(50),
        BandwidthTier::Medium => client_max_history.min(250),
        BandwidthTier::Fast => client_max_history,
    }
}

/// Resolved rectangular viewport occupied by an inner OxSSH client inside an
/// outer terminal (full-screen or a tmux/multiplexer pane).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NestedViewport {
    /// 0-indexed left column inside the outer terminal.
    pub col: u16,
    /// 0-indexed top row inside the outer terminal.
    pub row: u16,
    /// Viewport width in columns.
    pub cols: u16,
    /// Viewport height in rows.
    pub rows: u16,
    /// `true` when the inner client occupies the entire outer terminal `(0, 0, outer_cols, outer_rows)`.
    pub full_screen: bool,
}

impl NestedViewport {
    /// Construct a full-screen viewport covering `(0, 0, cols, rows)`.
    #[must_use]
    pub const fn full(cols: u16, rows: u16) -> Self {
        Self {
            col: 0,
            row: 0,
            cols,
            rows,
            full_screen: true,
        }
    }

    /// Returns `true` if `(col, row)` falls inside this viewport rectangle.
    #[must_use]
    pub const fn contains(&self, col: u16, row: u16) -> bool {
        col >= self.col
            && row >= self.row
            && col < self.col.saturating_add(self.cols)
            && row < self.row.saturating_add(self.rows)
    }

    /// Returns `true` if this viewport fits completely inside `(outer_cols, outer_rows)`.
    #[must_use]
    pub const fn fits_within(&self, outer_cols: u16, outer_rows: u16) -> bool {
        self.cols > 0
            && self.rows > 0
            && self.cols <= outer_cols.saturating_sub(self.col)
            && self.rows <= outer_rows.saturating_sub(self.row)
    }

    /// Compose an `inner` viewport expressed in this viewport's coordinate frame
    /// into the outer coordinate frame for multi-hop nested relay.
    #[must_use]
    pub const fn compose(&self, inner: Self) -> Self {
        let col = self.col.saturating_add(inner.col);
        let row = self.row.saturating_add(inner.row);
        let max_cols = self.cols.saturating_sub(inner.col);
        let max_rows = self.rows.saturating_sub(inner.row);
        let cols = if inner.cols < max_cols {
            inner.cols
        } else {
            max_cols
        };
        let rows = if inner.rows < max_rows {
            inner.rows
        } else {
            max_rows
        };
        Self {
            col,
            row,
            cols,
            rows,
            full_screen: self.full_screen && inner.full_screen,
        }
    }
}

/// Returns `true` when the inner client's advertised PTY dimensions differ from
/// the outer server's PTY dimensions, indicating a multiplexer pane or status bar.
#[must_use]
pub const fn is_tmux_or_pane_suspected(
    advertised_cols: u16,
    advertised_rows: u16,
    outer_cols: u16,
    outer_rows: u16,
) -> bool {
    advertised_cols != outer_cols || advertised_rows != outer_rows
}

/// Format a CSI `18t` response reporting terminal text area size (`\x1b[8;<rows>;<cols>t`).
#[must_use]
pub fn format_csi_18t_response(rows: u16, cols: u16) -> Vec<u8> {
    format!("\x1b[8;{rows};{cols}t").into_bytes()
}

/// Parse a CSI `18t` terminal text-area size report (`\x1b[8;<rows>;<cols>t`)
/// anywhere within `bytes`.
///
/// Returns `Some((cols, rows))` on success (note ANSI transmits `rows;cols`,
/// while this helper returns `(cols, rows)` to match OxSSH convention).
#[must_use]
pub fn parse_csi_18t_response(bytes: &[u8]) -> Option<(u16, u16)> {
    const PREFIX: &[u8] = b"\x1b[8;";
    let mut start = 0usize;
    while start + PREFIX.len() < bytes.len() {
        let rel = bytes[start..]
            .windows(PREFIX.len())
            .position(|w| w == PREFIX)?;
        let idx = start + rel + PREFIX.len();
        let rest = &bytes[idx..];
        if let Some(t_pos) = rest.iter().position(|&b| b == b't')
            && let Ok(params) = std::str::from_utf8(&rest[..t_pos])
        {
            let mut parts = params.split(';');
            if let (Some(r_str), Some(c_str), None) =
                (parts.next(), parts.next(), parts.next())
                && let (Ok(rows), Ok(cols)) = (r_str.parse::<u16>(), c_str.parse::<u16>())
                && rows > 0
                && cols > 0
            {
                return Some((cols, rows));
            }
        }
        start = idx;
    }
    None
}

/// Construct a deterministic edge marker row of exact length `cols` containing
/// the 8-character uppercase hex `tag` derived from `probe_id`.
fn build_edge_row(cols: usize, edge_ch: char, tag: &str) -> String {
    if cols >= 28 {
        let fill = cols - 28;
        format!(
            "@OX1{edge_ch}{tag}:{}:{tag}{edge_ch}1XO@",
            "=".repeat(fill)
        )
    } else if cols >= 15 {
        let fill = cols - 15;
        format!("@OX1{edge_ch}{tag}:{}@", "=".repeat(fill))
    } else if cols >= 3 {
        let body_len = cols - 2;
        let mut s = String::with_capacity(cols);
        s.push('@');
        s.push(edge_ch);
        let rem = body_len - 1;
        if rem > 0 {
            let tag_take = rem.min(tag.len());
            s.push_str(&tag[..tag_take]);
            for _ in tag_take..rem {
                s.push('=');
            }
        }
        s.push('@');
        s
    } else {
        "@".repeat(cols)
    }
}

/// Render a deterministic ASCII viewport discovery grid spanning the full
/// `(cols, rows)` area advertised to the inner client.
///
/// The grid is wrapped in Synchronized Output (`?2026h`/`?2026l`), DECSC
/// cursor save (`\x1b7`), alt-screen (`?1049h`), and DECAWM auto-wrap off
/// (`?7l`) so writing the bottom-right corner never triggers scrolling.
/// Call [`render_discovery_grid_restore`] after [`AnsiExtMessage::GridProbeEnd`]
/// to restore the inner terminal cleanly.
#[must_use]
pub fn render_discovery_grid(probe_id: u32, cols: u16, rows: u16) -> Vec<u8> {
    if cols == 0 || rows == 0 {
        return Vec::new();
    }

    let tag = format!("{probe_id:08X}");
    let top_row = build_edge_row(usize::from(cols), 'T', &tag);
    let bot_row = build_edge_row(usize::from(cols), 'B', &tag);

    let mut out = String::with_capacity(usize::from(cols) * 2 + usize::from(rows) * 16 + 64);
    out.push_str(std::str::from_utf8(SYNC_OUTPUT_BEGIN).unwrap_or(""));
    // Save cursor, enter alt-screen, reset SGR, disable auto-wrap to protect bottom-right corner.
    out.push_str("\x1b7\x1b[?1049h\x1b[0m\x1b[?7l");

    // Top marker bar spanning full width [0..cols).
    let _ = write!(out, "\x1b[1;1H{top_row}");

    // Left and right vertical borders on intermediate rows.
    if rows >= 3 {
        for r in 2..rows {
            let _ = write!(out, "\x1b[{r};1H|");
            if cols >= 2 {
                let _ = write!(out, "\x1b[{r};{cols}H|");
            }
        }
    }

    // Bottom marker bar spanning full width [0..cols).
    if rows >= 2 {
        let _ = write!(out, "\x1b[{rows};1H{bot_row}");
    }

    // Restore auto-wrap and finish synchronized frame.
    out.push_str("\x1b[?7h");
    out.push_str(std::str::from_utf8(SYNC_OUTPUT_END).unwrap_or(""));
    out.into_bytes()
}

/// Return the ANSI sequence that leaves the discovery grid alt-screen and restores
/// the saved cursor position.
#[must_use]
pub const fn render_discovery_grid_restore() -> &'static [u8] {
    DISCOVERY_GRID_RESTORE
}

/// Scan an immutable [`ScreenSnapshot`] for the exact `(col, row, cols, rows)`
/// bounding box where [`render_discovery_grid`] was rendered.
#[must_use]
pub fn detect_viewport_in_snapshot(
    snap: &ScreenSnapshot,
    probe_id: u32,
    expected_cols: u16,
    expected_rows: u16,
) -> Option<NestedViewport> {
    if expected_cols == 0
        || expected_rows == 0
        || expected_cols > snap.cols
        || expected_rows > snap.rows
    {
        return None;
    }

    let tag = format!("{probe_id:08X}");
    let expected_top: Vec<char> = build_edge_row(usize::from(expected_cols), 'T', &tag)
        .chars()
        .collect();
    let expected_bot: Vec<char> = build_edge_row(usize::from(expected_cols), 'B', &tag)
        .chars()
        .collect();

    let max_top_row = snap.rows - expected_rows;
    let max_left_col = snap.cols - expected_cols;

    for top_row in 0..=max_top_row {
        let top_cells = snap.row_cells(top_row)?;
        for col in 0..=max_left_col {
            let c0 = usize::from(col);
            let top_matches = expected_top
                .iter()
                .enumerate()
                .all(|(dx, &ch)| top_cells[c0 + dx].ch == ch && !top_cells[c0 + dx].wide_spacer);
            if !top_matches {
                continue;
            }

            if expected_rows >= 2 {
                let bot_row = top_row + expected_rows - 1;
                let bot_cells = snap.row_cells(bot_row)?;
                let bot_matches = expected_bot.iter().enumerate().all(|(dx, &ch)| {
                    bot_cells[c0 + dx].ch == ch && !bot_cells[c0 + dx].wide_spacer
                });
                if !bot_matches {
                    continue;
                }
            }

            if expected_rows >= 3 {
                let right_col = c0 + usize::from(expected_cols) - 1;
                let mut borders_ok = true;
                for mid_row in (top_row + 1)..(top_row + expected_rows - 1) {
                    let mid_cells = snap.row_cells(mid_row)?;
                    if mid_cells[c0].ch != '|' || mid_cells[right_col].ch != '|' {
                        borders_ok = false;
                        break;
                    }
                }
                if !borders_ok {
                    continue;
                }
            }

            let full_screen = col == 0
                && top_row == 0
                && expected_cols == snap.cols
                && expected_rows == snap.rows;
            return Some(NestedViewport {
                col,
                row: top_row,
                cols: expected_cols,
                rows: expected_rows,
                full_screen,
            });
        }
    }

    None
}

/// Scan an outer server's [`TerminalMirror`] for the exact `(col, row, cols, rows)`
/// bounding box where an inner client rendered [`render_discovery_grid`].
#[must_use]
pub fn detect_viewport_in_mirror(
    mirror: &TerminalMirror,
    probe_id: u32,
    expected_cols: u16,
    expected_rows: u16,
) -> Option<NestedViewport> {
    let snap = mirror.snapshot();
    detect_viewport_in_snapshot(&snap, probe_id, expected_cols, expected_rows)
}

/// Encode raw ANSI diff bytes into a [`AnsiExtMessage::NestedScreenDiff`] message.
#[must_use]
pub fn encode_nested_screen_diff(
    hop_depth: u8,
    viewport: NestedViewport,
    generation: u64,
    full_resync: bool,
    ansi_diff: &[u8],
) -> AnsiExtMessage {
    AnsiExtMessage::NestedScreenDiff {
        hop_depth,
        viewport,
        generation,
        full_resync,
        ansi_diff_b64: URL_SAFE_NO_PAD.encode(ansi_diff),
    }
}

/// Decode the raw ANSI diff bytes carried by a [`AnsiExtMessage::NestedScreenDiff`].
pub fn decode_nested_screen_diff(msg: &AnsiExtMessage) -> Result<Option<Vec<u8>>> {
    let AnsiExtMessage::NestedScreenDiff { ansi_diff_b64, .. } = msg else {
        return Ok(None);
    };
    if ansi_diff_b64.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: ansi_diff_b64.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(ansi_diff_b64.as_bytes())
        .map_err(|e| OxError::Protocol(format!("invalid base64 in NestedScreenDiff: {e}")))?;
    Ok(Some(bytes))
}

/// Outbound messages emitted by [`NestedRelayState::handle_inner_message`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NestedRelayAction {
    /// Messages to send back down to the inner nested client.
    pub reply_to_inner: Vec<AnsiExtMessage>,
    /// Messages to relay upstream toward the first (outermost) client.
    pub forward_upstream: Vec<AnsiExtMessage>,
}

/// Intermediate-hop state machine governing nested OxSSH viewport discovery and
/// end-to-end relay.
///
/// Enforces the dual opt-in invariant: relay/passthrough ONLY activates when
/// BOTH the outer client->server session (`outer_opt_in`) AND the nested inner
/// client (`inner_opt_in`) have explicitly opted in.
#[derive(Debug, Clone)]
pub struct NestedRelayState {
    outer_opt_in: bool,
    inner_opt_in: bool,
    inner_shell_assist_opt_in: bool,
    outer_cols: u16,
    outer_rows: u16,
    session_nonce: Option<u64>,
    hop_depth: u8,
    viewport: Option<NestedViewport>,
    is_tmux_suspected: bool,
    pending_probe: Option<(u32, u16, u16)>,
    max_history: usize,
    bandwidth_tier: BandwidthTier,
    last_forwarded_generation: u64,
}

impl NestedRelayState {
    /// Create a new relay state for an intermediate OxSSH server session.
    ///
    /// Pass `outer_opt_in = false` unless the outer client explicitly opted in.
    #[must_use]
    pub fn new(outer_opt_in: bool, outer_cols: u16, outer_rows: u16, max_history: usize) -> Self {
        Self {
            outer_opt_in,
            inner_opt_in: false,
            inner_shell_assist_opt_in: false,
            outer_cols,
            outer_rows,
            session_nonce: None,
            hop_depth: 0,
            viewport: None,
            is_tmux_suspected: false,
            pending_probe: None,
            max_history,
            bandwidth_tier: BandwidthTier::Medium,
            last_forwarded_generation: 0,
        }
    }

    /// Returns `true` if and only if BOTH outer and inner sessions have opted in
    /// and the hop depth is within [`MAX_NESTED_HOP_DEPTH`].
    #[must_use]
    pub const fn is_relay_active(&self) -> bool {
        self.outer_opt_in && self.inner_opt_in && self.hop_depth <= MAX_NESTED_HOP_DEPTH
    }

    /// Returns `true` if the outer client opted into nested passthrough.
    #[must_use]
    pub const fn outer_opt_in(&self) -> bool {
        self.outer_opt_in
    }

    /// Returns `true` if the detected inner client opted into nested passthrough.
    #[must_use]
    pub const fn inner_opt_in(&self) -> bool {
        self.inner_opt_in
    }

    /// Returns `true` if the detected inner client opted into shell assistance.
    #[must_use]
    pub const fn inner_shell_assist_opt_in(&self) -> bool {
        self.inner_shell_assist_opt_in
    }

    /// Update the outer client's opt-in flag. Disabling clears active relay state.
    pub fn set_outer_opt_in(&mut self, enabled: bool) {
        self.outer_opt_in = enabled;
        if !enabled {
            self.viewport = None;
            self.pending_probe = None;
        }
    }

    /// Update the outer server PTY dimensions; invalidates a previously resolved viewport.
    pub fn update_outer_size(&mut self, cols: u16, rows: u16) {
        if self.outer_cols != cols || self.outer_rows != rows {
            self.outer_cols = cols;
            self.outer_rows = rows;
            self.viewport = None;
        }
    }

    /// Update link metrics and recompute the active [`BandwidthTier`].
    pub fn update_link_metrics(&mut self, rtt_ms: u32, loss_ppm: u32) -> BandwidthTier {
        self.bandwidth_tier = BandwidthTier::from_metrics(rtt_ms, loss_ppm);
        self.bandwidth_tier
    }

    /// Current resolved nested viewport, if discovered.
    #[must_use]
    pub const fn viewport(&self) -> Option<NestedViewport> {
        self.viewport
    }

    /// Whether tmux or a multiplexer pane is suspected based on size mismatch.
    #[must_use]
    pub const fn is_tmux_suspected(&self) -> bool {
        self.is_tmux_suspected
    }

    /// Current nested hop depth advertised by the inner client.
    #[must_use]
    pub const fn hop_depth(&self) -> u8 {
        self.hop_depth
    }

    /// Current effective bandwidth tier.
    #[must_use]
    pub const fn bandwidth_tier(&self) -> BandwidthTier {
        self.bandwidth_tier
    }

    /// Last forwarded [`AnsiExtMessage::NestedScreenDiff`] generation number.
    #[must_use]
    pub const fn last_forwarded_generation(&self) -> u64 {
        self.last_forwarded_generation
    }

    /// Process an [`AnsiExtMessage`] intercepted from the inner PTY output stream.
    ///
    /// Pass `mirror` pointing to this server's outer [`TerminalMirror`] so
    /// [`AnsiExtMessage::GridProbeEnd`] can scan the rendered discovery grid.
    pub fn handle_inner_message(
        &mut self,
        msg: AnsiExtMessage,
        mirror: Option<&TerminalMirror>,
    ) -> NestedRelayAction {
        let mut action = NestedRelayAction::default();

        match msg {
            AnsiExtMessage::ClientBeacon {
                session_nonce,
                advertised_cols,
                advertised_rows,
                shell_assist_opt_in,
                nested_passthrough_opt_in,
                hop_depth,
                ..
            } => {
                let next_hop = hop_depth.saturating_add(1);
                self.session_nonce = Some(session_nonce);
                self.hop_depth = next_hop;
                self.inner_shell_assist_opt_in = shell_assist_opt_in;
                self.inner_opt_in =
                    nested_passthrough_opt_in && next_hop <= MAX_NESTED_HOP_DEPTH;
                self.viewport = None;
                self.pending_probe = None;
                self.is_tmux_suspected = is_tmux_or_pane_suspected(
                    advertised_cols,
                    advertised_rows,
                    self.outer_cols,
                    self.outer_rows,
                );

                let active = self.is_relay_active();
                action.reply_to_inner.push(AnsiExtMessage::ServerAck {
                    session_nonce,
                    outer_opt_in: self.outer_opt_in && next_hop <= MAX_NESTED_HOP_DEPTH,
                    outer_cols: self.outer_cols,
                    outer_rows: self.outer_rows,
                    is_tmux_suspected: self.is_tmux_suspected,
                    request_grid_probe: active,
                    max_history: effective_history_limit(self.bandwidth_tier, self.max_history),
                    bandwidth_tier: self.bandwidth_tier,
                });
            }
            AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            } => {
                if self.is_relay_active() && self.session_nonce == Some(session_nonce) {
                    self.pending_probe = Some((probe_id, cols, rows));
                }
            }
            AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            } => {
                if self.is_relay_active()
                    && self.session_nonce == Some(session_nonce)
                    && let Some((pending_id, cols, rows)) = self.pending_probe.take()
                    && pending_id == probe_id
                    && let Some(term_mirror) = mirror
                    && let Some(vp) = detect_viewport_in_mirror(term_mirror, probe_id, cols, rows)
                {
                    self.viewport = Some(vp);
                    let resolved = AnsiExtMessage::ViewportResolved {
                        session_nonce,
                        viewport: vp,
                    };
                    action.reply_to_inner.push(resolved.clone());
                    action.forward_upstream.push(resolved);
                }
            }
            AnsiExtMessage::HistorySync { .. } | AnsiExtMessage::CompletionCacheUpdate { .. } => {
                if self.is_relay_active() && self.inner_shell_assist_opt_in {
                    action.forward_upstream.push(msg);
                }
            }
            AnsiExtMessage::NestedScreenDiff {
                hop_depth,
                viewport,
                generation,
                full_resync,
                ansi_diff_b64,
            } => {
                let next_hop = hop_depth.saturating_add(1);
                if self.is_relay_active() && next_hop <= MAX_NESTED_HOP_DEPTH {
                    let outer = self
                        .viewport
                        .unwrap_or_else(|| NestedViewport::full(self.outer_cols, self.outer_rows));
                    if !viewport.fits_within(outer.cols, outer.rows) {
                        return action;
                    }
                    let mapped_viewport = outer.compose(viewport);
                    self.last_forwarded_generation = generation;
                    action.forward_upstream.push(AnsiExtMessage::NestedScreenDiff {
                        hop_depth: next_hop,
                        viewport: mapped_viewport,
                        generation,
                        full_resync,
                        ansi_diff_b64,
                    });
                }
            }
            AnsiExtMessage::LinkMetricsHint {
                rtt_ms,
                loss_ppm,
                bandwidth_tier,
            } => {
                self.bandwidth_tier =
                    BandwidthTier::from_metrics(rtt_ms, loss_ppm).min(bandwidth_tier);
                if self.is_relay_active() {
                    action.forward_upstream.push(AnsiExtMessage::LinkMetricsHint {
                        rtt_ms,
                        loss_ppm,
                        bandwidth_tier: self.bandwidth_tier,
                    });
                }
            }
            AnsiExtMessage::ViewportResolved { .. }
            | AnsiExtMessage::ServerAck { .. }
            | AnsiExtMessage::ShellHookHello { .. }
            | AnsiExtMessage::ShellHookRequestFull { .. }
            | AnsiExtMessage::ShellAssistStatus { .. } => {
                // Handled directly by the local session controller rather than relayed verbatim.
            }
        }

        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_core::WindowSize;

    fn win_size(cols: u32, rows: u32) -> WindowSize {
        WindowSize {
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    #[test]
    fn reject_oversized_nested_payload_and_overflowing_viewport() {
        let viewport = NestedViewport {
            col: u16::MAX - 1,
            ..NestedViewport::full(3, 1)
        };
        assert!(!viewport.fits_within(u16::MAX, 1));
        let msg = AnsiExtMessage::NestedScreenDiff {
            hop_depth: 1,
            viewport,
            generation: 1,
            full_resync: true,
            ansi_diff_b64: "a".repeat(MAX_ANSI_FRAME_BYTES + 1),
        };
        assert!(matches!(
            decode_nested_screen_diff(&msg),
            Err(OxError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn relay_requires_shell_assist_for_history() {
        let mut relay = NestedRelayState::new(true, 80, 24, 1000);
        relay.handle_inner_message(
            AnsiExtMessage::ClientBeacon {
                protocol_version: 1,
                session_nonce: 1,
                advertised_cols: 80,
                advertised_rows: 24,
                shell_assist_opt_in: false,
                nested_passthrough_opt_in: true,
                hop_depth: 0,
            },
            None,
        );
        assert!(relay.is_relay_active());
        let history = AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 1,
            entries: vec!["ls".into()],
            incremental: true,
        };
        assert!(
            relay
                .handle_inner_message(history, None)
                .forward_upstream
                .is_empty()
        );
        let diff = encode_nested_screen_diff(0, NestedViewport::full(81, 24), 1, true, b"");
        assert!(
            relay
                .handle_inner_message(diff, None)
                .forward_upstream
                .is_empty()
        );
    }

    #[test]
    fn bandwidth_tier_and_history_caps() {
        assert_eq!(BandwidthTier::from_metrics(300, 0), BandwidthTier::Slow);
        assert_eq!(BandwidthTier::from_metrics(20, 60_000), BandwidthTier::Slow);
        assert_eq!(BandwidthTier::from_metrics(120, 5_000), BandwidthTier::Medium);
        assert_eq!(BandwidthTier::from_metrics(15, 1_000), BandwidthTier::Fast);

        assert_eq!(effective_history_limit(BandwidthTier::Slow, 1000), 50);
        assert_eq!(effective_history_limit(BandwidthTier::Slow, 20), 20);
        assert_eq!(effective_history_limit(BandwidthTier::Medium, 1000), 250);
        assert_eq!(effective_history_limit(BandwidthTier::Fast, 1000), 1000);
    }

    #[test]
    fn csi_18t_roundtrip() {
        let resp = format_csi_18t_response(40, 120);
        assert_eq!(resp, b"\x1b[8;40;120t");
        assert_eq!(parse_csi_18t_response(&resp), Some((120, 40)));
        assert_eq!(
            parse_csi_18t_response(b"noise\x1b[8;24;80tmore"),
            Some((80, 24))
        );
        assert_eq!(parse_csi_18t_response(b"\x1b[8;0;80t"), None);
    }

    #[test]
    fn full_screen_grid_probe_detected() {
        let mut mirror = TerminalMirror::new(win_size(80, 24));
        let grid = render_discovery_grid(0x1234_ABCD, 80, 24);
        mirror.feed(&grid);

        let vp = detect_viewport_in_mirror(&mirror, 0x1234_ABCD, 80, 24)
            .expect("full-screen viewport detected");
        assert_eq!(vp, NestedViewport::full(80, 24));
        assert!(detect_viewport_in_mirror(&mirror, 0x9999_9999, 80, 24).is_none());

        mirror.feed(render_discovery_grid_restore());
        assert!(!mirror.is_alt_screen());
    }

    #[test]
    fn offset_tmux_pane_grid_probe_detected() {
        let mut inner = TerminalMirror::new(win_size(78, 30));
        inner.feed(&render_discovery_grid(0xCAFE_BABE, 78, 30));
        let inner_snap = inner.snapshot();

        let mut outer = TerminalMirror::new(win_size(120, 40));
        // Fill outer terminal with simulated tmux border/status noise first.
        outer.feed(b"\x1b[1;1Hleft-pane-content\x1b[40;1H[0] 0:bash*");
        // Blit inner pane snapshot into outer terminal at (col=41, row=5).
        let mut blit = String::from("\x1b[?7l");
        for r in 0..inner_snap.rows {
            let outer_r = 5 + r + 1;
            let outer_c = 41 + 1;
            let _ = write!(blit, "\x1b[{outer_r};{outer_c}H");
            for c in 0..inner_snap.cols {
                blit.push(inner_snap.cell(c, r).unwrap().ch);
            }
        }
        blit.push_str("\x1b[?7h");
        outer.feed(blit.as_bytes());

        let vp = detect_viewport_in_mirror(&outer, 0xCAFE_BABE, 78, 30)
            .expect("tmux pane viewport detected");
        assert_eq!(
            vp,
            NestedViewport {
                col: 41,
                row: 5,
                cols: 78,
                rows: 30,
                full_screen: false,
            }
        );
    }

    #[test]
    fn dual_opt_in_gate_blocks_unilateral_activation() {
        let beacon_on = AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 100,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        };
        let beacon_off = AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 101,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        };

        // Case 1: outer OFF, inner ON -> must NOT activate.
        let mut s1 = NestedRelayState::new(false, 80, 24, 1000);
        let a1 = s1.handle_inner_message(beacon_on.clone(), None);
        assert!(!s1.is_relay_active());
        assert!(matches!(
            a1.reply_to_inner.as_slice(),
            [AnsiExtMessage::ServerAck {
                outer_opt_in: false,
                request_grid_probe: false,
                ..
            }]
        ));
        let fwd = s1.handle_inner_message(
            AnsiExtMessage::HistorySync {
                epoch: 1,
                total_available: 1,
                entries: vec!["ls".into()],
                incremental: false,
            },
            None,
        );
        assert!(fwd.forward_upstream.is_empty());

        // Case 2: outer ON, inner OFF -> must NOT activate.
        let mut s2 = NestedRelayState::new(true, 80, 24, 1000);
        let a2 = s2.handle_inner_message(beacon_off, None);
        assert!(!s2.is_relay_active());
        assert!(matches!(
            a2.reply_to_inner.as_slice(),
            [AnsiExtMessage::ServerAck {
                outer_opt_in: true,
                request_grid_probe: false,
                ..
            }]
        ));

        // Case 3: BOTH ON -> activates!
        let mut s3 = NestedRelayState::new(true, 120, 40, 1000);
        let a3 = s3.handle_inner_message(beacon_on, None);
        assert!(s3.is_relay_active());
        assert!(s3.is_tmux_suspected());
        assert!(matches!(
            a3.reply_to_inner.as_slice(),
            [AnsiExtMessage::ServerAck {
                outer_opt_in: true,
                is_tmux_suspected: true,
                request_grid_probe: true,
                ..
            }]
        ));
    }
}
