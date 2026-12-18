use super::*;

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
            if let (Some(r_str), Some(c_str), None) = (parts.next(), parts.next(), parts.next())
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
pub(super) fn build_edge_row(cols: usize, edge_ch: char, tag: &str) -> String {
    if cols >= 28 {
        let fill = cols - 28;
        format!("@OX1{edge_ch}{tag}:{}:{tag}{edge_ch}1XO@", "=".repeat(fill))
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
