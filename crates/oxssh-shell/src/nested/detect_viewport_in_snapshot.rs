use super::*;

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
