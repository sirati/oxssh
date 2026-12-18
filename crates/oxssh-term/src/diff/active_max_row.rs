use super::*;

impl Default for PrimaryMeta {
    fn default() -> Self {
        Self {
            cursor_visible: true,
            cursor_shape: CursorShape::Block,
            bracketed_paste: false,
            modes: TerminalModes::default(),
            title: None,
        }
    }
}

impl PrimaryMeta {
    pub(crate) fn from_snapshot(snap: &ScreenSnapshot) -> Self {
        Self {
            cursor_visible: snap.cursor.visible,
            cursor_shape: snap.cursor.shape,
            bracketed_paste: snap.bracketed_paste,
            modes: snap.modes,
            title: snap.title.clone(),
        }
    }
}

/// Highest visible row index (`0..rows`) containing non-blank content or the cursor.
#[must_use]
pub(crate) fn active_max_row(snap: &ScreenSnapshot) -> usize {
    let rows = usize::from(snap.rows);
    if rows == 0 {
        return 0;
    }
    let mut last_non_blank = 0usize;
    for r in (0..rows).rev() {
        if let Some(cells) = snap.row_cells(r as u16)
            && cells.iter().any(|c| !c.is_blank_default())
        {
            last_non_blank = r;
            break;
        }
    }
    last_non_blank.max(usize::from(snap.cursor.row).min(rows - 1))
}

/// Returns `true` when every visible cell in `snap` is a default unstyled space.
#[must_use]
pub(super) fn snapshot_is_all_blank(snap: &ScreenSnapshot) -> bool {
    snap.cells.iter().all(SnapshotCell::is_blank_default)
}
