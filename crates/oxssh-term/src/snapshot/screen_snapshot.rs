use super::*;

impl ScreenSnapshot {
    /// Construct a freshly cleared primary-screen snapshot of dimensions `cols x rows`.
    #[must_use]
    pub fn blank(cols: u16, rows: u16) -> Self {
        let count = usize::from(cols) * usize::from(rows);
        Self {
            cols,
            rows,
            alt_screen: false,
            cells: vec![SnapshotCell::default(); count],
            cursor: CursorState::default(),
            bracketed_paste: false,
            title: None,
            modes: TerminalModes::default(),
        }
    }

    /// Borrow the cell at `(col, row)`, returning `None` if out of bounds.
    #[must_use]
    pub fn cell(&self, col: u16, row: u16) -> Option<&SnapshotCell> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get(idx)
    }

    /// Mutably borrow the cell at `(col, row)`, returning `None` if out of bounds.
    #[must_use]
    pub fn cell_mut(&mut self, col: u16, row: u16) -> Option<&mut SnapshotCell> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get_mut(idx)
    }

    /// Borrow a full row slice of cells, returning `None` if `row >= self.rows`.
    #[must_use]
    pub fn row_cells(&self, row: u16) -> Option<&[SnapshotCell]> {
        if row >= self.rows {
            return None;
        }
        let cols = usize::from(self.cols);
        let start = usize::from(row) * cols;
        self.cells.get(start..start + cols)
    }

    /// Mutably borrow a full row slice of cells, returning `None` if `row >= self.rows`.
    #[must_use]
    pub fn row_cells_mut(&mut self, row: u16) -> Option<&mut [SnapshotCell]> {
        if row >= self.rows {
            return None;
        }
        let cols = usize::from(self.cols);
        let start = usize::from(row) * cols;
        self.cells.get_mut(start..start + cols)
    }

    /// Extract a trimmed text representation of `row` (skipping wide-char spacers).
    #[must_use]
    pub fn row_text(&self, row: u16) -> String {
        let Some(cells) = self.row_cells(row) else {
            return String::new();
        };
        let mut s = String::with_capacity(cells.len());
        for cell in cells {
            if !cell.wide_spacer {
                s.push(cell.ch);
            }
        }
        s.trim_end().to_owned()
    }

    /// Compute a fast 64-bit splitmix64 content hash for a single row slice.
    ///
    /// Includes column position mixing so horizontal shifts change the row hash reliably.
    #[inline]
    #[must_use]
    pub fn hash_row_slice(row: &[SnapshotCell]) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ (row.len() as u64);
        for (c, cell) in row.iter().enumerate() {
            if !cell.is_blank_default() {
                h ^= cell
                    .fast_hash()
                    .wrapping_add((c as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
                h = h.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
        }
        h
    }

    /// Compute the 64-bit content hash for row `row` (returns `0` if out of bounds).
    #[must_use]
    pub fn row_hash(&self, row: u16) -> u64 {
        self.row_cells(row).map_or(0, Self::hash_row_slice)
    }

    /// Compute 64-bit per-row content hashes for every visible row for O(1) unchanged-row skipping.
    #[must_use]
    pub fn compute_row_hashes(&self) -> Vec<u64> {
        let cols = usize::from(self.cols);
        let rows = usize::from(self.rows);
        let mut out = Vec::with_capacity(rows);
        for r in 0..rows {
            out.push(Self::hash_row_slice(&self.cells[r * cols..(r + 1) * cols]));
        }
        out
    }
}
