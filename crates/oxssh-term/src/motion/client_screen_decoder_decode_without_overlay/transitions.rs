use super::*;

impl ClientScreenDecoder {
    pub(super) fn paint_initial_primary(&mut self, effects: FrameEffects) -> Vec<u8> {
        let FrameEffects {
            scrolled_out,
            saw_explicit_clear,
            saw_clear_saved,
            ..
        } = effects;
        let rows = usize::from(self.shadow.rows);
        let cols = usize::from(self.shadow.cols);
        let blank_row = vec![SnapshotCell::default(); cols];
        // Fresh initial connect or `--persist` reattach on primary screen:
        // paint ONLY active lines starting at current cursor (ZERO `\x1b[2J`, ZERO `CUP`)!
        self.clear_local_tracking();
        self.ever_initialized_primary = true;
        let mut prefix = Vec::new();
        if saw_explicit_clear {
            if saw_clear_saved {
                prefix.extend_from_slice(b"\x1b[3J");
            }
            prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
        } else if saw_clear_saved {
            prefix.extend_from_slice(b"\x1b[3J");
        }
        let mut after_rows: Vec<&[SnapshotCell]> = Vec::with_capacity(scrolled_out.len() + rows);
        for row in &scrolled_out {
            after_rows.push(row.as_slice());
        }
        for r in 0..rows {
            after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
        }
        let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
        let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);
        let (bytes, new_max) = render_primary_scroll_preserving_diff(
            &prev_rows,
            0,
            0,
            0,
            &PrimaryMeta::default(),
            &after_rows,
            scrolled_out.len() + usize::from(self.shadow.cursor.row),
            self.shadow.cursor.col,
            &curr_meta,
            PrimaryDiffOpts {
                viewport_rows: rows,
                synchronized_output: self.synchronized_output,
                enable_horizontal_shift: false,
                wrap_cursor_hide: true,
                force_unknown_style: false,
                force_reanchor_col: false,
                emit_all_modes: false,
                prefix: &prefix,
                prefix_resets_cursor: saw_explicit_clear,
                prefix_invalidates_style: false,
            },
        );
        self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
        bytes
    }

    pub(in crate::motion) fn restore_primary(
        &mut self,
        before: &ScreenSnapshot,
        effects: FrameEffects,
    ) -> Vec<u8> {
        let FrameEffects {
            scrolled_out,
            saw_explicit_clear,
            saw_clear_saved,
            ..
        } = effects;
        let rows = usize::from(self.shadow.rows);
        let cols = usize::from(self.shadow.cols);
        let blank_row = vec![SnapshotCell::default(); cols];
        // Exiting alt-screen (`\x1b[?1049l`) back to scroll-preserving primary screen!
        self.clear_local_tracking();
        self.ever_initialized_primary = true;
        let saved_prim = self.rendered_saved_primary.take();
        let prev_max = self.saved_primary_local_max_line;
        let mut prev_meta = PrimaryMeta::from_snapshot(before);
        prev_meta.modes.kitty_keyboard_flags = 0;
        let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);

        if saw_explicit_clear {
            self.repaint_cleared_primary(
                &prev_meta,
                saw_clear_saved,
                true,
                self.synchronized_output,
            )
        } else if let Some(sp) = saved_prim
            && sp.cols == self.shadow.cols
            && sp.rows == self.shadow.rows
        {
            let mut prefix = Vec::with_capacity(16);
            prefix.extend_from_slice(b"\x1b[?1049l");
            if saw_clear_saved {
                prefix.extend_from_slice(b"\x1b[3J");
            }
            let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| sp.row_cells(r as u16).expect("valid row"))
                .collect();
            let mut after_rows: Vec<&[SnapshotCell]> =
                Vec::with_capacity(scrolled_out.len() + rows);
            for row in &scrolled_out {
                after_rows.push(row.as_slice());
            }
            for r in 0..rows {
                after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
            }
            let (bytes, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                usize::from(sp.cursor.row),
                sp.cursor.col,
                prev_max,
                &prev_meta,
                &after_rows,
                scrolled_out.len() + usize::from(self.shadow.cursor.row),
                self.shadow.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output: self.synchronized_output,
                    enable_horizontal_shift: true,
                    wrap_cursor_hide: true,
                    force_unknown_style: false,
                    force_reanchor_col: false,
                    emit_all_modes: false,
                    prefix: &prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: true,
                },
            );
            self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
            bytes
        } else {
            // Attached mid-alt-screen and exited without a prior primary snapshot:
            // emit `\x1b[?1049l` + active rows without `\x1b[2J`!
            let mut prefix = Vec::with_capacity(16);
            prefix.extend_from_slice(b"\x1b[?1049l");
            if saw_clear_saved {
                prefix.extend_from_slice(b"\x1b[3J");
            }
            let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
            let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                .collect();
            let (bytes, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                0,
                0,
                0,
                &prev_meta,
                &after_rows,
                usize::from(self.shadow.cursor.row),
                self.shadow.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output: self.synchronized_output,
                    enable_horizontal_shift: false,
                    wrap_cursor_hide: true,
                    force_unknown_style: false,
                    force_reanchor_col: false,
                    emit_all_modes: false,
                    prefix: &prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: true,
                },
            );
            self.primary_local_max_line = new_max;
            bytes
        }
    }
}
