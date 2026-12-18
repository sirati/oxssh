use super::*;

impl ClientScreenDecoder {
    pub(super) fn update_live_primary(
        &mut self,
        before: &ScreenSnapshot,
        full_resync: bool,
        effects: FrameEffects,
    ) -> Vec<u8> {
        let FrameEffects {
            mut scrolled_out,
            saw_explicit_clear,
            saw_clear_saved,
            ..
        } = effects;
        let rows = usize::from(self.shadow.rows);
        // Normal incremental primary-screen update (or live `full_resync` on the
        // SAME primary terminal!): diff relatively with ZERO `\x1b[2J` and ZERO `CUP`!
        self.ever_initialized_primary = true;
        let had_local = self.local_display.is_some();
        let local_scrolled = std::mem::take(&mut self.local_scrolled_out);
        let local_cleared = std::mem::take(&mut self.local_cleared_screen);
        let rendered_from = self.local_display.take().unwrap_or_else(|| before.clone());
        self.local_saved_primary = None;
        self.local_parser = Processor::new();
        self.local_style = CellStyle::default();
        self.local_input_needs_wrap = false;
        let force_unknown_style = std::mem::take(&mut self.local_style_dirty) || had_local;

        let prev_meta = PrimaryMeta::from_snapshot(&rendered_from);
        let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);

        if saw_explicit_clear && !full_resync {
            self.repaint_cleared_primary(
                &prev_meta,
                saw_clear_saved,
                false,
                self.synchronized_output,
            )
        } else if local_cleared {
            // LocalReadline executed Ctrl-L locally: align local row 0 with
            // `before.cursor.row` so cleared pre-prompt rows are not re-printed.
            let anchor = usize::from(before.cursor.row);
            let mut full_after: Vec<&[SnapshotCell]> =
                Vec::with_capacity(scrolled_out.len() + rows);
            for row in &scrolled_out {
                full_after.push(row.as_slice());
            }
            for r in 0..rows {
                full_after.push(self.shadow.row_cells(r as u16).expect("valid row"));
            }
            let slice_start = anchor.min(full_after.len());
            let after_rows = &full_after[slice_start..];
            let mut prev_rows: Vec<&[SnapshotCell]> =
                Vec::with_capacity(local_scrolled.len() + rows);
            for row in &local_scrolled {
                prev_rows.push(row.as_slice());
            }
            for r in 0..rows {
                prev_rows.push(rendered_from.row_cells(r as u16).expect("valid row"));
            }
            let prev_cursor_line = local_scrolled.len() + usize::from(rendered_from.cursor.row);
            let prev_max =
                prev_cursor_line.max(local_scrolled.len() + active_max_row(&rendered_from));
            let curr_cursor_line = (scrolled_out.len() + usize::from(self.shadow.cursor.row))
                .saturating_sub(slice_start);
            let prefix: &[u8] = if saw_clear_saved { b"\x1b[3J" } else { b"" };
            let (bytes, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                prev_cursor_line,
                rendered_from.cursor.col,
                prev_max,
                &prev_meta,
                after_rows,
                curr_cursor_line,
                self.shadow.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output: self.synchronized_output,
                    enable_horizontal_shift: true,
                    wrap_cursor_hide: true,
                    force_unknown_style: true,
                    force_reanchor_col: true,
                    emit_all_modes: false,
                    prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: false,
                },
            );
            self.primary_local_max_line =
                (slice_start + new_max).saturating_sub(scrolled_out.len());
            bytes
        } else {
            let mut prev_rows: Vec<&[SnapshotCell]> =
                Vec::with_capacity(local_scrolled.len() + rows);
            for row in &local_scrolled {
                prev_rows.push(row.as_slice());
            }
            for r in 0..rows {
                prev_rows.push(rendered_from.row_cells(r as u16).expect("valid row"));
            }
            let prev_cursor_line = local_scrolled.len() + usize::from(rendered_from.cursor.row);
            let prev_max = self.primary_local_max_line.max(prev_cursor_line);

            // On a live `full_resync` on the SAME primary terminal, if the remote
            // scrolled up by `k` lines during a brief outage, preserve `before[0..k]`
            // as scrolled-out rows so the `k` new lines append via `\r\n` and push
            // `before[0..k]` naturally into local scrollback instead of overwriting!
            if full_resync
                && scrolled_out.is_empty()
                && local_scrolled.is_empty()
                && rendered_from != self.shadow
            {
                let shift = detect_live_resync_scroll_up(&rendered_from, &self.shadow);
                for r in 0..shift {
                    scrolled_out.push(
                        rendered_from
                            .row_cells(r as u16)
                            .expect("valid row")
                            .to_vec(),
                    );
                }
            }

            let mut after_rows: Vec<&[SnapshotCell]> =
                Vec::with_capacity(scrolled_out.len() + rows);
            for row in &scrolled_out {
                after_rows.push(row.as_slice());
            }
            for r in 0..rows {
                after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
            }
            let curr_cursor_line = scrolled_out.len() + usize::from(self.shadow.cursor.row);
            let prefix: &[u8] = if saw_clear_saved { b"\x1b[3J" } else { b"" };

            let (bytes, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                prev_cursor_line,
                rendered_from.cursor.col,
                prev_max,
                &prev_meta,
                &after_rows,
                curr_cursor_line,
                self.shadow.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output: self.synchronized_output,
                    enable_horizontal_shift: true,
                    wrap_cursor_hide: true,
                    force_unknown_style,
                    force_reanchor_col: force_unknown_style,
                    emit_all_modes: false,
                    prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: false,
                },
            );
            self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
            bytes
        }
    }
}
