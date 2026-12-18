use super::*;

impl ClientScreenDecoder {
    pub(super) fn scroll_with_overlay(
        &mut self,
        frame: &MotionDiffFrame,
        placement: OverlayPlacement,
        before: ScreenSnapshot,
        effects: FrameEffects,
        force_unknown_style: bool,
    ) -> Vec<u8> {
        let OverlayPlacement {
            min_row,
            max_row_excl,
            mut screen_row_offset,
            overlay,
            prev_displayed,
        } = placement;
        let FrameEffects {
            scrolled_out,
            saw_explicit_clear,
            saw_clear_saved,
            ..
        } = effects;
        // Primary scroll-off or explicit clear occurred while overlay is open!
        // Execute atomically inside ONE `?2026h ... ?2026l` frame so ZERO overlay
        // border characters can ever scroll into local scrollback history:
        //   1. Restore overlay area (`prev_displayed -> before`)
        //   2. Scroll/update primary screen (`before -> self.shadow` with `scrolled_out`)
        //   3. Re-composite overlay on top (`self.shadow -> next_displayed`)
        let mut out = Vec::new();
        if self.synchronized_output {
            out.extend_from_slice(SYNC_OUTPUT_BEGIN);
        }
        out.extend_from_slice(&self.render_inplace_snapshot_diff(
            &prev_displayed,
            &before,
            false,
            force_unknown_style,
        ));

        let rows = usize::from(self.shadow.rows);
        let prev_meta = PrimaryMeta::from_snapshot(&before);
        if saw_explicit_clear {
            let diff = self.repaint_cleared_primary(&prev_meta, saw_clear_saved, false, false);
            screen_row_offset = 0;
            out.extend_from_slice(&diff);
        } else {
            let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);
            let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| before.row_cells(r as u16).expect("valid row"))
                .collect();
            let mut after_rows: Vec<&[SnapshotCell]> =
                Vec::with_capacity(scrolled_out.len() + rows);
            for row in &scrolled_out {
                after_rows.push(row.as_slice());
            }
            for r in 0..rows {
                after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
            }
            let prev_cursor_line = usize::from(before.cursor.row);
            let prev_max = self.primary_local_max_line.max(prev_cursor_line);
            let curr_cursor_line = scrolled_out.len() + usize::from(self.shadow.cursor.row);
            let prefix: &[u8] = if saw_clear_saved { b"\x1b[3J" } else { b"" };
            let (diff, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                prev_cursor_line,
                before.cursor.col,
                prev_max,
                &prev_meta,
                &after_rows,
                curr_cursor_line,
                self.shadow.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output: false,
                    enable_horizontal_shift: true,
                    wrap_cursor_hide: true,
                    force_unknown_style: false,
                    force_reanchor_col: false,
                    emit_all_modes: false,
                    prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: false,
                },
            );
            self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
            if !scrolled_out.is_empty() {
                screen_row_offset = 0;
            }
            out.extend_from_slice(&diff);
        }

        let next_max_excl = if screen_row_offset == 0 {
            self.shadow.rows
        } else {
            max_row_excl
                .max((self.primary_local_max_line + 1).min(usize::from(self.shadow.rows)) as u16)
                .min(self.shadow.rows)
        };
        if let Some((next_displayed, next_rect)) =
            compose_snapshot_with_overlay(&self.shadow, &overlay, min_row, next_max_excl)
        {
            out.extend_from_slice(&self.render_inplace_snapshot_diff(
                &self.shadow.clone(),
                &next_displayed,
                false,
                false,
            ));
            self.active_overlay = Some(ActiveOverlayState {
                overlay,
                mode: OverlayRenderMode::InPlace {
                    min_row,
                    max_row_excl: next_max_excl,
                    screen_row_offset,
                    rect: next_rect,
                    prev_displayed: next_displayed,
                },
            });
        }
        if self.synchronized_output {
            out.extend_from_slice(SYNC_OUTPUT_END);
        }
        if !frame.passthrough_ansi.is_empty() {
            out.extend_from_slice(&frame.passthrough_ansi);
        }

        out
    }
}
