use super::*;
use crate::diff::{ScreenDiffEngine, assert_snapshots_equal};
use crate::snapshot::TerminalMirror;
use std::fmt::Write as _;

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

mod alert_overlay_tests;
mod btop_split_pane_and_rgb_tests;
mod encode_decode_motion_frame_roundtrip_tests;
mod overlay_resize_and_scroll_tests;
mod overlay_tests;
mod overlay_typing_tests;
mod tmux_dual_pane_opposite_scrolls_tests;
