use super::*;
use crate::diff::assert_snapshots_equal;

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

mod confirmed_echo_flow_with_backspace_tests;
mod ctrl_escape_up_arrow_and_tests;
mod mosh_parity_tests;
