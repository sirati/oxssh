use super::*;

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

mod flood_500_full_screen_redraws_tests;
mod fuzzy_vertical_scroll_down_and_tests;
mod randomized_100_frame_stress_test_tests;
