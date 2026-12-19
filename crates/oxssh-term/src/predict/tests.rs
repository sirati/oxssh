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

#[test]
fn nested_echo_latency_activates_prediction_and_preserves_partial_echo_order() {
    for outer_rtt in [0.0, 5.0] {
        let mut p = LocalEchoPredictor::new(size(80, 24))
            .with_mode(PredictiveEchoMode::Auto)
            .with_auto_rtt_threshold_ms(60.0);
        let mut screen = TerminalMirror::new(size(80, 24));
        screen.feed(&p.on_server_output_at(b"laptop$ ", 0));
        assert!(p.on_user_input_at(1, b"ex", outer_rtt, 0.0, 5).is_empty());
        screen.feed(&p.on_server_output_at(b"e", 135));
        assert_eq!(screen.snapshot().row_text(0).trim_end(), "laptop$ ex");
        screen.feed(&p.on_user_input_at(2, b"it", outer_rtt, 0.0, 145));
        assert_eq!(screen.snapshot().row_text(0).trim_end(), "laptop$ exit");
        screen.feed(&p.on_server_output_at(b"xit", 260));
        assert_eq!(p.pending_count(), 0);
        assert_eq!(screen.snapshot().row_text(0).trim_end(), "laptop$ exit");
        p.on_server_output_at(b"\r\nPassword: ", 270);
        assert!(
            p.on_user_input_at(3, b"abc", outer_rtt, 0.0, 275)
                .is_empty()
        );
    }
}
