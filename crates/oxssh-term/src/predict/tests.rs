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
mod overlay_confirmed_mirror_tests;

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

#[test]
fn external_suppress_and_nested_transition_control_prediction_cleanly() {
    let mut p = LocalEchoPredictor::new(size(80, 24))
        .with_mode(PredictiveEchoMode::Auto)
        .with_auto_rtt_threshold_ms(40.0);
    let mut screen = TerminalMirror::new(size(80, 24));

    // Confirm epoch and predict on a high-RTT nested target (180ms total RTT).
    screen.feed(&p.on_server_output_at(b"target$ ", 0));
    let _ = p.on_user_input_at(1, b"a", 180.0, 0.0, 10);
    screen.feed(&p.on_server_output_at(b"a", 190));
    let pred_out = p.on_user_input_at(2, b"bc", 180.0, 0.0, 200);
    assert!(!pred_out.is_empty());
    screen.feed(&pred_out);
    assert_eq!(p.pending_count(), 2);
    assert_eq!(screen.snapshot().row_text(0).trim_end(), "target$ abc");

    // External suppression (e.g. target password prompt or alt-screen) clears active
    // predictions immediately and blocks further predictions until lifted.
    let restore = p.set_external_suppress(true);
    assert!(!restore.is_empty());
    screen.feed(&restore);
    assert!(p.external_suppress());
    assert_eq!(p.pending_count(), 0);
    assert_eq!(screen.snapshot().row_text(0).trim_end(), "target$ a");
    assert!(p.on_user_input_at(3, b"secret", 180.0, 0.0, 210).is_empty());
    assert_eq!(p.pending_count(), 0);

    // Lifting suppression allows normal epoch confirmation and prediction again.
    assert!(p.set_external_suppress(false).is_empty());
    assert!(!p.external_suppress());
    screen.feed(&p.on_server_output_at(b"\r\ntarget$ ", 220));
    let _ = p.on_user_input_at(4, b"x", 180.0, 0.0, 230);
    // Simulate a slow 260ms echo that triggers Mosh glitch_trigger hysteresis.
    screen.feed(&p.on_server_output_at(b"x", 490));
    assert!(p.activation.glitch_trigger() > 0);
    let pred2 = p.on_user_input_at(5, b"y", 180.0, 0.0, 500);
    assert!(!pred2.is_empty());
    screen.feed(&pred2);

    // Exiting the nested session resets stale hysteresis, suppression, and pending ops
    // so returning to a fast 5ms jump-host link does not stay stuck predicting.
    let _ = p.set_external_suppress(true);
    let _ = p.on_nested_session_transition();
    assert!(!p.external_suppress());
    assert_eq!(p.pending_count(), 0);
    assert_eq!(p.activation.glitch_trigger(), 0);
    screen.feed(&p.on_server_output_at(b"\r\njump$ ", 510));
    let _ = p.on_user_input_at(6, b"l", 5.0, 0.0, 520);
    screen.feed(&p.on_server_output_at(b"l", 525));
    assert!(
        p.on_user_input_at(7, b"s", 5.0, 0.0, 530).is_empty(),
        "5ms jump-host link must not predict after nested transition reset"
    );
}
