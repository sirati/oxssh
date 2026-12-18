//! End-to-end integration tests wiring `ScreenDiffEngine` (server side) to
//! `LocalEchoPredictor` + `TerminalMirror` (client side), including single-owner
//! Tokio actor pipelines with zero locks.

use std::fmt::Write as _;

use oxssh_core::WindowSize;
use oxssh_term::{
    ClientScreenDecoder, DECRQM_2026_ACTIVE_REPLY, DECRQM_2026_IDLE_REPLY, FrameCoalescer,
    FrameDecision, LocalEchoPredictor, MotionDiffFrame, PredictiveEchoMode, ScreenDiffEngine,
    ScreenSnapshot, TerminalMirror,
};
use tokio::sync::mpsc;

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn assert_exact_match(server: &ScreenSnapshot, client: &ScreenSnapshot) {
    assert_eq!(
        server, client,
        "client terminal diverged from server mirror"
    );
}

#[path = "end_to_end/chunked_motion_pipeline.rs"]
mod chunked_motion_pipeline;
#[path = "end_to_end/server_diff_engine_to_client_tests.rs"]
mod server_diff_engine_to_client_tests;
use chunked_motion_pipeline::*;
#[path = "end_to_end/chunked_4k_pty_streams_btop_tests.rs"]
mod chunked_4k_pty_streams_btop_tests;
