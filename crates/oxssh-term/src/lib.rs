//! Double-sided virtual terminal buffer, minimal ANSI & 2D motion-compensated
//! diff engine (`D4_unified_sota`), adaptive 4-tier PTY frame-boundary coalescer
//! (`F4_adaptive_4tier_sota`), and epoch-gated password-safe speculative local
//! echo predictor built on `alacritty_terminal` (pure Rust, zero locks, cross-platform).

#![forbid(unsafe_code)]

pub mod diff;
pub mod frame;
pub mod motion;
pub mod overlay;
pub mod passthrough;
pub mod predict;
pub mod snapshot;

pub use diff::{
    SYNC_OUTPUT_BEGIN, SYNC_OUTPUT_END, ScreenDiffEngine, render_cell_style_sgr,
    render_snapshot_row_range_ansi,
};
pub use passthrough::AnsiPassthroughExtractor;
pub use frame::{
    ChunkSignals, DECRQM_2026_ACTIVE_REPLY, DECRQM_2026_IDLE_REPLY, DECTCEM_BRACKET_TIMEOUT,
    DEFAULT_T_MAX_US, FLOOD_T_MAX_US, FrameCoalescer, FrameDecision, INTERACTIVE_BYPASS_MAX_BYTES,
    SYNC_2026_BYTE_CAP, SYNC_2026_CUMULATIVE_CAP, SYNC_2026_WATCHDOG, StreamingSignalScanner,
};
pub use motion::{
    BlockCopyOp, ClientScreenDecoder, LocalViewportMirror, MotionCodecError, MotionDiffFrame,
    MotionWorkspace, apply_block_copies, decode_motion_frame, detect_block_copies,
    detect_block_copies_with_workspace, encode_motion_frame,
};
pub use overlay::{
    FloatingOverlay, MIN_OVERLAY_COLS, OverlayHit, OverlayKind, OverlayRect,
    compose_snapshot_with_overlay,
};
pub use predict::{
    DEFAULT_AUTO_LOSS_THRESHOLD, DEFAULT_AUTO_RTT_THRESHOLD_MS, LocalEchoPredictor, PredictedOp,
    PredictiveEchoMode, is_password_prompt_snapshot, is_password_prompt_text,
};
pub use snapshot::{
    CellStyle, CursorShape, CursorState, DEFAULT_SCROLLBACK_HISTORY, ScreenSnapshot, SnapshotCell,
    TermColor, TerminalMirror, TerminalModes,
};
