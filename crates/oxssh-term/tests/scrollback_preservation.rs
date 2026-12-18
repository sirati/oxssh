//! Comprehensive regression tests verifying primary-screen scrollback preservation,
//! zero blank-line gaps, and pre-SSH terminal history safety under `--screen-diff yes`.

use std::fmt::Write as _;

use oxssh_core::WindowSize;
use oxssh_term::{
    ClientScreenDecoder, LocalEchoPredictor, PredictiveEchoMode, ScreenDiffEngine, TermColor,
    TerminalMirror,
};

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// Extract all non-trailing-blank lines in chronological order from a `TerminalMirror`:
/// every negative-line scrollback line followed by rows `0..=last_visible`.
fn full_terminal_transcript(term: &TerminalMirror) -> Vec<String> {
    let mut lines = term.scrollback_lines(usize::MAX);
    let snap = term.snapshot();
    let mut last_used = usize::from(snap.cursor.row);
    for r in (0..usize::from(snap.rows)).rev() {
        if !snap.row_text(r as u16).is_empty() {
            last_used = last_used.max(r);
            break;
        }
    }
    for r in 0..=last_used {
        lines.push(snap.row_text(r as u16));
    }
    lines
}

/// Seed a simulated local terminal with both negative-line scrollback history AND
/// visible pre-SSH output ending right below the user's `ssh ... tspapa` invocation.
fn seed_local_terminal_with_history(cols: u32, rows: u32) -> (TerminalMirror, Vec<String>) {
    let mut local = TerminalMirror::new(size(cols, rows));
    let mut expected = Vec::new();
    // Push 25 lines into negative scrollback + visible rows so scrollback is non-empty!
    for i in 1..=50 {
        let line = format!("local-history-line-{i:03}");
        local.feed(format!("{line}\r\n").as_bytes());
        expected.push(line);
    }
    let ssh_cmd = "@macbook-neo:~$ ssh --screen-diff yes --predict auto --shell-assist --wait-for-network --persist --predict-underline tspapa";
    local.feed(format!("{ssh_cmd}\r\n").as_bytes());
    let cols_usize = cols as usize;
    let mut start = 0;
    while start < ssh_cmd.len() {
        let end = (start + cols_usize).min(ssh_cmd.len());
        expected.push(ssh_cmd[start..end].to_owned());
        start = end;
    }
    assert!(
        local.history_size() > 0,
        "local terminal must have negative-line scrollback before ssh starts"
    );
    (local, expected)
}

/// Assert that `ansi` contains no destructive primary-screen clear (`ED 2`) or absolute
/// row cursor-positioning (`CUP`/`HVP`/`VPA`) sequences.
fn assert_no_primary_clear_or_abs_cup(ansi: &[u8], context: &str) {
    let text = String::from_utf8_lossy(ansi);
    assert!(
        !text.contains("\x1b[2J"),
        "{context}: must NOT emit CSI 2 J on primary screen, got {text:?}"
    );
    assert!(
        !text.contains("\x1b[H") && !text.contains("\x1b[1;1H") && !text.contains("\x1b[1H"),
        "{context}: must NOT emit CUP home on primary screen, got {text:?}"
    );
    // Scan CSI sequences to verify zero `H`, `f`, `d`, `r`, `M`, `L` commands appear.
    let bytes = ansi;
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == 0x1b && bytes[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                let fin = bytes[i];
                assert!(
                    !matches!(fin, b'H' | b'f' | b'd' | b'r' | b'M' | b'L'),
                    "{context}: forbidden primary-screen CSI {:?} in {text:?}",
                    String::from_utf8_lossy(&bytes[start..=i])
                );
            }
        }
        i += 1;
    }
}

#[path = "scrollback_preservation/fresh_ssh_session_and_repeat_tests.rs"]
mod fresh_ssh_session_and_repeat_tests;
#[path = "scrollback_preservation/live_full_resync_and_resume_tests.rs"]
mod live_full_resync_and_resume_tests;
