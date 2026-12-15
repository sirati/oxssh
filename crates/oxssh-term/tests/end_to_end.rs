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
    assert_eq!(server, client, "client terminal diverged from server mirror");
}

#[test]
fn server_diff_engine_to_client_predictor_full_interactive_session() {
    let dims = size(60, 12);
    let mut server = ScreenDiffEngine::new(dims);
    let mut predictor = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Auto)
        .with_underline_predictions(true);
    let mut client_tty = TerminalMirror::new(dims);

    // 1. Server sends colored shell prompt.
    server.feed_pty_output(b"\x1b[1;32moxssh\x1b[0m$ ");
    let wire1 = server.render_diff().expect("prompt diff");
    client_tty.feed(&predictor.on_server_output(&wire1));
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    // 2. User types 'e' on a high-latency link (80ms) -> epoch not yet confirmed -> 0 local bytes.
    assert!(predictor.on_user_input(1, b"e", 80.0, 0.0).is_empty());
    server.feed_pty_output(b"e");
    let wire2 = server.render_diff().expect("echo 'e'");
    client_tty.feed(&predictor.on_server_output(&wire2));
    assert!(predictor.is_epoch_confirmed());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    // 3. Epoch confirmed -> user types "cho hi" + backspace -> immediate local echo!
    let pred_bytes = predictor.on_user_input(2, b"cho hi!", 80.0, 0.0);
    assert!(!pred_bytes.is_empty());
    client_tty.feed(&pred_bytes);
    let pred_bs = predictor.on_user_input(3, b"\x7f", 80.0, 0.0);
    assert!(!pred_bs.is_empty());
    client_tty.feed(&pred_bs);
    assert_eq!(client_tty.snapshot().row_text(0), "oxssh$ echo hi");

    // 4. Server catches up via collapsed diff.
    server.feed_pty_output(b"cho hi!\x08 \x08");
    let wire3 = server.render_diff().expect("collapsed echo diff");
    client_tty.feed(&predictor.on_server_output(&wire3));
    assert_eq!(predictor.pending_count(), 0);
    assert!(predictor.rendered_overlays().is_empty());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    // 5. User hits Enter -> runs `sudo` -> server prints "Password: " -> zero leakage!
    assert!(predictor.on_user_input(4, b"\r", 80.0, 0.0).is_empty());
    server.feed_pty_output(b"\r\n[sudo] password: ");
    let wire4 = server.render_diff().expect("sudo prompt");
    client_tty.feed(&predictor.on_server_output(&wire4));
    assert!(!predictor.is_epoch_confirmed());
    assert!(predictor.on_user_input(5, b"hunter2\r", 120.0, 0.05).is_empty());

    // 6. Server enters alt-screen TUI -> predictor remains silent -> exits alt-screen.
    server.feed_pty_output("\x1b[?1049h\x1b[2;4H\x1b[38;2;255;100;0mTUI 漢字\x1b[0m".as_bytes());
    let wire5 = server.render_diff().expect("tui frame");
    client_tty.feed(&predictor.on_server_output(&wire5));
    assert!(client_tty.is_alt_screen());
    assert!(predictor.on_user_input(6, b"jjkk", 120.0, 0.05).is_empty());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    server.feed_pty_output(b"\x1b[?1049l\r\nDone\r\n\x1b[1;32moxssh\x1b[0m$ ");
    let wire6 = server.render_diff().expect("leave tui");
    client_tty.feed(&predictor.on_server_output(&wire6));
    assert!(!client_tty.is_alt_screen());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());
}

#[tokio::test]
async fn single_owner_tokio_actor_diff_and_predict_pipeline() {
    let dims = size(40, 8);
    let (pty_tx, mut pty_rx) = mpsc::channel::<Vec<u8>>(32);
    let (wire_tx, mut wire_rx) = mpsc::channel::<Vec<u8>>(32);

    // Server diff actor: owns ScreenDiffEngine exclusively (zero locks).
    let server_handle = tokio::spawn(async move {
        let mut engine = ScreenDiffEngine::new(dims);
        while let Some(chunk) = pty_rx.recv().await {
            engine.feed_pty_output(&chunk);
            if let Some(diff) = engine.render_diff()
                && wire_tx.send(diff).await.is_err()
            {
                break;
            }
        }
        engine.mirror().snapshot()
    });

    // Client predictor actor: owns LocalEchoPredictor + TerminalMirror exclusively (zero locks).
    let client_handle = tokio::spawn(async move {
        let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
        let mut tty = TerminalMirror::new(dims);
        while let Some(wire) = wire_rx.recv().await {
            let out = pred.on_server_output(&wire);
            tty.feed(&out);
        }
        tty.snapshot()
    });

    pty_tx.send(b"\x1b[36mactor-1\x1b[0m\r\n".to_vec()).await.unwrap();
    pty_tx
        .send("\x1b[1;33m日本語 OK\x1b[0m\r\n$ ".as_bytes().to_vec())
        .await
        .unwrap();
    drop(pty_tx);

    let server_snap = server_handle.await.unwrap();
    let client_snap = client_handle.await.unwrap();
    assert_exact_match(&server_snap, &client_snap);
}

#[test]
fn terminal_mirror_decrqm_2026_responder_idle_and_active() {
    let mut mirror = TerminalMirror::new(size(80, 24));
    assert!(!mirror.is_sync_output_active());
    assert_eq!(mirror.decrqm_2026_reply(), DECRQM_2026_IDLE_REPLY);

    // Query while idle -> `;2$y`.
    mirror.feed(b"\x1b[?2026$p");
    assert_eq!(
        mirror.take_pending_pty_replies(),
        vec![DECRQM_2026_IDLE_REPLY.to_vec()]
    );

    // Enter Mode 2026 and query while active (even split across chunks!) -> `;1$y`.
    mirror.feed(b"\x1b[?2026hhello\x1b[?2026");
    assert!(mirror.is_sync_output_active());
    assert!(mirror.take_pending_pty_replies().is_empty());
    mirror.feed(b"$p");
    assert_eq!(
        mirror.take_pending_pty_replies(),
        vec![DECRQM_2026_ACTIVE_REPLY.to_vec()]
    );

    // Leave Mode 2026 -> idle again (`;2$y`).
    mirror.feed(b"\x1b[?2026l\x1b[?2026$p");
    assert!(!mirror.is_sync_output_active());
    assert_eq!(
        mirror.take_pending_pty_replies(),
        vec![DECRQM_2026_IDLE_REPLY.to_vec()]
    );
}

/// Simulate feeding 4 KiB PTY chunks through `FrameCoalescer` + `ScreenDiffEngine::render_motion_frame`
/// + wire codec + `ClientScreenDecoder` + local `TerminalMirror`.
fn run_chunked_motion_pipeline(
    dims: WindowSize,
    prime: &[u8],
    frames: &[Vec<u8>],
    frame_interval_us: u64,
    intra_chunk_gap_us: u64,
) -> (usize, usize, usize, usize) {
    let mut server = ScreenDiffEngine::new(dims);
    let mut coalescer = FrameCoalescer::new(dims.rows as u16);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    // Prime initial steady-state frame.
    server.feed_pty_output(prime);
    let prime_mf = server.render_motion_frame().unwrap();
    local_tty.feed(&decoder.decode_bytes(&prime_mf.encode()).unwrap());
    assert_exact_match(&server.mirror().snapshot(), &local_tty.snapshot());

    let mut emitted_diffs = 0usize;
    let mut torn_flushes = 0usize;
    let mut total_wire_bytes = 0usize;
    let mut total_ops = 0usize;

    let mut pending_deadline_us: Option<u64> = None;
    let mut last_chunk_was_frame_end = true;
    let mut now_us = 100_000u64;

    let mut flush_frame = |server: &mut ScreenDiffEngine,
                           decoder: &mut ClientScreenDecoder,
                           local_tty: &mut TerminalMirror,
                           was_end: bool| {
        emitted_diffs += 1;
        if !was_end {
            torn_flushes += 1;
        }
        if let Some(mf) = server.render_motion_frame() {
            let wire = mf.encode();
            total_wire_bytes += wire.len();
            total_ops += mf.block_copies.len();
            let decoded = MotionDiffFrame::decode(&wire).unwrap();
            assert_eq!(decoded, mf);
            let local_ansi = decoder.decode(&decoded);
            local_tty.feed(&local_ansi);
            assert_exact_match(&server.mirror().snapshot(), decoder.snapshot());
            assert_exact_match(&server.mirror().snapshot(), &local_tty.snapshot());
        }
    };

    for raw in frames {
        let n_chunks = raw.len().div_ceil(4096).max(1);
        for ci in 0..n_chunks {
            let start = ci * 4096;
            let end = (start + 4096).min(raw.len());
            let chunk = &raw[start..end];
            if ci > 0 {
                now_us += intra_chunk_gap_us;
            }

            // Fire timer if deadline expired before this chunk arrived.
            if let Some(dl) = pending_deadline_us
                && dl <= now_us
            {
                coalescer.on_flush_us(dl);
                flush_frame(&mut server, &mut decoder, &mut local_tty, last_chunk_was_frame_end);
            }

            let is_end = ci + 1 == n_chunks;
            match coalescer.on_chunk_us(now_us, chunk) {
                FrameDecision::EmitNow => {
                    server.feed_pty_output(chunk);
                    last_chunk_was_frame_end = is_end;
                    coalescer.on_flush_us(now_us);
                    flush_frame(&mut server, &mut decoder, &mut local_tty, last_chunk_was_frame_end);
                    pending_deadline_us = None;
                }
                FrameDecision::FlushPrevThenHold(wait) => {
                    flush_frame(&mut server, &mut decoder, &mut local_tty, last_chunk_was_frame_end);
                    server.feed_pty_output(chunk);
                    last_chunk_was_frame_end = is_end;
                    pending_deadline_us = Some(now_us + wait.as_micros() as u64);
                }
                FrameDecision::HoldUntil(wait) => {
                    server.feed_pty_output(chunk);
                    last_chunk_was_frame_end = is_end;
                    pending_deadline_us = Some(now_us + wait.as_micros() as u64);
                }
            }
        }
        now_us += frame_interval_us;
    }

    if let Some(dl) = pending_deadline_us {
        coalescer.on_flush_us(dl);
        flush_frame(&mut server, &mut decoder, &mut local_tty, last_chunk_was_frame_end);
    }

    (emitted_diffs, torn_flushes, total_wire_bytes, total_ops)
}

#[test]
fn chunked_4k_pty_streams_btop_htop_watch_slow_script_zero_torn_frames() {
    let dims = size(120, 30);
    let users = ["root    ", "sirati  ", "postgres", "systemd ", "www-data"];
    let cmds = [
        "/usr/lib/systemd/systemd --switched-root --system",
        "/usr/bin/rust-analyzer --log-file /tmp/ra.log",
        "/home/sirati/.nix-profile/bin/cargo test --release",
        "/nix/store/x9a2k8-postgres/bin/postgres -D /var/lib/pg",
        "/usr/bin/qemu-system-x86_64 -enable-kvm -m 16G",
        "/usr/bin/dockerd -H fd:// --containerd=/run/c.sock",
    ];

    let build_htop_frames = |prefix: &str, suffix: &str| -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut offset = 10usize;
        for tick in 0..8usize {
            offset += if tick == 0 { 0 } else { 3 };
            let mut s = String::with_capacity(12_000);
            s.push_str(prefix);
            s.push_str("\x1b[H");
            for r in 0..4 {
                let _ = write!(
                    s,
                    "\x1b[{};1H\x1b[36mCPU{r} [|||||||||     {:2}%] Mem[||||||   24.1G/64G]\x1b[0m\x1b[K",
                    r + 1,
                    (20 + r * 13 + tick * 7) % 98
                );
            }
            s.push_str("\x1b[5;1H\x1b[30;42m  PID USER      VIRT   RES  CPU%  MEM%  Command                                                                       \x1b[0m");
            for i in 0..24 {
                let pid = 1000 + offset + i;
                let user = users[pid % users.len()];
                let cmd = cmds[pid % cmds.len()];
                let cpu = ((pid * 11 + tick * 19) % 980) as f64 / 10.0;
                let mem = ((pid * 5 + tick * 7) % 180) as f64 / 10.0;
                let _ = write!(
                    s,
                    "\x1b[{};1H\x1b[0m{pid:5} {user} {:4}M {:4}M \x1b[33m{cpu:4.1}%\x1b[0m \x1b[36m{mem:4.1}%\x1b[0m  {cmd} [{:04}]\x1b[K",
                    6 + i,
                    400 + (pid * 17) % 6000,
                    60 + ((pid * 7 + tick * 13) % 800),
                    pid % 9973
                );
            }
            s.push_str("\x1b[30;1H\x1b[7mF1Help F2Setup F3Search F4Filter F10Quit                                                                                \x1b[0m");
            s.push_str(suffix);
            frames.push(s.into_bytes());
        }
        frames
    };

    // 1. Mode 2026 (`btop`-style) 4 KiB split stream -> 0 torn frames, exact 1 diff/frame!
    let mode2026_frames = build_htop_frames("\x1b[?2026h\x1b[?25l", "\x1b[?25h\x1b[?2026l");
    let (diffs, torn, wire_2026, ops_2026) =
        run_chunked_motion_pipeline(dims, &mode2026_frames[0], &mode2026_frames[1..], 200_000, 200);
    assert_eq!(diffs, 7, "Mode 2026 stream must emit exactly 1 diff per frame");
    assert_eq!(torn, 0, "Mode 2026 stream must have 0 torn frames");
    assert!(ops_2026 >= 7, "Mode 2026 stream must discover motion ops");

    // 2. DECTCEM (`htop`-style `?25l`..`?25h`) 4 KiB split stream -> 0 torn frames!
    let dectcem_frames = build_htop_frames("\x1b[?25l", "\x1b[?25h");
    let (diffs_d, torn_d, _, ops_d) =
        run_chunked_motion_pipeline(dims, &dectcem_frames[0], &dectcem_frames[1..], 200_000, 250);
    assert_eq!(diffs_d, 7);
    assert_eq!(torn_d, 0, "DECTCEM stream must have 0 torn frames");
    assert!(ops_d >= 7);

    // 3. Clear-then-repaint (`watch`-style `\x1b[2J\x1b[H`, NO Mode 2026, NO DECTCEM) -> 0 torn frames!
    let watch_frames = build_htop_frames("\x1b[2J", "");
    let (diffs_w, torn_w, wire_w, ops_w) =
        run_chunked_motion_pipeline(dims, &watch_frames[0], &watch_frames[1..], 250_000, 350);
    assert_eq!(diffs_w, 7);
    assert_eq!(torn_w, 0, "clear-and-repaint watch stream must have 0 torn frames");
    assert!(ops_w >= 7);
    assert_eq!(wire_w, wire_2026, "coalesced watch stream must match Mode 2026 wire bytes exactly");

    // 4. Slow script painter (2.2 ms intra-chunk gaps) -> adaptive EWMA prevents tearing!
    let slow_frames = build_htop_frames("", "");
    let (diffs_s, torn_s, _, ops_s) =
        run_chunked_motion_pipeline(dims, &slow_frames[0], &slow_frames[1..], 250_000, 2_200);
    assert_eq!(diffs_s, 7);
    assert_eq!(torn_s, 0, "slow 2.2ms script stream must adapt via EWMA with 0 torn frames");
    assert!(ops_s >= 7);
}
