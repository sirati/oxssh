use super::*;

/// Simulate feeding 4 KiB PTY chunks through `FrameCoalescer` + `ScreenDiffEngine::render_motion_frame`
/// + wire codec + `ClientScreenDecoder` + local `TerminalMirror`.
pub(super) fn run_chunked_motion_pipeline(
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
                flush_frame(
                    &mut server,
                    &mut decoder,
                    &mut local_tty,
                    last_chunk_was_frame_end,
                );
            }

            let is_end = ci + 1 == n_chunks;
            match coalescer.on_chunk_us(now_us, chunk) {
                FrameDecision::EmitNow => {
                    server.feed_pty_output(chunk);
                    last_chunk_was_frame_end = is_end;
                    coalescer.on_flush_us(now_us);
                    flush_frame(
                        &mut server,
                        &mut decoder,
                        &mut local_tty,
                        last_chunk_was_frame_end,
                    );
                    pending_deadline_us = None;
                }
                FrameDecision::FlushPrevThenHold(wait) => {
                    flush_frame(
                        &mut server,
                        &mut decoder,
                        &mut local_tty,
                        last_chunk_was_frame_end,
                    );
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
        flush_frame(
            &mut server,
            &mut decoder,
            &mut local_tty,
            last_chunk_was_frame_end,
        );
    }

    (emitted_diffs, torn_flushes, total_wire_bytes, total_ops)
}
