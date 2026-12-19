use super::*;

#[test]
fn btop_split_pane_and_rgb_braille_sparkline_d4_unified_sota() {
    // Realistic 140x32 btop layout:
    // - Top box (rows 0..10): horizontal-scrolling (dx=-1) 24-bit RGB Braille sparkline
    // - Bottom-left pane (cols 0..69): static mem/disk metrics
    // - Bottom-right pane (cols 70..140): sub-width process list scrolling UP by 4 rows
    //   while CPU%/MEM% mutate in place on every row!
    let dims = size(140, 32);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut plain_baseline = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    let braille = ['⣀', '⣤', '⣶', '⣿', '⢠', '⣰', '⣴', '⣾'];
    let procs = [
        ("oxssh-server", "/usr/libexec/oxssh-server --quic"),
        ("rust-analyzer", "/usr/bin/rust-analyzer --proc-macro"),
        ("postgres-16", "/nix/store/pg/bin/postgres -D /pg"),
        ("qemu-kvm", "/usr/bin/qemu-system-x86_64 -m 16G"),
        ("neovim-0.11", "/usr/bin/nvim --embed diff.rs"),
        ("dockerd", "/usr/bin/dockerd -H fd://"),
        ("cargo-build", "/home/tester/.cargo/bin/cargo test"),
        ("pipewire", "/usr/bin/pipewire --daemon"),
    ];
    let series: Vec<usize> = (0..200).map(|i| ((i * 7 + (i * i) % 13) % 8) + 1).collect();

    let build_btop = |scroll_off: usize, tick: usize| -> Vec<u8> {
        let mut s = String::with_capacity(16_000);
        s.push_str("\x1b[?25l\x1b[H");
        let _ = write!(
            s,
            "\x1b[1;1H\x1b[38;2;120;180;255m╭─ cpu {:─<120} 16:15:{tick:02} ─╮\x1b[0m",
            ""
        );
        for r in 1..=8 {
            let level = 9 - r;
            let _ = write!(s, "\x1b[{};1H\x1b[38;2;120;180;255m│\x1b[0m ", r + 1);
            for c in 0..100 {
                let v = series[c + tick];
                if v > level {
                    let ch = braille[(v + level) % braille.len()];
                    let red = (100 + level * 15).min(255);
                    let grn = (220usize.saturating_sub(level * 15)).max(60);
                    let _ = write!(s, "\x1b[38;2;{red};{grn};90m{ch}");
                } else {
                    s.push(' ');
                }
            }
            let _ = write!(
                s,
                "\x1b[0m \x1b[38;2;120;180;255m│\x1b[38;2;190;200;220m C{r:02} [{:5.1}%] {:4} MHz {: <13}\x1b[38;2;120;180;255m│\x1b[0m",
                ((r * 13 + tick * 7) % 88) as f64 + 0.4,
                3200 + (r * 70 + tick * 20) % 1400,
                ""
            );
        }
        let _ = write!(s, "\x1b[10;1H\x1b[38;2;120;180;255m╰{:─<138}╯\x1b[0m", "");
        for i in 0..21 {
            let row = 11 + i;
            let left = format!(
                " /dev/nvme0n1p{:<2}  Read: 120.4 MiB/s  Write:  44.2 MiB/s  IOPS: {:5}",
                (i % 4) + 1,
                1200 + i * 37
            );
            let pid = 4000 + scroll_off + i;
            let (name, cmd) = procs[pid % procs.len()];
            let cpu = ((pid * 9 + tick * 17) % 450) as f64 / 10.0;
            let mem = ((pid * 4 + tick * 5) % 95) as f64 / 10.0;
            let right = format!(" {pid:5} {name:<13} {cpu:4.1}% {mem:4.1}% {cmd}");
            let _ = write!(
                s,
                "\x1b[{row};1H\x1b[38;2;110;210;150m│\x1b[38;2;200;220;210m{:<68}\x1b[38;2;110;210;150m│\x1b[38;2;230;170;110m│\x1b[38;2;230;220;190m{:<67}\x1b[38;2;230;170;110m│\x1b[0m",
                &left[..left.len().min(68)],
                &right[..right.len().min(67)],
            );
        }
        let _ = write!(
            s,
            "\x1b[32;1H\x1b[38;2;110;210;150m╰{:─<68}╯\x1b[38;2;230;170;110m╰{:─<67}╯\x1b[0m",
            "", ""
        );
        s.into_bytes()
    };

    // Frame 1
    let f1 = build_btop(0, 0);
    engine.feed_pty_output(&f1);
    plain_baseline.feed_pty_output(&f1);
    let mf1 = engine.render_motion_frame().unwrap();
    let _ = plain_baseline.render_diff().unwrap();
    local_tty.feed(&decoder.decode_bytes(&mf1.encode()).unwrap());
    assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

    // Frame 2: Sparkline shifts left (dx=-1) AND right pane scrolls up (dy=-4) with live CPU%/MEM%!
    let f2 = build_btop(4, 1);
    engine.feed_pty_output(&f2);
    plain_baseline.feed_pty_output(&f2);

    let mf2 = engine.render_motion_frame().unwrap();
    let wire_motion = mf2.encode();
    let plain_diff = plain_baseline.render_diff().unwrap();

    // Must detect BOTH the horizontal sparkline shift (dx=-1, dy=0) AND the right-pane scroll (dx=0, dy=-4)!
    assert!(
        mf2.block_copies
            .iter()
            .any(|op| op.dst_col + 1 == op.src_col && op.dst_row == op.src_row),
        "expected horizontal dx=-1 Braille sparkline BlockCopyOp, got {:?}",
        mf2.block_copies
    );
    assert!(
        mf2.block_copies
            .iter()
            .any(|op| op.src_col >= 70 && op.dst_col == op.src_col && op.src_row == op.dst_row + 4),
        "expected right-pane dy=-4 BlockCopyOp strictly inside cols >= 70, got {:?}",
        mf2.block_copies
    );
    assert!(
        wire_motion.len() * 2 < plain_diff.len(),
        "expected >50% savings on btop split+sparkline: motion={} B vs plain={} B",
        wire_motion.len(),
        plain_diff.len()
    );

    let local_ansi = decoder.decode_bytes(&wire_motion).unwrap();
    local_tty.feed(&local_ansi);
    assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
}
