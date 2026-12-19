use super::*;

#[test]
fn diff_engine_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<ScreenDiffEngine>();
}

#[test]
fn roundtrip_colors_flags_wide_cjk_and_alt_screen_100_percent_exact() {
    let dims = size(40, 12);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut client = TerminalMirror::new(dims);

    // Frame 1: Rich SGR colors, flags, double/curly underline, CJK wide glyphs, title.
    let frame1 = concat!(
        "\x1b]2;oxssh-diff-test\x07",
        "\x1b[?2004h",
        "\x1b[1;31;44mBoldRedOnBlue\x1b[0m ",
        "\x1b[2;3;4;38;5;208;48;2;12;34;56mDimItalicUL\x1b[0m\r\n",
        "\x1b[4:2;9;92mDoubleULStrike\x1b[4:3;7;103mCurlyInv\x1b[0m\r\n",
        "Wide: \x1b[38;2;255;128;0m日本語テスト\x1b[0m end\r\n",
        "\x1b[8mHidden\x1b[0m \x1b[4 q",
    );
    engine.feed_pty_output(frame1.as_bytes());
    let diff1 = engine.render_diff().expect("frame1 must produce diff");
    assert!(
        diff1.starts_with(SYNC_OUTPUT_BEGIN) && diff1.ends_with(SYNC_OUTPUT_END),
        "multi-cell diff should wrap in Synchronized Output"
    );
    client.feed(&diff1);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    // No-op render must return None.
    assert!(engine.render_diff().is_none());

    // Frame 2: Overwrite wide CJK with narrow ASCII and shrink a row tail (must trigger \x1b[K).
    engine.feed_pty_output(b"\x1b[3;1HWide: ASCII\x1b[K\x1b[2;5H\x1b[0mreplaced");
    let diff2 = engine.render_diff().expect("frame2 must produce diff");
    assert!(
        diff2.windows(3).any(|w| w == b"\x1b[K"),
        "shrinking row tail to default spaces should emit EL (\\x1b[K)"
    );
    client.feed(&diff2);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    // Frame 3: Enter alt-screen TUI (like vim/htop) with hidden cursor + beam/block changes.
    engine.feed_pty_output(
            b"\x1b[?1049h\x1b[?25l\x1b[1;1H\x1b[7m STATUS BAR - htop \x1b[0m\x1b[5;10H\x1b[32mCPU: 12%\x1b[0m",
        );
    let diff3 = engine.render_diff().expect("frame3 alt-screen diff");
    client.feed(&diff3);
    assert!(client.is_alt_screen());
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    // Frame 4: Update a single percentage on alt-screen.
    engine.feed_pty_output(b"\x1b[5;15H\x1b[32m99%\x1b[0m");
    let diff4 = engine
        .render_diff()
        .expect("frame4 small alt-screen update");
    assert!(
        diff4.len() < 40,
        "small delta should be tiny, got {} bytes",
        diff4.len()
    );
    client.feed(&diff4);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    // Frame 5: Leave alt-screen back to primary shell and print prompt.
    engine.feed_pty_output(b"\x1b[?1049l\x1b[?25h\x1b[10;1H$ ");
    let diff5 = engine.render_diff().expect("frame5 exit alt-screen");
    client.feed(&diff5);
    assert!(!client.is_alt_screen());
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
}

#[test]
fn htop_fuzzy_vertical_scroll_up_with_mutating_metrics_saves_over_60_percent() {
    // Realistic simulated htop/btop (120x26):
    // - Rows 0..3: CPU/MEM header bars (updating live)
    // - Row 4: static column header
    // - Rows 5..25 (20 rows): varied process rows shifting UP by 3 rows while CPU%/MEM% mutate on EVERY row!
    // - Row 25: static F-key footer
    let dims = size(120, 26);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut client = TerminalMirror::new(dims);

    let users = ["root    ", "tester  ", "postgres", "systemd ", "www-data"];
    let cmds = [
        "/usr/lib/systemd/systemd --switched-root --system --deserialize=42",
        "/usr/bin/rust-analyzer --log-file /tmp/ra.log --proc-macro-srv",
        "/home/tester/.nix-profile/bin/cargo test --workspace --release",
        "/usr/bin/python3 -m torch.distributed.run --nproc_per_node=8 train.py",
        "/nix/store/x9a2k8-postgres-16.4/bin/postgres -D /var/lib/pg/data",
        "/usr/bin/qemu-system-x86_64 -enable-kvm -m 16G -smp 8 -drive vm.qcow2",
        "/nix/store/m4f8a1-neovim-0.11/bin/nvim --embed crates/oxssh-term/src/diff.rs",
        "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
    ];

    let build_htop = |offset: usize, tick: usize| -> Vec<u8> {
        let mut s = String::with_capacity(6144);
        s.push_str("\x1b[?1049h\x1b[?25l\x1b[H");
        for core in 0..4 {
            let pct = (15 + core * 11) % 99;
            let _ = write!(
                s,
                "\x1b[{};1H\x1b[36m  CPU{core} [||||||||||          {pct:2}%]   Mem[||||||      3.2G/16G]\x1b[0m\x1b[K",
                core + 1
            );
        }
        s.push_str(
                "\x1b[5;1H\x1b[30;42m  PID USER      PRI  NI  VIRT    RES  CPU%  MEM%  Command                                                               \x1b[0m",
            );
        for i in 0..20 {
            let row = 6 + i;
            let pid = 2000 + offset + i;
            let user = users[pid % users.len()];
            let virt = 310 + (pid * 37) % 8500;
            let res = 42 + (pid * 19) % 900;
            let cpu = ((pid * 13 + tick * 17) % 99) as f64 / 10.0;
            let mem = ((pid * 7 + tick * 11) % 49) as f64 / 10.0;
            let cmd = cmds[pid % cmds.len()];
            let _ = write!(
                s,
                "\x1b[{row};1H\x1b[0m{pid:5} {user}  20   0 {virt:4}M {res:4}M \x1b[33m{cpu:4.1}%\x1b[0m \x1b[36m{mem:4.1}%\x1b[0m  {cmd} [{:03}]\x1b[K",
                pid % 997
            );
        }
        s.push_str(
                "\x1b[26;1H\x1b[7mF1Help  F2Setup F3Search F4Filter F5Tree F6SortBy F9Kill F10Quit                                                        \x1b[0m",
            );
        s.into_bytes()
    };

    // Frame 1
    engine.feed_pty_output(&build_htop(0, 0));
    let d1 = engine.render_diff().unwrap();
    client.feed(&d1);
    let snap1 = engine.mirror().snapshot();
    assert_snapshots_equal(&snap1, &client.snapshot());

    // Frame 2: 20 process rows shift UP by 3 while CPU%/MEM%/RES mutate on every row.
    engine.feed_pty_output(&build_htop(3, 1));
    let snap2 = engine.mirror().snapshot();
    let plain_bytes = render_ansi_diff_between(&snap1, &snap2, None, true, false, true);
    let motion_bytes = engine.render_diff().unwrap();

    // Must emit DECSTBM (`\x1b[6;25r`), DL (`\x1b[3M`), and explicit 1-based reset (`\x1b[1;26r`).
    assert!(
        motion_bytes.windows(7).any(|w| w == b"\x1b[6;25r"),
        "expected DECSTBM \\x1b[6;25r in motion diff"
    );
    assert!(
        motion_bytes.windows(4).any(|w| w == b"\x1b[3M"),
        "expected DL \\x1b[3M in motion diff"
    );
    assert!(
        motion_bytes.windows(7).any(|w| w == b"\x1b[1;26r"),
        "expected explicit 1-based DECSTBM reset \\x1b[1;26r in motion diff"
    );

    // Must save > 60% bytes compared to naive cell-by-cell redraw!
    let savings_pct = (1.0 - (motion_bytes.len() as f64 / plain_bytes.len() as f64)) * 100.0;
    assert!(
        savings_pct > 60.0,
        "expected >60% savings on htop fuzzy scroll, got {savings_pct:.1}% (motion={} vs plain={})",
        motion_bytes.len(),
        plain_bytes.len()
    );

    client.feed(&motion_bytes);
    assert_snapshots_equal(&snap2, &client.snapshot());
}

#[test]
fn fuzzy_vertical_scroll_down_and_horizontal_ich_dch_converge_exact() {
    let dims = size(80, 16);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut client = TerminalMirror::new(dims);

    let services = [
        "oxssh-quic-muxer-primary  ",
        "systemd-journald-logger   ",
        "postgres-wal-writer-16    ",
        "rust-analyzer-proc-macro  ",
        "containerd-shim-runc-v2   ",
        "pipewire-media-session    ",
    ];

    // Build 14 varied lines + header/footer, then scroll DOWN by 2 lines with mutating tail digits.
    let build_down = |base: usize, tick: usize| -> Vec<u8> {
        let mut s = String::new();
        s.push_str("\x1b[1;1H=== HEADER ===\x1b[K");
        for i in 0..14 {
            let id = base + i;
            let svc = services[id % services.len()];
            let metric = (id * 3 + tick * 5) % 99;
            let _ = write!(
                s,
                "\x1b[{};1Hentry-{id:04} [{svc} slot={:02}] load={metric:02}%\x1b[K",
                i + 2,
                (id * 7) % 97
            );
        }
        s.push_str("\x1b[16;1H=== FOOTER ===\x1b[K");
        s.into_bytes()
    };

    engine.feed_pty_output(&build_down(10, 0));
    client.feed(&engine.render_diff().unwrap());
    let before_down = engine.mirror().snapshot();
    assert_snapshots_equal(&before_down, &client.snapshot());

    engine.feed_pty_output(&build_down(8, 1));
    let after_down = engine.mirror().snapshot();
    let plain_down = render_ansi_diff_between(&before_down, &after_down, None, true, false, true);
    let motion_down = engine.render_diff().unwrap();
    assert!(
        motion_down.windows(4).any(|w| w == b"\x1b[2L"),
        "expected IL \\x1b[2L for scroll-down band"
    );
    assert!(motion_down.len() < plain_down.len());
    client.feed(&motion_down);
    assert_snapshots_equal(&after_down, &client.snapshot());

    // Test within-row horizontal insert (`ICH`) and delete (`DCH`).
    engine.feed_pty_output(
        b"\x1b[1;1HThe quick brown fox jumps over the lazy dog across the terminal line\x1b[K",
    );
    client.feed(&engine.render_diff().unwrap());
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    // Insert "VERY " at column 4 -> shifts 64 chars right -> should emit ICH (`\x1b[5@`)!
    let before_ich = engine.mirror().snapshot();
    engine.feed_pty_output(
        b"\x1b[1;1HThe VERY quick brown fox jumps over the lazy dog across the terminal line\x1b[K",
    );
    let after_ich = engine.mirror().snapshot();
    let plain_ich = render_ansi_diff_between(&before_ich, &after_ich, None, true, false, true);
    let ich_diff = engine.render_diff().unwrap();
    assert!(
        ich_diff.windows(4).any(|w| w == b"\x1b[5@"),
        "expected ICH \\x1b[5@ on horizontal insertion, got {:?}",
        String::from_utf8_lossy(&ich_diff)
    );
    assert!(
        ich_diff.len() * 2 < plain_ich.len(),
        "ICH ({}) should be <50% of plain ({})",
        ich_diff.len(),
        plain_ich.len()
    );
    client.feed(&ich_diff);
    assert_snapshots_equal(&after_ich, &client.snapshot());

    // Delete "VERY " at column 4 -> shifts suffix left -> should emit DCH (`\x1b[5P`)!
    let before_dch = engine.mirror().snapshot();
    engine.feed_pty_output(
        b"\x1b[1;1HThe quick brown fox jumps over the lazy dog across the terminal line\x1b[K",
    );
    let after_dch = engine.mirror().snapshot();
    let plain_dch = render_ansi_diff_between(&before_dch, &after_dch, None, true, false, true);
    let dch_diff = engine.render_diff().unwrap();
    assert!(
        dch_diff.windows(4).any(|w| w == b"\x1b[5P"),
        "expected DCH \\x1b[5P on horizontal deletion, got {:?}",
        String::from_utf8_lossy(&dch_diff)
    );
    assert!(
        dch_diff.len() * 2 < plain_dch.len(),
        "DCH ({}) should be <50% of plain ({})",
        dch_diff.len(),
        plain_dch.len()
    );
    client.feed(&dch_diff);
    assert_snapshots_equal(&after_dch, &client.snapshot());
}
