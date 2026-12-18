use super::*;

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
    let (diffs, torn, wire_2026, ops_2026) = run_chunked_motion_pipeline(
        dims,
        &mode2026_frames[0],
        &mode2026_frames[1..],
        200_000,
        200,
    );
    assert_eq!(
        diffs, 7,
        "Mode 2026 stream must emit exactly 1 diff per frame"
    );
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
    assert_eq!(
        torn_w, 0,
        "clear-and-repaint watch stream must have 0 torn frames"
    );
    assert!(ops_w >= 7);
    assert_eq!(
        wire_w, wire_2026,
        "coalesced watch stream must match Mode 2026 wire bytes exactly"
    );

    // 4. Slow script painter (2.2 ms intra-chunk gaps) -> adaptive EWMA prevents tearing!
    let slow_frames = build_htop_frames("", "");
    let (diffs_s, torn_s, _, ops_s) =
        run_chunked_motion_pipeline(dims, &slow_frames[0], &slow_frames[1..], 250_000, 2_200);
    assert_eq!(diffs_s, 7);
    assert_eq!(
        torn_s, 0,
        "slow 2.2ms script stream must adapt via EWMA with 0 torn frames"
    );
    assert!(ops_s >= 7);
}
