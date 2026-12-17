//! End-to-end integration tests for `oxssh-shell`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use oxssh_core::WindowSize;
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, BandwidthTier,
    CompletionCandidate, LocalReadline, LocalReadlineConfig, NestedRelayState, NestedViewport,
    PrefetchHint, ProbeAction, ProbeConfig, ProberDriverCommand, PtyShellProber,
    ReadlineSuspendReason, ShellKind, build_trusted_completion_command, decode_apc_frame,
    decode_nested_screen_diff, detect_viewport_in_mirror, drive_pty_probe,
    effective_history_limit, encode_apc_frame, encode_nested_screen_diff,
    encode_tmux_passthrough_frame, format_csi_18t_response, generate_bash_init, generate_zsh_init,
    is_tmux_or_pane_suspected, looks_like_filepath_list, parse_csi_18t_response,
    render_discovery_grid, render_discovery_grid_restore, verify_trusted_shell_binary,
    wrap_tmux_passthrough,
};
use oxssh_term::TerminalMirror;
use tokio::sync::mpsc;

fn win_size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// 1. APC frame round-trip, split-chunk streaming, CRC corruption rejection,
///    tmux DCS passthrough unwrap (single + double-nested), and strict
///    passthrough when disabled.
#[test]
fn e2e_apc_protocol_streaming_tmux_and_disabled_passthrough() {
    let beacon = AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 0x1122_3344_5566_7788,
        advertised_cols: 78,
        advertised_rows: 30,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 1,
    };
    let hook = AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Zsh,
        shell_binary_path: Some("/usr/bin/zsh".into()),
        cwd: Some("/srv/app".into()),
        prompt_epoch: 12,
        recent_history: vec!["git status".into(), "cargo check".into()],
    };
    let metrics = AnsiExtMessage::LinkMetricsHint {
        rtt_ms: 14,
        loss_ppm: 200,
        bandwidth_tier: BandwidthTier::Fast,
    };

    let raw_beacon = encode_apc_frame(&beacon).expect("encode beacon");
    let tmux_hook = encode_tmux_passthrough_frame(&hook).expect("encode tmux hook");
    let double_tmux_metrics = wrap_tmux_passthrough(&encode_tmux_passthrough_frame(&metrics).unwrap());

    assert_eq!(decode_apc_frame(&raw_beacon).unwrap(), beacon);
    assert_eq!(decode_apc_frame(&tmux_hook).unwrap(), hook);
    assert_eq!(decode_apc_frame(&double_tmux_metrics).unwrap(), metrics);

    // Corrupt a payload byte -> CRC must reject it.
    let mut corrupted = raw_beacon.clone();
    corrupted[12] = if corrupted[12] == b'Z' { b'Y' } else { b'Z' };
    assert!(decode_apc_frame(&corrupted).is_err());

    // Stream mixed normal terminal bytes, Kitty APC, tmux OSC 52, valid frames, and a corrupted frame.
    let mut wire = Vec::new();
    wire.extend_from_slice(b"prompt$ ");
    wire.extend_from_slice(b"\x1b_Ga=T,f=32;ABCD\x1b\\");
    wire.extend_from_slice(&raw_beacon);
    wire.extend_from_slice(&corrupted);
    wire.extend_from_slice(b"\x1b[1;32mOK\x1b[0m");
    wire.extend_from_slice(&tmux_hook);
    wire.extend_from_slice(b"\x1bPtmux;\x1b\x1b]52;c;dGVzdA==\x07\x1b\\");
    wire.extend_from_slice(&double_tmux_metrics);
    wire.extend_from_slice(b"\r\n");

    // Disabled parser must pass 100% of bytes through untouched.
    let mut disabled = AnsiExtStreamParser::default();
    assert!(!disabled.intercept_enabled());
    let (untouched, none_msgs) = disabled.feed(&wire);
    assert_eq!(untouched, wire);
    assert!(none_msgs.is_empty());

    // Enabled parser fed in awkward 3-byte splits extracts all 3 valid frames, drops corrupted one,
    // and preserves every non-OXSSH byte & escape sequence intact.
    let mut enabled = AnsiExtStreamParser::new(true);
    let mut clean = Vec::new();
    let mut decoded = Vec::new();
    for chunk in wire.chunks(3) {
        let (c, m) = enabled.feed(chunk);
        clean.extend_from_slice(&c);
        decoded.extend(m);
    }

    let expected_clean = b"prompt$ \x1b_Ga=T,f=32;ABCD\x1b\\\x1b[1;32mOK\x1b[0m\x1bPtmux;\x1b\x1b]52;c;dGVzdA==\x07\x1b\\\r\n";
    assert_eq!(clean, expected_clean);
    assert_eq!(decoded, vec![beacon, hook, metrics]);
    assert_eq!(enabled.malformed_frames(), 1);
}

/// 2. Tmux vs full-screen size mismatch + discovery grid rendered inside a
///    simulated 120x40 tmux terminal at `(col=41, row=5, w=78, h=30)` recovers
///    exact `NestedViewport { col: 41, row: 5, cols: 78, rows: 30, full_screen: false }`.
#[test]
fn e2e_tmux_size_mismatch_and_offset_grid_probe_viewport_recovery() {
    let outer_cols = 120u16;
    let outer_rows = 40u16;
    let pane_col = 41u16;
    let pane_row = 5u16;
    let pane_cols = 78u16;
    let pane_rows = 30u16;
    let probe_id = 0x51A7_9C2Eu32;
    let nonce = 777u64;

    // CSI 18t report check.
    let csi_reply = format_csi_18t_response(pane_rows, pane_cols);
    assert_eq!(parse_csi_18t_response(&csi_reply), Some((pane_cols, pane_rows)));
    assert!(is_tmux_or_pane_suspected(
        pane_cols, pane_rows, outer_cols, outer_rows
    ));
    assert!(!is_tmux_or_pane_suspected(
        outer_cols, outer_rows, outer_cols, outer_rows
    ));

    // Set up outer intermediate server relay (outer opted in = true).
    let mut relay = NestedRelayState::new(true, outer_cols, outer_rows, 1000);
    let ack_action = relay.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: nonce,
            advertised_cols: pane_cols,
            advertised_rows: pane_rows,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(relay.is_relay_active());
    assert!(relay.is_tmux_suspected());
    assert!(matches!(
        ack_action.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            is_tmux_suspected: true,
            request_grid_probe: true,
            ..
        }]
    ));

    // Inner client begins grid probe.
    relay.handle_inner_message(
        AnsiExtMessage::GridProbeBegin {
            session_nonce: nonce,
            probe_id,
            cols: pane_cols,
            rows: pane_rows,
        },
        None,
    );

    // Simulate tmux: inner client writes discovery grid into its 78x30 pane,
    // and tmux composites that pane at (col=41, row=5) inside the outer 120x40 terminal.
    let mut inner_pane = TerminalMirror::new(win_size(u32::from(pane_cols), u32::from(pane_rows)));
    inner_pane.feed(&render_discovery_grid(probe_id, pane_cols, pane_rows));
    let pane_snap = inner_pane.snapshot();

    let mut outer_mirror = TerminalMirror::new(win_size(u32::from(outer_cols), u32::from(outer_rows)));
    // Populate outer terminal with other tmux panes, dividers, and status bar.
    outer_mirror.feed(b"\x1b[1;1Hleft-pane$ vim Cargo.toml");
    outer_mirror.feed(b"\x1b[40;1H[tmux] 0:oxssh* 1:logs");
    let mut composite = String::from("\x1b[?7l");
    for r in 0..pane_rows {
        let _ = write!(composite, "\x1b[{};{}H", pane_row + r + 1, pane_col + 1);
        for c in 0..pane_cols {
            composite.push(pane_snap.cell(c, r).expect("pane cell").ch);
        }
    }
    composite.push_str("\x1b[?7h");
    outer_mirror.feed(composite.as_bytes());

    let direct_vp = detect_viewport_in_mirror(&outer_mirror, probe_id, pane_cols, pane_rows)
        .expect("direct viewport scan");
    assert_eq!(
        direct_vp,
        NestedViewport {
            col: 41,
            row: 5,
            cols: 78,
            rows: 30,
            full_screen: false,
        }
    );

    // Inner client finishes grid probe; relay detects exact viewport and notifies inner + upstream.
    let end_action = relay.handle_inner_message(
        AnsiExtMessage::GridProbeEnd {
            session_nonce: nonce,
            probe_id,
        },
        Some(&outer_mirror),
    );
    assert_eq!(relay.viewport(), Some(direct_vp));
    assert_eq!(
        end_action.reply_to_inner,
        vec![AnsiExtMessage::ViewportResolved {
            session_nonce: nonce,
            viewport: direct_vp,
        }]
    );
    assert_eq!(end_action.forward_upstream, end_action.reply_to_inner);

    // Inner client restores cleanly after GridProbeEnd.
    inner_pane.feed(render_discovery_grid_restore());
    assert!(!inner_pane.is_alt_screen());

    // Downstream NestedScreenDiff is composed into outer coordinates and relayed upstream.
    let inner_diff = encode_nested_screen_diff(
        1,
        NestedViewport {
            col: 2,
            row: 3,
            cols: 40,
            rows: 10,
            full_screen: false,
        },
        55,
        false,
        b"\x1b[1;1Hnested-update",
    );
    let fwd = relay.handle_inner_message(inner_diff, None);
    assert_eq!(fwd.forward_upstream.len(), 1);
    match &fwd.forward_upstream[0] {
        AnsiExtMessage::NestedScreenDiff {
            hop_depth,
            viewport,
            generation,
            ..
        } => {
            assert_eq!(*hop_depth, 2);
            assert_eq!(*generation, 55);
            assert_eq!(
                *viewport,
                NestedViewport {
                    col: 43,
                    row: 8,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                }
            );
            assert_eq!(
                decode_nested_screen_diff(&fwd.forward_upstream[0]).unwrap(),
                Some(b"\x1b[1;1Hnested-update".to_vec())
            );
        }
        other => panic!("unexpected forwarded message: {other:?}"),
    }
}

/// 3. Dual opt-in gate: nested relay refuses activation if EITHER outer OR inner opt-in is false.
#[test]
fn e2e_nested_relay_dual_opt_in_gate() {
    let history_msg = AnsiExtMessage::HistorySync {
        epoch: 3,
        total_available: 2,
        entries: vec!["ls".into(), "pwd".into()],
        incremental: false,
    };
    let comp_msg = AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![CompletionCandidate::new("status")],
        exhausted: false,
    };

    // Outer OFF, Inner ON -> MUST refuse.
    let mut r_outer_off = NestedRelayState::new(false, 80, 24, 1000);
    let _ = r_outer_off.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 1,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(!r_outer_off.is_relay_active());
    assert!(
        r_outer_off
            .handle_inner_message(history_msg.clone(), None)
            .forward_upstream
            .is_empty()
    );
    assert!(
        r_outer_off
            .handle_inner_message(comp_msg.clone(), None)
            .forward_upstream
            .is_empty()
    );

    // Outer ON, Inner OFF -> MUST refuse.
    let mut r_inner_off = NestedRelayState::new(true, 80, 24, 1000);
    let _ = r_inner_off.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 2,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
    );
    assert!(!r_inner_off.is_relay_active());
    assert!(
        r_inner_off
            .handle_inner_message(history_msg.clone(), None)
            .forward_upstream
            .is_empty()
    );

    // Outer ON, Inner ON -> activates and adapts history cap to BandwidthTier!
    let mut r_both_on = NestedRelayState::new(true, 80, 24, 1000);
    assert_eq!(r_both_on.update_link_metrics(400, 0), BandwidthTier::Slow);
    let ack = r_both_on.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 3,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(r_both_on.is_relay_active());
    assert!(matches!(
        ack.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            max_history: 50,
            bandwidth_tier: BandwidthTier::Slow,
            ..
        }]
    ));
    assert_eq!(effective_history_limit(BandwidthTier::Slow, 1000), 50);
    assert_eq!(
        r_both_on
            .handle_inner_message(history_msg.clone(), None)
            .forward_upstream,
        vec![history_msg]
    );
    assert_eq!(
        r_both_on
            .handle_inner_message(comp_msg.clone(), None)
            .forward_upstream,
        vec![comp_msg]
    );
}

#[cfg(unix)]
fn find_system_bash() -> Option<PathBuf> {
    for candidate in [
        "/bin/bash",
        "/usr/bin/bash",
        "/run/current-system/sw/bin/bash",
    ] {
        let p = Path::new(candidate);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join("bash");
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// 4. `verify_trusted_shell_binary` security tests: rejects temp user-owned files,
///    relative paths, symlinks into `/tmp`, non-allowlisted root binaries (`/bin/rm`),
///    and accepts real root-owned system `bash`.
#[cfg(unix)]
#[test]
fn e2e_verify_trusted_shell_binary_security_policy() {
    use std::os::unix::fs::PermissionsExt as _;

    // Relative paths MUST fail.
    assert!(verify_trusted_shell_binary(Path::new("bash")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("./bash")).is_err());

    // Non-allowlisted root binaries MUST fail.
    assert!(verify_trusted_shell_binary(Path::new("/bin/rm")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("/bin/sh")).is_err());

    let tmp_dir = std::env::temp_dir().join(format!("oxssh-e2e-trust-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");

    // User-owned executable named `bash` in /tmp MUST fail.
    let tmp_bash = tmp_dir.join("bash");
    std::fs::write(&tmp_bash, b"#!/bin/sh\nexit 0\n").expect("write temp bash");
    std::fs::set_permissions(&tmp_bash, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(verify_trusted_shell_binary(&tmp_bash).is_err());

    // Symlink in /tmp pointing to temp executable MUST fail.
    let tmp_sym = tmp_dir.join("zsh");
    std::os::unix::fs::symlink(&tmp_bash, &tmp_sym).expect("symlink");
    assert!(verify_trusted_shell_binary(&tmp_sym).is_err());

    // Real system root-owned bash MUST be accepted and usable by trusted command builder.
    let real_bash = find_system_bash().expect("system bash should exist on Linux/NixOS");
    let canonical = verify_trusted_shell_binary(&real_bash)
        .expect("real root-owned system bash must pass verification");
    assert!(canonical.is_absolute());
    assert_eq!(canonical.file_name().and_then(|s| s.to_str()), Some("bash"));

    let cmd = build_trusted_completion_command(ShellKind::Bash, &real_bash, None, "gi", 10)
        .expect("build trusted bash completion command");
    assert_eq!(cmd.program, canonical);

    // Init scripts smoke check.
    assert!(generate_bash_init().contains("_oxssh_prompt_hook"));
    assert!(generate_zsh_init().contains("_oxssh_prompt_hook"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Deterministic simulated Bash PTY supporting Up-arrow history and double-Tab completions.
struct SimulatedBashPty {
    prompt: String,
    history: Vec<String>,
    hist_cursor: Option<usize>,
    completions: BTreeMap<String, Vec<String>>,
    mirror: TerminalMirror,
}

impl SimulatedBashPty {
    fn new(history: Vec<String>, completions: BTreeMap<String, Vec<String>>) -> Self {
        let mut mirror = TerminalMirror::new(win_size(100, 30));
        let prompt = "alice@box:~$ ".to_owned();
        mirror.feed(prompt.as_bytes());
        Self {
            prompt,
            history,
            hist_cursor: None,
            completions,
            mirror,
        }
    }

    fn feed_input(&mut self, bytes: &[u8]) {
        if bytes == b"\x1b[A" {
            if !self.history.is_empty() {
                let next = match self.hist_cursor {
                    None => self.history.len() - 1,
                    Some(0) => 0,
                    Some(i) => i - 1,
                };
                self.hist_cursor = Some(next);
                let line = &self.history[next];
                self.mirror
                    .feed(format!("\r\x1b[2K{}{}", self.prompt, line).as_bytes());
            }
            return;
        }
        if bytes == b"\x15" || bytes == b"\x1b>\x15" || bytes == b"\x07\x15" || bytes == b"n\x07\x15" {
            self.hist_cursor = None;
            self.mirror
                .feed(format!("\r\x1b[2K{}", self.prompt).as_bytes());
            return;
        }
        if let Some(prefix_bytes) = bytes.strip_suffix(b"\t\t") {
            let prefix = String::from_utf8_lossy(prefix_bytes).into_owned();
            // Echo typed prefix on current prompt row.
            self.mirror
                .feed(format!("\r\x1b[2K{}{}", self.prompt, prefix).as_bytes());
            if let Some(items) = self.completions.get(&prefix) {
                self.mirror.feed(b"\r\n");
                for chunk in items.chunks(4) {
                    let row = chunk.join("  ");
                    self.mirror.feed(format!("{row}\r\n").as_bytes());
                }
                self.mirror
                    .feed(format!("{}{}", self.prompt, prefix).as_bytes());
            }
        }
    }
}

/// 5. `PtyShellProber`: fast Up-arrow history harvest (< 5ms), slow PTY abort (> threshold),
///    2-level completion exploration for `git ` capped at top 10, and 1-level stop rule for
///    file paths (`./src/`). Also exercises async lock-free `drive_pty_probe`.
#[tokio::test]
async fn e2e_pty_prober_history_slow_abort_2level_git_and_filepath_stop() {
    // Prepare 14 git subcommands (exceeds top-10 cap!) + level-2 options + filepath entries.
    let git_subcommands: Vec<String> = [
        "add",
        "bisect",
        "branch",
        "checkout",
        "cherry-pick",
        "clone",
        "commit",
        "diff",
        "fetch",
        "grep",
        "init",
        "log",
        "merge",
        "status",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let mut comp_table = BTreeMap::new();
    comp_table.insert("git ".to_owned(), git_subcommands.clone());
    for sub in &git_subcommands {
        comp_table.insert(
            format!("git {sub} "),
            vec!["--help".into(), "--verbose".into(), "--quiet".into()],
        );
    }
    // 12 filepath candidates under `./src/` (exceeds top-10 cap and must stop at level 1!).
    comp_table.insert(
        "./src/".to_owned(),
        (1..=12).map(|i| format!("./src/mod_{i:02}.rs")).collect(),
    );

    let mut sim = SimulatedBashPty::new(
        vec![
            "ls -la".into(),
            "git status".into(),
            "cargo test -p oxssh-shell".into(),
        ],
        comp_table,
    );

    let mut prober = PtyShellProber::new(ProbeConfig::default(), true);

    // (a) Fast Up-arrow history harvest (< 5ms per step).
    let mut now = 100u64;
    let mut actions = prober.begin_initial_probe(&sim.mirror, now);
    let mut harvested_history = None;
    for _ in 0..16 {
        let mut wrote = false;
        for act in actions.drain(..) {
            match act {
                ProbeAction::WritePty(b) => {
                    sim.feed_input(&b);
                    wrote = true;
                }
                ProbeAction::EmitMessage(AnsiExtMessage::HistorySync { entries, .. }) => {
                    harvested_history = Some(entries);
                }
                _ => {}
            }
        }
        if !wrote || !prober.is_probing() {
            break;
        }
        now += 3; // 3ms RTT (< 20ms limit)
        actions = prober.on_pty_settled(&sim.mirror, now);
    }
    assert_eq!(
        harvested_history,
        Some(vec![
            "ls -la".to_owned(),
            "git status".to_owned(),
            "cargo test -p oxssh-shell".to_owned(),
        ])
    );

    // (b) Slow PTY (> 20ms threshold) aborts traversal cleanly.
    let mut slow_sim = SimulatedBashPty::new(vec!["echo hi".into(), "pwd".into()], BTreeMap::new());
    let mut slow_prober = PtyShellProber::new(ProbeConfig::default(), true);
    for act in slow_prober.begin_initial_probe(&slow_sim.mirror, 500) {
        if let ProbeAction::WritePty(b) = act {
            slow_sim.feed_input(&b);
        }
    }
    let slow_acts = slow_prober.on_pty_settled(&slow_sim.mirror, 545); // 45ms > 20ms
    assert!(slow_acts.contains(&ProbeAction::ProbeAbortedSlow { rtt_ms: 45 }));
    assert!(!slow_prober.is_probing());

    // (c) Program-typed 2-level exploration for `git `:
    //     Level 1 returns 14 subcommands -> ONLY top 10 are queued for Level 2, and NO Level 3!
    prober.enqueue_prefetch(PrefetchHint::Subcommands {
        program: "git".into(),
        subcommand: None,
        prefix: "git ".into(),
        level: 1,
    });

    let mut level1_updates = Vec::new();
    let mut level2_updates = Vec::new();
    let mut deeper_updates = Vec::new();

    for _ in 0..40 {
        let pump = prober.pump_next_probe(&sim.mirror);
        if pump.is_empty() {
            break;
        }
        for act in pump {
            if let ProbeAction::WritePty(b) = act {
                sim.feed_input(&b);
            }
        }
        now += 2;
        for act in prober.on_pty_settled(&sim.mirror, now) {
            match act {
                ProbeAction::WritePty(b) => sim.feed_input(&b),
                ProbeAction::EmitMessage(AnsiExtMessage::CompletionCacheUpdate {
                    prefix,
                    level,
                    is_filepath,
                    candidates,
                    exhausted,
                }) => match level {
                    1 => level1_updates.push((prefix, is_filepath, candidates, exhausted)),
                    2 => level2_updates.push((prefix, is_filepath, candidates, exhausted)),
                    _ => deeper_updates.push(prefix),
                },
                _ => {}
            }
        }
    }

    assert_eq!(level1_updates.len(), 1);
    assert_eq!(level1_updates[0].0, "git ");
    assert!(!level1_updates[0].1); // not filepath
    assert_eq!(level1_updates[0].2.len(), 14);
    assert!(!level1_updates[0].3); // not exhausted (level 2 queued)

    // Strictly capped at top 10 subcommands for level 2, all exhausted, zero level 3!
    assert_eq!(level2_updates.len(), 10);
    assert!(level2_updates.iter().all(|(_, _, _, ex)| *ex));
    assert!(deeper_updates.is_empty());

    // (d) Filepath rule (`./src/`): stops at level 1, caps to top 10, marks is_filepath + exhausted!
    prober.enqueue_prefetch(PrefetchHint::FilePath {
        prefix: "./src/".into(),
        token: "./src/".into(),
    });
    let mut fp_updates = Vec::new();
    for _ in 0..10 {
        let pump = prober.pump_next_probe(&sim.mirror);
        if pump.is_empty() {
            break;
        }
        for act in pump {
            if let ProbeAction::WritePty(b) = act {
                sim.feed_input(&b);
            }
        }
        now += 2;
        for act in prober.on_pty_settled(&sim.mirror, now) {
            match act {
                ProbeAction::WritePty(b) => sim.feed_input(&b),
                ProbeAction::EmitMessage(AnsiExtMessage::CompletionCacheUpdate {
                    prefix,
                    level,
                    is_filepath,
                    candidates,
                    exhausted,
                }) => {
                    fp_updates.push((prefix, level, is_filepath, candidates, exhausted));
                }
                _ => {}
            }
        }
    }
    assert_eq!(fp_updates.len(), 1);
    assert_eq!(fp_updates[0].0, "./src/");
    assert_eq!(fp_updates[0].1, 1);
    assert!(fp_updates[0].2);
    assert_eq!(fp_updates[0].3.len(), 10);
    assert!(fp_updates[0].4);
    assert!(looks_like_filepath_list(&fp_updates[0].3));

    // (e) Async lock-free `drive_pty_probe` actor smoke test.
    let (cmd_tx, cmd_rx) = mpsc::channel(32);
    let (pty_tx, mut pty_rx) = mpsc::channel(32);
    let (msg_tx, mut msg_rx) = mpsc::channel(32);
    let actor = tokio::spawn(drive_pty_probe(
        ProbeConfig {
            settle_timeout_ms: 5,
            max_step_latency_ms: 500,
            ..ProbeConfig::default()
        },
        true,
        win_size(80, 24),
        cmd_rx,
        pty_tx,
        msg_tx,
    ));

    cmd_tx
        .send(ProberDriverCommand::PtyOutput(b"user@host:~$ ".to_vec()))
        .await
        .unwrap();
    cmd_tx
        .send(ProberDriverCommand::TriggerInitialProbe)
        .await
        .unwrap();
    let up1 = pty_rx.recv().await.expect("first Up-arrow write");
    assert_eq!(up1, b"\x1b[A");

    // Reply with one history entry, then repeat on second Up-arrow to signal end-of-history.
    cmd_tx
        .send(ProberDriverCommand::PtyOutput(
            b"\r\x1b[2Kuser@host:~$ echo async-ok".to_vec(),
        ))
        .await
        .unwrap();
    let up2 = pty_rx.recv().await.expect("second Up-arrow write");
    assert_eq!(up2, b"\x1b[A");
    cmd_tx
        .send(ProberDriverCommand::PtyOutput(
            b"\r\x1b[2Kuser@host:~$ echo async-ok".to_vec(),
        ))
        .await
        .unwrap();

    let clear = pty_rx.recv().await.expect("prompt restore write");
    assert_eq!(clear, b"\x1b>\x15");
    let synced = msg_rx.recv().await.expect("HistorySync message");
    assert!(matches!(
        synced,
        AnsiExtMessage::HistorySync { entries, .. } if entries == vec!["echo async-ok".to_owned()]
    ));

    cmd_tx.send(ProberDriverCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// 6. `LocalReadline`: Up/Down history with draft preservation, `Ctrl-R` incremental
///    search + cycling + `Ctrl-G` cancel, `Tab` common-prefix + double-`Tab` menu,
///    `Ctrl-A`/`Ctrl-E`/`Ctrl-W`/`Ctrl-U`/`Ctrl-K`/`Ctrl-Y`/`Alt-.`/`Ctrl-_` editing,
///    and automatic suspension in alt-screen or password mode.
#[test]
fn e2e_local_readline_full_workflow_and_safety_suspension() {
    let mut rl = LocalReadline::new(LocalReadlineConfig {
        enabled: true,
        term_cols: 80,
        ..LocalReadlineConfig::default()
    });
    // Must stay suspended until server confirms shell assist is active!
    assert_eq!(
        rl.suspend_reason(),
        Some(ReadlineSuspendReason::ServerNotActive)
    );
    assert!(!rl.handle_input(b"x").handled);

    rl.set_server_confirmed(true);
    assert!(rl.is_active());

    // Apply server history and completion updates.
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 4,
        entries: vec![
            "docker build -t app .".into(),
            "git commit -m initial".into(),
            "cargo test --workspace".into(),
            "git checkout main".into(),
        ],
        incremental: false,
    });
    rl.apply_server_message(&AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![
            CompletionCandidate::new("checkout"),
            CompletionCandidate::new("cherry-pick"),
            CompletionCandidate::new("commit"),
        ],
        exhausted: false,
    });

    // Up/Down history with draft preservation.
    rl.handle_input(b"partial cmd");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "git checkout main");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "cargo test --workspace");
    rl.handle_input(b"\x1b[B");
    assert_eq!(rl.line(), "git checkout main");
    rl.handle_input(b"\x1b[B");
    assert_eq!(rl.line(), "partial cmd");

    // Ctrl-R incremental search + cycling + Ctrl-G cancel restores draft.
    let s1 = rl.handle_input(b"\x12git");
    assert!(String::from_utf8_lossy(&s1.local_render).contains("(reverse-i-search)'git': git checkout main"));
    let s2 = rl.handle_input(b"\x12");
    assert!(String::from_utf8_lossy(&s2.local_render).contains("git commit -m initial"));
    rl.handle_input(b"\x07"); // Ctrl-G cancels
    assert_eq!(rl.line(), "partial cmd");

    // Editing shortcuts: Ctrl-U, Tab common-prefix, double-Tab menu.
    rl.handle_input(b"\x15git ch");
    rl.handle_input(b"\t");
    assert_eq!(rl.line(), "git che");
    let double_tab = rl.handle_input(b"\t");
    let menu_text = String::from_utf8_lossy(&double_tab.local_render);
    assert!(menu_text.contains("checkout"));
    assert!(menu_text.contains("cherry-pick"));

    // Ctrl-A, Ctrl-E, Ctrl-W, Ctrl-K, Ctrl-Y, Alt-., Ctrl-_.
    rl.handle_input(b"\x15alpha beta gamma");
    rl.handle_input(b"\x17"); // kill "gamma"
    assert_eq!(rl.line(), "alpha beta ");
    rl.handle_input(b"\x01"); // Ctrl-A
    assert_eq!(rl.cursor(), 0);
    rl.handle_input(b"\x19"); // Ctrl-Y yanks "gamma" at start
    assert_eq!(rl.line(), "gammaalpha beta ");
    rl.handle_input(b"\x1F"); // Ctrl-_ undoes yank
    assert_eq!(rl.line(), "alpha beta ");
    rl.handle_input(b"\x1bf\x0B"); // Alt-F past "alpha", Ctrl-K kills " beta "
    assert_eq!(rl.line(), "alpha");
    rl.handle_input(b"\x05 \x1b."); // Ctrl-E, space, Alt-. inserts "main" (last arg of newest history)
    assert_eq!(rl.line(), "alpha main");

    // Enter commits authoritative wire bytes.
    let commit = rl.handle_input(b"\r");
    assert_eq!(commit.wire_bytes, b"\x15alpha main\r");
    assert_eq!(rl.line(), "");

    // Automatic suspension via ScreenSnapshot: alt-screen and password prompt.
    let mut remote_term = TerminalMirror::new(win_size(80, 24));
    remote_term.feed(b"\x1b[?1049hvim buffer");
    rl.sync_from_snapshot(&remote_term.snapshot());
    assert_eq!(rl.suspend_reason(), Some(ReadlineSuspendReason::AltScreen));
    let raw_vim = rl.handle_input(b":wq\r");
    assert!(!raw_vim.handled);
    assert_eq!(raw_vim.wire_bytes, b":wq\r");

    remote_term.feed(b"\x1b[?1049l\r\x1b[2K[sudo] password for alice: ");
    rl.sync_from_snapshot(&remote_term.snapshot());
    assert_eq!(
        rl.suspend_reason(),
        Some(ReadlineSuspendReason::PasswordOrNoEcho)
    );
    let raw_pw = rl.handle_input(b"hunter2");
    assert!(!raw_pw.handled);
    assert_eq!(raw_pw.wire_bytes, b"hunter2");
    assert!(raw_pw.local_render.is_empty());

    // Normal shell prompt resumes local readline cleanly.
    remote_term.feed(b"\r\x1b[2Kalice@box:~$ ");
    rl.sync_from_snapshot(&remote_term.snapshot());
    assert!(rl.is_active());
    let resumed = rl.handle_input(b"ls");
    assert!(resumed.handled);
    assert_eq!(rl.line(), "ls");
}

/// 7. Verify the generated `.bashrc` hook script emits a genuine, CRC32-valid
///    `ShellHookHello` APC frame (and tmux-wrapped frame when `$TMUX` is set)
///    when executed by the real system `bash`.
#[cfg(unix)]
#[test]
fn e2e_bash_init_script_emits_valid_apc_frame_in_real_bash() {
    let Some(bash_bin) = find_system_bash() else {
        return;
    };
    let script = generate_bash_init();

    // Run real interactive bash (non-TTY) evaluating the init script, seeding 7 history items,
    // and invoking `_oxssh_prompt_hook` (must emit only the last 5!).
    // CRITICAL: isolate HISTFILE/HISTFILESIZE so interactive bash never touches the host user's ~/.bash_history.
    let driver = concat!(
        "unset HISTFILE; HISTFILESIZE=0; ",
        "eval \"$1\"; ",
        "history -c; ",
        "history -s 'cmd1'; history -s 'cmd2'; history -s 'cmd3'; ",
        "history -s 'cmd4'; history -s 'cmd5'; history -s 'cmd6'; history -s 'cmd7'; ",
        "_oxssh_prompt_hook; ",
        "history -s ' private'; ",
        "TMUX=/tmp/tmux-1000/default,1,0 _oxssh_prompt_hook"
    );
    let output = std::process::Command::new(&bash_bin)
        .args(["--noprofile", "--norc", "-i", "-c", driver, "oxssh-test", script])
        .stdin(std::process::Stdio::null())
        .env("TERM", "xterm-256color")
        .env("HISTFILE", "/dev/null")
        .env("HISTFILESIZE", "0")
        .env_remove("TMUX")
        .output()
        .expect("execute real bash");

    assert!(
        output.status.success(),
        "bash hook test failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut parser = AnsiExtStreamParser::new(true);
    let (_clean, msgs) = parser.feed(&output.stdout);
    assert_eq!(
        msgs.len(),
        2,
        "expected both raw APC and tmux DCS frames from real bash; raw stdout={:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(parser.malformed_frames(), 0);

    match &msgs[0] {
        AnsiExtMessage::ShellHookHello {
            shell,
            shell_binary_path,
            cwd,
            prompt_epoch,
            recent_history,
        } => {
            assert_eq!(*shell, ShellKind::Bash);
            assert_eq!(*prompt_epoch, 1);
            assert!(cwd.is_some());
            assert_eq!(
                recent_history,
                &vec![
                    "cmd3".to_owned(),
                    "cmd4".to_owned(),
                    "cmd5".to_owned(),
                    "cmd6".to_owned(),
                    "cmd7".to_owned(),
                ]
            );
            let reported = shell_binary_path.as_deref().expect("BASH path reported");
            assert!(verify_trusted_shell_binary(Path::new(reported)).is_ok());
        }
        other => panic!("unexpected first hook message: {other:?}"),
    }

    match &msgs[1] {
        AnsiExtMessage::ShellHookHello {
            prompt_epoch,
            recent_history,
            ..
        } => {
            assert_eq!(*prompt_epoch, 2);
            assert_eq!(recent_history, &["cmd4", "cmd5", "cmd6", "cmd7"]);
        }
        other => panic!("unexpected second (tmux) hook message: {other:?}"),
    }
}

/// 8. Command inventory (`a`..`z` double-tab), top-10 command ranking, and
///    slow-PTY history command fallback (` history <N>` with sentinels).
#[test]
fn e2e_prober_command_inventory_and_slow_history_fallback() {
    let mut comp_table = BTreeMap::new();
    comp_table.insert(
        "c".to_owned(),
        vec!["cargo".into(), "cat".into(), "cd".into(), "cp".into()],
    );
    comp_table.insert("g".to_owned(), vec!["git".into(), "grep".into()]);

    let mut sim = SimulatedBashPty::new(
        vec!["cargo test".into(), "cargo clippy".into(), "git status".into()],
        comp_table,
    );

    let mut prober = PtyShellProber::new(ProbeConfig::default(), true);
    // Run a..z inventory probing.
    prober.enqueue_command_inventory();
    let mut now = 10u64;
    for _ in 0..30 {
        let pump = prober.pump_next_probe(&sim.mirror);
        if pump.is_empty() {
            break;
        }
        for act in pump {
            if let ProbeAction::WritePty(b) = act {
                sim.feed_input(&b);
            }
        }
        now += 2;
        for act in prober.on_pty_settled(&sim.mirror, now) {
            if let ProbeAction::WritePty(b) = act {
                sim.feed_input(&b);
            }
        }
    }
    assert!(prober.command_inventory().contains("cargo"));
    assert!(prober.command_inventory().contains("git"));
    assert!(prober.command_inventory().contains("grep"));

    let ranked_c = prober.rank_likely_commands("c");
    assert!(ranked_c.contains(&"cargo".to_owned()));
    assert!(ranked_c.len() <= 10);

    // Slow PTY with `allow_history_command_fallback = true` falls back to sentinel-wrapped history.
    let mut fb_mirror = TerminalMirror::new(win_size(100, 30));
    fb_mirror.feed(b"alice@box:~$ ");
    let mut fb_prober = PtyShellProber::new(
        ProbeConfig {
            allow_history_command_fallback: true,
            max_step_latency_ms: 10,
            ..ProbeConfig::default()
        },
        true,
    );
    let _ = fb_prober.begin_initial_probe(&fb_mirror, 100);
    fb_mirror.feed(b"\r\x1b[2Kalice@box:~$ old");
    let acts = fb_prober.on_pty_settled(&fb_mirror, 150); // 50ms > 10ms
    assert!(acts.contains(&ProbeAction::ProbeAbortedSlow { rtt_ms: 50 }));
    let fallback_cmd = acts
        .iter()
        .find_map(|a| match a {
            ProbeAction::WritePty(b) if b.starts_with(b" printf '__OXH_B_") => {
                Some(String::from_utf8_lossy(b).into_owned())
            }
            _ => None,
        })
        .expect("space-prefixed fallback history command emitted");
    assert!(fallback_cmd.contains("history 1000"));

    // Simulate shell outputting sentinel-delimited bash history.
    fb_mirror.feed(
        b"\r\n__OXH_B_1__\r\n  1  ls -la\r\n  2  git diff\r\n__OXH_E_1__\r\nalice@box:~$ ",
    );
    let synced_acts = fb_prober.on_pty_settled(&fb_mirror, 180);
    assert!(synced_acts.iter().any(|a| matches!(
        a,
        ProbeAction::EmitMessage(AnsiExtMessage::HistorySync { entries, .. })
            if entries == &vec!["ls -la".to_owned(), "git diff".to_owned()]
    )));
}

/// 9. UTF-8 multibyte cursor editing, Ctrl-S forward search, Ctrl-D delete vs EOF,
///    Ctrl-C reset, Ctrl-L redraw, and Alt-D forward word kill.
#[test]
fn e2e_readline_utf8_and_extended_emacs_shortcuts() {
    let mut rl = LocalReadline::new(LocalReadlineConfig {
        enabled: true,
        ..LocalReadlineConfig::default()
    });
    rl.set_server_confirmed(true);
    rl.sync_history(
        vec![
            "echo alpha".into(),
            "echo beta".into(),
            "echo gamma".into(),
        ],
        false,
    );

    // UTF-8 safe editing.
    rl.handle_input("echo café🚀".as_bytes());
    assert_eq!(rl.line(), "echo café🚀");
    assert_eq!(rl.cursor(), 10);
    rl.handle_input(b"\x7F"); // Backspace deletes '🚀' cleanly without invalid UTF-8
    assert_eq!(rl.line(), "echo café");
    rl.handle_input(b"\x01\x1bf\x1bd"); // Ctrl-A, Alt-F (after "echo"), Alt-D kills " café"
    assert_eq!(rl.line(), "echo");

    // Ctrl-A + Ctrl-D deletes forward char 'e'; Ctrl-C resets line and forwards 0x03.
    rl.handle_input(b"\x01\x04");
    assert_eq!(rl.line(), "cho");
    let sigint = rl.handle_input(b"\x03");
    assert_eq!(sigint.wire_bytes, b"\x03");
    assert_eq!(rl.line(), "");

    // Ctrl-D on empty line forwards EOF (0x04) directly.
    let eof = rl.handle_input(b"\x04");
    assert_eq!(eof.wire_bytes, b"\x04");

    // Ctrl-L emits clear screen sequence.
    let clr = rl.handle_input(b"\x0C");
    assert!(clr.local_render.starts_with(b"\x1b[2J\x1b[H"));

    // Ctrl-R -> Ctrl-R -> Ctrl-S cycles backward then forward, Esc accepts into edit buffer.
    rl.handle_input(b"\x12echo\x12\x12\x13\x1b");
    assert_eq!(rl.line(), "echo beta");
}

/// 10. Prompt inspection and `LocalReadline` + `ClientScreenDecoder` + `LocalEchoPredictor`
///     regression for the `nixos-rebuild` -> `Done. ...` -> `@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$ `
///     prompt truncation bug (`ScreenDiffFrame` before `ShellAssistStatus`, stale shorter
///     `prompt_col`/`prompt_ansi` after `Enter`, and chunked prompt split after `:`).
#[test]
fn e2e_nixos_rebuild_prompt_capture_race_and_stale_geometry_regression() {
    use oxssh_shell::inspect_prompt;
    use oxssh_term::{
        ClientScreenDecoder, LocalEchoPredictor, PredictiveEchoMode, ScreenDiffEngine, TermColor,
    };

    const DONE_LINE: &[u8] = b"Done. The new configuration is /nix/store/7x8ssqk1gi9ws1469x8xx3lkb27dgclc-nixos-system-papa-nixos-desktop2026-26.11.20261111.d4f25a3\r\n";
    const SHORT_PS1: &[u8] = concat!(
        "\x1b]0;sirati@papa-nixos-desktop2026: ~\x07",
        "@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:",
        "\x1b[34;1m~\x1b[0m$ ",
    )
    .as_bytes();
    const LONG_PS1: &[u8] = concat!(
        "\x1b]0;sirati@papa-nixos-desktop2026: ~/sirati-nixos\x07",
        "@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:",
        "\x1b[34;1m~\x1b[0m\x1b[34;1m/\x1b[0m\x1b[33;1msirati-nixos/\x1b[0m\x1b[0m ",
        "\x1b[31m\u{25cf}10\x1b[0m",
        "\x1b[34m\u{271a}24\x1b[0m",
        "\x1b[36m\u{2026}2\x1b[0m",
        "\x1b[34;1m\u{2691}1\x1b[0m$ ",
    )
    .as_bytes();
    const EXPECTED_LONG: &str = "@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$";

    // 1. Verify `inspect_prompt` on the exact full prompt vs partial `@papa-nixos-desktop2026:`.
    let colon_split = LONG_PS1
        .windows(b"papa-nixos-desktop2026\x1b[0m:".len())
        .position(|w| w == b"papa-nixos-desktop2026\x1b[0m:")
        .expect("colon marker")
        + b"papa-nixos-desktop2026\x1b[0m:".len();

    let mut probe_mirror = TerminalMirror::new(win_size(120, 24));
    probe_mirror.feed(&LONG_PS1[..colon_split]);
    let partial_info = inspect_prompt(&probe_mirror.snapshot());
    assert!(
        !partial_info.safe_to_probe,
        "partial `@papa-nixos-desktop2026:` must NOT be treated as a ready prompt"
    );
    assert_eq!(partial_info.detected_shell_hint, ShellKind::Unknown);

    probe_mirror.feed(&LONG_PS1[colon_split..]);
    let full_info = inspect_prompt(&probe_mirror.snapshot());
    assert!(
        full_info.safe_to_probe,
        "full prompt `@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$ ` must be safe_to_probe"
    );
    assert_eq!(full_info.detected_shell_hint, ShellKind::Bash);
    assert_eq!(full_info.prompt_end_col, 52);

    // 2. End-to-end simulation across widths 80/100/120/127/128/160 with combined
    //    ScreenDiffEngine + ClientScreenDecoder + LocalEchoPredictor + LocalReadline!
    for &cols in &[80u32, 100, 120, 127, 128, 160] {
        let dims = win_size(cols, 24);
        let mut server = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut predictor =
            LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
        let mut local_tty = TerminalMirror::new(dims);
        let mut rl = LocalReadline::new(LocalReadlineConfig {
            enabled: true,
            term_cols: cols as u16,
            ..LocalReadlineConfig::default()
        });
        rl.set_server_confirmed(true);
        rl.set_screen_diff_active(true);

        let deliver_frame = |server: &mut ScreenDiffEngine,
                             decoder: &mut ClientScreenDecoder,
                             predictor: &mut LocalEchoPredictor,
                             local_tty: &mut TerminalMirror,
                             rl: &mut LocalReadline| {
            if let Some(mf) = server.render_motion_frame() {
                let rendered = decoder.decode_bytes(&mf.encode()).expect("decode frame");
                rl.sync_from_snapshot(decoder.snapshot());
                let re_overlay = if !rendered.is_empty() {
                    rl.render_overlay_after_remote_diff()
                } else {
                    Vec::new()
                };
                if !rendered.is_empty() {
                    let out = predictor.on_server_output(&rendered);
                    local_tty.feed(&out);
                }
                if !re_overlay.is_empty() {
                    let out = predictor.on_local_passthrough(&re_overlay);
                    decoder.note_local_output(&out);
                    local_tty.feed(&out);
                }
            }
        };

        // Start in `~` with shorter 27-col prompt `@papa-nixos-desktop2026:~$ `.
        server.feed_pty_output(SHORT_PS1);
        deliver_frame(&mut server, &mut decoder, &mut predictor, &mut local_tty, &mut rl);
        assert!(rl.is_active());
        assert_eq!(rl.prompt_col(), Some(27));

        // User submits `cd ~/sirati-nixos && sudo nixos-rebuild switch` + Enter.
        let typed = rl.handle_input(b"cd ~/sirati-nixos && sudo nixos-rebuild switch");
        let out = predictor.on_local_passthrough(&typed.local_render);
        decoder.note_local_output(&out);
        local_tty.feed(&out);

        let enter = rl.handle_input(b"\r");
        let out = predictor.on_local_passthrough(&enter.local_render);
        decoder.note_local_output(&out);
        local_tty.feed(&out);
        // Enter MUST invalidate stale shorter prompt geometry and wait for next ready prompt!
        assert_eq!(rl.prompt_col(), None);
        assert!(!rl.is_active(), "must suspend after Enter until next ready prompt snapshot");

        // Remote echoes command, suspends host shell while nixos-rebuild runs, prints `Done. ...`.
        server.feed_pty_output(b"cd ~/sirati-nixos && sudo nixos-rebuild switch\r\n");
        server.feed_pty_output(DONE_LINE);
        deliver_frame(&mut server, &mut decoder, &mut predictor, &mut local_tty, &mut rl);
        rl.apply_server_message(&AnsiExtMessage::ShellAssistStatus {
            active: false,
            shell: ShellKind::Unknown,
        });
        assert!(!rl.is_active());

        // Partial prompt `@papa-nixos-desktop2026:` arrives BEFORE the rest of the prompt AND
        // BEFORE `ShellAssistStatus { active: true }`.
        server.feed_pty_output(b"\x1b[?2004h");
        server.feed_pty_output(&LONG_PS1[..colon_split]);
        deliver_frame(&mut server, &mut decoder, &mut predictor, &mut local_tty, &mut rl);
        assert_eq!(rl.prompt_col(), None);
        assert!(!rl.is_active());

        // Second half `~/sirati-nixos/ ●10✚24…2⚑1$ ` arrives BEFORE `ShellAssistStatus { active: true }`!
        server.feed_pty_output(&LONG_PS1[colon_split..]);
        deliver_frame(&mut server, &mut decoder, &mut predictor, &mut local_tty, &mut rl);
        // MUST capture the new 52-col prompt even though `host_shell_active` is still `false`!
        assert_eq!(rl.prompt_col(), Some(52));
        assert_eq!(
            local_tty.snapshot().row_text(local_tty.snapshot().cursor.row),
            EXPECTED_LONG,
            "full prompt must be visible immediately at cols={cols}"
        );

        // Now `ShellAssistStatus { active: true }` arrives late!
        rl.apply_server_message(&AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: ShellKind::Bash,
        });
        assert!(rl.is_active());
        assert_eq!(rl.prompt_col(), Some(52));

        // User types `ls` -> MUST preserve ALL 53 prompt columns and colors (never erase after col 24/27)!
        let ls = rl.handle_input(b"ls");
        let out = predictor.on_local_passthrough(&ls.local_render);
        decoder.note_local_output(&out);
        local_tty.feed(&out);

        let snap = local_tty.snapshot();
        let prow = snap.cursor.row;
        assert_eq!(
            snap.row_text(prow),
            format!("{EXPECTED_LONG} ls"),
            "typing after late ShellAssistStatus must never truncate prompt at cols={cols}"
        );
        assert_eq!(snap.cell(24, prow).unwrap().ch, '~');
        assert_eq!(snap.cell(24, prow).unwrap().style.fg, TermColor::Named(4));
        assert_eq!(snap.cell(26, prow).unwrap().ch, 's');
        assert_eq!(snap.cell(26, prow).unwrap().style.fg, TermColor::Named(3));
    }
}
