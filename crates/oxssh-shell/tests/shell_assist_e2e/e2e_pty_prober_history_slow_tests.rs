use super::*;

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
