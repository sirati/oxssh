use super::*;

#[test]
fn cli_parses_opt_in_interactive_multipath_and_bare_flags_and_g_output() {
    // Full explicit opt-in flags + repeatable `--alt-host`.
    let args = CliArgs::parse_from([
        "--screen-diff",
        "yes",
        "--predict",
        "auto",
        "--no-predict-underline",
        "--predict-threshold-ms",
        "45",
        "--shell-assist",
        "--shell-assist-max-history",
        "2000",
        "--nested-passthrough",
        "--multipath",
        "split",
        "--alt-host",
        "backup1.example.com",
        "--alt-host",
        "[2001:db8::2]:2222",
        "primary.example.com",
    ])
    .expect("parse opt-in interactive + multipath flags");

    assert_eq!(args.host.as_deref(), Some("primary.example.com"));
    assert_eq!(args.screen_diff, Some(ScreenDiffMode::Yes));
    assert_eq!(args.predictive_echo, Some(PredictiveEchoConfigMode::Auto));
    assert_eq!(args.predict_underline, Some(false));
    assert_eq!(args.predict_threshold_ms, Some(45));
    assert_eq!(args.shell_assist, Some(true));
    assert_eq!(args.shell_assist_max_history, Some(2000));
    assert_eq!(args.nested_terminal_passthrough, Some(true));
    assert_eq!(args.multipath, Some(MultipathMode::EqualSplit));
    assert_eq!(
        args.alt_hostnames,
        vec![
            "backup1.example.com".to_owned(),
            "[2001:db8::2]:2222".to_owned(),
        ]
    );

    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve opt-in config");
    assert_eq!(resolved.screen_diff, ScreenDiffMode::Yes);
    assert_eq!(resolved.predictive_echo, PredictiveEchoConfigMode::Auto);
    assert!(!resolved.predict_underline);
    assert_eq!(resolved.predict_threshold_ms, 45);
    assert!(resolved.shell_assist);
    assert_eq!(resolved.shell_assist_max_history, 2000);
    assert!(resolved.nested_terminal_passthrough);
    assert_eq!(resolved.multipath, MultipathMode::EqualSplit);
    assert_eq!(
        resolved.alt_hostnames,
        vec![
            "backup1.example.com".to_owned(),
            "[2001:db8::2]:2222".to_owned(),
        ]
    );

    let rendered = format_ssh_G(&resolved);
    assert!(rendered.contains("screendiff yes\n"));
    assert!(rendered.contains("predictiveecho auto\n"));
    assert!(rendered.contains("predictunderline no\n"));
    assert!(rendered.contains("predictthresholdms 45\n"));
    assert!(rendered.contains("shellassist yes\n"));
    assert!(rendered.contains("shellassistmaxhistory 2000\n"));
    assert!(rendered.contains("nestedterminalpassthrough yes\n"));
    assert!(rendered.contains("multipath split\n"));
    assert!(rendered.contains("hostnames backup1.example.com,[2001:db8::2]:2222\n"));

    // Bare `--screen-diff` -> `yes` and bare `--predict` -> `auto` before host token!
    let bare = CliArgs::parse_from(["--screen-diff", "--predict", "barehost.internal"])
        .expect("parse bare --screen-diff and --predict");
    assert_eq!(bare.host.as_deref(), Some("barehost.internal"));
    assert_eq!(bare.screen_diff, Some(ScreenDiffMode::Yes));
    assert_eq!(bare.predictive_echo, Some(PredictiveEchoConfigMode::Auto));

    // Negation toggles work too.
    let neg = CliArgs::parse_from([
        "--predict-underline",
        "--no-shell-assist",
        "--no-nested-passthrough",
        "--multipath=no",
        "quiet.internal",
    ])
    .expect("parse negation flags");
    assert_eq!(neg.predict_underline, Some(true));
    assert_eq!(neg.shell_assist, Some(false));
    assert_eq!(neg.nested_terminal_passthrough, Some(false));
    assert_eq!(neg.multipath, Some(MultipathMode::Off));

    // End-to-end binary `-G` check reflects all new flags on stdout.
    let bin = env!("CARGO_BIN_EXE_oxssh");
    let g_out = std::process::Command::new(bin)
        .args([
            "-G",
            "-F",
            "none",
            "--screen-diff",
            "yes",
            "--predict",
            "auto",
            "--predict-threshold-ms",
            "45",
            "--shell-assist",
            "--shell-assist-max-history",
            "2000",
            "--nested-passthrough",
            "--multipath",
            "split",
            "--alt-host",
            "alt1.example.com",
            "--alt-host",
            "alt2.example.com",
            "edge.example.com",
        ])
        .output()
        .expect("run oxssh -G with new flags");
    assert!(g_out.status.success());
    let stdout = String::from_utf8_lossy(&g_out.stdout);
    assert!(stdout.contains("screendiff yes\n"));
    assert!(stdout.contains("predictiveecho auto\n"));
    assert!(stdout.contains("predictthresholdms 45\n"));
    assert!(stdout.contains("shellassist yes\n"));
    assert!(stdout.contains("shellassistmaxhistory 2000\n"));
    assert!(stdout.contains("nestedterminalpassthrough yes\n"));
    assert!(stdout.contains("multipath split\n"));
    assert!(stdout.contains("hostnames alt1.example.com,alt2.example.com\n"));
}

#[test]
fn shell_init_subcommand_and_flag_emit_valid_bash_and_zsh_hooks() {
    let parsed_bash = CliArgs::parse_from(["shell-init", "bash"]).expect("parse shell-init bash");
    assert_eq!(parsed_bash.shell_init, Some(ShellInitKind::Bash));
    assert!(parsed_bash.host.is_none());

    let parsed_zsh = CliArgs::parse_from(["--shell-init=zsh"]).expect("parse --shell-init=zsh");
    assert_eq!(parsed_zsh.shell_init, Some(ShellInitKind::Zsh));

    assert!(CliArgs::parse_from(["shell-init", "fish"]).is_err());

    let bin = env!("CARGO_BIN_EXE_oxssh");

    let bash_out = std::process::Command::new(bin)
        .args(["shell-init", "bash"])
        .output()
        .expect("run oxssh shell-init bash");
    assert!(bash_out.status.success());
    let bash_script = String::from_utf8_lossy(&bash_out.stdout);
    assert_eq!(bash_script.as_ref(), oxssh_shell::generate_bash_init());
    assert!(bash_script.contains("PROMPT_COMMAND"));
    assert!(bash_script.contains("OXSSH1"));

    let zsh_out = std::process::Command::new(bin)
        .args(["shell-init", "zsh"])
        .output()
        .expect("run oxssh shell-init zsh");
    assert!(zsh_out.status.success());
    let zsh_script = String::from_utf8_lossy(&zsh_out.stdout);
    assert_eq!(zsh_script.as_ref(), oxssh_shell::generate_zsh_init());
    assert!(zsh_script.contains("precmd"));
    assert!(zsh_script.contains("OXSSH1"));

    let flag_zsh = std::process::Command::new(bin)
        .args(["--shell-init", "zsh"])
        .output()
        .expect("run oxssh --shell-init zsh");
    assert!(flag_zsh.status.success());
    assert_eq!(
        String::from_utf8_lossy(&flag_zsh.stdout).as_ref(),
        oxssh_shell::generate_zsh_init()
    );
}

#[tokio::test]
async fn doctor_report_shows_multipath_interactive_modes_and_vault_backend() {
    let args = CliArgs::parse_from([
        "--doctor",
        "--multipath",
        "fastest",
        "--alt-host",
        "127.0.0.1:2222",
        "--screen-diff",
        "auto",
        "--predict",
        "yes",
        "--shell-assist",
        "--nested-passthrough",
        "127.0.0.1",
    ])
    .expect("parse doctor with new flags");

    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve doctor config");
    let report = run_doctor(&resolved).await;
    assert_eq!(report.multipath, MultipathMode::FastestOnly);
    assert_eq!(report.screen_diff, ScreenDiffMode::Auto);
    assert_eq!(report.predictive_echo, PredictiveEchoConfigMode::Yes);
    assert!(report.shell_assist);
    assert!(report.nested_terminal_passthrough);
    assert!(!report.zero_rtt_vault_backend.is_empty());

    let text = report.format_report();
    assert!(text.contains("Multipath: fastest (alt hosts: 127.0.0.1:2222)"));
    assert!(text.contains(
        "ScreenDiff: auto, PredictiveEcho: yes, ShellAssist: yes, NestedTerminalPassthrough: yes"
    ));
    assert!(text.contains("0-RTT Challenge Vault backend:"));
}

#[test]
fn cli_parses_persist_and_macos_terminal_reconnect_flags() {
    let args = CliArgs::parse_from(["--persist", "--wait-for-network", "-p", "2323", "server"])
        .expect("parse persist + wait-for-network");
    assert_eq!(args.persist_session, Some(true));
    assert!(args.wait_for_network);
    assert_eq!(
        args.raw_argv,
        vec!["--persist", "--wait-for-network", "-p", "2323", "server"]
    );
    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve config");
    assert!(resolved.persist_session);
    assert!(resolved.persist_session_explicit);

    let no_persist = CliArgs::parse_from(["--no-persist", "server"]).expect("parse --no-persist");
    let resolved_no = no_persist
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve no-persist");
    assert!(!resolved_no.persist_session);
    assert!(resolved_no.persist_session_explicit);

    let install = CliArgs::parse_from(["--install-macos-reconnect"]).unwrap();
    assert!(install.install_macos_reconnect);
    let uninstall = CliArgs::parse_from(["--uninstall-macos-reconnect"]).unwrap();
    assert!(uninstall.uninstall_macos_reconnect);
    let restore = CliArgs::parse_from(["--restore-terminal-session"]).unwrap();
    assert!(restore.restore_terminal_session);
}

#[test]
fn format_system_notice_sanitizes_control_bytes_and_uses_crlf() {
    use oxssh_client::format_system_notice;
    use oxssh_proto::{SystemNoticeEvent, SystemNoticeKind};

    let ev = SystemNoticeEvent::new(
        SystemNoticeKind::Shutdown,
        "The system is going down!\nSave work\x1b[31m now",
    );
    let rendered = format_system_notice("prod-box", &ev);
    assert_eq!(
        rendered,
        "\r\nBroadcast message from prod-box (shutdown): The system is going down!\r\nSave work[31m now\r\n"
    );

    let resume = SystemNoticeEvent::new(
        SystemNoticeKind::Resume,
        "The system has resumed from sleep / hibernate.",
    );
    assert_eq!(
        format_system_notice("laptop", &resume),
        "\r\nBroadcast message from laptop (resume): The system has resumed from sleep / hibernate.\r\n"
    );
}
