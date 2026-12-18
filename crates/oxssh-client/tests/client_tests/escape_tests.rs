use super::*;

#[test]
fn cli_parses_list_end_session_doctor_and_subsystem() {
    let list = CliArgs::parse_from(["--list-sessions", "mybox"]).expect("list-sessions");
    assert!(list.list_sessions);

    let end = CliArgs::parse_from(["--end-session", "build-1", "mybox"]).expect("end-session");
    assert_eq!(end.end_session.as_deref(), Some("build-1"));

    let doc = CliArgs::parse_from(["--doctor", "mybox"]).expect("doctor");
    assert!(doc.doctor);

    let sftp = CliArgs::parse_from(["-s", "mybox", "sftp"]).expect("subsystem sftp");
    assert!(sftp.subsystem);
    assert_eq!(sftp.command, vec!["sftp"]);
    assert_eq!(
        sftp.to_cli_overrides().session_type,
        Some(SessionType::Subsystem)
    );
}

// ============================================================================
// 2. EscapeProcessor & `~C` Command Parser Tests
// ============================================================================

#[test]
fn escape_processor_recognizes_all_start_of_line_sequences() {
    let mut proc = EscapeProcessor::new(EscapeChar::Char(b'~'));

    // At session start (line start), `~.` disconnects immediately.
    assert_eq!(proc.feed(b"~."), vec![EscapeEvent::Disconnect]);

    // After disconnect/action, line-start stays true: test `~C`, `~#`, `~^Z`, `~D`, `~P`, `~H`, `~0`, `~?`.
    assert_eq!(proc.feed(b"~C"), vec![EscapeEvent::OpenCommandLine]);
    assert_eq!(proc.feed(b"~#"), vec![EscapeEvent::ListForwards]);
    assert_eq!(proc.feed(&[b'~', 0x1a]), vec![EscapeEvent::Suspend]);
    assert_eq!(proc.feed(b"~D"), vec![EscapeEvent::ToggleScreenDiff]);
    assert_eq!(proc.feed(b"~P"), vec![EscapeEvent::TogglePredictiveEcho]);
    assert_eq!(proc.feed(b"~H"), vec![EscapeEvent::ToggleShellAssist]);
    assert_eq!(proc.feed(b"~S"), vec![EscapeEvent::ToggleStatsOverlay]);
    assert_eq!(proc.feed(b"~0"), vec![EscapeEvent::DisableAllEnhancements]);
    assert_eq!(proc.feed(b"~?"), vec![EscapeEvent::PrintHelp]);

    // `~~` sends one literal `~` and exits line-start state!
    assert_eq!(
        proc.feed(b"~~."),
        vec![EscapeEvent::ForwardBytes(b"~.".to_vec())]
    );

    // Mid-line tilde MUST be ignored and passed straight through!
    assert_eq!(
        proc.feed(b"hello~.world~C~#\r"),
        vec![EscapeEvent::ForwardBytes(b"hello~.world~C~#\r".to_vec())]
    );

    // Immediately after `\r` (now back at line start!), split across two chunks: `~` then `.`!
    assert_eq!(proc.feed(b"~"), Vec::<EscapeEvent>::new());
    assert_eq!(proc.feed(b"."), vec![EscapeEvent::Disconnect]);

    // Unknown escape sequence `~x` forwards both `~` and `x` verbatim.
    assert_eq!(
        proc.feed(b"~x"),
        vec![EscapeEvent::ForwardBytes(b"~x".to_vec())]
    );

    // `\n` also restores line-start boundary.
    assert_eq!(
        proc.feed(b"abc\n~?"),
        vec![
            EscapeEvent::ForwardBytes(b"abc\n".to_vec()),
            EscapeEvent::PrintHelp,
        ]
    );
}

#[test]
fn escape_processor_respects_none_and_custom_escape_char() {
    let mut disabled = EscapeProcessor::new(EscapeChar::None);
    assert_eq!(
        disabled.feed(b"~.\r\n~C~#"),
        vec![EscapeEvent::ForwardBytes(b"~.\r\n~C~#".to_vec())]
    );

    let custom_char = parse_escape_char("^]").expect("parse ^]");
    assert_eq!(custom_char, EscapeChar::Char(0x1d));
    let mut custom = EscapeProcessor::new(custom_char);
    assert_eq!(
        custom.feed(b"~."),
        vec![EscapeEvent::ForwardBytes(b"~.".to_vec())]
    );
    assert_eq!(
        custom.feed(&[b'\n', 0x1d, b'.']),
        vec![
            EscapeEvent::ForwardBytes(b"\n".to_vec()),
            EscapeEvent::Disconnect,
        ]
    );

    let help = format_escape_help(EscapeChar::Char(b'~'));
    assert!(help.contains("~."));
    assert!(help.contains("~C"));
    assert!(help.contains("~#"));
    assert!(help.contains("~^Z"));
    assert!(help.contains("~D"));
    assert!(help.contains("~P"));
    assert!(help.contains("~H"));
    assert!(help.contains("~S"));
    assert!(help.contains("~0"));
    assert!(help.contains("~?"));
}

#[test]
fn escape_command_line_parses_feature_toggle_commands() {
    assert_eq!(
        parse_escape_command("raw").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::All,
            enabled: Some(false),
        }
    );
    assert_eq!(
        parse_escape_command("screen-diff off").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::ScreenDiff,
            enabled: Some(false),
        }
    );
    assert_eq!(
        parse_escape_command("screen-diff on").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::ScreenDiff,
            enabled: Some(true),
        }
    );
    assert_eq!(
        parse_escape_command("predict").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::PredictiveEcho,
            enabled: None,
        }
    );
    assert_eq!(
        parse_escape_command("shell-assist off").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::ShellAssist,
            enabled: Some(false),
        }
    );
    assert_eq!(
        parse_escape_command("history off").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::ShellAssist,
            enabled: Some(false),
        }
    );
    assert_eq!(
        parse_escape_command("stats").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::StatsOverlay,
            enabled: None,
        }
    );
    assert_eq!(
        parse_escape_command("stats off").unwrap(),
        EscapeCommand::SetFeature {
            feature: EscapeFeature::StatsOverlay,
            enabled: Some(false),
        }
    );
    assert!(parse_escape_command("predict bogus").is_err());
    assert!(parse_escape_command("raw extra").is_err());
}

#[test]
fn escape_command_line_parses_add_and_cancel_commands() {
    assert_eq!(parse_escape_command("   ").unwrap(), EscapeCommand::Noop);
    assert_eq!(parse_escape_command("help").unwrap(), EscapeCommand::Help);

    assert_eq!(
        parse_escape_command("-L 8080:127.0.0.1:80").unwrap(),
        EscapeCommand::AddForward(ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "localhost".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 80,
            },
        })
    );

    assert_eq!(
        parse_escape_command("-R 9000:127.0.0.1:4000").unwrap(),
        EscapeCommand::AddForward(ForwardSpec::Remote {
            bind: ForwardEndpoint::Tcp {
                host: "localhost".into(),
                port: 9000,
            },
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 4000,
            },
        })
    );

    assert_eq!(
        parse_escape_command("-D 1080").unwrap(),
        EscapeCommand::AddForward(ForwardSpec::DynamicSocks {
            bind_host: "localhost".into(),
            bind_port: 1080,
        })
    );

    assert_eq!(
        parse_escape_command("-KL 8080").unwrap(),
        EscapeCommand::CancelForward(CancelTarget::LocalBind(ForwardEndpoint::Tcp {
            host: "localhost".into(),
            port: 8080,
        }))
    );

    assert_eq!(
        parse_escape_command("-KR 9000").unwrap(),
        EscapeCommand::CancelForward(CancelTarget::RemoteBind(ForwardEndpoint::Tcp {
            host: "localhost".into(),
            port: 9000,
        }))
    );

    assert_eq!(
        parse_escape_command("-KD 1080").unwrap(),
        EscapeCommand::CancelForward(CancelTarget::DynamicBind {
            bind_host: "localhost".into(),
            bind_port: 1080,
        })
    );
}
