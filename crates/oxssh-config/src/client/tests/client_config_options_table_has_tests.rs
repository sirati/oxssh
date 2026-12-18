use super::*;

#[test]
fn conditional_include_and_none_clearings_and_sendenv_removal() {
    let dir = make_temp_dir("cond_inc");
    let included = dir.join("secret.conf");
    std::fs::write(&included, "Port 2299\nUser secretuser\n").unwrap();

    let main = dir.join("main.conf");
    std::fs::write(
        &main,
        format!(
            r#"
Host special
    Include {}

Host plain
    IdentityFile none
    ProxyJump none
    UserKnownHostsFile none
    GlobalKnownHostsFile none
    ControlPath none
    SendEnv LANG LC_ALL LC_CTYPE
    SendEnv -LC_*
    SetEnv A=first B=1
    SetEnv A=second C=3

Host *
    ProxyJump fallback-jump
    Port 2200
"#,
            included.display()
        ),
    )
    .unwrap();

    let special = ClientConfigLoader::empty()
        .with_config_file(&main)
        .resolve("special")
        .unwrap();
    assert_eq!(special.port, 2299);
    assert_eq!(special.user, "secretuser");

    let plain = ClientConfigLoader::empty()
        .with_config_file(&main)
        .resolve("plain")
        .unwrap();
    assert_eq!(plain.port, 2200); // secret.conf was NOT included!
    assert!(plain.identity_files.is_empty());
    assert!(plain.proxy_jump.is_empty());
    assert!(plain.user_known_hosts_files.is_empty());
    assert!(plain.global_known_hosts_files.is_empty());
    assert!(plain.control_path.is_none());
    assert_eq!(plain.send_env, vec!["LANG"]);
    assert_eq!(
        plain.set_env,
        vec![
            ("A".into(), "first".into()),
            ("B".into(), "1".into()),
            ("C".into(), "3".into()),
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn match_localuser_all_equals_syntax_and_short_circuit_exec() {
    let cfg_text = r#"
Match localuser=alice !originalhost=blocked
    Port 2255

Match host=never-matches exec="exit 1"
    Port 9999

Match all
    User alluser
"#;
    let resolved = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .with_local_user("alice")
        .with_allow_match_exec(false) // would fail or skip exec if reached
        .resolve("allowed")
        .unwrap();
    assert_eq!(resolved.port, 2255);
    assert_eq!(resolved.user, "alluser");
}

#[test]
fn screen_diff_predict_shell_assist_and_multipath_defaults_and_opt_in() {
    // Default config MUST keep ScreenDiff, PredictiveEcho, ShellAssist,
    // and NestedTerminalPassthrough strictly OFF!
    let default_cfg = resolve_from_str("", "plain-host").unwrap();
    assert_eq!(default_cfg.screen_diff, ScreenDiffMode::No);
    assert_eq!(default_cfg.predictive_echo, PredictiveEchoConfigMode::No);
    assert!(default_cfg.predict_underline);
    assert_eq!(default_cfg.predict_threshold_ms, DEFAULT_PREDICT_THRESHOLD_MS);
    assert!(!default_cfg.shell_assist);
    assert_eq!(
        default_cfg.shell_assist_max_history,
        DEFAULT_SHELL_ASSIST_MAX_HISTORY
    );
    assert!(!default_cfg.nested_terminal_passthrough);
    assert!(default_cfg.alt_hostnames.is_empty());
    assert_eq!(default_cfg.multipath, MultipathMode::Auto);

    let opt_in_cfg = r#"
Host tsneo-fast
    HostName siratis-macbook-neo.tailb624ab.ts.net
    HostNames 100.110.132.92:2323, [fd7a:115c:a1e0::92]:2323
    AltHostName 192.168.1.50:2323
    Port 2323
    ScreenDiff yes
    PredictiveEcho auto
    PredictUnderline no
    PredictThresholdMs 45
    ShellAssist yes
    ShellAssistMaxHistory 2500
    NestedTerminalPassthrough yes
    Multipath split
"#;
    let resolved = resolve_from_str(opt_in_cfg, "tsneo-fast").unwrap();
    assert_eq!(resolved.screen_diff, ScreenDiffMode::Yes);
    assert_eq!(resolved.predictive_echo, PredictiveEchoConfigMode::Auto);
    assert!(!resolved.predict_underline);
    assert_eq!(resolved.predict_threshold_ms, 45);
    assert!(resolved.shell_assist);
    assert_eq!(resolved.shell_assist_max_history, 2500);
    assert!(resolved.nested_terminal_passthrough);
    assert_eq!(resolved.multipath, MultipathMode::EqualSplit);
    assert_eq!(
        resolved.all_target_specs(),
        vec![
            "siratis-macbook-neo.tailb624ab.ts.net",
            "100.110.132.92:2323",
            "[fd7a:115c:a1e0::92]:2323",
            "192.168.1.50:2323",
        ]
    );
    let g = format_ssh_G(&resolved);
    assert!(g.contains("screendiff yes\n"));
    assert!(g.contains("predictiveecho auto\n"));
    assert!(g.contains("shellassist yes\n"));
    assert!(g.contains("shellassistmaxhistory 2500\n"));
    assert!(g.contains("nestedterminalpassthrough yes\n"));
    assert!(g.contains("multipath split\n"));
}

#[test]
fn require_post_quantum_client_directive_defaults_off_and_resolves() {
    let default_cfg = resolve_from_str("", "plain-box").unwrap();
    assert!(!default_cfg.require_post_quantum);
    assert!(format_ssh_G(&default_cfg).contains("requirepostquantum no\n"));

    let pq_cfg = resolve_from_str(
        "Host pq-box\n  HostName 10.0.0.5\n  RequirePostQuantum yes\n",
        "pq-box",
    )
    .unwrap();
    assert!(pq_cfg.require_post_quantum);
    assert!(format_ssh_G(&pq_cfg).contains("requirepostquantum yes\n"));

    let cli_opt_cfg = ClientConfigLoader::empty()
        .with_local_user("tester")
        .with_home_dir("/tmp")
        .with_cli_options(["RequirePostQuantum=yes"])
        .resolve("plain-box")
        .unwrap();
    assert!(cli_opt_cfg.require_post_quantum);
}

#[test]
fn client_config_options_table_has_no_duplicates_and_all_parse() {
    let mut seen = HashSet::new();
    for spec in CLIENT_CONFIG_OPTIONS {
        let lower = spec.name.to_ascii_lowercase();
        assert!(
            seen.insert(lower.clone()),
            "duplicate client config option in CLIENT_CONFIG_OPTIONS: {}",
            spec.name
        );
        assert!(is_known_client_keyword(&lower));

        // Validate every advertised enum value (or a sample value) parses cleanly!
        match spec.value_kind {
            ConfigValueKind::Bool => {
                for v in ["yes", "no"] {
                    let line = format!("{}={v}", spec.name);
                    ClientConfigLoader::empty()
                        .with_local_user("tester")
                        .with_home_dir("/tmp")
                        .with_cli_options([line.as_str()])
                        .resolve("example")
                        .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                }
            }
            ConfigValueKind::Enum(vals) => {
                for v in vals {
                    let line = format!("{}={v}", spec.name);
                    ClientConfigLoader::empty()
                        .with_local_user("tester")
                        .with_home_dir("/tmp")
                        .with_cli_options([line.as_str()])
                        .resolve("example")
                        .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                }
            }
            ConfigValueKind::ValuesOrFile(vals) => {
                for v in vals {
                    let line = format!("{}={v}", spec.name);
                    ClientConfigLoader::empty()
                        .with_local_user("tester")
                        .with_home_dir("/tmp")
                        .with_cli_options([line.as_str()])
                        .resolve("example")
                        .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                }
            }
            _ => {
                let sample = match lower.as_str() {
                    "port"
                    | "quicport"
                    | "connecttimeout"
                    | "connectionattempts"
                    | "serveraliveinterval"
                    | "serveralivecountmax"
                    | "forwardx11timeout"
                    | "canonicalizemaxdots"
                    | "udpmuxlinks"
                    | "predictthresholdms"
                    | "shellassistmaxhistory"
                    | "numberofpasswordprompts"
                    | "requiredrsasize"
                    | "bulkrammb"
                    | "richtransportfd" => "10",
                    "trustedproxyjump" => "bastion.example.com yes",
                    "streamlocalbindmask" => "0177",
                    "localforward" | "remoteforward" | "udplocalforward" | "udpremoteforward" => {
                        "8080 127.0.0.1:80"
                    }
                    "dynamicforward" => "1080",
                    "tunneldevice" => "0:0",
                    "setenv" => "FOO=bar",
                    "urlpath" => "/ssh3-term",
                    _ => "example",
                };
                let line = format!("{}={sample}", spec.name);
                if matches!(
                    lower.as_str(),
                    "knownhostscommand" | "revokedhostkeys" | "casignaturealgorithms" | "requiredrsasize"
                ) {
                    assert!(
                        ClientConfigLoader::empty()
                            .with_cli_options([line.as_str()])
                            .resolve("example")
                            .is_err()
                    );
                    continue;
                }
                ClientConfigLoader::empty()
                    .with_local_user("tester")
                    .with_home_dir("/tmp")
                    .with_cli_options([line.as_str()])
                    .resolve("example")
                    .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
            }
        }
    }
}

#[test]
fn bulk_options_are_bounded_and_trust_is_first_match() {
    let defaults = resolve_from_str("", "target").unwrap();
    assert!(!defaults.is_trusted_proxy_jump("bastion"));
    assert_eq!(defaults.rich_transport_fd, None);
    assert!(defaults.sftp_bulk_auto);
    assert!(
        resolve_from_str("SftpBulk auto\nSftpBulk no", "target")
            .unwrap()
            .sftp_bulk_auto
    );
    let off = resolve_from_str("SftpBulk no", "target").unwrap();
    assert!(!off.sftp_bulk && !off.sftp_bulk_auto);
    assert!(resolve_from_str("SftpBulk yes", "target").unwrap().sftp_bulk);
    let cfg = resolve_from_str(
            "Host target\n TrustedProxyJump excluded no\n TrustedProxyJump * yes\n RichTransportFd 3\n BulkRamMb 4\n",
            "target",
        ).unwrap();
    assert!(!cfg.is_trusted_proxy_jump("excluded"));
    assert!(cfg.is_trusted_proxy_jump("bastion"));
    assert_eq!(cfg.rich_transport_fd, Some(3));
    assert_eq!(cfg.bulk_ram_mb, 4);
    for bad in ["RichTransportFd 2", "BulkRamMb 0", "BulkRamMb 4097"] {
        assert!(resolve_from_str(bad, "target").is_err());
    }
}
