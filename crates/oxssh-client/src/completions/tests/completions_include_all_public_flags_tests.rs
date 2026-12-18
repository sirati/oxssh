use super::*;

#[test]
fn cli_long_and_short_tables_stay_in_lockstep_with_parser() {
    let parser_longs = extract_parse_long_option_arms();
    let mut declared_longs = BTreeSet::new();
    for spec in PUBLIC_LONG_OPTIONS {
        assert!(
            declared_longs.insert(spec.name.to_owned()),
            "duplicate public long option: --{}",
            spec.name
        );
    }
    for &hidden in HIDDEN_LONG_OPTIONS {
        assert!(
            declared_longs.insert(hidden.to_owned()),
            "hidden long option overlaps public table: --{hidden}"
        );
    }
    assert_eq!(
        parser_longs, declared_longs,
        "PUBLIC_LONG_OPTIONS + HIDDEN_LONG_OPTIONS drifted from parse_long_option in cli.rs"
    );

    let parser_shorts = extract_parse_short_cluster_arms();
    let mut declared_shorts = BTreeSet::new();
    for spec in PUBLIC_SHORT_OPTIONS {
        assert!(
            declared_shorts.insert(spec.flag),
            "duplicate public short option: -{}",
            spec.flag
        );
    }
    for &hidden in HIDDEN_SHORT_OPTIONS {
        assert!(
            declared_shorts.insert(hidden),
            "hidden short option overlaps public table: -{hidden}"
        );
    }
    assert_eq!(
        parser_shorts, declared_shorts,
        "PUBLIC_SHORT_OPTIONS + HIDDEN_SHORT_OPTIONS drifted from parse_short_cluster in cli.rs"
    );
}

#[test]
fn every_public_long_option_parses_in_cli_args() {
    for spec in PUBLIC_LONG_OPTIONS {
        let flag = format!("--{}", spec.name);
        match spec.arg_kind {
            ArgKind::None => {
                let argv = if matches!(spec.name, "help" | "version") {
                    vec![flag.clone()]
                } else {
                    vec![flag.clone(), "example.com".to_owned()]
                };
                CliArgs::parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {flag}: {e}"));
            }
            ArgKind::Enum(vals) => {
                for &v in vals {
                    let argv_sep = if matches!(spec.name, "shell-init" | "completions") {
                        vec![flag.clone(), v.to_owned()]
                    } else {
                        vec![flag.clone(), v.to_owned(), "example.com".to_owned()]
                    };
                    CliArgs::parse_from(argv_sep)
                        .unwrap_or_else(|e| panic!("failed to parse {flag} {v}: {e}"));

                    let inline = format!("{flag}={v}");
                    let argv_eq = if matches!(spec.name, "shell-init" | "completions") {
                        vec![inline.clone()]
                    } else {
                        vec![inline.clone(), "example.com".to_owned()]
                    };
                    CliArgs::parse_from(argv_eq)
                        .unwrap_or_else(|e| panic!("failed to parse {inline}: {e}"));
                }
                if spec.optional_arg {
                    CliArgs::parse_from([flag.as_str(), "example.com"])
                        .unwrap_or_else(|e| panic!("failed to parse bare {flag}: {e}"));
                }
            }
            ArgKind::FreeText(_) | ArgKind::Host | ArgKind::File | ArgKind::FileOrNone => {
                let sample = match spec.name {
                    "quic-port" => "2323",
                    "udpmux-links" | "predict-threshold-ms" | "shell-assist-max-history" => "4",
                    "url-path" => "/ssh3-term",
                    _ => "sample-val",
                };
                CliArgs::parse_from([flag.as_str(), sample, "example.com"])
                    .unwrap_or_else(|e| panic!("failed to parse {flag} {sample}: {e}"));
                let inline = format!("{flag}={sample}");
                CliArgs::parse_from([inline.as_str(), "example.com"])
                    .unwrap_or_else(|e| panic!("failed to parse {inline}: {e}"));
            }
            ArgKind::JumpHosts | ArgKind::ConfigOption | ArgKind::Ciphers | ArgKind::Macs => {}
        }
    }
}

#[test]
fn completions_include_all_public_flags_and_config_keys_and_omit_hidden_flags() {
    let usage = format_usage();
    let bash = generate_client_completions(CompletionShell::Bash);
    let zsh = generate_client_completions(CompletionShell::Zsh);
    let fish = generate_client_completions(CompletionShell::Fish);

    // Hidden flags (and non-existent `--macos-reconnect`) MUST NEVER appear in usage or completions.
    for forbidden in [
        "--restore-terminal-session",
        "--install-macos-reconnect",
        "--uninstall-macos-reconnect",
        "--macos-reconnect",
        "restore-terminal-session",
        "install-macos-reconnect",
        "uninstall-macos-reconnect",
        "macos-reconnect",
    ] {
        assert!(
            !usage.contains(forbidden),
            "usage leaked hidden flag {forbidden}"
        );
        assert!(
            !bash.contains(forbidden),
            "bash completions leaked hidden flag {forbidden}"
        );
        assert!(
            !zsh.contains(forbidden),
            "zsh completions leaked hidden flag {forbidden}"
        );
        assert!(
            !fish.contains(forbidden),
            "fish completions leaked hidden flag {forbidden}"
        );
    }

    // `--wait-for-network` MUST remain public in usage and all completions.
    assert!(usage.contains("--wait-for-network"));
    assert!(bash.contains("--wait-for-network"));
    assert!(zsh.contains("--wait-for-network"));
    assert!(fish.contains("-l wait-for-network"));

    // Every public long flag appears in all three completion scripts.
    for spec in PUBLIC_LONG_OPTIONS {
        let long_flag = format!("--{}", spec.name);
        assert!(bash.contains(&long_flag), "bash missing {long_flag}");
        assert!(zsh.contains(&long_flag), "zsh missing {long_flag}");
        assert!(
            fish.contains(&format!("-l {}", spec.name)),
            "fish missing -l {}",
            spec.name
        );
    }

    // Every config key from `oxssh-config` appears in all three completion scripts.
    for cfg_opt in CLIENT_CONFIG_OPTIONS {
        assert!(
            bash.contains(cfg_opt.name),
            "bash missing -o key {}",
            cfg_opt.name
        );
        assert!(
            zsh.contains(cfg_opt.name),
            "zsh missing -o key {}",
            cfg_opt.name
        );
        assert!(
            fish.contains(cfg_opt.name),
            "fish missing -o key {}",
            cfg_opt.name
        );
    }

    // Verify bash host filter hook is present.
    assert!(bash.contains("_oxssh_host_filter"));
}
