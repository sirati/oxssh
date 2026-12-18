use super::*;

// ============================================================================
// 1. OpenSSH & OxSSH CLI Argument Parsing Tests
// ============================================================================

#[test]
fn cli_parses_combined_short_flags_and_attached_values() {
    let args = CliArgs::parse_from([
        "-tt",
        "-vvv",
        "-p2222",
        "-i~/.ssh/work_ed25519",
        "-oBatchMode=yes",
        "-o",
        "ServerAliveInterval=30",
        "-NL",
        "8080:127.0.0.1:80",
        "alice@bastion.example.com",
    ])
    .expect("parse combined short flags");

    assert_eq!(args.host.as_deref(), Some("bastion.example.com"));
    assert_eq!(args.effective_cli_user().as_deref(), Some("alice"));
    assert_eq!(args.effective_cli_port(), Some(2222));
    assert_eq!(args.tty_count, 2);
    assert_eq!(args.request_tty, Some(RequestTty::Force));
    assert_eq!(args.verbosity, 3);
    assert_eq!(args.cli_log_level(), Some(LogLevel::Debug3));
    assert!(args.no_command);
    assert_eq!(args.identity_files, vec!["~/.ssh/work_ed25519"]);
    assert_eq!(
        args.options,
        vec!["BatchMode=yes", "ServerAliveInterval=30"]
    );
    assert_eq!(
        args.local_forwards,
        vec![ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "localhost".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 80,
            },
        }]
    );
}

#[test]
fn cli_parses_fnt_cluster_and_forward_variants() {
    let args = CliArgs::parse_from([
        "-fNT",
        "-g",
        "-A",
        "-Y",
        "-4",
        "-C",
        "-b",
        "127.0.0.1",
        "-B",
        "eth0",
        "-L",
        "udp:5353:8.8.8.8:53",
        "-L",
        "/tmp/local.sock:/tmp/remote.sock",
        "-R",
        "9090:127.0.0.1:3000",
        "-R",
        "1081",
        "-D",
        "1080",
        "-w",
        "0:1",
        "-J",
        "jump1@b1.example.com:2200,b2.example.com",
        "-W",
        "internal.lan:22",
        "-e",
        "^]",
        "-M",
        "-S",
        "/tmp/oxssh-ctl-%C",
        "-P",
        "prod-tag",
        "target.example.com",
    ])
    .expect("parse full OpenSSH flags");

    assert!(args.fork_after_auth);
    assert!(args.stdin_null);
    assert!(args.no_command);
    assert_eq!(args.request_tty, Some(RequestTty::No));
    assert!(args.gateway_ports);
    assert_eq!(args.forward_agent, Some(ForwardAgent::Yes));
    assert_eq!(args.forward_x11, Some(true));
    assert_eq!(args.forward_x11_trusted, Some(true));
    assert_eq!(args.address_family, Some(AddressFamily::Inet));
    assert!(args.compression);
    assert_eq!(args.bind_address.as_deref(), Some("127.0.0.1"));
    assert_eq!(args.bind_interface.as_deref(), Some("eth0"));
    assert_eq!(
        args.tunnel_device,
        Some(TunnelDeviceSpec {
            local: Some(0),
            remote: Some(1),
        })
    );
    assert_eq!(args.escape_char, Some(EscapeChar::Char(0x1d)));
    assert_eq!(args.master_mode_count, 1);
    assert_eq!(
        args.control_path,
        Some(Some("/tmp/oxssh-ctl-%C".to_owned()))
    );
    assert_eq!(args.tag.as_deref(), Some("prod-tag"));

    // `-g` promoted implicit `-L udp:5353:...` and `-D 1080` binds to `*`, while leaving Unix untouched.
    assert_eq!(
        args.local_forwards,
        vec![
            ForwardSpec::Local {
                bind: ForwardEndpoint::Udp {
                    host: "*".into(),
                    port: 5353,
                },
                target: ForwardEndpoint::Udp {
                    host: "8.8.8.8".into(),
                    port: 53,
                },
            },
            ForwardSpec::Local {
                bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/local.sock")),
                target: ForwardEndpoint::Unix(PathBuf::from("/tmp/remote.sock")),
            },
        ]
    );
    assert_eq!(
        args.remote_forwards,
        vec![
            ForwardSpec::Remote {
                bind: ForwardEndpoint::Tcp {
                    host: "localhost".into(),
                    port: 9090,
                },
                target: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 3000,
                },
            },
            ForwardSpec::ReverseDynamicSocks {
                bind_host: "localhost".into(),
                bind_port: 1081,
            },
        ]
    );
    assert_eq!(
        args.dynamic_forwards,
        vec![ForwardSpec::DynamicSocks {
            bind_host: "*".into(),
            bind_port: 1080,
        }]
    );
    assert_eq!(
        args.stdio_forward,
        Some(ForwardSpec::Stdio {
            target_host: "internal.lan".into(),
            target_port: 22,
        })
    );
    let jumps = args.proxy_jump.as_ref().expect("proxy_jump parsed");
    assert_eq!(jumps.len(), 2);
    assert_eq!(jumps[0].user.as_deref(), Some("jump1"));
    assert_eq!(jumps[0].host, "b1.example.com");
    assert_eq!(jumps[0].port, Some(2200));
    assert_eq!(jumps[1].host, "b2.example.com");
    assert_eq!(jumps[1].port, None);

    // Check `-w 0:1` enables point-to-point tunnel in CliOverrides.
    let overrides = args.to_cli_overrides();
    assert_eq!(overrides.tunnel, Some(TunnelOption::PointToPoint));
    assert_eq!(overrides.control_master, Some(ControlMaster::Yes));
    assert_eq!(overrides.session_type, Some(SessionType::None));
}

#[test]
fn cli_supports_trailing_flags_after_host_and_stops_at_remote_command() {
    // Trailing options AFTER host (no remote command yet).
    let trailing = CliArgs::parse_from([
        "bob@srv.internal",
        "-p",
        "2202",
        "-L",
        "127.0.0.1:8443:10.0.0.5:443",
        "-N",
        "-v",
    ])
    .expect("parse trailing flags after host");

    assert_eq!(trailing.host.as_deref(), Some("srv.internal"));
    assert_eq!(trailing.effective_cli_user().as_deref(), Some("bob"));
    assert_eq!(trailing.port, Some(2202));
    assert!(trailing.no_command);
    assert_eq!(trailing.verbosity, 1);
    assert_eq!(trailing.local_forwards.len(), 1);
    assert!(trailing.command.is_empty());

    // Remote command arguments starting with `-` MUST NOT be parsed as oxssh options!
    let with_cmd =
        CliArgs::parse_from(["bob@srv.internal", "-t", "ls", "-la", "-p", "--color=never"])
            .expect("parse remote command with flags");

    assert_eq!(with_cmd.host.as_deref(), Some("srv.internal"));
    assert_eq!(with_cmd.request_tty, Some(RequestTty::Yes));
    assert_eq!(with_cmd.port, None); // `-p` belonged to `ls`, NOT oxssh!
    assert_eq!(with_cmd.command, vec!["ls", "-la", "-p", "--color=never"]);
    assert_eq!(
        with_cmd.remote_command_string().as_deref(),
        Some("ls -la -p --color=never")
    );
}

#[test]
fn cli_parses_v_g_oxssh_extensions_and_config_resolution() {
    // `-V` works without a destination host.
    let ver = CliArgs::parse_from(["-V"]).expect("parse -V");
    assert!(ver.print_version);
    assert!(ver.host.is_none());
    assert!(VERSION_STRING.contains(concat!("OxSSH_", env!("CARGO_PKG_VERSION"))));
    assert!(VERSION_STRING.contains("QUIC_oxssh/1"));
    assert!(VERSION_STRING.contains("SSH3_h3"));
    assert!(VERSION_STRING.contains("PQ_MLKEM768"));

    // OxSSH extensions + `-G` + `ssh://` URI.
    let args = CliArgs::parse_from([
        "-G",
        "--transport",
        "udpmux",
        "--redundancy=2",
        "--udpmux-links",
        "16",
        "--attach",
        "dev-work",
        "--no-zero-rtt",
        "--url-path",
        "/secret-ssh3",
        "-O",
        "check",
        "-S",
        "/tmp/ctl.sock",
        "ssh://carol@edge.example.org:2222",
    ])
    .expect("parse OxSSH extensions");

    assert!(args.print_config);
    assert_eq!(args.transport, Some(TransportMode::QuicOverUdpMux));
    assert_eq!(args.redundancy, Some(RedundancyMode::Fixed(2)));
    assert_eq!(args.udpmux_links, Some(16));
    assert_eq!(args.attach.as_deref(), Some("dev-work"));
    assert!(args.no_zero_rtt);
    assert_eq!(args.url_path.as_deref(), Some("/secret-ssh3"));
    assert_eq!(args.control_command, Some(ControlCommand::Check));
    assert_eq!(args.host.as_deref(), Some("edge.example.org"));
    assert_eq!(args.effective_cli_user().as_deref(), Some("carol"));
    assert_eq!(args.effective_cli_port(), Some(2222));

    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve config");
    assert_eq!(resolved.hostname, "edge.example.org");
    assert_eq!(resolved.user, "carol");
    assert_eq!(resolved.port, 2222);
    assert_eq!(resolved.transport_mode, TransportMode::QuicOverUdpMux);
    assert_eq!(resolved.redundancy_mode, RedundancyMode::Fixed(2));
    assert_eq!(resolved.udpmux_links, 16);
    assert_eq!(resolved.restore_session.as_deref(), Some("dev-work"));
    assert!(!resolved.zero_rtt);
    assert_eq!(resolved.url_path, "/secret-ssh3");

    let rendered = format_ssh_G(&resolved);
    assert!(rendered.contains("hostname edge.example.org\n"));
    assert!(rendered.contains("transportmode udpmux\n"));
    assert!(rendered.contains("udpmuxlinks 16\n"));
    assert!(rendered.contains("zerortt no\n"));
    assert!(rendered.contains("urlpath /secret-ssh3\n"));
}
