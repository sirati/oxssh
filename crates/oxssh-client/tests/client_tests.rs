//! Comprehensive unit and async integration tests for `oxssh-client`.
//!
//! Covers:
//! - Full OpenSSH & OxSSH CLI flag parsing (including combined clusters, attached values,
//!   trailing options after host, command option stop, `-G`, `-V`, `-w`, `-L udp:`, `-L unix`, `-J`, `-W`)
//! - `EscapeProcessor` state machine (`~.`, `~C`, `~#`, `~^Z`, `~?`, `~~`, mid-line tilde,
//!   split chunks, custom escape char, `EscapeChar::None`) and `~C` command parser
//! - Full RFC 1928 SOCKS5 & SOCKS4a handshake and bidirectional TCP tunneling
//! - `ForwardRegistryActor` live add / list / cancel (TCP, SOCKS5, UDP with NAT GC, Unix)
//! - `ControlMaster` `-O check`, `-O forward`, `-O cancel`, `-O stop`, `-O exit` via `execute_control_command`
//! - `--doctor` diagnostic probing against a live local TCP SSH banner listener

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use oxssh_client::{
    CancelTarget, CliArgs, ControlCommand, ControlCommandOutput, EscapeCommand, EscapeEvent,
    EscapeFeature, EscapeProcessor, ForwardConnector, ForwardOptions, ForwardRegistryActor,
    ShellInitKind,
    VERSION_STRING, execute_control_command, format_active_forwards, format_escape_help,
    load_known_hosts_store_with_oxssh_path, parse_escape_char, parse_escape_command, run_doctor,
};
use oxssh_config::{
    AddressFamily, ClientConfigLoader, ControlMaster, EscapeChar, ForwardAgent, LogLevel,
    MultipathMode, PredictiveEchoConfigMode, RedundancyMode, RequestTty, ScreenDiffMode,
    SessionType, TunnelDeviceSpec, TunnelOption, format_ssh_G,
};
use oxssh_core::{ForwardEndpoint, ForwardSpec, TransportMode};
use oxssh_mux::{
    BackendCmd, ChannelMuxBackend, ControlMasterActor, ControlMasterConfig, ControlPersist,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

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
    assert_eq!(args.options, vec!["BatchMode=yes", "ServerAliveInterval=30"]);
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
    let with_cmd = CliArgs::parse_from([
        "bob@srv.internal",
        "-t",
        "ls",
        "-la",
        "-p",
        "--color=never",
    ])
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

// ============================================================================
// 3. SOCKS5 (RFC 1928) & SOCKS4a Tunneling Integration Tests
// ============================================================================

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo server");
    let addr = listener.local_addr().expect("echo local_addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn socks5_rfc1928_and_socks4a_tunnel_forwarding_end_to_end() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry = ForwardRegistryActor::spawn(
        ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );

    let entry = registry
        .add_forward(ForwardSpec::DynamicSocks {
            bind_host: "127.0.0.1".into(),
            bind_port: 0,
        })
        .await
        .expect("start dynamic SOCKS listener");
    let socks_addr: SocketAddr = entry.bound_addr.parse().expect("valid SOCKS bound addr");

    // (a) SOCKS5 IPv4 CONNECT handshake + bidirectional echo.
    {
        let mut client = TcpStream::connect(socks_addr).await.expect("connect socks5");
        // Greeting: VER=5, NMETHODS=2, METHODS=[0x02(userpass), 0x00(noauth)]
        client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();
        let mut method_rep = [0u8; 2];
        client.read_exact(&mut method_rep).await.unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        // Request: VER=5, CMD=1(CONNECT), RSV=0, ATYP=1(IPv4), 127.0.0.1, port
        let p = echo_addr.port().to_be_bytes();
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00); // succeeded

        // Pump payload through tunnel.
        client.write_all(b"hello-socks5-ipv4").await.unwrap();
        let mut echoed = [0u8; 17];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-socks5-ipv4");
    }

    // (b) SOCKS5 DOMAINNAME (ATYP=0x03) CONNECT handshake.
    {
        let mut client = TcpStream::connect(socks_addr).await.expect("connect socks5 domain");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_rep = [0u8; 2];
        client.read_exact(&mut method_rep).await.unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let domain = b"localhost";
        let p = echo_addr.port().to_be_bytes();
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&p);
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00);

        client.write_all(b"socks5-domain-ok").await.unwrap();
        let mut echoed = [0u8; 16];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"socks5-domain-ok");
    }

    // (c) SOCKS5 rejects client offering only unsupported auth methods (`0xFF`).
    {
        let mut client = TcpStream::connect(socks_addr).await.expect("connect socks5 bad auth");
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut rep = [0u8; 2];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0xFF]);
    }

    // (d) SOCKS4a domain resolution & tunnel.
    {
        let mut client = TcpStream::connect(socks_addr).await.expect("connect socks4a");
        let p = echo_addr.port().to_be_bytes();
        // VER=4, CD=1, PORT, DSTIP=0.0.0.1 (SOCKS4a), userid="", domain="localhost\0"
        let mut req = vec![0x04, 0x01, p[0], p[1], 0, 0, 0, 1, 0x00];
        req.extend_from_slice(b"localhost\0");
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 8];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x00);
        assert_eq!(rep[1], 0x5A); // granted

        client.write_all(b"socks4a-works!").await.unwrap();
        let mut echoed = [0u8; 14];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"socks4a-works!");
    }

    registry.shutdown().await.expect("shutdown registry");
}

// ============================================================================
// 4. ForwardRegistryActor Live Add / List / Cancel + UDP NAT GC Tests
// ============================================================================

#[tokio::test]
async fn forward_registry_actor_live_add_list_cancel_and_tcp_relay() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry = ForwardRegistryActor::spawn(
        ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );

    assert!(registry.list_forwards().await.unwrap().is_empty());

    // Live add local TCP forward (`-L 127.0.0.1:0:127.0.0.1:<echo_port>`).
    let local_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let added_local = registry.add_forward(local_spec.clone()).await.expect("add -L");
    let local_bound: SocketAddr = added_local.bound_addr.parse().unwrap();

    // Live add dynamic SOCKS forward (`-D 127.0.0.1:0`).
    let socks_spec = ForwardSpec::DynamicSocks {
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
    };
    let added_socks = registry.add_forward(socks_spec.clone()).await.expect("add -D");

    // List active forwards (`~#`).
    let list = registry.list_forwards().await.expect("list forwards");
    assert_eq!(list.len(), 2);
    let formatted = format_active_forwards(&list);
    assert!(formatted.contains("local"));
    assert!(formatted.contains("dynamic-socks"));

    // Verify TCP forwarding pumps bytes cleanly.
    {
        let mut stream = TcpStream::connect(local_bound).await.expect("connect -L");
        stream.write_all(b"ping-local-tcp").await.unwrap();
        let mut buf = [0u8; 14];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-local-tcp");
    }

    // Cancel local forward by exact spec.
    registry
        .cancel_forward(&local_spec)
        .await
        .expect("cancel -L");
    let list_after_1 = registry.list_forwards().await.unwrap();
    assert_eq!(list_after_1.len(), 1);
    assert_eq!(list_after_1[0].id, added_socks.id);

    // Cancel SOCKS forward via `~C` `CancelTarget::DynamicBind`.
    let cancelled = registry
        .cancel_by_target(&CancelTarget::DynamicBind {
            bind_host: "127.0.0.1".into(),
            bind_port: 0,
        })
        .await
        .expect("cancel -KD");
    assert_eq!(cancelled, socks_spec);
    assert!(registry.list_forwards().await.unwrap().is_empty());

    // Give stopped listener a moment to drop and confirm the port is closed.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(TcpStream::connect(local_bound).await.is_err());

    registry.shutdown().await.expect("shutdown registry");
}

#[tokio::test]
async fn forward_registry_local_udp_nat_forwarding_and_idle_gc() {
    // Spawn local UDP echo target.
    let echo_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
            let _ = echo_udp.send_to(&buf[..n], peer).await;
        }
    });

    // Configure fast idle timeout & GC interval so we empirically verify GC cleanup.
    let opts = ForwardOptions {
        udp_nat_idle_timeout: Duration::from_millis(200),
        udp_nat_gc_interval: Duration::from_millis(100),
        ..ForwardOptions::default()
    };
    let registry = ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, opts);

    let udp_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Udp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Udp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let entry = registry.add_forward(udp_spec.clone()).await.expect("add -L udp");
    let fwd_addr: SocketAddr = entry
        .bound_addr
        .strip_prefix("udp/")
        .expect("udp/ prefix")
        .parse()
        .expect("valid udp bound addr");

    let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client_udp.send_to(b"oxssh-udp-datagram", fwd_addr).await.unwrap();
    let mut resp = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut resp))
        .await
        .expect("udp reply timeout")
        .unwrap();
    assert_eq!(&resp[..n], b"oxssh-udp-datagram");

    // Active NAT table should report 1 peer.
    let list_active = registry.list_forwards().await.unwrap();
    assert_eq!(list_active[0].active_connections, 1);

    // Wait past idle timeout + GC sweep and confirm NAT entry was garbage-collected!
    tokio::time::sleep(Duration::from_millis(400)).await;
    let list_after_gc = registry.list_forwards().await.unwrap();
    assert_eq!(list_after_gc[0].active_connections, 0);

    registry.cancel_forward(&udp_spec).await.unwrap();
    registry.shutdown().await.unwrap();
}

// ============================================================================
// 5. ControlMaster `-O check` / `-O forward` / `-O cancel` / `-O exit` Flow
// ============================================================================

#[tokio::test]
async fn control_master_o_check_forward_cancel_exit_flow() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry = ForwardRegistryActor::spawn(
        ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );

    // Wire a real lock-free ChannelMuxBackend driven by our ForwardRegistryHandle.
    let (backend, mut backend_rx) = ChannelMuxBackend::channel(64);
    let reg_clone = registry.clone();
    tokio::spawn(async move {
        while let Some(cmd) = backend_rx.recv().await {
            match cmd {
                BackendCmd::AddForward { spec, reply, .. } => {
                    let res = reg_clone.add_forward(spec).await.map(|e| e.bound_addr);
                    let _ = reply.send(res);
                }
                BackendCmd::CancelForward { spec, reply, .. } => {
                    let res = reg_clone.cancel_forward(&spec).await;
                    let _ = reply.send(res);
                }
                BackendCmd::OpenSession { reply, .. } => {
                    let _ = reply.send(Err(oxssh_core::OxError::Unsupported("mock".into())));
                }
                BackendCmd::Shutdown => break,
            }
        }
    });

    // Unique short control socket path under /tmp (stays well below 104-byte Unix sun_path limit).
    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let ctl_dir = PathBuf::from(format!("/tmp/oxssh-ctl-test-{}", hex::encode(rand_id)));
    let ctl_path = ctl_dir.join("master.sock");

    let cfg = ControlMasterConfig::new(&ctl_path, ControlPersist::Yes);
    let (_handle, master_join) = ControlMasterActor::spawn(cfg, backend)
        .await
        .expect("spawn ControlMasterActor");

    // 1) `-O check`: master alive, 0 sessions, 0 forwards.
    let check1 = execute_control_command(&ctl_path, ControlCommand::Check, &[])
        .await
        .expect("-O check");
    match check1 {
        ControlCommandOutput::Check(info) => {
            assert_eq!(info.master_pid, std::process::id());
            assert_eq!(info.active_sessions, 0);
            assert_eq!(info.forwards, 0);
        }
        other => panic!("expected Check output, got {other:?}"),
    }

    // 2) `-O forward`: dynamically establish a live `-L` forward through the master.
    let fwd_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let added_out = execute_control_command(
        &ctl_path,
        ControlCommand::Forward,
        std::slice::from_ref(&fwd_spec),
    )
    .await
    .expect("-O forward");

    let bound_addr: SocketAddr = match added_out {
        ControlCommandOutput::ForwardsAdded(items) => {
            assert_eq!(items.len(), 1);
            items[0].bound_addr.parse().expect("valid forwarded socket addr")
        }
        other => panic!("expected ForwardsAdded, got {other:?}"),
    };

    // Confirm `-O check` now reports `forwards == 1` AND the forwarded port relays bytes!
    let check2 = execute_control_command(&ctl_path, ControlCommand::Check, &[])
        .await
        .expect("-O check after forward");
    assert!(matches!(
        check2,
        ControlCommandOutput::Check(info) if info.forwards == 1
    ));

    {
        let mut s = TcpStream::connect(bound_addr).await.expect("connect mux forward");
        s.write_all(b"via-control-master").await.unwrap();
        let mut buf = [0u8; 18];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"via-control-master");
    }

    // 3) `-O cancel`: tear down the forward cleanly.
    let cancel_out = execute_control_command(
        &ctl_path,
        ControlCommand::Cancel,
        std::slice::from_ref(&fwd_spec),
    )
    .await
    .expect("-O cancel");
    assert_eq!(cancel_out, ControlCommandOutput::ForwardsCancelled(1));

    let check3 = execute_control_command(&ctl_path, ControlCommand::Check, &[])
        .await
        .expect("-O check after cancel");
    assert!(matches!(
        check3,
        ControlCommandOutput::Check(info) if info.forwards == 0
    ));

    // 4) `-O exit`: terminate master cleanly.
    let exit_out = execute_control_command(&ctl_path, ControlCommand::Exit, &[])
        .await
        .expect("-O exit");
    assert_eq!(exit_out, ControlCommandOutput::ExitSent);

    let reason = tokio::time::timeout(Duration::from_secs(3), master_join)
        .await
        .expect("master exit timeout")
        .expect("master join");
    assert_eq!(reason, oxssh_mux::MasterExitReason::ExitCommand);

    // Subsequent `-O check` must fail now that master exited.
    assert!(
        execute_control_command(&ctl_path, ControlCommand::Check, &[])
            .await
            .is_err()
    );

    registry.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&ctl_dir);
}

// ============================================================================
// 6. `--doctor` Diagnostic Probe Test
// ============================================================================

#[tokio::test]
async fn doctor_detects_tcp_banner_and_udp_bind() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.write_all(b"SSH-2.0-OxSSH_0.1.0\r\n").await;
        }
    });

    let args = CliArgs::parse_from([
        "--doctor",
        "-p",
        &addr.port().to_string(),
        "127.0.0.1",
    ])
    .unwrap();
    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();

    let report = run_doctor(&resolved).await;
    assert!(report.dns_latency.is_some());
    assert!(report.tcp_reachable);
    assert_eq!(report.ssh_banner.as_deref(), Some("SSH-2.0-OxSSH_0.1.0"));
    assert!(report.udp_bind_ok);
    let text = report.format_report();
    assert!(text.contains("SSH-2.0-OxSSH_0.1.0"));
    assert!(text.contains("OxSSH Doctor"));
}

// ============================================================================
// 7. Unix Socket Forward, Stdio Forward (`-W`), `-O stop`, & Binary CLI Tests
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn forward_registry_unix_socket_local_forward_and_cleanup() {
    let echo_addr = spawn_tcp_echo_server().await;
    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let sock_path = PathBuf::from(format!("/tmp/oxssh-fwd-unix-{}.sock", hex::encode(rand_id)));

    let opts = ForwardOptions {
        stream_local_bind_unlink: true,
        ..ForwardOptions::default()
    };
    let registry = ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, opts);

    let spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Unix(sock_path.clone()),
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let entry = registry.add_forward(spec.clone()).await.expect("add unix -L");
    assert_eq!(entry.bound_addr, sock_path.display().to_string());
    assert!(sock_path.exists());

    {
        let mut s = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("connect local unix forward");
        s.write_all(b"unix-to-tcp-ok").await.unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"unix-to-tcp-ok");
    }

    registry.cancel_forward(&spec).await.expect("cancel unix -L");
    assert!(
        !sock_path.exists(),
        "local Unix forward socket should be unlinked on cancel"
    );
    registry.shutdown().await.unwrap();
}

#[tokio::test]
async fn stdio_forward_pump_bidirectional_and_eof() {
    let echo_addr = spawn_tcp_echo_server().await;
    let remote = oxssh_client::ForwardedStream::DirectTcp(
        TcpStream::connect(echo_addr).await.expect("connect echo"),
    );

    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(4096);
    let (stdout_writer, mut stdout_reader) = tokio::io::duplex(4096);

    let pump_task = tokio::spawn(oxssh_client::pump_stdio(stdin_reader, stdout_writer, remote));

    stdin_writer.write_all(b"stdio-proxy-command-test").await.unwrap();
    stdin_writer.shutdown().await.unwrap();

    let mut received = Vec::new();
    stdout_reader.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"stdio-proxy-command-test");

    pump_task.await.unwrap().expect("pump_stdio ok");
}

#[tokio::test]
async fn control_master_o_stop_exits_cleanly() {
    let (backend, mut rx) = ChannelMuxBackend::channel(16);
    tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            if matches!(cmd, BackendCmd::Shutdown) {
                break;
            }
        }
    });

    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let ctl_dir = PathBuf::from(format!("/tmp/oxssh-stop-test-{}", hex::encode(rand_id)));
    let ctl_path = ctl_dir.join("m.sock");

    let cfg = ControlMasterConfig::new(&ctl_path, ControlPersist::Yes);
    let (_handle, join) = ControlMasterActor::spawn(cfg, backend).await.unwrap();

    let res = execute_control_command(&ctl_path, ControlCommand::Stop, &[])
        .await
        .expect("-O stop");
    assert_eq!(res, ControlCommandOutput::StopSent);

    let reason = tokio::time::timeout(Duration::from_secs(3), join)
        .await
        .expect("stop timeout")
        .unwrap();
    assert_eq!(reason, oxssh_mux::MasterExitReason::StopCommand);
    let _ = std::fs::remove_dir_all(&ctl_dir);
}

#[test]
fn binary_handles_version_config_dump_and_query_flags() {
    let bin = env!("CARGO_BIN_EXE_oxssh");

    // `-V` exits 0 and prints the OxSSH version banner.
    let v_out = std::process::Command::new(bin)
        .arg("-V")
        .output()
        .expect("run oxssh -V");
    assert!(v_out.status.success());
    let v_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&v_out.stdout),
        String::from_utf8_lossy(&v_out.stderr)
    );
    assert!(v_combined.contains(VERSION_STRING));

    // `-G -F none` exits 0 and dumps resolved lowercase OpenSSH + OxSSH config to stdout.
    let g_out = std::process::Command::new(bin)
        .args([
            "-G",
            "-F",
            "none",
            "-p",
            "2222",
            "-l",
            "deploy",
            "--transport",
            "quic",
            "--redundancy",
            "3",
            "app.example.com",
        ])
        .output()
        .expect("run oxssh -G");
    assert!(g_out.status.success());
    let g_stdout = String::from_utf8_lossy(&g_out.stdout);
    assert!(g_stdout.contains("hostname app.example.com\n"));
    assert!(g_stdout.contains("user deploy\n"));
    assert!(g_stdout.contains("port 2222\n"));
    assert!(g_stdout.contains("transportmode quic\n"));
    assert!(g_stdout.contains("redundancymode 3\n"));

    // `-Q kex` exits 0 and lists post-quantum ML-KEM KEX first.
    let q_out = std::process::Command::new(bin)
        .args(["-Q", "kex"])
        .output()
        .expect("run oxssh -Q kex");
    assert!(q_out.status.success());
    let q_stdout = String::from_utf8_lossy(&q_out.stdout);
    assert!(q_stdout.contains("mlkem768x25519-sha256"));
}

// ============================================================================
// 8. `~/.config/oxssh/known_hosts` Auto-Loading & `/dev/null` Override Tests
// ============================================================================

#[test]
fn known_hosts_loader_includes_oxssh_known_hosts_unless_dev_null_or_none() {
    use oxssh_crypto::{HostKeyPair, HostVerifyResult, append_known_host};

    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let dir = std::env::temp_dir().join(format!("oxssh-kh-test-{}", hex::encode(rand_id)));
    std::fs::create_dir_all(&dir).unwrap();

    let user_kh_path = dir.join("user_known_hosts");
    let oxssh_kh_path = dir.join("oxssh_known_hosts");

    let alpha_key = HostKeyPair::generate_ed25519("alpha").unwrap();
    let beta_key = HostKeyPair::generate_ed25519("beta").unwrap();

    append_known_host(&user_kh_path, "alpha.example", 22, alpha_key.public_key(), false).unwrap();
    append_known_host(&oxssh_kh_path, "beta.example", 2222, beta_key.public_key(), false).unwrap();

    // 1. Default UserKnownHostsFile (not explicitly disabled): loads oxssh_known_hosts too!
    let default_args = CliArgs::parse_from(["beta.example"]).unwrap();
    let default_resolved = default_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let default_store =
        load_known_hosts_store_with_oxssh_path(&default_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        default_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Trusted
    );

    // 2. Explicit custom UserKnownHostsFile: loads BOTH custom file AND oxssh_known_hosts!
    let custom_args = CliArgs::parse_from([
        "-o",
        &format!("UserKnownHostsFile={}", user_kh_path.display()),
        "alpha.example",
    ])
    .unwrap();
    let custom_resolved = custom_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let custom_store =
        load_known_hosts_store_with_oxssh_path(&custom_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        custom_store.verify("alpha.example", 22, alpha_key.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        custom_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Trusted
    );

    // 3. Explicit `-o UserKnownHostsFile=/dev/null`: suppresses loading oxssh_known_hosts!
    let devnull_args = CliArgs::parse_from([
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "beta.example",
    ])
    .unwrap();
    let devnull_resolved = devnull_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let devnull_store =
        load_known_hosts_store_with_oxssh_path(&devnull_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        devnull_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Unknown
    );

    // 4. Explicit `-o UserKnownHostsFile=none`: also suppresses loading oxssh_known_hosts!
    let none_args = CliArgs::parse_from([
        "-o",
        "UserKnownHostsFile=none",
        "-o",
        "GlobalKnownHostsFile=none",
        "beta.example",
    ])
    .unwrap();
    let none_resolved = none_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let none_store =
        load_known_hosts_store_with_oxssh_path(&none_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        none_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Unknown
    );

    // 5. Explicit UserKnownHostsFile pointing directly at oxssh_known_hosts does not double-load.
    let same_args = CliArgs::parse_from([
        "-o",
        &format!("UserKnownHostsFile={}", oxssh_kh_path.display()),
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "beta.example",
    ])
    .unwrap();
    let same_resolved = same_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let same_store =
        load_known_hosts_store_with_oxssh_path(&same_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(same_store.entries().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn binary_trusts_oxssh_config_known_hosts_and_respects_dev_null_override() {
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, append_known_host};
    use oxssh_ssh2::{
        SessionRequestReply, Ssh2Server, Ssh2ServerAuth, Ssh2ServerConfig, Ssh2ServerEvent,
    };

    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let dir = std::env::temp_dir().join(format!("oxssh-bin-kh-{}", hex::encode(rand_id)));
    let config_dir = dir.join("oxssh-config");
    let empty_home = dir.join("home");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&empty_home).unwrap();

    let host_pair = HostKeyPair::generate_ed25519("bin-kh-host").unwrap();
    let user_key_path = dir.join("id_ed25519");
    let user_pair = HostKeyPair::load_or_generate(&user_key_path).unwrap();

    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_pair.openssh_public_key().unwrap()
    ));
    let server_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_pair, Ssh2ServerAuth::authorized_keys(ak));
    let (server, mut backend) = Ssh2Server::new(server_cfg).unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    let cmd = String::from_utf8_lossy(&command).into_owned();
                    tokio::spawn(async move {
                        let out = format!("ok:{cmd}\n").into_bytes();
                        let _ = session_handle.data(channel_id, out).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                _ => {}
            }
        }
    });

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    // Pin host key ONLY in `$OXSSH_CONFIG_DIR/known_hosts` (NOT in `~/.ssh/known_hosts`).
    let oxssh_kh = config_dir.join("known_hosts");
    append_known_host(
        &oxssh_kh,
        "127.0.0.1",
        addr.port(),
        host_pair.public_key(),
        false,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_oxssh");

    // 1. StrictHostKeyChecking=yes MUST trust host key from `$OXSSH_CONFIG_DIR/known_hosts`!
    let ok_out = tokio::process::Command::new(bin)
        .env("OXSSH_CONFIG_DIR", &config_dir)
        .env("HOME", &empty_home)
        .args([
            "-F",
            "none",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentityAgent=none",
            "--transport",
            "ssh2",
            "-i",
        ])
        .arg(&user_key_path)
        .args([
            "-p",
            &addr.port().to_string(),
            "alice@127.0.0.1",
            "hello-kh",
        ])
        .output()
        .await
        .expect("run oxssh with OXSSH_CONFIG_DIR/known_hosts");

    assert!(
        ok_out.status.success(),
        "oxssh should trust host key pinned in OXSSH_CONFIG_DIR/known_hosts (stderr={})",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "ok:hello-kh");

    // 2. Explicit `-o UserKnownHostsFile=/dev/null` MUST NOT load `$OXSSH_CONFIG_DIR/known_hosts`,
    //    so StrictHostKeyChecking=yes rejects the unknown host key!
    let fail_out = tokio::process::Command::new(bin)
        .env("OXSSH_CONFIG_DIR", &config_dir)
        .env("HOME", &empty_home)
        .args([
            "-F",
            "none",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "IdentityAgent=none",
            "--transport",
            "ssh2",
            "-i",
        ])
        .arg(&user_key_path)
        .args([
            "-p",
            &addr.port().to_string(),
            "alice@127.0.0.1",
            "hello-kh",
        ])
        .output()
        .await
        .expect("run oxssh with UserKnownHostsFile=/dev/null");

    assert!(
        !fail_out.status.success(),
        "oxssh with UserKnownHostsFile=/dev/null must reject unknown host key under StrictHostKeyChecking=yes"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 8. Opt-In Interactive Enhancements, Multipath Flags & `shell-init` Tests
// ============================================================================

#[test]
fn default_cli_and_config_keep_interactive_enhancements_strictly_off() {
    let args = CliArgs::parse_from(["plain.example.com"]).expect("parse plain host");
    assert_eq!(args.screen_diff, None);
    assert_eq!(args.predictive_echo, None);
    assert_eq!(args.shell_assist, None);
    assert_eq!(args.nested_terminal_passthrough, None);
    assert_eq!(args.multipath, None);
    assert!(args.alt_hostnames.is_empty());

    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve defaults");
    assert_eq!(resolved.screen_diff, ScreenDiffMode::No);
    assert_eq!(resolved.predictive_echo, PredictiveEchoConfigMode::No);
    assert!(!resolved.shell_assist);
    assert!(!resolved.nested_terminal_passthrough);
    assert_eq!(resolved.multipath, MultipathMode::Auto);

    let params = oxssh_transport::ConnectParams::from_resolved(&resolved).expect("connect params");
    assert!(!params.capabilities.screen_diff);
    assert!(!params.capabilities.shell_assist);
    assert!(!params.capabilities.nested_passthrough);
    assert!(params.capabilities.multipath);

    let rendered = format_ssh_G(&resolved);
    assert!(rendered.contains("screendiff no\n"));
    assert!(rendered.contains("predictiveecho no\n"));
    assert!(rendered.contains("shellassist no\n"));
    assert!(rendered.contains("nestedterminalpassthrough no\n"));
    assert!(rendered.contains("multipath auto\n"));
}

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
    let args = CliArgs::parse_from([
        "--persist",
        "--wait-for-network",
        "-p",
        "2323",
        "tspapa",
    ])
    .expect("parse persist + wait-for-network");
    assert_eq!(args.persist_session, Some(true));
    assert!(args.wait_for_network);
    assert_eq!(args.raw_argv, vec!["--persist", "--wait-for-network", "-p", "2323", "tspapa"]);
    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve config");
    assert!(resolved.persist_session);
    assert!(resolved.persist_session_explicit);

    let no_persist = CliArgs::parse_from(["--no-persist", "tspapa"]).expect("parse --no-persist");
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

#[test]
fn cli_and_config_parse_tcp_companion_modes_and_g_output() {
    use oxssh_config::{TcpCompanionMode, format_ssh_G};

    // Default is `auto`.
    let def_args = CliArgs::parse_from(["myhost"]).unwrap();
    let def_cfg = def_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(def_cfg.tcp_companion, TcpCompanionMode::Auto);
    assert!(format_ssh_G(&def_cfg).contains("tcpcompanion auto\n"));

    // Explicit `--tcp-companion yes` / `no` / `--no-tcp-companion` / `-o TcpCompanion=no`.
    let yes_args = CliArgs::parse_from(["--tcp-companion", "yes", "myhost"]).unwrap();
    let yes_cfg = yes_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(yes_cfg.tcp_companion, TcpCompanionMode::Yes);
    assert!(format_ssh_G(&yes_cfg).contains("tcpcompanion yes\n"));

    let no_flag = CliArgs::parse_from(["--no-tcp-companion", "myhost"]).unwrap();
    let no_flag_cfg = no_flag
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(no_flag_cfg.tcp_companion, TcpCompanionMode::No);
    assert!(format_ssh_G(&no_flag_cfg).contains("tcpcompanion no\n"));

    let opt_args = CliArgs::parse_from(["-o", "TcpCompanion=no", "myhost"]).unwrap();
    let opt_cfg = opt_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(opt_cfg.tcp_companion, TcpCompanionMode::No);

    // Config file directive `TcpCompanion yes` overridden by CLI `--tcp-companion=no`.
    let loader = ClientConfigLoader::empty()
        .with_inline_config("/tmp", "Host myhost\n  TcpCompanion yes\n");
    let from_cfg = CliArgs::parse_from(["myhost"])
        .unwrap()
        .resolve_config_with_loader(loader.clone())
        .unwrap();
    assert_eq!(from_cfg.tcp_companion, TcpCompanionMode::Yes);

    let overridden = CliArgs::parse_from(["--tcp-companion=no", "myhost"])
        .unwrap()
        .resolve_config_with_loader(loader)
        .unwrap();
    assert_eq!(overridden.tcp_companion, TcpCompanionMode::No);
}

#[cfg(unix)]
#[tokio::test]
async fn cli_bulk_half_duplex_stdin_without_eof_with_warm_tcp_companion_never_stalls() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair};
    use oxssh_proto::{OxMessage, read_message, write_message};
    use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
    use oxssh_transport::{
        DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
    };
    use rand::RngCore;
    use tokio::process::Command;

    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-halfduplex").unwrap());
    let pub_line = user_key.public_key().to_openssh().unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&pub_line);

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    // Server backend: reads exact `target_bytes` from `SessionInput` WITHOUT waiting for stdin
    // EOF, then immediately replies with `<count>\n` + `ExitStatus { code: 0 }`, mirroring
    // `nix-daemon --stdio` waiting on a NAR upload while stdin stays open.
    let server_driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send,
                mut recv,
                ..
            } = ev
            {
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x42; 16]),
                            resume_secret: ResumeSecret([0x24; 32]),
                        },
                    )
                    .await;
                    let target_bytes: usize = loop {
                        match read_message(&mut recv).await {
                            Ok(OxMessage::ExecRequest { command }) => {
                                break command.trim().parse().unwrap_or(0);
                            }
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    };
                    let mut received: usize = 0;
                    while received < target_bytes {
                        match read_message(&mut recv).await {
                            Ok(OxMessage::SessionInput { payload, .. }) => {
                                received += payload.len();
                            }
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    }
                    let reply = format!("{received}\n").into_bytes();
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionData {
                            offset: 0,
                            is_stderr: false,
                            compressed_zstd: false,
                            payload: reply,
                        },
                    )
                    .await;
                    let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                    let _ = send.finish();
                });
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-halfduplex-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");

    // Test an exact 8 KiB multiple (stdin BufReader tail regression), a non-aligned byte count,
    // AND a 12 MiB+ upload (> 256 x 32 KiB writer queue depth) to verify smooth backpressure
    // during `nix copy` / `scp` / `rsync` bulk uploads.
    for &total_bytes in &[
        2 * 1024 * 1024usize,
        2 * 1024 * 1024 + 13_712usize,
        12 * 1024 * 1024 + 13_712usize,
    ] {
        let mut child = Command::new(oxssh_bin)
            .arg("-F")
            .arg("/dev/null")
            .arg("-p")
            .arg(port.to_string())
            .arg("-i")
            .arg(&key_path)
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg("-o")
            .arg("UserKnownHostsFile=/dev/null")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("TcpCompanion=auto")
            .arg("alice@127.0.0.1")
            .arg("--")
            .arg(total_bytes.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn oxssh");

        let mut sin = child.stdin.take().unwrap();
        let mut sout = child.stdout.take().unwrap();

        let writer = tokio::spawn(async move {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(chunk.len());
                sin.write_all(&chunk[..n]).await.expect("write oxssh stdin");
                rem -= n;
            }
            sin.flush().await.expect("flush oxssh stdin");
            // Keep `sin` open WITHOUT closing stdin (no EOF!) until stdout reply arrives.
            sin
        });

        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut buf = [0u8; 64];
            loop {
                let n = sout.read(&mut buf).await.expect("read oxssh stdout");
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if out.ends_with(b"\n") {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("oxssh CLI stalled on {total_bytes}-byte half-duplex transfer without stdin EOF!")
        });

        assert_eq!(
            String::from_utf8_lossy(&out).trim(),
            total_bytes.to_string(),
            "byte-exact delivery mismatch for {total_bytes} bytes"
        );
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("oxssh exit timeout")
            .expect("oxssh wait");
        assert!(status.success(), "oxssh exited with {status:?}");
        let _sin = writer.await.expect("writer join");
    }

    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ============================================================================
// OpenSSH-Parity Verbose Diagnostics (`-v`, `-vv`, `-vvv`, `-o LogLevel=...`, `-E`)
// ============================================================================

#[test]
fn diag_level_resolution_and_event_filtering() {
    use oxssh_client::diag::{
        DiagLevel, TARGET_DEBUG1, TARGET_DEBUG2, TARGET_DEBUG3, format_diag_line,
        format_env_for_diag, is_oxssh_target, parse_cli_option_log_level,
        resolve_effective_log_level, should_emit_tracing_event, tracing_event_prefix,
    };
    use tracing::Level;

    // 1. CLI precedence: `-v`/`-vv`/`-vvv` override `-q` and config `LogLevel`.
    let args_v = CliArgs::parse_from(["-q", "-v", "example.com"]).unwrap();
    assert_eq!(args_v.cli_log_level(), Some(LogLevel::Debug1));
    assert_eq!(resolve_effective_log_level(&args_v, None), LogLevel::Debug1);

    let args_vv = CliArgs::parse_from(["-vv", "example.com"]).unwrap();
    assert_eq!(resolve_effective_log_level(&args_vv, None), LogLevel::Debug2);

    let args_vvv = CliArgs::parse_from(["example.com", "-vvv"]).unwrap();
    assert_eq!(resolve_effective_log_level(&args_vvv, None), LogLevel::Debug3);

    let args_q = CliArgs::parse_from(["-q", "example.com"]).unwrap();
    assert_eq!(resolve_effective_log_level(&args_q, None), LogLevel::Quiet);

    let args_opt = CliArgs::parse_from(["-o", "LogLevel=DEBUG2", "example.com"]).unwrap();
    assert_eq!(
        parse_cli_option_log_level(&args_opt.options),
        Some(LogLevel::Debug2)
    );
    assert_eq!(resolve_effective_log_level(&args_opt, None), LogLevel::Debug2);

    // Config LogLevel applies when no CLI `-v` or `-q` is given.
    let loader = ClientConfigLoader::empty()
        .with_inline_config("/tmp", "Host dbg\n  LogLevel DEBUG1\n");
    let args_plain = CliArgs::parse_from(["dbg"]).unwrap();
    let resolved = args_plain.resolve_config_with_loader(loader).unwrap();
    assert_eq!(
        resolve_effective_log_level(&args_plain, Some(&resolved)),
        LogLevel::Debug1
    );

    // 2. Third-party noisy targets are ALWAYS rejected by the OpenSSH layer even at DEBUG3.
    for noisy in [
        "mio::poll",
        "quinn_proto::connection::packet_builder",
        "quinn_udp",
        "rustls::client::hs",
        "h3::proto",
        "tokio::runtime",
        "russh::client",
    ] {
        assert!(!is_oxssh_target(noisy), "unexpected oxssh target: {noisy}");
        for lvl in [Level::ERROR, Level::WARN, Level::INFO, Level::DEBUG, Level::TRACE] {
            assert!(
                !should_emit_tracing_event(noisy, lvl, DiagLevel::Debug3),
                "noisy target {noisy} ({lvl}) must be filtered out"
            );
        }
    }

    // 3. OpenSSH debug target gating across levels.
    assert!(!should_emit_tracing_event(TARGET_DEBUG1, Level::DEBUG, DiagLevel::Quiet));
    assert!(!should_emit_tracing_event(TARGET_DEBUG1, Level::DEBUG, DiagLevel::Info));
    assert!(should_emit_tracing_event(TARGET_DEBUG1, Level::DEBUG, DiagLevel::Verbose));
    assert!(should_emit_tracing_event(TARGET_DEBUG1, Level::DEBUG, DiagLevel::Debug1));
    assert!(!should_emit_tracing_event(TARGET_DEBUG2, Level::DEBUG, DiagLevel::Debug1));
    assert!(should_emit_tracing_event(TARGET_DEBUG2, Level::DEBUG, DiagLevel::Debug2));
    assert!(!should_emit_tracing_event(TARGET_DEBUG3, Level::TRACE, DiagLevel::Debug2));
    assert!(should_emit_tracing_event(TARGET_DEBUG3, Level::TRACE, DiagLevel::Debug3));

    // Fine-grained oxssh_* debug events only show at DEBUG3.
    assert!(!should_emit_tracing_event("oxssh_transport::racer", Level::DEBUG, DiagLevel::Debug2));
    assert!(should_emit_tracing_event("oxssh_transport::racer", Level::DEBUG, DiagLevel::Debug3));
    assert!(should_emit_tracing_event("oxssh_client::runner", Level::TRACE, DiagLevel::Debug3));
    assert!(!should_emit_tracing_event("oxssh_transport::racer", Level::TRACE, DiagLevel::Debug3));
    // Warnings suppressed by QUIET, shown at INFO+.
    assert!(!should_emit_tracing_event("oxssh_client::runner", Level::WARN, DiagLevel::Quiet));
    assert!(should_emit_tracing_event("oxssh_client::runner", Level::WARN, DiagLevel::Info));

    assert_eq!(tracing_event_prefix(TARGET_DEBUG1, Level::DEBUG), "debug1: ");
    assert_eq!(tracing_event_prefix(TARGET_DEBUG2, Level::DEBUG), "debug2: ");
    assert_eq!(tracing_event_prefix(TARGET_DEBUG3, Level::TRACE), "debug3: ");
    assert_eq!(
        tracing_event_prefix("oxssh_transport::racer", Level::DEBUG),
        "debug3: "
    );

    // 4. CRLF formatting (raw mode safety) & sensitive env redaction.
    assert_eq!(
        format_diag_line(Some("debug1: "), "line1\nline2\n", true),
        "debug1: line1\r\ndebug1: line2\r\n"
    );
    assert_eq!(
        format_diag_line(Some("debug1: "), "hello", false),
        "debug1: hello\n"
    );
    assert_eq!(format_env_for_diag("LANG", "en_US.UTF-8"), "LANG=en_US.UTF-8");
    assert_eq!(format_env_for_diag("GITHUB_TOKEN", "ghp_secret"), "GITHUB_TOKEN=[REDACTED]");
}

#[cfg(unix)]
#[tokio::test]
async fn cli_verbose_diagnostics_levels_trailing_flags_log_file_and_rust_log_isolation() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair};
    use oxssh_proto::{OxMessage, read_message, write_message};
    use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
    use oxssh_ssh2::{
        SessionRequestReply, Ssh2ServerAuth, Ssh2ServerConfig, Ssh2ServerEvent,
    };
    use oxssh_transport::{
        DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
    };
    use rand::RngCore;
    use tokio::process::Command;

    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-diag").unwrap());
    let pub_line = user_key.public_key().to_openssh().unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&pub_line);

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier.clone()),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let ssh2_cfg = Ssh2ServerConfig::new(
        vec![host_key.private_key().clone()],
        Ssh2ServerAuth::authorized_keys(verifier),
    );

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        Some(ssh2_cfg),
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let server_driver = tokio::spawn(async move {
        let mut sid_counter: u8 = 1;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send,
                mut recv,
                ..
            } = ev
            {
                let tag = sid_counter;
                sid_counter = sid_counter.wrapping_add(1);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([tag; 16]),
                            resume_secret: ResumeSecret([0x11; 32]),
                        },
                    )
                    .await;
                    while let Ok(msg) = read_message(&mut recv).await {
                        if let OxMessage::ExecRequest { command } = msg {
                            let reply = format!("ok:{command}\n").into_bytes();
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: reply,
                                },
                            )
                            .await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                            let _ = send.finish();
                            break;
                        }
                    }
                });
            }
        }
    });

    let ssh2_driver = tokio::spawn(async move {
        while let Some(ev) = backends.ssh2_rx.recv().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let cmd_str = String::from_utf8_lossy(&command).into_owned();
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    tokio::spawn(async move {
                        let _ = session_handle
                            .data(channel_id, format!("ssh2:{cmd_str}\n").into_bytes())
                            .await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                _ => {}
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-diag-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let run_case = |extra_before: &[&str],
                    extra_after_host: &[&str],
                    rust_log: Option<&str>| {
        let mut cmd = Command::new(oxssh_bin);
        cmd.env_remove("RUST_LOG")
            .env_remove("SSH_AUTH_SOCK")
            .env("OXSSH_CONFIG_DIR", &tmp_dir);
        if let Some(rl) = rust_log {
            cmd.env("RUST_LOG", rl);
        }
        cmd.args([
            "-F",
            "none",
            "-p",
            &port.to_string(),
            "-i",
            &key_path.to_string_lossy(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "TcpCompanion=no",
            "-o",
            "IdentitiesOnly=yes",
        ]);
        cmd.args(extra_before);
        cmd.arg("alice@127.0.0.1");
        cmd.args(extra_after_host);
        cmd.arg("true");
        cmd
    };

    let assert_no_third_party_noise = |label: &str, text: &str| {
        for forbidden in [
            "mio::poll",
            "quinn_proto::",
            "quinn_udp::",
            "rustls::",
            "PADDING *",
            "registering event source",
        ] {
            assert!(
                !text.contains(forbidden),
                "{label}: unexpected third-party noise '{forbidden}' in:\n{text}"
            );
        }
    };

    // 1. `-v` with ambient `RUST_LOG=error`: MUST still print version banner + `debug1:` lines
    //    and MUST NOT emit `debug2:`, `debug3:`, or third-party noise!
    let out_v = run_case(&["-v"], &[], Some("error"))
        .output()
        .await
        .expect("run oxssh -v");
    assert!(out_v.status.success(), "oxssh -v failed: {:?}", out_v.status);
    assert_eq!(String::from_utf8_lossy(&out_v.stdout).trim(), "ok:true");
    let err_v = String::from_utf8_lossy(&out_v.stderr);
    assert!(
        err_v.lines().next() == Some(VERSION_STRING),
        "-v first line must be VERSION_STRING, got:\n{err_v}"
    );
    assert!(err_v.contains("debug1: Connecting to "), "-v missing Connecting:\n{err_v}");
    assert!(
        err_v.contains("debug1: Connection established via QuicOxSSH"),
        "-v missing transport summary:\n{err_v}"
    );
    assert!(err_v.contains("debug1: Server host key: "), "-v missing host key:\n{err_v}");
    assert!(err_v.contains("debug1: Offering public key: "), "-v missing pubkey offer:\n{err_v}");
    assert!(err_v.contains("debug1: Server accepts key: "), "-v missing key accept:\n{err_v}");
    assert!(err_v.contains("debug1: Authenticated to "), "-v missing auth summary:\n{err_v}");
    assert!(err_v.contains("debug1: Sending command: true"), "-v missing command:\n{err_v}");
    assert!(err_v.contains("debug1: Exit status 0"), "-v missing exit status:\n{err_v}");
    assert!(err_v.contains("debug1: Transferred: "), "-v missing transferred:\n{err_v}");
    assert!(!err_v.contains("debug2: "), "-v must not emit debug2:\n{err_v}");
    assert!(!err_v.contains("debug3: "), "-v must not emit debug3:\n{err_v}");
    assert_no_third_party_noise("-v", &err_v);

    // 2. `-vv`: produces `debug1:` + `debug2:` and NO `debug3:` or third-party noise.
    let out_vv = run_case(&["-vv"], &[], None)
        .output()
        .await
        .expect("run oxssh -vv");
    assert!(out_vv.status.success());
    let err_vv = String::from_utf8_lossy(&out_vv.stderr);
    assert!(err_vv.contains(VERSION_STRING));
    assert!(err_vv.contains("debug1: Connecting to "));
    assert!(err_vv.contains("debug2: Resolved config:"), "-vv missing resolved config:\n{err_vv}");
    assert!(err_vv.contains("debug2: DNS resolved "), "-vv missing DNS:\n{err_vv}");
    assert!(err_vv.contains("debug2: Race winner:"), "-vv missing race winner:\n{err_vv}");
    assert!(!err_vv.contains("debug3: "), "-vv must not emit debug3:\n{err_vv}");
    assert_no_third_party_noise("-vv", &err_vv);

    // 3. `-vvv`: produces `debug1:` + `debug2:` + `debug3:` and STILL NO third-party noise.
    let out_vvv = run_case(&["-vvv"], &[], None)
        .output()
        .await
        .expect("run oxssh -vvv");
    assert!(out_vvv.status.success());
    let err_vvv = String::from_utf8_lossy(&out_vvv.stderr);
    assert!(err_vvv.contains("debug1: Connecting to "));
    assert!(err_vvv.contains("debug2: Resolved config:"));
    assert!(err_vvv.contains("debug3: "), "-vvv missing debug3 lines:\n{err_vvv}");
    assert_no_third_party_noise("-vvv", &err_vvv);

    // 4. Trailing `oxssh host -vvv true` produces identical `debug1:`/`debug2:`/`debug3:` output.
    let out_trailing = run_case(&[], &["-vvv"], Some("error"))
        .output()
        .await
        .expect("run trailing -vvv");
    assert!(out_trailing.status.success());
    let err_trailing = String::from_utf8_lossy(&out_trailing.stderr);
    assert!(err_trailing.lines().next() == Some(VERSION_STRING));
    assert!(err_trailing.contains("debug1: Connecting to "));
    assert!(err_trailing.contains("debug2: Resolved config:"));
    assert!(err_trailing.contains("debug3: "));
    assert_no_third_party_noise("trailing -vvv", &err_trailing);

    // 5. `-E <log_file>` writes verbose diagnostics to file and keeps stderr clean.
    let log_file = tmp_dir.join("diag.log");
    let log_str = log_file.to_string_lossy().into_owned();
    let out_e = run_case(&["-vv", "-E", &log_str], &[], Some("error"))
        .output()
        .await
        .expect("run oxssh -vv -E");
    assert!(out_e.status.success());
    assert!(
        out_e.stderr.is_empty(),
        "-E must keep stderr clean, got:\n{}",
        String::from_utf8_lossy(&out_e.stderr)
    );
    let logged = std::fs::read_to_string(&log_file).expect("read -E log file");
    assert!(logged.contains(VERSION_STRING), "-E file missing banner:\n{logged}");
    assert!(logged.contains("debug1: Connecting to "), "-E file missing debug1:\n{logged}");
    assert!(logged.contains("debug2: Resolved config:"), "-E file missing debug2:\n{logged}");
    assert!(!logged.contains("debug3: "), "-vv -E file must not contain debug3:\n{logged}");
    assert_no_third_party_noise("-vv -E", &logged);

    // 6. `-o LogLevel=DEBUG1` enables `debug1:` without `-v`, and `-q` suppresses verbose output.
    let out_ll = run_case(&["-o", "LogLevel=DEBUG1"], &[], Some("error"))
        .output()
        .await
        .expect("run -o LogLevel=DEBUG1");
    assert!(out_ll.status.success());
    let err_ll = String::from_utf8_lossy(&out_ll.stderr);
    assert!(err_ll.contains(VERSION_STRING), "-o LogLevel=DEBUG1 missing banner:\n{err_ll}");
    assert!(
        err_ll.contains("debug1: Connection established via QuicOxSSH"),
        "-o LogLevel=DEBUG1 missing debug1:\n{err_ll}"
    );
    assert!(!err_ll.contains("debug2: "), "-o LogLevel=DEBUG1 must not emit debug2:\n{err_ll}");

    let out_q = run_case(&["-q", "-o", "LogLevel=DEBUG3"], &[], None)
        .output()
        .await
        .expect("run -q");
    assert!(out_q.status.success());
    assert!(
        out_q.stderr.is_empty(),
        "-q must suppress verbose output, got:\n{}",
        String::from_utf8_lossy(&out_q.stderr)
    );

    // 7. SSHv2 transport (`--transport ssh2`) with custom config file (`-F <cfg>`) and `-v`:
    //    verifies `Reading configuration data`, `Connection established via SSHv2`,
    //    `Remote protocol version`, `kex:`, `Server host key`, `Authentications that can continue`,
    //    `Offering public key`, `Server accepts key`, and `Authenticated to`.
    let cfg_path = tmp_dir.join("ssh_config");
    std::fs::write(
        &cfg_path,
        format!(
            "Host ssh2diag\n  HostName 127.0.0.1\n  User alice\n  Port {port}\n  IdentityFile {}\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  BatchMode yes\n  TransportMode ssh2\n  LogLevel DEBUG1\n",
            key_path.display()
        ),
    )
    .unwrap();
    let out_ssh2 = Command::new(oxssh_bin)
        .env_remove("RUST_LOG")
        .env_remove("SSH_AUTH_SOCK")
        .env("OXSSH_CONFIG_DIR", &tmp_dir)
        .args(["-F", &cfg_path.to_string_lossy(), "ssh2diag", "hello"])
        .output()
        .await
        .expect("run oxssh ssh2 config LogLevel=DEBUG1");
    assert!(
        out_ssh2.status.success(),
        "oxssh ssh2diag failed: {:?}\n{}",
        out_ssh2.status,
        String::from_utf8_lossy(&out_ssh2.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out_ssh2.stdout).trim(), "ssh2:hello");
    let err_ssh2 = String::from_utf8_lossy(&out_ssh2.stderr);
    assert!(err_ssh2.lines().next() == Some(VERSION_STRING));
    assert!(
        err_ssh2.contains(&format!(
            "debug1: Reading configuration data {}",
            cfg_path.display()
        )),
        "ssh2 config missing Reading configuration data:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Connection established via SSHv2 (TCP, "),
        "ssh2 missing Connection established:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Remote protocol version SSH-2.0-"),
        "ssh2 missing Remote protocol version:\n{err_ssh2}"
    );
    assert!(err_ssh2.contains("debug1: kex: algorithm: "), "ssh2 missing kex:\n{err_ssh2}");
    assert!(
        err_ssh2.contains("debug1: Server host key: "),
        "ssh2 missing Server host key:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Authentications that can continue: "),
        "ssh2 missing Authentications that can continue:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Offering public key: "),
        "ssh2 missing Offering public key:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Server accepts key: "),
        "ssh2 missing Server accepts key:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Authenticated to 127.0.0.1"),
        "ssh2 missing Authenticated to:\n{err_ssh2}"
    );
    assert!(err_ssh2.contains("debug1: Exit status 0"), "ssh2 missing Exit status:\n{err_ssh2}");
    assert!(!err_ssh2.contains("debug2: "), "DEBUG1 must not emit debug2:\n{err_ssh2}");
    assert_no_third_party_noise("ssh2 config DEBUG1", &err_ssh2);

    ssh2_driver.abort();
    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

