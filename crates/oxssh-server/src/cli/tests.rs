use super::*;

#[test]
fn cli_parses_openssh_flags_and_h_host_key() {
    let cli = OxsshdCli::try_parse_from([
        "oxsshd",
        "-f",
        "/tmp/oxsshd.toml",
        "-p",
        "2222",
        "-D",
        "-e",
        "-dd",
        "-h",
        "/tmp/host_ed25519",
        "-o",
        "PermitRootLogin=no",
        "-o",
        "PasswordAuthentication=yes",
        "--no-privsep",
    ])
    .expect("parse CLI");

    assert_eq!(cli.config_file, Some(PathBuf::from("/tmp/oxsshd.toml")));
    assert_eq!(cli.ports, vec![2222]);
    assert!(cli.no_daemon);
    assert!(cli.log_stderr);
    assert_eq!(cli.debug, 2);
    assert_eq!(cli.host_keys, vec![PathBuf::from("/tmp/host_ed25519")]);
    assert_eq!(cli.options.len(), 2);
    assert!(cli.no_privsep);
}

#[test]
fn cli_option_overrides_apply_cleanly() {
    let mut cfg = ServerConfig::default();
    apply_cli_option(&mut cfg, "PermitRootLogin=no").unwrap();
    apply_cli_option(&mut cfg, "PasswordAuthentication yes").unwrap();
    apply_cli_option(&mut cfg, "AllowTcpForwarding=local").unwrap();
    apply_cli_option(&mut cfg, "GatewayPorts=clientspecified").unwrap();
    apply_cli_option(&mut cfg, "X11Forwarding=yes").unwrap();
    apply_cli_option(&mut cfg, "PermitTunnel=point-to-point").unwrap();
    apply_cli_option(&mut cfg, "ForceCommand=internal-sftp -R").unwrap();
    apply_cli_option(&mut cfg, "MaxAuthTries=4").unwrap();

    assert_eq!(cfg.permit_root_login, PermitRootLogin::No);
    assert!(cfg.password_authentication);
    assert_eq!(cfg.allow_tcp_forwarding, AllowForwarding::Local);
    assert_eq!(cfg.gateway_ports, ServerGatewayPorts::ClientSpecified);
    assert!(cfg.x11_forwarding);
    assert_eq!(cfg.permit_tunnel, PermitTunnel::PointToPoint);
    assert_eq!(cfg.force_command.as_deref(), Some("internal-sftp -R"));
    assert_eq!(cfg.max_auth_tries, 4);
}

#[test]
fn cli_algorithm_options_override_included_values_before_negotiation() {
    let dir = std::env::temp_dir().join(format!("oxssh-transport-cli-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let host = dir.join("ed25519");
    HostKeyPair::load_or_generate(&host).unwrap();
    let missing = dir.join("missing");
    let file = dir.join("sshd_config");
    std::fs::write(
        &file,
        format!(
            "Include *.conf\nCiphers aes256-ctr\nHostKey \"{}\"\nHostKey \"{}\"\n",
            missing.display(),
            host.display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("early.conf"),
        "Ciphers aes128-ctr\nMACs hmac-sha2-256\n",
    )
    .unwrap();
    let (cfg, options) = ServerConfig::load_file_with_algorithms(&file).unwrap();
    assert_eq!(options["ciphers"], "aes128-ctr");
    assert_eq!(load_host_keys(&cfg, Some(&dir)).unwrap().len(), 1);
    assert!(!missing.exists());

    let cli = OxsshdCli::try_parse_from([
        "oxsshd",
        "-f",
        file.to_str().unwrap(),
        "-T",
        "-o",
        "Ciphers=aes256-ctr",
        "-o",
        "Ciphers aes192-ctr",
    ])
    .unwrap();
    let output = run_dump_effective_mode(&cli).unwrap();
    assert!(output.contains("ciphers aes256-ctr\n"));
    assert!(output.contains("macs hmac-sha2-256\n"));
    run_test_mode(&cli).unwrap();
    let mut bad = cli;
    bad.options = vec!["Ciphers=unsupported".into()];
    assert!(run_test_mode(&bad).is_err());
    assert!(!missing.exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_dump_effective_with_match_block() {
    let dir = std::env::temp_dir().join(format!("oxssh-cli-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("oxsshd.toml");
    std::fs::write(
        &cfg_path,
        r#"
listen_addrs = ["127.0.0.1:2222"]
allow_tcp_forwarding = "yes"
x11_forwarding = false

[[match]]
user = "alice"
address = "127.0.0.1"
allow_tcp_forwarding = "local"
x11_forwarding = true
force_command = "internal-sftp"
"#,
    )
    .unwrap();

    let cli = OxsshdCli::try_parse_from([
        "oxsshd",
        "-f",
        cfg_path.to_str().unwrap(),
        "-T",
        "-C",
        "user=alice,addr=127.0.0.1",
    ])
    .unwrap();

    let dumped = run_dump_effective_mode(&cli).unwrap();
    assert!(dumped.contains("allowtcpforwarding local\n"));
    assert!(dumped.contains("x11forwarding yes\n"));
    assert!(dumped.contains("forcecommand internal-sftp\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn command_line_family_certificates_and_grace_override_configuration() {
    let dir = std::env::temp_dir().join(format!("oxssh-family-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let config = dir.join("sshd_config");
    std::fs::write(
        &config,
        "Port 2100\nAddressFamily inet\nLoginGraceTime 12\nHostCertificate /missing/file\n",
    )
    .unwrap();
    let cli = OxsshdCli::try_parse_from([
        "oxsshd",
        "-Gq46",
        "-g1m15s",
        "-oHostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com",
        "-c",
        "/cert1",
        "-c/cert2",
        "-f",
        config.to_str().unwrap(),
        "-u0",
        "-p",
        "2200",
    ])
    .unwrap();
    assert!(cli.ipv6 && !cli.ipv4 && cli.quiet);
    assert_eq!(cli.utmp_len, Some(0));
    let cfg = load_and_apply_config(&cli).unwrap();
    assert_eq!(cfg.login_grace_time_secs, 75);
    assert_eq!(
        cfg.host_certificates,
        [PathBuf::from("/cert1"), PathBuf::from("/cert2")]
    );
    assert!(cfg.ipv6_only);
    assert_eq!(cfg.listen_addrs, ["[::]:2200".parse().unwrap()]);
    let dump = run_dump_effective_mode(&cli).unwrap();
    for line in [
        "Port 2200",
        "AddressFamily inet6",
        "LogLevel QUIET",
        "LoginGraceTime 75",
        "HostCertificate /cert2",
        "HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com",
    ] {
        assert!(
            dump.lines().any(|entry| entry == line),
            "missing {line}: {dump}"
        );
    }
    std::fs::write(&config, "ListenAddress [::1]:2300\n").unwrap();
    let cfg = load_and_apply_config(&cli).unwrap();
    assert_eq!(cfg.listen_addrs, ["[::1]:2300".parse().unwrap()]);
    std::fs::write(&config, "ListenAddress 127.0.0.1\n").unwrap();
    assert!(load_and_apply_config(&cli).is_err());
    std::fs::remove_file(config).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn connection_specs_and_invalid_flags() {
    for flags in [
        &["oxsshd", "-g", "-1"][..],
        &["oxsshd", "-g99999999999"],
        &["oxsshd", "-C", "user=guest"],
        &["oxsshd", "-G", "-C", "lport=22"],
        &["oxsshd", "-i", "--udp-only"],
    ] {
        assert!(OxsshdCli::try_parse_from(flags).is_err(), "{flags:?}");
    }
    let test = OxsshdCli::try_parse_from([
        "oxsshd",
        "-T",
        "-C",
        "invalid-user,user=guest,host=test,addr=10.1.2.3,laddr=127.0.0.1,lport=22,rdomain=default",
    ])
    .unwrap();
    let ctx = parse_sshd_connection_spec(test.connection_spec.as_deref().unwrap()).unwrap();
    assert_eq!(ctx.user, "guest");
    assert_eq!(ctx.addr, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
    assert!(parse_sshd_connection_spec("lport=65536").is_err());
    let mut cfg = ServerConfig::default();
    apply_cli_option(&mut cfg, "AddressFamily=inet").unwrap();
    assert!(!cfg.ipv6_only && cfg.listen_addrs.iter().all(SocketAddr::is_ipv4));
    assert!(apply_cli_option(&mut cfg, "AddressFamily=inet6").is_err());
    assert!(
        OxsshdCli::try_parse_from(["oxsshd", "-ig0"])
            .unwrap()
            .run_in_foreground()
    );
}
