use super::*;

#[test]
fn validation_catches_invalid_server_configs() {
    let cfg = ServerConfig {
        udp_enabled: false,
        tcp_enabled: false,
        ..Default::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = ServerConfig {
        authorized_keys_command: Some("/usr/bin/fetch-keys".into()),
        authorized_keys_command_user: None,
        ..Default::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = ServerConfig {
        per_source_penalty_exempt_list: vec!["10.0.0.0/99".into()],
        ..Default::default()
    };
    assert!(cfg.validate().is_err());

    let cfg = ServerConfig {
        ssh3_url_path: "no-leading-slash".into(),
        ..Default::default()
    };
    assert!(cfg.validate().is_err());

    let mut cfg = ServerConfig::default();
    cfg.match_blocks.push(ServerMatchBlock::default());
    assert!(cfg.validate().is_err());
}

#[test]
fn parses_sshd_t_c_connection_spec() {
    let ctx = parse_sshd_connection_spec("user=alice,addr=10.2.3.4,group=wheel,group=ops").unwrap();
    assert_eq!(ctx.user, "alice");
    assert_eq!(ctx.addr, "10.2.3.4".parse::<IpAddr>().unwrap());
    assert_eq!(ctx.groups, vec!["wheel", "ops"]);
}

#[test]
fn toml_roundtrip_ipv6_cidr_and_none_clearing_in_match() {
    let default_cfg = ServerConfig::default();
    default_cfg.validate().unwrap();
    let serialized = toml::to_string(&default_cfg).unwrap();
    let reparsed = ServerConfig::from_toml_str(&serialized).unwrap();
    assert_eq!(default_cfg, reparsed);

    let global_dump = default_cfg.dump_effective();
    assert!(global_dump.contains("permitrootlogin prohibit-password\n"));
    assert!(global_dump.contains("ssh3urlpath /ssh3-term\n"));

    let toml_cfg = r#"
force_command = "/usr/bin/restricted"
chroot_directory = "/srv/jail"
banner = "/etc/issue.net"
permit_root_login = "forced-commands-only"
per_source_penalty_exempt_list = ["2001:db8::/32", "10.0.0.0/8"]

[max_startups]
start = 12
rate = 25
full = 80

[[match]]
group = ["admins"]
address = ["2001:db8::/32", "!2001:db8::bad"]
force_command = "none"
chroot_directory = "none"
banner = "none"
"#;
    let cfg = ServerConfig::from_toml_str(toml_cfg).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.permit_root_login, PermitRootLogin::ForcedCommandsOnly);
    assert_eq!(
        cfg.max_startups,
        MaxStartups {
            start: 12,
            rate: 25,
            full: 80
        }
    );

    let admin_v6 = cfg.resolve_for_login("ops", &["admins"], "2001:db8::1".parse().unwrap());
    assert!(admin_v6.force_command.is_none());
    assert!(admin_v6.chroot_directory.is_none());
    assert!(admin_v6.banner.is_none());
    assert!(admin_v6.is_penalty_exempt("2001:db8::1".parse().unwrap()));
    // IPv4-mapped IPv6 matches IPv4 exempt CIDR!
    assert!(admin_v6.is_penalty_exempt("::ffff:10.1.2.3".parse().unwrap()));

    let admin_bad_v6 = cfg.resolve_for_login("ops", &["admins"], "2001:db8::bad".parse().unwrap());
    assert_eq!(
        admin_bad_v6.force_command.as_deref(),
        Some("/usr/bin/restricted")
    );
    assert_eq!(
        admin_bad_v6.chroot_directory,
        Some(PathBuf::from("/srv/jail"))
    );
    assert_eq!(admin_bad_v6.banner, Some(PathBuf::from("/etc/issue.net")));

    // Integer MaxStartups shorthand in TOML
    let int_ms = ServerConfig::from_toml_str("max_startups = 48\n").unwrap();
    assert_eq!(
        int_ms.max_startups,
        MaxStartups {
            start: 48,
            rate: 100,
            full: 48
        }
    );
}

#[test]
fn zero_rtt_challenge_pool_config_toml_sshd_and_validation() {
    let def = ServerConfig::default();
    assert_eq!(def.zero_rtt_sibling_window_ms, 2_000);
    assert_eq!(def.zero_rtt_challenge_pool_size, 16);
    def.validate().unwrap();
    let dump = def.dump_effective();
    assert!(dump.contains("zerorttsiblingwindowms 2000\n"));
    assert!(dump.contains("zerorttchallengepoolsize 16\n"));

    // TOML overrides
    let toml_cfg = ServerConfig::from_toml_str(
        "zero_rtt_sibling_window_ms = 3500\nzero_rtt_challenge_pool_size = 32\n",
    )
    .unwrap();
    toml_cfg.validate().unwrap();
    assert_eq!(toml_cfg.zero_rtt_sibling_window_ms, 3_500);
    assert_eq!(toml_cfg.zero_rtt_challenge_pool_size, 32);
    let eff = toml_cfg.resolve_for_login("alice", &[], "127.0.0.1".parse().unwrap());
    assert_eq!(eff.zero_rtt_sibling_window_ms, 3_500);
    assert_eq!(eff.zero_rtt_challenge_pool_size, 32);

    // OpenSSH sshd_config directives (first-match-wins)
    let sshd_cfg = ServerConfig::from_sshd_config_str(
        "ZeroRttSiblingWindowMs 750\nZeroRttSiblingWindowMs 5000\nZeroRttChallengePoolSize 24\n",
    )
    .unwrap();
    sshd_cfg.validate().unwrap();
    assert_eq!(sshd_cfg.zero_rtt_sibling_window_ms, 750);
    assert_eq!(sshd_cfg.zero_rtt_challenge_pool_size, 24);

    // Bounds validation: sibling window 100..=10_000, pool size 1..=64
    let bad = ServerConfig {
        zero_rtt_sibling_window_ms: 99,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let bad = ServerConfig {
        zero_rtt_sibling_window_ms: 10_001,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let bad = ServerConfig {
        zero_rtt_challenge_pool_size: 0,
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let bad = ServerConfig {
        zero_rtt_challenge_pool_size: 65,
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

#[test]
fn relay_and_rich_transport_obey_match_policy() {
    let cfg = ServerConfig::from_sshd_config_str(
            "PermitRichTransport no\nMatch User alice\n PermitBulkRelay yes\n RelayCustodyRamMb 4\n PermitRichTransport yes\n",
        ).unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let alice = cfg.resolve_for_login("alice", &[], ip);
    let bob = cfg.resolve_for_login("bob", &[], ip);
    assert!(alice.permit_bulk_relay && alice.permit_rich_transport);
    assert_eq!(alice.relay_custody_ram_mb, 4);
    assert!(!bob.permit_bulk_relay && !bob.permit_rich_transport);
    assert!(
        ServerConfig::from_sshd_config_str("RelayCustodyRamMb 0")
            .unwrap()
            .validate()
            .is_err()
    );
}
