use super::*;

#[test]
fn first_match_wins_and_precedence_layers() {
    let dir = make_temp_dir("precedence");
    let oxssh_cfg = dir.join("oxssh_config");
    let user_cfg = dir.join("ssh_config");
    let sys_cfg = dir.join("sys_ssh_config");

    std::fs::write(
        &oxssh_cfg,
        r#"
Host app
    Port 2201
    TransportMode quic
    UdpMuxLinks 32
"#,
    )
    .unwrap();

    std::fs::write(
        &user_cfg,
        r#"
Host app
    HostName 10.0.1.50
    User user_from_ssh
    Port 2202
    TransportMode ssh2
"#,
    )
    .unwrap();

    std::fs::write(
        &sys_cfg,
        r#"
Host *
    User sysuser
    Port 2222
    ServerAliveInterval 60
"#,
    )
    .unwrap();

    // File precedence: oxssh > ~/.ssh/config > /etc/ssh/ssh_config
    let cfg = ClientConfigLoader::empty()
        .with_oxssh_config(Some(oxssh_cfg.clone()))
        .with_user_config(Some(user_cfg.clone()))
        .with_system_config(Some(sys_cfg.clone()))
        .with_local_user("localme")
        .with_home_dir("/home/localme")
        .resolve("app")
        .unwrap();

    assert_eq!(cfg.hostname, "10.0.1.50");
    assert_eq!(cfg.port, 2201); // from oxssh config
    assert_eq!(cfg.user, "user_from_ssh"); // from ~/.ssh/config
    assert_eq!(cfg.server_alive_interval_secs, 60); // from system config
    assert_eq!(cfg.transport_mode, TransportMode::Quic);
    assert_eq!(cfg.udpmux_links, 32);

    // CLI > -o > files
    let cfg2 = ClientConfigLoader::empty()
        .with_oxssh_config(Some(oxssh_cfg))
        .with_user_config(Some(user_cfg))
        .with_system_config(Some(sys_cfg))
        .with_cli_options(["Port=2299", "User=optuser", "Port=2288"])
        .with_cli_overrides(CliOverrides {
            port: Some(2277),
            ..Default::default()
        })
        .resolve("app")
        .unwrap();

    assert_eq!(cfg2.port, 2277); // CLI flag beats -o
    assert_eq!(cfg2.user, "optuser"); // -o beats config files

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn host_wildcards_negation_and_match_blocks() {
    let cfg_text = r#"
Host *.prod.example.com !bastion.prod.example.com
    User prodops
    Tag production

Host bastion.prod.example.com
    User jump
    Port 2222

Match host *.prod.example.com !user jump
    ProxyJump jump@bastion.prod.example.com:2222

Match tagged production
    PersistSession yes
    RedundancyMode 3

Match final originalhost web1.prod.example.com
    ZeroRtt yes

Host *
    User fallback
    Port 22
"#;

    let web = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .with_local_user("alice")
        .with_home_dir("/home/alice")
        .resolve("web1.prod.example.com")
        .unwrap();

    assert_eq!(web.user, "prodops");
    assert_eq!(web.tag.as_deref(), Some("production"));
    assert_eq!(web.proxy_jump.len(), 1);
    assert_eq!(web.proxy_jump[0].host, "bastion.prod.example.com");
    assert_eq!(web.proxy_jump[0].port, Some(2222));
    assert!(web.persist_session);
    assert_eq!(web.redundancy_mode, RedundancyMode::Fixed(3));
    assert!(web.zero_rtt);

    let bastion = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .with_local_user("alice")
        .with_home_dir("/home/alice")
        .resolve("bastion.prod.example.com")
        .unwrap();

    assert_eq!(bastion.user, "jump");
    assert_eq!(bastion.port, 2222);
    assert!(bastion.proxy_jump.is_empty());
    assert!(!bastion.persist_session);
}

#[test]
fn match_final_placed_above_host_block() {
    let cfg_text = r#"
Match final host *.internal.corp
    ProxyJump bastion.corp
    User internaluser

Match final tagged blue
    Port 2244

Host app
    HostName app01.internal.corp
    Tag blue

Host *
    User defaultuser
    Port 22
"#;

    let resolved = resolve_from_str(cfg_text, "app").unwrap();
    assert_eq!(resolved.hostname, "app01.internal.corp");
    // OpenSSH retains the values selected by Host * on pass one.
    assert_eq!(resolved.user, "defaultuser");
    assert_eq!(resolved.port, 22);
    assert_eq!(resolved.proxy_jump.len(), 1);
    assert_eq!(resolved.proxy_jump[0].host, "bastion.corp");
}

#[test]
fn match_exec_and_negated_exec() {
    let cfg_text = r#"
Match exec "true"
    Port 2211

Match !exec "false"
    User execuser

Match exec "false"
    User neveruser
"#;
    let resolved = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .with_local_user("bob")
        .resolve("myhost")
        .unwrap();
    assert_eq!(resolved.port, 2211);
    assert_eq!(resolved.user, "execuser");
}

#[test]
fn canonicalization_with_mock_resolver_and_match_canonical() {
    let cfg_text = r#"
CanonicalizeHostname yes
CanonicalDomains corp.example.com lab.example.com
CanonicalizeMaxDots 1
CanonicalizeFallbackLocal no

Match canonical host *.corp.example.com
    User corpuser
    Port 2222

Host *
    User defaultuser
    Port 22
"#;
    let mut known = HashSet::new();
    known.insert("db1.corp.example.com".to_string());
    let resolver = MockResolver { known };

    let resolved = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .resolve_with_resolver("db1", &resolver)
        .unwrap();

    assert_eq!(resolved.original_host, "db1");
    assert_eq!(resolved.hostname, "db1.corp.example.com");
    assert_eq!(resolved.user, "defaultuser");
    assert_eq!(resolved.port, 22);

    // Unresolvable host fails when CanonicalizeFallbackLocal is no.
    let err = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .resolve_with_resolver("missing", &resolver);
    assert!(err.is_err());
}

#[test]
fn recursive_include_glob_cycle_and_depth_guard() {
    let dir = make_temp_dir("include");
    let conf_d = dir.join("conf.d");
    std::fs::create_dir_all(&conf_d).unwrap();

    std::fs::write(
        dir.join("main.conf"),
        "Include conf.d/*.conf\nHost *\n    User mainuser\n    Port 22\n",
    )
    .unwrap();
    std::fs::write(conf_d.join("10-first.conf"), "Host box\n    Port 2210\n").unwrap();
    std::fs::write(
        conf_d.join("20-second.conf"),
        "Host box\n    Port 2220\n    User boxuser\n",
    )
    .unwrap();

    let resolved = ClientConfigLoader::empty()
        .with_config_file(dir.join("main.conf"))
        .resolve("box")
        .unwrap();
    assert_eq!(resolved.port, 2210); // 10-first sorted before 20-second
    assert_eq!(resolved.user, "boxuser");

    // Cycle detection: a -> b -> a
    let a = dir.join("cycle_a.conf");
    let b = dir.join("cycle_b.conf");
    std::fs::write(&a, format!("Include {}\n", b.display())).unwrap();
    std::fs::write(&b, format!("Include {}\n", a.display())).unwrap();
    let cycle_err = ClientConfigLoader::empty()
        .with_config_file(&a)
        .resolve("box");
    assert!(cycle_err.is_err());
    assert!(cycle_err.unwrap_err().to_string().contains("cycle"));

    // Depth limit (> 16)
    for idx in 0..=18 {
        let p = dir.join(format!("depth_{idx}.conf"));
        if idx < 18 {
            let next = dir.join(format!("depth_{}.conf", idx + 1));
            std::fs::write(&p, format!("Include {}\n", next.display())).unwrap();
        } else {
            std::fs::write(&p, "Port 2222\n").unwrap();
        }
    }
    let depth_err = ClientConfigLoader::empty()
        .with_config_file(dir.join("depth_0.conf"))
        .resolve("box");
    assert!(depth_err.is_err());
    assert!(depth_err.unwrap_err().to_string().contains("depth"));

    let _ = std::fs::remove_dir_all(&dir);
}
