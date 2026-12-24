use super::*;

#[test]
fn full_keywords_tokens_forwards_and_ssh_g_output() {
    let cfg_text = r#"
IgnoreUnknown CustomThing,Foo*

Host prod
    HostName %h.example.com
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_%r_%n
    CertificateFile ~/.ssh/id_%r-cert.pub
    IdentityAgent ~/.ssh/agent.sock
    IdentitiesOnly yes
    ForwardAgent yes
    LocalForward 8080 127.0.0.1:80
    LocalForward udp/5353 1.1.1.1:53
    LocalForward /tmp/%r.sock /var/run/docker.sock
    UdpLocalForward 5354 8.8.8.8:53
    RemoteForward 9090 127.0.0.1:9000
    RemoteForward 1081
    UdpRemoteForward 5355 127.0.0.1:5355
    DynamicForward 127.0.0.1:1080
    GatewayPorts yes
    ExitOnForwardFailure yes
    RequestTTY force
    RemoteCommand "tmux attach -t %r@%n"
    LocalCommand echo %u@%L:%l:%i:%d:%C
    PermitLocalCommand yes
    SendEnv LANG LC_* -LC_ALL
    SetEnv COLORTERM=truecolor FOO=bar
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/known_%n
    GlobalKnownHostsFile /etc/ssh/global_kh
    HashKnownHosts yes
    HostKeyAlias prod-alias
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 10m
    EscapeChar ^a
    AddressFamily inet
    BindAddress 192.168.1.5
    BindInterface eth0
    ConnectTimeout 15
    ConnectionAttempts 3
    ServerAliveInterval 30
    ServerAliveCountMax 5
    BatchMode yes
    PasswordAuthentication no
    PubkeyAuthentication host-bound
    KbdInteractiveAuthentication no
    ForwardX11 yes
    ForwardX11Trusted yes
    ForwardX11Timeout 20m
    XAuthLocation /opt/bin/xauth
    Tunnel point-to-point
    TunnelDevice 0:1
    Compression yes
    ObscureKeystrokeTiming interval:25
    StreamLocalBindMask 0111
    StreamLocalBindUnlink yes
    ForkAfterAuthentication yes
    StdinNull yes
    SessionType subsystem
    Tag web-tier
    LogLevel VERBOSE
    RefuseConnection no
    AddKeysToAgent confirm 1h
    TransportMode ssh3
    QuicPort 4433
    UdpMuxLinks 24
    RedundancyMode 2
    PersistSession yes
    RestoreSession auto
    ZeroRtt yes
    UrlPath /custom-ssh3
    CustomThing ignored_value
    FooBar also_ignored
"#;

    let resolved = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_text)
        .with_local_user("alice")
        .with_local_uid(1000)
        .with_local_hostname("laptop.home.arpa")
        .with_home_dir("/home/alice")
        .resolve("prod")
        .unwrap();

    assert_eq!(resolved.hostname, "prod.example.com");
    assert_eq!(resolved.user, "deploy");
    assert_eq!(resolved.port, 2222);
    assert_eq!(
        resolved.identity_files,
        vec![PathBuf::from("/home/alice/.ssh/id_deploy_prod")]
    );
    assert_eq!(
        resolved.certificate_files,
        vec![PathBuf::from("/home/alice/.ssh/id_deploy-cert.pub")]
    );
    assert_eq!(
        resolved.identity_agent,
        IdentityAgent::Path(PathBuf::from("/home/alice/.ssh/agent.sock"))
    );
    assert!(resolved.identities_only);
    assert_eq!(resolved.forward_agent, ForwardAgent::Yes);
    assert_eq!(resolved.local_forwards.len(), 4);
    // GatewayPorts yes promoted omitted bind host to "*"
    assert_eq!(
        resolved.local_forwards[0],
        ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "*".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 80,
            },
        }
    );
    assert_eq!(
        resolved.local_forwards[1],
        ForwardSpec::Local {
            bind: ForwardEndpoint::Udp {
                host: "*".into(),
                port: 5353,
            },
            target: ForwardEndpoint::Udp {
                host: "1.1.1.1".into(),
                port: 53,
            },
        }
    );
    assert_eq!(
        resolved.local_forwards[2],
        ForwardSpec::Local {
            bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/deploy.sock")),
            target: ForwardEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
        }
    );
    assert_eq!(resolved.remote_forwards.len(), 3);
    assert_eq!(
        resolved.remote_forwards[1],
        ForwardSpec::ReverseDynamicSocks {
            bind_host: "*".into(),
            bind_port: 1081,
        }
    );
    assert_eq!(resolved.dynamic_forwards.len(), 1);
    assert_eq!(resolved.escape_char, EscapeChar::Char(1)); // ^a
    assert_eq!(resolved.control_persist, ControlPersist::Seconds(600));
    assert_eq!(resolved.forward_x11_timeout_secs, 1200);
    assert_eq!(resolved.stream_local_bind_mask, 0o111);
    assert_eq!(
        resolved.obscure_keystroke_timing,
        ObscureKeystrokeTiming::IntervalMs(25)
    );
    assert_eq!(
        resolved.add_keys_to_agent,
        AddKeysToAgent::ConfirmTimeout(3600)
    );
    assert_eq!(resolved.transport_mode, TransportMode::Ssh3);
    assert_eq!(resolved.effective_quic_port(), 4433);
    assert_eq!(resolved.udpmux_links, 24);
    assert_eq!(resolved.redundancy_mode, RedundancyMode::Fixed(2));
    assert!(resolved.persist_session);
    assert_eq!(resolved.restore_session.as_deref(), Some("auto"));
    assert!(resolved.zero_rtt);
    assert_eq!(resolved.url_path, "/custom-ssh3");
    assert!(
        resolved
            .control_path
            .as_ref()
            .unwrap()
            .to_string_lossy()
            .starts_with("/home/alice/.ssh/cm-")
    );

    let dumped = format_ssh_G(&resolved);
    assert!(dumped.contains("hostname prod.example.com\n"));
    assert!(dumped.contains("port 2222\n"));
    assert!(dumped.contains("transportmode ssh3\n"));
    assert!(dumped.contains("quicport 4433\n"));
    assert!(dumped.contains("udpmuxlinks 24\n"));
    assert!(dumped.contains("urlpath /custom-ssh3\n"));
}

#[test]
fn clear_all_forwardings_clears_local_remote_dynamic() {
    let cfg_text = r#"
Host box
    LocalForward 8080 127.0.0.1:80
    RemoteForward 9090 127.0.0.1:90
    DynamicForward 1080
    ClearAllForwardings yes
"#;
    let resolved = resolve_from_str(cfg_text, "box").unwrap();
    assert!(resolved.clear_all_forwardings);
    assert!(resolved.local_forwards.is_empty());
    assert!(resolved.remote_forwards.is_empty());
    assert!(resolved.dynamic_forwards.is_empty());
}

#[test]
fn rejects_unknown_option_not_in_ignore_unknown() {
    let err = resolve_from_str("Host *\n    BogusOption 123\n", "example.com");
    assert!(err.is_err());
}

#[test]
fn dash_f_replaces_default_configs_and_dash_f_none_skips_all() {
    let dir = make_temp_dir("dash_f");
    let user_cfg = dir.join("user.conf");
    let custom_cfg = dir.join("custom.conf");
    std::fs::write(&user_cfg, "Host *\n    Port 2201\n    User usercfg\n").unwrap();
    std::fs::write(&custom_cfg, "Host *\n    Port 2202\n").unwrap();

    let from_custom = ClientConfigLoader::empty()
        .with_user_config(Some(user_cfg.clone()))
        .with_config_file(&custom_cfg)
        .with_local_user("me")
        .resolve("box")
        .unwrap();
    assert_eq!(from_custom.port, 2202);
    assert_eq!(from_custom.user, "me"); // user_cfg was skipped!

    let from_none = ClientConfigLoader::empty()
        .with_user_config(Some(user_cfg))
        .with_config_file("none")
        .with_local_user("me")
        .resolve("box")
        .unwrap();
    assert_eq!(from_none.port, 22);
    assert_eq!(from_none.user, "me");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn canonicalize_yes_skips_with_proxy_but_always_runs() {
    let mut known = HashSet::new();
    known.insert("app.corp.local".to_string());
    let resolver = MockResolver { known };

    let cfg_yes = r#"
CanonicalizeHostname yes
CanonicalDomains corp.local
Host app
    ProxyJump bastion
"#;
    let res_yes = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_yes)
        .resolve_with_resolver("app", &resolver)
        .unwrap();
    assert_eq!(res_yes.hostname, "app");

    let cfg_always = r#"
CanonicalizeHostname always
CanonicalDomains corp.local
Host app
    ProxyJump bastion
"#;
    let res_always = ClientConfigLoader::empty()
        .with_inline_config(".", cfg_always)
        .resolve_with_resolver("app", &resolver)
        .unwrap();
    assert_eq!(res_always.hostname, "app.corp.local");
}

#[test]
fn parse_redundancy_mode_accepts_zero_off_no_auto_and_fixed_factors() {
    assert_eq!(parse_redundancy_mode("auto").unwrap(), RedundancyMode::Auto);
    for off in ["0", "off", "no", " OFF ", "No"] {
        assert_eq!(
            parse_redundancy_mode(off).unwrap(),
            RedundancyMode::Fixed(0),
            "expected Fixed(0) for '{off}'"
        );
    }
    assert_eq!(parse_redundancy_mode("1").unwrap(), RedundancyMode::Fixed(1));
    assert_eq!(parse_redundancy_mode("2").unwrap(), RedundancyMode::Fixed(2));
    assert_eq!(parse_redundancy_mode("3").unwrap(), RedundancyMode::Fixed(3));
    assert!(parse_redundancy_mode("4").is_err());
    assert!(parse_redundancy_mode("bogus").is_err());

    let cfg = resolve_from_str("Host box\n  RedundancyMode off\n", "box").unwrap();
    assert_eq!(cfg.redundancy_mode, RedundancyMode::Fixed(0));
}
