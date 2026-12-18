use super::{ClientConfigLoader, format_ssh_G, resolve_from_str, unsupported_options};

#[test]
fn included_options_keep_modifiers_and_respect_per_host_precedence() {
    let dir = super::tests::make_temp_dir("openssh-options");
    let fragments = dir.join("conf.d");
    std::fs::create_dir(&fragments).unwrap();
    std::fs::write(
        dir.join("config"),
        r#"
Host app !blocked # ignored comment
    Include conf.d/*.conf # ordered
    HostName %h.internal
    IdentityFile '/tmp/key #1'
    ProxyCommand echo %h # command tail
Host *
    Ciphers aes256-ctr
    KexAlgorithms +ssh-placeholder
    LocalForward 8080 localhost:80
Match final host *.internal
    MACs -hmac-sha1*
    Ciphers aes192-ctr
"#,
    )
    .unwrap();
    std::fs::write(fragments.join("10-first.conf"), "Include common.conf\n").unwrap();
    std::fs::write(
        dir.join("common.conf"),
        "Ciphers = \"^aes128-ctr,aes256-ctr\" # comment\nHostKeyAlgorithms +ssh-ed25519\n",
    )
    .unwrap();
    std::fs::write(fragments.join("20-second.conf"), "Ciphers aes192-ctr\n").unwrap();

    let loader = ClientConfigLoader::empty()
        .with_config_file(dir.join("config"))
        .with_cli_options(["KexAlgorithms=-diffie-hellman-*"]);
    let cfg = loader.resolve("app").unwrap();
    assert_eq!(cfg.hostname, "app.internal");
    assert_eq!(cfg.local_forwards.len(), 1);
    assert_eq!(cfg.identity_files.len(), 1);
    assert!(cfg.identity_files[0].ends_with("key #1"));
    assert_eq!(
        cfg.proxy_command.as_deref(),
        Some("echo app.internal # command tail")
    );
    let dump = format_ssh_G(&cfg);
    for line in [
        "ciphers ^aes128-ctr,aes256-ctr",
        "kexalgorithms -diffie-hellman-*",
        "hostkeyalgorithms +ssh-ed25519",
        "macs -hmac-sha1*",
    ] {
        assert_eq!(dump.lines().filter(|l| *l == line).count(), 1, "{line}");
    }
    assert!(unsupported_options(&cfg).is_empty());
    let blocked = loader.resolve("blocked").unwrap();
    assert_eq!(blocked.compat_options["ciphers"], "aes256-ctr");
    assert!(!blocked.compat_options.contains_key("macs"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn first_proxy_directive_wins_and_hostname_expands_only_once() {
    let cfg = resolve_from_str(
        "HostName %h.internal\nProxyJump example\nProxyCommand echo bad",
        "app",
    )
    .unwrap();
    assert_eq!(cfg.hostname, "app.internal");
    assert_eq!(cfg.proxy_jump.len(), 1);
    assert!(cfg.proxy_command.is_none());
    let cfg = resolve_from_str("ProxyCommand echo ok\nProxyJump example", "app").unwrap();
    assert_eq!(cfg.proxy_command.as_deref(), Some("echo ok"));
    assert!(cfg.proxy_jump.is_empty());
}

#[test]
fn unsupported_options_are_reported_by_name_only() {
    let cfg = resolve_from_str(
        "Host example\n LogVerbose file.c:*\n EnableEscapeCommandline no\n KbdInteractiveDevices private\n RevokedHostKeys none\nHost other\n UseKeychain yes",
        "example",
    )
    .unwrap();
    let mut names = unsupported_options(&cfg);
    names.sort();
    assert_eq!(names, ["EnableEscapeCommandline", "LogVerbose"]);
}

#[test]
fn host_trust_options_are_resolved_without_running_the_command() {
    for line in [
        "RevokedHostKeys /etc/ssh/revoked",
        "KnownHostsCommand /usr/bin/known-hosts %h",
        "CASignatureAlgorithms -rsa-sha2-*",
        "RequiredRSASize 4096",
    ] {
        let config = format!("Host protected\n {line}");
        let cfg = resolve_from_str(&config, "protected").unwrap();
        assert!(unsupported_options(&cfg).is_empty());
        if line.starts_with("KnownHostsCommand") {
            assert_eq!(
                cfg.known_hosts_command_args().unwrap().unwrap(),
                ["/usr/bin/known-hosts", "protected"]
            );
        }
        assert!(resolve_from_str(&config, "other").is_ok(), "{line}");
    }
}

#[test]
fn parse_errors_report_source_and_line() {
    for bad in [
        "User alice extra",
        "Ciphers # empty",
        "MACs hmac-sha2-256 extra",
        "Match all host foo",
        "HostKeyAlgorithms \"ssh-ed25519",
        "Port not-a-port",
    ] {
        let err = resolve_from_str(&format!("Host other\n{bad}"), "app").unwrap_err();
        assert!(err.to_string().contains("<inline>:2:"), "{err}");
    }
}

#[test]
fn final_pass_matches_expanded_hostname_and_keeps_alias_policy() {
    let cfg = resolve_from_str(
        "Match final all\n Ciphers aes256-ctr\nHost app\n HostName %h.example\n Ciphers aes128-ctr\nHost app.example\n Port 1234\nMatch canonical originalhost app\n User ops",
        "app",
    ).unwrap();
    assert_eq!(cfg.compat_options["ciphers"], "aes128-ctr");
    assert_eq!(cfg.hostname, "app.example");
    assert_eq!(cfg.port, 1234);
    assert_eq!(cfg.user, "ops");
}

#[test]
fn default_identities_include_security_keys_and_composites() {
    let host = ClientConfigLoader::empty().with_home_dir("/home/example").resolve("host").unwrap();
    let names: Vec<_> = host.identity_files.iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap()).collect();
    assert_eq!(names, ["id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519",
                      "id_ed25519_sk", "id_mldsa44_ed25519"]);
    let disabled = resolve_from_str("IdentityFile none", "host").unwrap();
    assert!(disabled.identity_files.is_empty());
}
