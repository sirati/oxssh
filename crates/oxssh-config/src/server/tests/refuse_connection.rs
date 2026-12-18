use super::*;

fn resolve(cfg: &ServerConfig, user: &str, groups: &[&str], addr: &str) -> EffectiveServerConfig {
    cfg.resolve_for_login(user, groups, addr.parse().unwrap())
}

#[test]
fn refusal_inherits_and_first_match_wins_independently_of_other_acls() {
    let cfg = ServerConfig::from_sshd_config_str(
        r#"
        RefuseConnection yes
        RefuseConnection no
        DenyUsers banned
        Match User alice,banned Group ops Address 10.1.0.0/16
            RefuseConnection no
            RefuseConnection yes
        Match Group ops
            RefuseConnection yes
        Match User alice
            RefuseConnection no
    "#,
    )
    .unwrap();
    cfg.validate().unwrap();
    assert!(cfg.dump_effective().contains("refuseconnection yes\n"));
    let allowed = resolve(&cfg, "alice", &["ops"], "10.1.1.1");
    assert!(allowed.login_allowed);
    assert!(!allowed.refuse_connection);
    assert!(allowed.dump_effective().contains("refuseconnection no\n"));
    let outside = resolve(&cfg, "alice", &["ops"], "192.0.2.1");
    assert!(!outside.login_allowed);
    assert_eq!(outside.deny_reason.as_deref(), Some("RefuseConnection yes"));
    assert!(!resolve(&cfg, "bob", &[], "::1").login_allowed);
    let banned = resolve(&cfg, "banned", &["ops"], "10.1.1.1");
    assert!(!banned.refuse_connection);
    assert!(!banned.login_allowed);
    assert_eq!(
        cfg,
        ServerConfig::from_toml_str(&toml::to_string(&cfg).unwrap()).unwrap()
    );
}

#[test]
fn refused_by_user_group_or_address_without_affecting_unmatched_logins() {
    let cfg = ServerConfig::from_sshd_config_str(
        r#"
        Match User blocked
            RefuseConnection yes
        Match Group restricted
            RefuseConnection yes
        Match Address 2001:db8::/32
            RefuseConnection yes
        Match All
            RefuseConnection no
    "#,
    )
    .unwrap();
    assert!(!resolve(&cfg, "blocked", &[], "127.0.0.1").login_allowed);
    assert!(!resolve(&cfg, "alice", &["restricted"], "127.0.0.1").login_allowed);
    assert!(!resolve(&cfg, "alice", &[], "2001:db8::1").login_allowed);
    assert!(resolve(&cfg, "alice", &[], "127.0.0.1").login_allowed);
}

#[test]
fn refusal_can_be_overridden_by_cli_and_unsupported_criteria_are_rejected() {
    let mut cfg = ServerConfig::default();
    assert!(!cfg.refuse_connection);
    assert!(cfg.apply_auth_directive("refuseconnection", "YES").unwrap());
    assert!(!resolve(&cfg, "alice", &[], "127.0.0.1").login_allowed);
    assert!(cfg.apply_auth_directive("refuseconnection", "no").unwrap());
    assert!(resolve(&cfg, "alice", &[], "127.0.0.1").login_allowed);
    for value in ["", "on", "123", "yes no", "maybe"] {
        assert!(cfg.apply_auth_directive("refuseconnection", value).is_err());
    }
    for criterion in [
        "Host router",
        "LocalPort 22",
        "RDomain admin",
        "LocalAddress ::1",
    ] {
        let line = format!("Match User alice {criterion}\nRefuseConnection no");
        assert!(ServerConfig::from_sshd_config_str(&line).is_err());
    }
}
