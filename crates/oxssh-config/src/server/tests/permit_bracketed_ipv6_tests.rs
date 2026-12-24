use super::*;

#[test]
fn permit_open_and_listen_strip_ipv6_brackets() {
    let toml_cfg = r#"
permit_open = ["[::1]:8080", "[2001:db8::*]:*", "127.0.0.1:9000"]
permit_listen = ["[::1]:7000", "[fd00::*]:*"]
"#;
    let cfg = ServerConfig::from_toml_str(toml_cfg).unwrap();
    cfg.validate().unwrap();
    let eff = cfg.resolve_for_login("alice", &[], "127.0.0.1".parse().unwrap());

    // Bracketed and unbracketed IPv6 hosts both match PermitOpen.
    assert!(eff.is_open_permitted("::1", 8080));
    assert!(eff.is_open_permitted("[::1]", 8080));
    assert!(eff.is_open_permitted("2001:db8::42", 443));
    assert!(eff.is_open_permitted("[2001:db8::42]", 443));
    assert!(!eff.is_open_permitted("[::1]", 8081));
    assert!(!eff.is_open_permitted("[::2]", 8080));
    // Asymmetric brackets must not match.
    assert!(!eff.is_open_permitted("[::1", 8080));
    assert!(!eff.is_open_permitted("::1]", 8080));

    // Bracketed and unbracketed IPv6 hosts both match PermitListen.
    assert!(eff.is_listen_permitted(Some("::1"), 7000));
    assert!(eff.is_listen_permitted(Some("[::1]"), 7000));
    assert!(eff.is_listen_permitted(Some("fd00::7"), 9999));
    assert!(eff.is_listen_permitted(Some("[fd00::7]"), 9999));
    assert!(!eff.is_listen_permitted(Some("[::1]"), 7001));
    assert!(!eff.is_listen_permitted(Some("[::2]"), 7000));
    assert!(!eff.is_listen_permitted(Some("[::1"), 7000));
    assert!(!eff.is_listen_permitted(None, 7000));
}
