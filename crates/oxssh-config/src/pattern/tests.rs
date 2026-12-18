use super::*;

#[test]
fn wildcard_matching_basic_and_star_dos() {
    assert!(match_wildcard(
        "web-01.prod.example.com",
        "*.example.com",
        true
    ));
    assert!(match_wildcard(
        "WEB-01.PROD.EXAMPLE.COM",
        "*.example.com",
        true
    ));
    assert!(!match_wildcard("WEB-01", "web-01", false));
    assert!(match_wildcard("host1", "host?", true));
    assert!(!match_wildcard("host12", "host?", true));
    // Pathological star pattern must complete instantly.
    assert!(!match_wildcard(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
        "*a*a*a*a*a*a*a*a*a*a*a*a*a*b",
        false
    ));
}

#[test]
fn pattern_list_negation() {
    let pats = vec!["*.example.com".into(), "!bad.example.com".into()];
    assert!(match_pattern_list("good.example.com", &pats, true));
    assert!(!match_pattern_list("bad.example.com", &pats, true));
    assert!(!match_pattern_list("other.org", &pats, true));

    let neg_only = vec!["!root".into()];
    assert!(!match_pattern_list("alice", &neg_only, false));
    assert!(match_pattern_list_allow_neg_only("alice", &neg_only, false));
    assert!(!match_pattern_list_allow_neg_only("root", &neg_only, false));
}

#[test]
fn cidr_and_address_matching() {
    let v4: IpAddr = "10.20.30.40".parse().unwrap();
    let mapped: IpAddr = "::ffff:10.20.30.40".parse().unwrap();
    let v6: IpAddr = "2001:db8::42".parse().unwrap();

    let block4 = CidrBlock::parse("10.0.0.0/8").unwrap();
    assert!(block4.contains(v4));
    assert!(block4.contains(mapped));
    assert!(!block4.contains("192.168.1.1".parse().unwrap()));

    let block6 = CidrBlock::parse("2001:db8::/32").unwrap();
    assert!(block6.contains(v6));
    assert!(!block6.contains("2001:db9::1".parse().unwrap()));

    let list = vec!["10.0.0.0/8".into(), "!10.20.30.40".into()];
    assert!(!match_address_list(v4, &list, false));
    assert!(match_address_list(
        "10.20.30.41".parse().unwrap(),
        &list,
        false
    ));
}

#[test]
fn duration_parsing() {
    assert_eq!(parse_ssh_duration("600").unwrap(), 600);
    assert_eq!(parse_ssh_duration("10m").unwrap(), 600);
    assert_eq!(parse_ssh_duration("1h30m").unwrap(), 5400);
    assert_eq!(parse_ssh_duration("2d").unwrap(), 172_800);
    assert_eq!(parse_ssh_duration("1w").unwrap(), 604_800);
    assert!(parse_ssh_duration("abc").is_err());
}

#[test]
fn config_line_tokenization() {
    assert_eq!(
        split_keyword_and_rest("  HostName = example.com  "),
        Some(("HostName".into(), "example.com".into()))
    );
    assert_eq!(
        split_keyword_and_rest("Port=2222"),
        Some(("Port".into(), "2222".into()))
    );
    assert_eq!(split_keyword_and_rest("  # comment"), None);
    assert_eq!(
        split_config_tokens(r#""/path/with spaces/id" other"#).unwrap(),
        vec!["/path/with spaces/id", "other"]
    );
}
