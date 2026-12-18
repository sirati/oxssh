use super::*;

fn sample_ctx() -> TokenContext {
    TokenContext {
        remote_host: "10.0.0.5".into(),
        original_host: "prod-db".into(),
        remote_port: 2222,
        remote_user: "deploy".into(),
        local_user: "alice".into(),
        local_uid: 1000,
        local_hostname: "workstation.corp.local".into(),
        home_dir: PathBuf::from("/home/alice"),
        host_key_alias: Some("prod-alias".into()),
        jump_host: Some("bastion".into()),
        tunnel_device: Some("tun0".into()),
    }
}

#[test]
fn control_path_separates_routes_and_field_boundaries() {
    let mut a = sample_ctx();
    a.remote_host = "server1".into();
    a.remote_port = 23;
    let mut b = a.clone();
    b.remote_host = "server".into();
    b.remote_port = 123;
    assert_ne!(a.connection_hash(), b.connection_hash());
    let mut c = a.clone();
    c.jump_host = None;
    assert_ne!(a.connection_hash(), c.connection_hash());
    c = a.clone();
    c.host_key_alias = None;
    assert_ne!(a.connection_hash(), c.connection_hash());
}

#[test]
fn only_shell_bound_substitutions_need_command_validation() {
    let mut ctx = sample_ctx();
    ctx.remote_user = "name with spaces".into();
    assert_eq!(expand_tokens("%r", &ctx).unwrap(), ctx.remote_user);
    assert!(expand_command("echo %r", &ctx).is_err());
    assert_eq!(
        expand_command("echo %%r && echo %h", &ctx).unwrap(),
        "echo %r && echo 10.0.0.5"
    );
    for value in [
        "-option",
        "two words",
        "a;b",
        "bad\nline",
        "a'b",
        "a$b",
        "a|b",
    ] {
        ctx.remote_host = value.to_owned();
        assert!(expand_command("helper '%h'", &ctx).is_err());
    }
}

#[test]
fn expands_all_tokens() {
    let ctx = sample_ctx();
    let expanded = expand_tokens("%%|%h|%n|%p|%r|%u|%i|%L|%l|%d|%k|%j|%T", &ctx).unwrap();
    assert_eq!(
        expanded,
        "%|10.0.0.5|prod-db|2222|deploy|alice|1000|workstation|workstation.corp.local|/home/alice|prod-alias|bastion|tun0"
    );

    let hash = expand_tokens("%C", &ctx).unwrap();
    assert_eq!(hash.len(), 40);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hash, ctx.connection_hash());
}

#[test]
fn expands_tilde_and_hostname_tokens() {
    let ctx = sample_ctx();
    assert_eq!(
        expand_path_tokens("~/.ssh/cm-%r@%h:%p", &ctx).unwrap(),
        PathBuf::from("/home/alice/.ssh/cm-deploy@10.0.0.5:2222")
    );
    assert_eq!(
        expand_hostname_tokens("%h.internal.example.com", "app01").unwrap(),
        "app01.internal.example.com"
    );
    assert!(expand_tokens("%Z", &ctx).is_err());
}
