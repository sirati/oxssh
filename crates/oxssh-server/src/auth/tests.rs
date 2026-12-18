use super::*;

#[test]
fn shadow_sha256_and_sha512_official_test_vectors() {
    // Official Ulrich Drepper SHA-256 crypt test vector:
    let expected_256 = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
    assert!(verify_shadow_crypt_hash(b"Hello world!", expected_256));
    assert!(!verify_shadow_crypt_hash(b"Wrong password", expected_256));

    // Official Ulrich Drepper SHA-512 crypt test vector:
    let expected_512 = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
    assert!(verify_shadow_crypt_hash(b"Hello world!", expected_512));
    assert!(!verify_shadow_crypt_hash(b"Wrong password", expected_512));

    // Explicit rounds=10000 SHA-512 test vector (16-byte truncated salt per Drepper spec):
    let expected_rounds = "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.";
    assert!(verify_shadow_crypt_hash(b"Hello world!", expected_rounds));
}

#[test]
fn shadow_content_scans_full_buffer_and_handles_locked_unknown_and_unsupported() {
    let shadow = "\
root:!:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
modern:$y$j9T$abcdefghijklmnop$0123456789abcdef:19000:0:99999:7:::
alice:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1:19000:0:99999:7:::
bob:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5:19000:0:99999:7:::
";
    assert!(verify_shadow_content(Some(shadow), "alice", "Hello world!"));
    assert!(!verify_shadow_content(
        Some(shadow),
        "alice",
        "Wrong password"
    ));
    assert!(verify_shadow_content(Some(shadow), "bob", "Hello world!"));
    assert!(!verify_shadow_content(Some(shadow), "root", "Hello world!"));
    assert!(!verify_shadow_content(
        Some(shadow),
        "daemon",
        "Hello world!"
    ));
    assert!(!verify_shadow_content(
        Some(shadow),
        "modern",
        "Hello world!"
    ));
    assert!(!verify_shadow_content(
        Some(shadow),
        "nonexistent",
        "Hello world!"
    ));
    assert!(!verify_shadow_content(None, "alice", "Hello world!"));
}

#[tokio::test]
async fn resolve_authorized_keys_does_not_early_error_for_unknown_user() {
    let cfg = ServerConfig::default();
    let overrides = ServerAuthOverrides {
        allow_virtual_users: false,
        ..Default::default()
    };
    let (verifier, eff) = resolve_authorized_keys_verifier(
        &cfg,
        &overrides,
        "oxssh_nonexistent_user_99999",
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        false,
        false,
    )
    .await
    .expect("unknown user must return empty fail-closed verifier rather than short-circuit error");
    assert!(!eff.login_allowed);
    assert!(verifier.entries().is_empty());

    let sync_verifier = resolve_authorized_keys_sync(
        &cfg,
        &overrides,
        "oxssh_nonexistent_user_99999",
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        false,
        false,
    )
    .expect("sync lookup must return empty fail-closed verifier for unknown user");
    assert!(sync_verifier.entries().is_empty());
}

#[cfg(unix)]
#[test]
fn rejects_aliases_that_would_skip_permit_root_login() {
    assert!(reject_root_alias("root", "root", 0, false).is_ok());
    assert!(reject_root_alias("alias", "alias", 0, false).is_err());
    assert!(reject_root_alias("alias", "root", 0, false).is_err());
    assert!(reject_root_alias("other", "other", 1000, false).is_ok());
}
