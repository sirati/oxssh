use super::*;

// ============================================================================
// 8. `~/.config/oxssh/known_hosts` Auto-Loading & `/dev/null` Override Tests
// ============================================================================

#[test]
fn known_hosts_loader_includes_oxssh_known_hosts_unless_dev_null_or_none() {
    use oxssh_crypto::{HostKeyPair, HostVerifyResult, append_known_host};

    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let dir = std::env::temp_dir().join(format!("oxssh-kh-test-{}", hex::encode(rand_id)));
    std::fs::create_dir_all(&dir).unwrap();

    let user_kh_path = dir.join("user_known_hosts");
    let oxssh_kh_path = dir.join("oxssh_known_hosts");

    let alpha_key = HostKeyPair::generate_ed25519("alpha").unwrap();
    let beta_key = HostKeyPair::generate_ed25519("beta").unwrap();

    append_known_host(
        &user_kh_path,
        "alpha.example",
        22,
        alpha_key.public_key(),
        false,
    )
    .unwrap();
    append_known_host(
        &oxssh_kh_path,
        "beta.example",
        2222,
        beta_key.public_key(),
        false,
    )
    .unwrap();

    // 1. Default UserKnownHostsFile (not explicitly disabled): loads oxssh_known_hosts too!
    let default_args = CliArgs::parse_from(["beta.example"]).unwrap();
    let default_resolved = default_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let default_store =
        load_known_hosts_store_with_oxssh_path(&default_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        default_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Trusted
    );

    // 2. Explicit custom UserKnownHostsFile: loads BOTH custom file AND oxssh_known_hosts!
    let custom_args = CliArgs::parse_from([
        "-o",
        &format!("UserKnownHostsFile={}", user_kh_path.display()),
        "alpha.example",
    ])
    .unwrap();
    let custom_resolved = custom_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let custom_store =
        load_known_hosts_store_with_oxssh_path(&custom_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        custom_store.verify("alpha.example", 22, alpha_key.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        custom_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Trusted
    );

    // 3. Explicit `-o UserKnownHostsFile=/dev/null`: suppresses loading oxssh_known_hosts!
    let devnull_args = CliArgs::parse_from([
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "beta.example",
    ])
    .unwrap();
    let devnull_resolved = devnull_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let devnull_store =
        load_known_hosts_store_with_oxssh_path(&devnull_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        devnull_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Unknown
    );

    // 4. Explicit `-o UserKnownHostsFile=none`: also suppresses loading oxssh_known_hosts!
    let none_args = CliArgs::parse_from([
        "-o",
        "UserKnownHostsFile=none",
        "-o",
        "GlobalKnownHostsFile=none",
        "beta.example",
    ])
    .unwrap();
    let none_resolved = none_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let none_store =
        load_known_hosts_store_with_oxssh_path(&none_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(
        none_store.verify("beta.example", 2222, beta_key.public_key()),
        HostVerifyResult::Unknown
    );

    // 5. Explicit UserKnownHostsFile pointing directly at oxssh_known_hosts does not double-load.
    let same_args = CliArgs::parse_from([
        "-o",
        &format!("UserKnownHostsFile={}", oxssh_kh_path.display()),
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "beta.example",
    ])
    .unwrap();
    let same_resolved = same_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    let same_store =
        load_known_hosts_store_with_oxssh_path(&same_resolved, &oxssh_kh_path).unwrap();
    assert_eq!(same_store.entries().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}
