use super::*;

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        encode_hex_lower(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex_lower(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        encode_hex_lower(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn resolve_control_path_expands_all_tokens() {
    let p = resolve_control_path(
        "/tmp/oxssh-%u-%r@%h:%p-%n-%%",
        "prod.example.com",
        2222,
        "deploy",
        "alice",
    );
    assert_eq!(
        p,
        PathBuf::from("/tmp/oxssh-alice-deploy@prod.example.com:2222-prod.example.com-%")
    );

    let hashed = resolve_control_path("/tmp/cm-%C", "prod.example.com", 2222, "deploy", "alice");
    let name = hashed.file_name().unwrap().to_str().unwrap();
    let digest = name.strip_prefix("cm-").unwrap();
    assert_eq!(digest.len(), 40);
    assert!(digest.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

    // Deterministic across identical calls and distinct for different tuples.
    let hashed_same =
        resolve_control_path("/tmp/cm-%C", "prod.example.com", 2222, "deploy", "alice");
    let hashed_diff_port =
        resolve_control_path("/tmp/cm-%C", "prod.example.com", 22, "deploy", "alice");
    assert_eq!(hashed, hashed_same);
    assert_ne!(hashed, hashed_diff_port);
}

#[test]
fn resolve_control_path_full_distinguishes_host_and_original_host() {
    let p = resolve_control_path_full(
        "/run/oxssh/%n-%h-%p-%r-%u-%l",
        &ControlPathParams {
            host: "10.0.0.42",
            original_host: "bastion",
            port: 2200,
            user: "root",
            local_user: "bob",
            local_host: Some("workstation"),
        },
    );
    assert_eq!(
        p,
        PathBuf::from("/run/oxssh/bastion-10.0.0.42-2200-root-bob-workstation")
    );
}
