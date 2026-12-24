//! Security regression tests for Audit 2A Finding #6 (`OXSSH_NESTED_SOCK` dir creation).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use super::*;

#[tokio::test]
async fn bind_nested_socket_fails_closed_on_existing_dir_or_symlink_and_enforces_0700() {
    let base = std::env::temp_dir().join(format!("oxssh-nipc-sec-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

    let euid = oxssh_platform::current_euid();

    // 1. Pre-existing directory at `nested_sock_dir` MUST fail closed (no TOCTOU reuse!).
    let existing_dir = base.join("already-exists");
    std::fs::create_dir(&existing_dir).unwrap();
    let cfg_existing = SessionConfig::new("nipc-existing")
        .unwrap()
        .with_nested_sock(
            Some(existing_dir.clone()),
            existing_dir.join("s.sock"),
            Some(euid),
            None,
        );
    assert!(
        nested_ipc::bind_nested_socket(&cfg_existing).is_err(),
        "pre-existing nested_sock_dir must fail closed"
    );

    // 2. Symlink at `nested_sock_dir` MUST fail closed!
    let target_dir = base.join("real-target");
    std::fs::create_dir(&target_dir).unwrap();
    std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link_dir = base.join("sym-dir");
    std::os::unix::fs::symlink(&target_dir, &link_dir).unwrap();
    let cfg_symlink = SessionConfig::new("nipc-symlink")
        .unwrap()
        .with_nested_sock(
            Some(link_dir.clone()),
            link_dir.join("s.sock"),
            Some(euid),
            None,
        );
    assert!(
        nested_ipc::bind_nested_socket(&cfg_symlink).is_err(),
        "symlink nested_sock_dir must fail closed"
    );
    assert!(!target_dir.join("s.sock").exists());

    // 3. Fresh directory creates with exact 0700 dir mode and 0600 socket mode, then cleans up on Drop.
    let fresh_dir = base.join("fresh-dir");
    let sock_path = fresh_dir.join("s.sock");
    let cfg_fresh = SessionConfig::new("nipc-fresh")
        .unwrap()
        .with_nested_sock(
            Some(fresh_dir.clone()),
            sock_path.clone(),
            Some(euid),
            None,
        );
    let bound = nested_ipc::bind_nested_socket(&cfg_fresh)
        .expect("fresh bind ok")
        .expect("fresh bind should succeed");
    assert_eq!(bound.path(), sock_path.as_path());
    let dir_mode = std::fs::symlink_metadata(&fresh_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let sock_mode = std::fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);
    drop(bound);
    assert!(!sock_path.exists());
    assert!(!fresh_dir.exists());

    let _ = std::fs::remove_dir_all(&base);
}
