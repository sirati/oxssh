use super::*;

#[cfg(unix)]
struct TempDirGuard(PathBuf);

#[cfg(unix)]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn make_strict_modes_safe_temp_dir(tag: &str) -> TempDirGuard {
    use rand::TryRngCore;
    use rand::rngs::OsRng;

    let mut rnd = [0u8; 8];
    OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let suffix = hex::encode(rnd);

    // Prefer a base directory whose ancestors up to `/` are NOT world-writable
    // (unlike `/tmp`, which is `1777`). `XDG_RUNTIME_DIR` or workspace `target/`
    // both have safe ancestor chains.
    let base = dirs::runtime_dir()
        .filter(|p| check_strict_modes(p, current_euid()).is_ok())
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("target")
        });

    let dir = base.join(format!("oxssh-privsep-test-{tag}-{suffix}"));
    create_private_dir(&dir).expect("create_private_dir");
    TempDirGuard(dir)
}

#[test]
fn current_user_identity_lookup() {
    let me = UserIdentity::current().expect("UserIdentity::current");
    assert!(!me.username.is_empty());
    assert!(!me.home_dir.as_os_str().is_empty());

    #[cfg(unix)]
    {
        assert_eq!(me.uid, current_euid());
        let by_name = UserIdentity::lookup(&me.username).expect("UserIdentity::lookup");
        assert_eq!(by_name.uid, me.uid);
        assert_eq!(by_name.gid, me.gid);
        assert!(!by_name.supplementary_gids.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn strict_modes_accepts_0700_and_rejects_0777() {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    let uid = current_euid();
    let guard = make_strict_modes_safe_temp_dir("strict");
    assert!(check_private_key_modes(&guard.0, uid).is_err());
    let link = guard.0.join("link");
    std::os::unix::fs::symlink(&guard.0, &link).unwrap();
    assert!(create_private_dir(&link).is_err());
    let file = guard.0.join("authorized_keys");
    std::fs::write(&file, b"ssh-ed25519 AAAA test\n").expect("write file");
    std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("chmod 0600");

    // 0700 dir + 0600 file must pass both StrictModes and private key check.
    check_strict_modes(&file, uid).expect("0700 dir + 0600 file should pass StrictModes");
    check_private_key_modes(&file, uid).expect("0600 key should pass private key modes");

    // 0644 file passes StrictModes (not writable) but fails private key check.
    std::fs::set_permissions(&file, Permissions::from_mode(0o644)).expect("chmod 0644");
    check_strict_modes(&file, uid).expect("0644 file should pass StrictModes");
    assert!(check_private_key_modes(&file, uid).is_err());

    // Group-writable file (0660) must fail StrictModes.
    std::fs::set_permissions(&file, Permissions::from_mode(0o660)).expect("chmod 0660");
    assert!(check_strict_modes(&file, uid).is_err());

    // Restore file to 0600, then make parent dir 0777 -> must fail StrictModes!
    std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("chmod 0600");
    std::fs::set_permissions(&guard.0, Permissions::from_mode(0o777)).expect("chmod 0777");
    let err = check_strict_modes(&file, uid).expect_err("0777 parent dir must fail");
    assert!(matches!(err, OxError::PermissionDenied(_)));

    // Restore 0700 so cleanup and wrong-UID check work cleanly.
    std::fs::set_permissions(&guard.0, Permissions::from_mode(0o700)).expect("chmod 0700");
    if uid != 0 {
        let err = check_strict_modes(&file, uid.wrapping_add(1))
            .expect_err("mismatched expected_uid must fail");
        assert!(matches!(err, OxError::PermissionDenied(_)));
    }
}

#[cfg(unix)]
#[test]
fn strict_modes_rejects_world_writable_tmp_ancestor() {
    use rand::TryRngCore;
    use rand::rngs::OsRng;
    use std::fs::Permissions;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = std::env::temp_dir();
    if let Ok(meta) = std::fs::metadata(&tmp)
        && (meta.mode() & 0o022) != 0
    {
        let mut rnd = [0u8; 8];
        OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let dir = tmp.join(format!("oxssh-tmp-strict-{}", hex::encode(rnd)));
        create_private_dir(&dir).expect("create_private_dir");
        let _guard = TempDirGuard(dir.clone());
        let file = dir.join("test_file");
        std::fs::write(&file, b"x").expect("write");
        std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("chmod");

        // Even though `dir` is 0700 and `file` is 0600, `/tmp` is 1777 so
        // StrictModes walking up to `/` must reject it.
        let err = check_strict_modes(&file, current_euid())
            .expect_err("world-writable /tmp ancestor must fail StrictModes");
        assert!(matches!(err, OxError::PermissionDenied(_)));
    }
}

#[cfg(unix)]
#[test]
fn drop_groups_puts_primary_first_and_rejects_sentinel_ids() {
    let mut me = UserIdentity::current().unwrap();
    me.supplementary_gids = vec![42, 17, 17, 23];
    me.gid = 17;
    assert_eq!(me.drop_groups(), [17, 42, 23]);
    me.supplementary_gids.clear();
    assert_eq!(me.drop_groups(), [17]);
    me.uid = u32::MAX;
    assert!(drop_privileges(&me).is_err());
}

#[cfg(unix)]
#[test]
fn command_cannot_silently_run_under_the_wrong_uid() {
    if current_euid() == 0 {
        return;
    }
    let mut other = UserIdentity::current().unwrap();
    other.uid = 0;
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args(["-c", "exit 0"]);
    configure_command_user_drop(&mut cmd, &other);
    assert_eq!(
        cmd.status().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[test]
fn privilege_drop_refuses_uid_zero_even_when_running_as_root() {
    let mut identity = UserIdentity::current().unwrap();
    identity.uid = 0;
    assert!(matches!(
        drop_privileges(&identity),
        Err(OxError::PermissionDenied(_))
    ));
}

#[cfg(unix)]
#[test]
fn unprivileged_drop_to_self_succeeds() {
    let me = UserIdentity::current().unwrap();
    if me.uid != 0 {
        drop_privileges(&me).expect("drop_privileges to self should succeed");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn verify_peer_uid_accepts_self_and_rejects_mismatch() {
    let dir = TempDirGuard(std::env::temp_dir().join(format!("ox-{:016x}", rand::random::<u64>())));
    create_private_dir(&dir.0).unwrap();
    let path = dir.0.join("s");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = tokio::net::UnixStream::connect(&path).await.unwrap();
    let (a, _) = listener.accept().await.unwrap();
    verify_peer_uid(&client, current_euid()).unwrap();
    let uid = current_euid();
    verify_peer_uid(&a, uid).expect("self UID should pass");
    verify_peer_uid_or_root(&a, uid).expect("self UID should pass or_root");

    let mismatched = uid.wrapping_add(1);
    let err = verify_peer_uid(&a, mismatched).expect_err("wrong UID must fail");
    assert!(matches!(err, OxError::PermissionDenied(_)));
}
