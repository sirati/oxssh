use super::*;

#[test]
fn rejects_relative_and_parent_dir_paths() {
    assert!(verify_trusted_shell_binary(Path::new("bash")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("./bash")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("/usr/bin/../bin/bash")).is_err());
}

#[test]
fn rejects_disallowed_basenames() {
    assert!(!is_allowlisted_basename(Path::new("/bin/rm")));
    assert!(!is_allowlisted_basename(Path::new("/bin/sh")));
    assert!(!is_allowlisted_basename(Path::new("/usr/bin/python3")));
    assert!(is_allowlisted_basename(Path::new("/bin/bash")));
    assert!(is_allowlisted_basename(Path::new("/usr/bin/zsh")));
    assert!(is_allowlisted_basename(Path::new("/usr/bin/oxssh")));
    assert!(is_allowlisted_basename(Path::new("/usr/sbin/oxsshd")));

    assert!(verify_trusted_shell_binary(Path::new("/bin/rm")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("/bin/sh")).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_temp_user_owned_file_and_symlink_into_tmp() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = std::env::temp_dir().join(format!("oxssh-trust-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create temp test dir");

    let fake_bash = base.join("bash");
    std::fs::write(&fake_bash, b"#!/bin/sh\necho pwned\n").expect("write fake bash");
    std::fs::set_permissions(&fake_bash, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake bash");

    assert!(
        verify_trusted_shell_binary(&fake_bash).is_err(),
        "user-owned file in temp dir must be rejected"
    );

    let link_to_fake = base.join("zsh");
    std::os::unix::fs::symlink(&fake_bash, &link_to_fake).expect("create symlink");
    assert!(
        verify_trusted_shell_binary(&link_to_fake).is_err(),
        "symlink into temp dir must be rejected"
    );

    // Even a user-owned symlink pointing to a genuine root-owned bash must be rejected!
    if let Some(real_bash) = locate_system_bash() {
        let link_to_real = base.join("oxssh");
        std::os::unix::fs::symlink(&real_bash, &link_to_real).expect("symlink to real bash");
        assert!(
            verify_trusted_shell_binary(&link_to_real).is_err(),
            "user-owned symlink in /tmp pointing to real bash must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
fn locate_system_bash() -> Option<PathBuf> {
    for candidate in [
        "/bin/bash",
        "/usr/bin/bash",
        "/run/current-system/sw/bin/bash",
    ] {
        let p = Path::new(candidate);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("bash");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
#[test]
fn accepts_real_root_owned_system_bash() {
    let Some(bash_path) = locate_system_bash() else {
        return;
    };
    let canonical = verify_trusted_shell_binary(&bash_path)
        .expect("real root-owned system bash must be accepted");
    assert!(canonical.is_absolute());
    assert_eq!(canonical.file_name().and_then(|s| s.to_str()), Some("bash"));
}
