use super::*;

/// 4. `verify_trusted_shell_binary` security tests: rejects temp user-owned files,
///    relative paths, symlinks into `/tmp`, non-allowlisted root binaries (`/bin/rm`),
///    and accepts real root-owned system `bash`.
#[cfg(unix)]
#[test]
fn e2e_verify_trusted_shell_binary_security_policy() {
    use std::os::unix::fs::PermissionsExt as _;

    // Relative paths MUST fail.
    assert!(verify_trusted_shell_binary(Path::new("bash")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("./bash")).is_err());

    // Non-allowlisted root binaries MUST fail.
    assert!(verify_trusted_shell_binary(Path::new("/bin/rm")).is_err());
    assert!(verify_trusted_shell_binary(Path::new("/bin/sh")).is_err());

    let tmp_dir = std::env::temp_dir().join(format!("oxssh-e2e-trust-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");

    // User-owned executable named `bash` in /tmp MUST fail.
    let tmp_bash = tmp_dir.join("bash");
    std::fs::write(&tmp_bash, b"#!/bin/sh\nexit 0\n").expect("write temp bash");
    std::fs::set_permissions(&tmp_bash, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(verify_trusted_shell_binary(&tmp_bash).is_err());

    // Symlink in /tmp pointing to temp executable MUST fail.
    let tmp_sym = tmp_dir.join("zsh");
    std::os::unix::fs::symlink(&tmp_bash, &tmp_sym).expect("symlink");
    assert!(verify_trusted_shell_binary(&tmp_sym).is_err());

    // Real system root-owned bash MUST be accepted and usable by trusted command builder.
    let real_bash = find_system_bash().expect("system bash should exist on Linux/NixOS");
    let canonical = verify_trusted_shell_binary(&real_bash)
        .expect("real root-owned system bash must pass verification");
    assert!(canonical.is_absolute());
    assert_eq!(canonical.file_name().and_then(|s| s.to_str()), Some("bash"));

    let cmd = build_trusted_completion_command(ShellKind::Bash, &real_bash, None, "gi", 10)
        .expect("build trusted bash completion command");
    assert_eq!(cmd.program, canonical);

    // Init scripts smoke check.
    assert!(generate_bash_init().contains("_oxssh_prompt_hook"));
    assert!(generate_zsh_init().contains("_oxssh_prompt_hook"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
