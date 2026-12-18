use super::*;

#[test]
fn sanitize_terminal_session_id_blocks_traversal_and_accepts_apple_uuids() {
    assert_eq!(
        sanitize_terminal_session_id("BB9AC8A3-200E-42CA-82BB-FF735827B4AC").as_deref(),
        Some("BB9AC8A3-200E-42CA-82BB-FF735827B4AC")
    );
    assert_eq!(
        sanitize_terminal_session_id("w0t0p0:E621E1F8-C36C-495A-93FC-0C247A3E6E5F").as_deref(),
        Some("w0t0p0:E621E1F8-C36C-495A-93FC-0C247A3E6E5F")
    );
    assert_eq!(sanitize_terminal_session_id(""), None);
    assert_eq!(sanitize_terminal_session_id(".."), None);
    assert_eq!(
        sanitize_terminal_session_id("../etc/passwd").as_deref(),
        Some(".._etc_passwd")
    );
}

#[test]
fn strip_restore_args_removes_transient_flags_and_preserves_user_options() {
    let raw: Vec<String> = [
        "-p",
        "2323",
        "--attach",
        "deadbeef",
        "--screen-diff",
        "yes",
        "--restore-terminal-session",
        "--wait-for-network",
        "--attach=old",
        "--shell-assist",
        "tspapa",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        strip_restore_args(&raw),
        vec![
            "-p",
            "2323",
            "--screen-diff",
            "yes",
            "--shell-assist",
            "tspapa"
        ]
    );
}

#[test]
fn terminal_session_record_roundtrip_and_install_uninstall_on_symlinked_bashrc() {
    let tmp = std::env::temp_dir().join(format!("oxssh-macos-restore-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let home = tmp.join("home");
    let cfg = tmp.join("cfg");
    let nix_store = tmp.join("nix");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&nix_store).unwrap();

    // Simulate Nix Home Manager read-only symlinked ~/.bashrc sourcing ~/.bash_aliases.
    let nix_bashrc = nix_store.join("bashrc");
    std::fs::write(
        &nix_bashrc,
        "if [ -f ~/.bash_aliases ]; then . ~/.bash_aliases; fi\n",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&nix_bashrc, home.join(".bashrc")).unwrap();

    let report =
        install_macos_reconnect_in(&home, &cfg, Path::new("/Users/sirati/.local/bin/oxssh"))
            .expect("install hook");
    assert!(report.hook_script_path.is_file());
    #[cfg(unix)]
    assert!(
        report
            .modified_rc_files
            .contains(&home.join(".bash_aliases"))
    );

    // Idempotent second install must not duplicate marker block.
    let _ = install_macos_reconnect_in(&home, &cfg, Path::new("/Users/sirati/.local/bin/oxssh"))
        .expect("reinstall hook");
    #[cfg(unix)]
    {
        let aliases = std::fs::read_to_string(home.join(".bash_aliases")).unwrap();
        assert_eq!(aliases.matches(HOOK_START_MARKER).count(), 1);
    }

    // Save, load, and remove a terminal session record.
    let sid = SessionId([0x42; 16]);
    let secret = ResumeSecret([0x99; 32]);
    let rec = TerminalSessionRestoreRecord {
        remote_user: Some("alice".into()),
        term_session_id: "BB9AC8A3-200E-42CA-82BB-FF735827B4AC".into(),
        host: "papa-nixos-desktop2026.tailb624ab.ts.net".into(),
        quic_port: 2323,
        session_id: sid,
        name: None,
        resume_secret: secret,
        server_x25519_pub: None,
        host_key_fingerprint: Some("SHA256:test".into()),
        oxssh_bin: PathBuf::from("/Users/sirati/.local/bin/oxssh"),
        args: vec!["-p".into(), "2323".into(), "tspapa".into()],
        cwd: None,
        updated_at_secs: 1_700_000_000,
    };
    save_terminal_session_record_in(&report.sessions_dir, &rec);
    let loaded = load_terminal_session_record_in(
        &report.sessions_dir,
        "BB9AC8A3-200E-42CA-82BB-FF735827B4AC",
    )
    .expect("load saved terminal record");
    assert_eq!(loaded, rec);

    remove_terminal_session_record_in(&report.sessions_dir, "BB9AC8A3-200E-42CA-82BB-FF735827B4AC");
    assert!(
        load_terminal_session_record_in(
            &report.sessions_dir,
            "BB9AC8A3-200E-42CA-82BB-FF735827B4AC"
        )
        .is_none()
    );

    let removed = uninstall_macos_reconnect_in(&home, &cfg).expect("uninstall");
    assert!(!removed.is_empty());
    assert!(!report.hook_script_path.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}
