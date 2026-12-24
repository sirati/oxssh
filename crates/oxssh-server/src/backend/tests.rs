use super::*;

#[test]
fn in_process_filesystem_access_requires_matching_uid() {
    let uid = oxssh_platform::current_euid();
    assert!(can_access_user_files(uid));
    assert!(!can_access_user_files(uid.wrapping_add(1)));
}

#[test]
fn privsep_exec_honors_server_and_key_commands() {
    let mut eff =
        ServerConfig::default().resolve_for_login("alice", &[], "127.0.0.1".parse().unwrap());
    let mut perms = default_authorized_permissions();
    assert_eq!(privsep_exec_policy("alice", &eff, &perms).unwrap(), None);
    for literal in ["none", "", "restricted"] {
        perms.force_command = Some(literal.into());
        assert_eq!(
            privsep_exec_policy("alice", &eff, &perms)
                .unwrap()
                .as_deref(),
            Some(literal)
        );
    }
    eff.force_command = Some("server-command".into());
    assert_eq!(
        privsep_exec_policy("alice", &eff, &perms)
            .unwrap()
            .as_deref(),
        Some("server-command")
    );
    eff.force_command = Some("internal-sftp -R".into());
    assert!(privsep_exec_policy("alice", &eff, &perms).is_err());
    eff.force_command = None;
    perms.force_command = None;
    eff.permit_root_login = PermitRootLogin::ForcedCommandsOnly;
    assert!(privsep_exec_policy("root", &eff, &perms).is_err());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_build_session_env_and_piped_exec_provide_xdg_and_dbus() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let me = oxssh_platform::UserIdentity::current().expect("current user");
    let account = UserAccountSummary {
        username: me.username.clone(),
        uid: me.uid,
        gid: me.gid,
        supplementary_gids: me.supplementary_gids.clone(),
        home_dir: me.home_dir.clone(),
        shell: me.shell.clone(),
        groups: Vec::new(),
    };
    let srv_addr: SocketAddr = "127.0.0.1:22".parse().expect("addr");
    let eff = ServerConfig::default().resolve_for_login(&account.username, &[], srv_addr.ip());
    let perms = default_authorized_permissions();

    // 1. Default session env passed into non-PTY `spawn_piped_command` must expose
    //    XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS whenever `/run/user/{uid}` (+ `bus`)
    //    exist and are owned by `uid`.
    let env = build_session_env(
        &eff,
        &perms,
        &account,
        None,
        srv_addr,
        None,
        None,
        None,
        &[],
        None,
        None,
    );
    let runtime_dir = PathBuf::from(format!("/run/user/{}", me.uid));
    let has_real_dir = std::fs::symlink_metadata(&runtime_dir)
        .ok()
        .is_some_and(|m| m.file_type().is_dir() && m.uid() == me.uid);
    let bus_path = runtime_dir.join("bus");
    let has_real_bus = has_real_dir
        && std::fs::symlink_metadata(&bus_path)
            .ok()
            .is_some_and(|m| m.file_type().is_socket() && m.uid() == me.uid);

    let child = spawn_piped_command(
        Some("printf '%s|%s' \"$XDG_RUNTIME_DIR\" \"$DBUS_SESSION_BUS_ADDRESS\""),
        &env,
        None,
        None,
    )
    .expect("spawn piped command");
    let output = child.wait_with_output().await.expect("wait output");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let (xdg_val, dbus_val) = stdout.split_once('|').expect("pipe separator");
    if has_real_dir {
        assert!(
            !xdg_val.is_empty(),
            "XDG_RUNTIME_DIR must be set when /run/user/{} exists",
            me.uid
        );
    }
    if has_real_bus {
        assert!(
            !dbus_val.is_empty(),
            "DBUS_SESSION_BUS_ADDRESS must be set when /run/user/{}/bus exists",
            me.uid
        );
    }

    // 2. Explicit server `SetEnv` overrides win over default runtime values.
    let mut eff_override =
        ServerConfig::default().resolve_for_login(&account.username, &[], srv_addr.ip());
    eff_override.set_env.insert(
        "XDG_RUNTIME_DIR".to_owned(),
        "/custom/xdg-override".to_owned(),
    );
    eff_override.set_env.insert(
        "DBUS_SESSION_BUS_ADDRESS".to_owned(),
        "unix:path=/custom/bus-override".to_owned(),
    );
    let env_ov = build_session_env(
        &eff_override,
        &perms,
        &account,
        None,
        srv_addr,
        None,
        None,
        None,
        &[],
        None,
        None,
    );
    assert!(
        env_ov
            .iter()
            .any(|(k, v)| k == "XDG_RUNTIME_DIR" && v == "/custom/xdg-override")
    );
    assert!(
        env_ov
            .iter()
            .any(|(k, v)| k == "DBUS_SESSION_BUS_ADDRESS" && v == "unix:path=/custom/bus-override")
    );
}
