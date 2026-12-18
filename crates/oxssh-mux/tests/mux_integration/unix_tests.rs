use super::*;

#[cfg(unix)]
#[tokio::test]
async fn unix_private_new_directory_and_replaced_socket_survive_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempSocketDir::new("new");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();
    let bound = ControlMasterActor::bind(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();
    let mode = std::fs::metadata(&tmp.dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    std::fs::rename(&sock, tmp.socket_path("old")).unwrap();
    let _replacement = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    drop(bound);
    assert!(std::os::unix::net::UnixStream::connect(&sock).is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_rejects_writable_parent_without_changing_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempSocketDir::new("unsafe");
    std::fs::create_dir(&tmp.dir).unwrap();
    std::fs::set_permissions(&tmp.dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _) = spawn_mock_backend();
    let result = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await;
    assert!(result.is_err());
    assert!(!sock.exists());
    assert_eq!(
        std::fs::metadata(&tmp.dir).unwrap().permissions().mode() & 0o777,
        0o777
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_permissions_stale_socket_cleanup_and_active_protection() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempSocketDir::new("unix-sec");
    let nested_dir = tmp.dir.join("secure-parent");
    let sock = nested_dir.join("ctl.sock");

    // 1. Create a stale Unix socket file (bind and drop listener without unlinking).
    std::fs::create_dir_all(&nested_dir).unwrap();
    std::fs::set_permissions(&nested_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    }
    assert!(sock.exists());

    // 2. Starting ControlMasterActor must preserve parent permissions, remove the
    //    stale socket, bind cleanly, and set socket mode to 0600.
    let (backend, _stats_rx) = spawn_mock_backend();
    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        dir_mode, 0o755,
        "existing parent permissions must be preserved"
    );

    let sock_mode = std::fs::symlink_metadata(&sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "control socket must be 0600");

    // 3. Attempting to bind a second master at the same active path must FAIL
    //    without clobbering the first master!
    let (backend2, _stats_rx2) = spawn_mock_backend();
    assert!(
        ControlMasterActor::bind(
            ControlMasterConfig::new(&sock, ControlPersist::Yes),
            backend2
        )
        .await
        .is_err()
    );

    // Master #1 is still alive and serving `-O check`.
    let client = ControlClient::new(&sock);
    assert_eq!(client.check().await.unwrap().master_pid, std::process::id());

    // 4. Binding over a regular (non-socket) file must refuse to overwrite it.
    let regular_file = nested_dir.join("not-a-socket");
    std::fs::write(&regular_file, b"keep-me").unwrap();
    let (backend3, _stats_rx3) = spawn_mock_backend();
    assert!(
        ControlMasterActor::bind(
            ControlMasterConfig::new(&regular_file, ControlPersist::Yes),
            backend3
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&regular_file).unwrap(), b"keep-me");

    client.exit().await.unwrap();
    assert_eq!(handle.wait_exit().await, MasterExitReason::ExitCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);
}
