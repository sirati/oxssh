use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn pipe_path_requires_one_local_name() {
    assert!(validate_pipe_path(Path::new(r"\\.\pipe\oxssh-test")).is_ok());
    for path in [
        r"\\host\pipe\agent",
        r"\\?\pipe\agent",
        r"\\.\pipe\",
        r"\\.\pipe\..",
        r"\\.\pipe\a\b",
        r"\\.\pipe\a/b",
        "\\\\.\\pipe\\agent\0suffix",
        "agent",
    ] {
        assert!(validate_pipe_path(Path::new(path)).is_err(), "{path:?}");
    }
}

#[cfg(windows)]
#[tokio::test]
async fn pipe_instances_are_exclusive_and_accept_same_user() {
    let path = PathBuf::from(format!(
        r"\\.\pipe\oxssh-test-{:016x}",
        rand::random::<u64>()
    ));
    assert!(LocalIpcListener::bind(&path, Some(1)).is_err());
    let mut listener = LocalIpcListener::bind(&path, None).unwrap();
    for byte in [1, 2] {
        assert!(LocalIpcListener::bind(&path, None).is_err());
        let mut client = LocalIpcStream::connect(&path).await.unwrap();
        let mut server = listener.accept().await.unwrap();
        client.write_u8(byte).await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), byte);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn local_ipc_roundtrip_and_permissions() {
    use rand::TryRngCore;
    use rand::rngs::OsRng;
    use std::os::unix::fs::PermissionsExt;

    let mut rnd = [0u8; 8];
    OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let dir = std::env::temp_dir().join(format!("oxssh-ipc-{}", hex::encode(rnd)));
    privsep::create_private_dir(&dir).expect("create_private_dir");
    let sock_path = dir.join("ctl.sock");

    let mut listener = LocalIpcListener::bind(&sock_path, None).expect("bind");
    let mode = std::fs::metadata(&sock_path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let server_task = tokio::spawn(async move {
        let mut conn = listener.accept().await.expect("accept");
        assert_eq!(conn.peer_uid().expect("peer_uid"), privsep::current_euid());
        let mut buf = [0u8; 32];
        let n = conn.read(&mut buf).await.expect("read");
        conn.write_all(&buf[..n]).await.expect("write");
        conn.shutdown().await.expect("shutdown");
    });

    let mut client = LocalIpcStream::connect(&sock_path).await.expect("connect");
    client.write_all(b"oxssh-ipc-ping").await.expect("write");
    let mut resp = [0u8; 32];
    let n = client.read(&mut resp).await.expect("read");
    assert_eq!(&resp[..n], b"oxssh-ipc-ping");

    server_task.await.expect("server join");
    assert!(!sock_path.exists(), "socket file must be removed on Drop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn local_ipc_recovers_stale_socket_but_preserves_replacement() {
    let dir = std::env::temp_dir().join(format!("ox-ipc-{:016x}", rand::random::<u64>()));
    privsep::create_private_dir(&dir).unwrap();
    let path = dir.join("s");
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = LocalIpcListener::bind(&path, None).unwrap();
    assert!(LocalIpcListener::bind(&path, None).is_err());
    std::fs::rename(&path, dir.join("old")).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(listener);
    assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
    drop(replacement);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn local_ipc_rejects_mismatched_peer_uid() {
    use rand::TryRngCore;
    use rand::rngs::OsRng;
    use tokio::time::{Duration, timeout};

    let mut rnd = [0u8; 8];
    OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let dir = std::env::temp_dir().join(format!("oxssh-ipc-rej-{}", hex::encode(rnd)));
    privsep::create_private_dir(&dir).expect("create_private_dir");
    let sock_path = dir.join("ctl.sock");

    let wrong_uid = privsep::current_euid().wrapping_add(1);
    let mut listener = LocalIpcListener::bind(&sock_path, Some(wrong_uid)).expect("bind");

    let connect_path = sock_path.clone();
    let client_task = tokio::spawn(async move {
        let _ = LocalIpcStream::connect(&connect_path).await;
    });

    // `accept` must reject the connection with mismatched UID and not yield it.
    let res = timeout(Duration::from_millis(150), listener.accept()).await;
    assert!(
        res.is_err(),
        "listener must not yield a connection whose peer UID mismatches"
    );

    let _ = client_task.await;
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn inherited_unix_stream_fd_roundtrip_and_validation() {
    // Reject stdio fds.
    assert!(unix_stream_from_inherited_fd(0).is_err());
    assert!(unix_stream_from_inherited_fd(2).is_err());

    use std::os::fd::AsRawFd;
    let (mut parent, original) = tokio::net::UnixStream::pair().unwrap();
    let mut child = unix_stream_from_inherited_fd(original.as_raw_fd()).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert!(unix_stream_from_inherited_fd(tcp.as_raw_fd()).is_err());
    assert!(tcp.peer_addr().is_ok());

    parent.write_all(b"rich-fd-ping").await.expect("write");
    let mut buf = [0u8; 32];
    let n = child.read(&mut buf).await.expect("read");
    assert_eq!(&buf[..n], b"rich-fd-ping");

    child.write_all(b"rich-fd-pong").await.expect("write back");
    let n = parent.read(&mut buf).await.expect("read back");
    assert_eq!(&buf[..n], b"rich-fd-pong");
}

#[cfg(unix)]
#[test]
fn check_socket_directory_rejects_symlink_parent() {
    use rand::TryRngCore;
    use rand::rngs::OsRng;

    let mut rnd = [0u8; 8];
    OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let base = std::env::temp_dir().join(format!("oxssh-ipc-sym-{}", hex::encode(rnd)));
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    privsep::create_private_dir(&real_dir).expect("create_private_dir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink");

    assert!(check_socket_directory(&real_dir).is_ok());
    let err = check_socket_directory(&link_dir).expect_err("symlink parent must be rejected");
    assert!(matches!(err, OxError::PermissionDenied(_)), "got: {err:?}");
    let sock_in_link = link_dir.join("ctl.sock");
    assert!(LocalIpcListener::bind(&sock_in_link, None).is_err());

    let _ = std::fs::remove_dir_all(&base);
}
