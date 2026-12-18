use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(unix)]
#[tokio::test]
async fn agent_forward_listener_peer_cred_and_drop_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let uid = privsep::current_euid();
    let mut listener = AgentForwardListener::bind(uid).expect("bind agent listener");
    let sock_path = listener.socket_path().to_path_buf();
    let sock_dir = listener
        .socket_dir()
        .expect("unix socket_dir")
        .to_path_buf();

    // Directory must be 0700 and socket must be 0600.
    let dir_mode = std::fs::metadata(&sock_dir)
        .expect("dir meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = std::fs::metadata(&sock_path)
        .expect("sock meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    // Connect using `connect_local_agent(Some(&sock_path))` and exchange bytes.
    let client_path = sock_path.clone();
    let client_task = tokio::spawn(async move {
        let mut client = connect_local_agent(Some(&client_path))
            .await
            .expect("connect_local_agent");
        client
            .write_all(b"\x00\x00\x00\x01\x0b")
            .await
            .expect("write");
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.expect("read");
        buf[..n].to_vec()
    });

    let mut accepted = listener.accept().await.expect("accept agent stream");
    assert_eq!(accepted.peer_uid().expect("peer_uid"), uid);
    let mut req = [0u8; 16];
    let n = accepted.read(&mut req).await.expect("read");
    assert_eq!(&req[..n], b"\x00\x00\x00\x01\x0b");
    accepted.write_all(b"agent-ok").await.expect("write");
    accepted.shutdown().await.expect("shutdown");

    let reply = client_task.await.expect("client join");
    assert_eq!(reply, b"agent-ok");

    // Dropping the listener must clean up both the socket and its 0700 directory.
    drop(listener);
    assert!(
        !sock_path.exists(),
        "agent socket must be removed when AgentForwardListener drops"
    );
    assert!(
        !sock_dir.exists(),
        "agent private dir must be removed when AgentForwardListener drops"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cleanup_preserves_replaced_socket_and_unrelated_files() {
    let listener = AgentForwardListener::bind(privsep::current_euid()).unwrap();
    let path = listener.socket_path().to_owned();
    let dir = listener.socket_dir().unwrap().to_owned();
    let other = dir.join("other");
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    std::fs::write(&other, b"other").unwrap();
    drop(listener);
    tokio::task::yield_now().await;
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    assert_eq!(std::fs::read(&other).unwrap(), b"other");
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(other).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn agent_forward_listener_rejects_wrong_uid() {
    use tokio::time::{Duration, timeout};

    let wrong_uid = privsep::current_euid().wrapping_add(1);
    let mut listener = AgentForwardListener::bind(wrong_uid).expect("bind");
    let sock_path = listener.socket_path().to_path_buf();
    let sock_dir = listener.socket_dir().expect("dir").to_path_buf();

    let connect_task = tokio::spawn(async move {
        let _ = connect_local_agent(Some(&sock_path)).await;
    });

    let res = timeout(Duration::from_millis(150), listener.accept()).await;
    assert!(
        res.is_err(),
        "agent listener must reject connections whose SO_PEERCRED UID mismatches"
    );

    let _ = connect_task.await;
    drop(listener);
    assert!(!sock_dir.exists());
}
