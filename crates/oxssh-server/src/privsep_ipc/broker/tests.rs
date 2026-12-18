use oxssh_session::SessionHolder;
use super::*;

async fn holder() -> (SessionHolderHandle, SpawnedSessionInfo, PathBuf) {
    let dir = PathBuf::from(format!("/tmp/oxb-{}", generate_session_id().unwrap()));
    let config = SessionConfig::new("broker test")
        .unwrap()
        .with_ipc_dir(&dir)
        .with_expected_peer_uid(current_euid());
    let mut info = SpawnedSessionInfo {
        session_id: config.session_id,
        resume_secret: config.resume_secret.clone(),
        ipc_path: None,
        direct_endpoint: None,
        local_handle: None,
        relay: None,
    };
    let handle = SessionHolder::spawn(
        config,
        SessionCommand::PipedShell {
            command: "read line; printf '%s' \"$line\"; exit 7".into(),
            env: vec![],
            cwd: None,
            user_drop: None,
        },
    )
    .unwrap();
    info.ipc_path = handle.ipc_path().map(Path::to_path_buf);
    (handle, info, dir)
}

#[tokio::test]
async fn holder_io_requires_fresh_child_scoped_capability() {
    let (_handle, mut info, dir) = holder().await;
    let broker = Broker::new();
    assert!(
        Broker::attach(
            &mut info,
            Some("wrong-owner"),
            broker.reserve().await.unwrap()
        )
        .await
        .is_err()
    );
    Broker::attach(&mut info, None, broker.reserve().await.unwrap())
        .await
        .unwrap();
    assert!(info.ipc_path.is_none());
    let key = info.relay.unwrap();
    assert!(
        broker
            .io(info.resume_secret, Input::Terminate)
            .await
            .is_err()
    );
    assert!(Broker::new().io(key.clone(), Input::Read).await.is_err());
    let mut bytes = vec![];
    timeout(Duration::from_secs(5), async {
        let read = broker.io(key.clone(), Input::Read);
        let write = broker.io(key.clone(), Input::Data(1, b"hello\n".to_vec()));
        let (mut output, sent) = tokio::join!(read, write);
        sent.unwrap();
        loop {
            match output.unwrap() {
                Output::Data(chunk) => bytes.extend(chunk.payload),
                Output::Exit(7) => break,
                Output::Ready => (),
                _ => panic!("unexpected broker output"),
            }
            output = broker.io(key.clone(), Input::Read).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(bytes, b"hello");
    assert!(broker.io(key, Input::Read).await.is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn child_disconnect_terminates_ephemeral_holder() {
    let (handle, mut info, dir) = holder().await;
    let broker = Broker::new();
    Broker::attach(&mut info, None, broker.reserve().await.unwrap())
        .await
        .unwrap();
    drop(broker);
    timeout(Duration::from_secs(5), async {
        while handle.info().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
