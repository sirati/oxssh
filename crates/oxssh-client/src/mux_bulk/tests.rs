use super::*;

#[tokio::test]
async fn raw_subsystem_preserves_binary_and_post_eof_bytes() {
    let (client, mut server) = tokio::io::duplex(8192);
    let mut io = subsystem(client, None);
    let data = (0..=255u8).cycle().take(524_293).collect::<Vec<_>>();
    let echo = async {
        let mut uploaded = Vec::new();
        server.read_to_end(&mut uploaded).await.unwrap();
        assert_eq!(uploaded, data);
        server.write_all(&uploaded).await.unwrap();
        server.shutdown().await.unwrap();
    };
    let user = async {
        for chunk in data.chunks(8192) {
            io.input_tx
                .send(SessionInputEvent::Stdin(chunk.to_vec()))
                .await
                .unwrap();
        }
        io.input_tx.send(SessionInputEvent::StdinEof).await.unwrap();
        let mut received = Vec::new();
        while let Some(event) = io.output_rx.recv().await {
            match event {
                SessionOutputEvent::Stdout(bytes) => received.extend(bytes),
                _ => panic!("unexpected mux output"),
            }
        }
        assert_eq!(received, data);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(echo, user);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn remote_fin_ends_subsystem_with_local_stdin_open() {
    let (client, mut server) = tokio::io::duplex(64);
    let mut io = subsystem(client, None);
    server.shutdown().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), io.output_rx.recv())
            .await
            .unwrap()
            .is_none()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn bridge_drains_master_after_app_half_close() {
    let (mut client, app) = tokio::net::UnixStream::pair().unwrap();
    let (mut server, master) = tokio::net::UnixStream::pair().unwrap();
    let bridge = bridge_streams(
        LocalIpcStream::from_unix_stream(app),
        LocalIpcStream::from_unix_stream(master),
    );
    let send = async {
        client.write_all(b"upload").await.unwrap();
        client.shutdown().await.unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, vec![111; 1048576]);
    };
    let receive = async {
        let mut data = Vec::new();
        server.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"upload");
        server.write_all(&vec![111; 1048576]).await.unwrap();
        server.shutdown().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_, _, result) = tokio::join!(send, receive, bridge.finish());
        result.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn rendezvous_is_private_and_removed() {
    use std::os::unix::fs::PermissionsExt;
    let mut listener = rendezvous().unwrap();
    let path = listener.path().to_path_buf();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut master = connect(path.to_str().unwrap()).await.unwrap();
    let mut slave = listener.accept().await.unwrap();
    drop(listener);
    assert!(!path.exists());
    master.write_all(b"hello").await.unwrap();
    let mut buf = [0; 5];
    slave.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
}
