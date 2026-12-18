use super::*;

// ============================================================================
// 7. Unix Socket Forward, Stdio Forward (`-W`), `-O stop`, & Binary CLI Tests
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn forward_registry_unix_socket_local_forward_and_cleanup() {
    let echo_addr = spawn_tcp_echo_server().await;
    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let sock_path = PathBuf::from(format!("/tmp/oxssh-fwd-unix-{}.sock", hex::encode(rand_id)));

    let opts = ForwardOptions {
        stream_local_bind_unlink: true,
        ..ForwardOptions::default()
    };
    let registry = ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, opts);

    let spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Unix(sock_path.clone()),
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let entry = registry
        .add_forward(spec.clone())
        .await
        .expect("add unix -L");
    assert_eq!(entry.bound_addr, sock_path.display().to_string());
    assert!(sock_path.exists());

    {
        let mut s = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("connect local unix forward");
        s.write_all(b"unix-to-tcp-ok").await.unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"unix-to-tcp-ok");
    }

    registry
        .cancel_forward(&spec)
        .await
        .expect("cancel unix -L");
    assert!(
        !sock_path.exists(),
        "local Unix forward socket should be unlinked on cancel"
    );
    registry.shutdown().await.unwrap();
}
