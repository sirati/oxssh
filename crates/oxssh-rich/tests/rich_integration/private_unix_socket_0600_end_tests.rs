use super::*;

#[cfg(unix)]
#[tokio::test]
async fn private_unix_socket_0600_end_to_end_splice_pipeline_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!(
        "oxssh-rich-sock-test-{}-{}",
        std::process::id(),
        &blake3::hash(b"private-sock-test").to_hex().as_str()[..10]
    ));
    let sock_path = tmp_dir.join("app-transport.sock");

    let mut listener = bind_private_unix_socket(&sock_path)
        .await
        .expect("bind private unix socket");

    // Verify 0700 parent dir and 0600 socket permissions.
    let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = std::fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    let payload = compressible_pattern(100 * 1024, 0x5A);
    let compressed = compress_zstd_frames(&payload, 32 * 1024, 3).unwrap();
    let digest = *blake3::hash(&payload).as_bytes();

    let accept_task = tokio::spawn(async move {
        let srv_stream = listener.accept().await.expect("accept");
        let mut server = RichIpcSession::accept(
            srv_stream,
            AcceptInfo::new(vec!["splice".into()], 8 * 1024 * 1024, 8 * 1024 * 1024, 1),
            16 * 1024,
            RichIpcConfig::server(),
        )
        .await
        .expect("server accept");

        let mut engine = SpliceEngine::new(SpoolConfig {
            ram_budget_bytes: 32 * 1024,
            spool_quota_bytes: 512 * 1024,
            ..SpoolConfig::default()
        })
        .unwrap();

        let mut output = Vec::new();
        while let Some(frame) = server.recv().await.expect("server recv") {
            let replenish = match &frame.record {
                RichRecord::ObjData { bytes, .. } => bytes.len() as u64,
                _ => 0,
            };
            let committed_id = match &frame.record {
                RichRecord::ObjEnd { obj_id, .. } => Some(*obj_id),
                _ => None,
            };

            engine.apply_record(frame.record).expect("apply record");
            if replenish > 0 {
                server.grant_credit(replenish).await.expect("grant credit");
            }
            if let Some(id) = committed_id {
                server
                    .send_obj_committed(id, true, "ok")
                    .await
                    .expect("send commit");
            }
            for chunk in engine.drain_ready(64 * 1024).expect("drain") {
                output.extend_from_slice(&chunk);
            }
        }
        engine.finish_input();
        for chunk in engine.drain_ready(64 * 1024).expect("final drain") {
            output.extend_from_slice(&chunk);
        }
        assert_eq!(engine.spool_stats().object_count, 0);
        // Listener drops here -> socket file automatically unlinked.
        output
    });

    let cli_stream = connect_unix_socket(&sock_path)
        .await
        .expect("connect unix socket");
    let client = RichIpcSession::connect_client(cli_stream, RichIpcConfig::client())
        .await
        .expect("client handshake");

    client
        .send_stream_data(Bytes::from_static(b"BEGIN:"))
        .await
        .unwrap();
    client
        .send_obj_open(
            1,
            Some(payload.len() as u64),
            ObjectDeliveryMode::Splice,
            ObjectCodec::ZstdFrames {
                frame_size: 32 * 1024,
            },
            0,
            vec![],
            true,
        )
        .await
        .unwrap();
    client
        .send_splice(1, 0, payload.len() as u64)
        .await
        .unwrap();
    client
        .send_stream_data(Bytes::from_static(b":END"))
        .await
        .unwrap();

    // Stream compressed bytes in 4 KiB chunks (multiple CREDIT refill cycles).
    let mut off = 0usize;
    while off < compressed.len() {
        let end = (off + 4096).min(compressed.len());
        client
            .send_obj_data(1, off as u64, compressed.slice(off..end))
            .await
            .unwrap();
        off = end;
    }
    client.send_obj_end(1, Some(digest)).await.unwrap();

    let commit = client.wait_obj_committed(1).await.unwrap();
    assert!(commit.ok);
    assert_eq!(commit.obj_id, 1);

    client.shutdown().await.unwrap();
    let assembled = accept_task.await.expect("server task");

    let mut expected = Vec::new();
    expected.extend_from_slice(b"BEGIN:");
    expected.extend_from_slice(&payload);
    expected.extend_from_slice(b":END");
    assert_eq!(assembled, expected);

    // PrivateUnixListener Drop removed the socket file.
    assert!(!sock_path.exists());
    let _ = std::fs::remove_dir(&tmp_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn mode2_deliver_session_over_unix_socketpair() {
    let (daemon_sock, app_sock) = unix_socketpair().expect("socketpair");

    let mut daemon = RichIpcSession::from_stream(daemon_sock, RichIpcConfig::deliver_server());
    let mut remote_app = RichIpcSession::from_stream(app_sock, RichIpcConfig::server());

    let obj = deterministic_bytes(10_000, 777);
    let digest = *blake3::hash(&obj).as_bytes();

    // Remote app grants credit to daemon for Mode 2 delivery.
    remote_app.grant_credit(16_384).await.unwrap();

    daemon
        .sender()
        .send_obj_incoming(
            5,
            Some(obj.len() as u64),
            ObjectDeliveryMode::DeliverAny,
            2,
            vec![1, 4],
        )
        .await
        .unwrap();
    daemon
        .send_obj_data(5, 5000, obj.slice(5000..10_000))
        .await
        .unwrap();
    daemon
        .send_obj_data(5, 0, obj.slice(0..5000))
        .await
        .unwrap();
    daemon
        .sender()
        .send_obj_complete(5, digest, obj.len() as u64)
        .await
        .unwrap();

    let inc = remote_app.recv().await.unwrap().unwrap();
    assert!(matches!(
        inc.record,
        RichRecord::ObjIncoming {
            obj_id: 5,
            mode: ObjectDeliveryMode::DeliverAny,
            ..
        }
    ));
    let d1 = remote_app.recv().await.unwrap().unwrap();
    let d2 = remote_app.recv().await.unwrap().unwrap();
    let comp = remote_app.recv().await.unwrap().unwrap();
    assert!(matches!(
        d1.record,
        RichRecord::ObjData {
            obj_id: 5,
            offset: 5000,
            ..
        }
    ));
    assert!(matches!(
        d2.record,
        RichRecord::ObjData {
            obj_id: 5,
            offset: 0,
            ..
        }
    ));
    assert_eq!(
        comp.record,
        RichRecord::ObjComplete {
            obj_id: 5,
            blake3: digest,
            total_len: 10_000,
        }
    );

    remote_app
        .sender()
        .send_commit(5, true, "unpacked")
        .await
        .unwrap();
    let commit_frame = daemon.recv().await.unwrap().unwrap();
    assert_eq!(
        commit_frame.record,
        RichRecord::Commit {
            obj_id: 5,
            ok: true,
            message: "unpacked".into(),
        }
    );
}
