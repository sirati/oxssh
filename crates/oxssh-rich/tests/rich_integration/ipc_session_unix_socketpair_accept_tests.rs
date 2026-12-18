use super::*;

#[cfg(unix)]
#[tokio::test]
async fn ipc_session_unix_socketpair_accept_credit_backpressure_and_commit() {
    let (srv_sock, cli_sock) = unix_socketpair().expect("socketpair");

    let accept_info = AcceptInfo::new(
        vec!["splice".into(), "objects".into(), "fdpass".into()],
        16 * 1024 * 1024,
        32 * 1024 * 1024,
        2,
    );

    let srv_accept = accept_info.clone();
    let (server_res, client_res) = tokio::join!(
        RichIpcSession::accept(srv_sock, srv_accept, 4096, RichIpcConfig::server()),
        RichIpcSession::connect_client(cli_sock, RichIpcConfig::client()),
    );
    let mut server = server_res.expect("server accept");
    let client = client_res.expect("client connect");
    assert_eq!(client.accept_info(), Some(&accept_info));

    // Split client so we can test concurrent backpressured ObjData + unimpeded StreamData + ObjCommitted!
    let (cli_tx, _cli_rx) = client.split();

    // Open object 1 (total 12 KiB).
    cli_tx
        .send_obj_open(
            1,
            Some(12 * 1024),
            ObjectDeliveryMode::Splice,
            ObjectCodec::Raw,
            1,
            vec![],
            true,
        )
        .await
        .unwrap();

    // First 4 KiB chunk fits within initial 4096 credit.
    let chunk0 = deterministic_bytes(4096, 10);
    let chunk1 = deterministic_bytes(8192, 11);
    cli_tx.send_obj_data(1, 0, chunk0.clone()).await.unwrap();

    // Receive ObjOpen and first ObjData on server.
    let f_open = server.recv().await.unwrap().unwrap();
    assert!(matches!(
        f_open.record,
        RichRecord::ObjOpen { obj_id: 1, .. }
    ));
    let f_d0 = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_d0.record,
        RichRecord::ObjData {
            obj_id: 1,
            offset: 0,
            bytes: chunk0.clone(),
        }
    );

    // Second chunk (8192 bytes) exceeds remaining credit (0): MUST park under CREDIT backpressure!
    let cli_tx_bg = cli_tx.clone();
    let chunk1_bg = chunk1.clone();
    let blocked_send =
        tokio::spawn(async move { cli_tx_bg.send_obj_data(1, 4096, chunk1_bg).await });

    // Give actor a moment to queue the blocked ObjData.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !blocked_send.is_finished(),
        "ObjData must stay backpressured while credit == 0"
    );

    // Meanwhile, ordered low-latency StreamData MUST NOT be blocked by bulk credit!
    cli_tx
        .send_stream_data(Bytes::from_static(b"urgent-rpc"))
        .await
        .unwrap();
    let f_rpc = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_rpc.record,
        RichRecord::StreamData {
            bytes: Bytes::from_static(b"urgent-rpc"),
        }
    );

    // Also queue ObjEnd for obj 1 while chunk1 is parked: ObjEnd MUST NOT overtake chunk1!
    let cli_tx_end = cli_tx.clone();
    let mut full = Vec::new();
    full.extend_from_slice(&chunk0);
    full.extend_from_slice(&chunk1);
    let full_hash = *blake3::hash(&full).as_bytes();
    let blocked_end =
        tokio::spawn(async move { cli_tx_end.send_obj_end(1, Some(full_hash)).await });

    // Partial credit grant (4096 < 8192) must keep chunk1 parked.
    server.grant_credit(4096).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !blocked_send.is_finished(),
        "ObjData (8192 B) must remain parked when credit == 4096"
    );
    assert!(
        !blocked_end.is_finished(),
        "ObjEnd must stay ordered behind parked ObjData for the same object"
    );

    // Grant remaining 4096 credit -> unblocks both chunk1 AND ObjEnd in exact order!
    server.grant_credit(4096).await.unwrap();
    blocked_send.await.unwrap().unwrap();
    blocked_end.await.unwrap().unwrap();

    let f_d1 = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_d1.record,
        RichRecord::ObjData {
            obj_id: 1,
            offset: 4096,
            bytes: chunk1,
        }
    );
    let f_end = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_end.record,
        RichRecord::ObjEnd {
            obj_id: 1,
            blake3: Some(full_hash),
        }
    );

    // Verify Stats delivery and ObjCommitted notification (both awaited-before and awaited-after).
    let stats = SessionStats {
        tx_bytes: 12 * 1024,
        rx_bytes: 128,
        srtt_ms: 45,
        loss_ppm: 1200,
        inflight_bytes: 0,
    };
    server.send_stats(stats).await.unwrap();

    let cli_tx_wait = cli_tx.clone();
    let commit_waiter = tokio::spawn(async move { cli_tx_wait.wait_obj_committed(1).await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    server
        .send_obj_committed(1, true, "verified-and-stored")
        .await
        .unwrap();

    let commit = commit_waiter.await.unwrap().unwrap();
    assert_eq!(
        commit,
        ObjectCommit {
            obj_id: 1,
            ok: true,
            message: "verified-and-stored".into(),
        }
    );

    // Calling wait_obj_committed AFTER ObjCommitted arrived returns immediately from cache.
    let commit_again = cli_tx.wait_obj_committed(1).await.unwrap();
    assert_eq!(commit_again, commit);
    assert_eq!(cli_tx.latest_stats(), Some(stats));

    cli_tx.shutdown().await.unwrap();
    assert_eq!(server.recv().await.unwrap(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_session_decline_handshake_over_unix_socketpair() {
    let (srv_sock, cli_sock) = unix_socketpair().expect("socketpair");

    let (srv_res, cli_res) = tokio::join!(
        RichIpcSession::decline(srv_sock, "server policy PermitRichTransport=no"),
        RichIpcSession::connect_client(cli_sock, RichIpcConfig::client()),
    );
    srv_res.expect("decline write");
    match cli_res {
        Err(RichError::HandshakeDeclined { reason }) => {
            assert_eq!(reason, "server policy PermitRichTransport=no");
        }
        Ok(_) => panic!("expected HandshakeDeclined, got Ok(session)"),
        Err(other) => panic!("expected HandshakeDeclined, got {other:?}"),
    }
}
