use super::*;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sftp_bulk_extension_enforces_jail_read_only_exclusive_lease_and_revocation() {
    let root = make_temp_dir("oxssh-sftp-bulk");
    let outside = make_temp_dir("oxssh-sftp-bulk-out");
    std::fs::write(root.join("payload.bin"), b"0123456789abcdef").unwrap();
    std::fs::write(outside.join("secret.bin"), b"OUTSIDE").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.bin"), root.join("escape_bulk")).unwrap();

    let (hook, mut hook_rx) = SftpBulkLeaseHook::channel(16);
    let expected_token: [u8; SFTP_BULK_TOKEN_LEN] = *b"OXBULK-TOKEN-001";
    let expected_token2: [u8; SFTP_BULK_TOKEN_LEN] = *b"OXBULK-TOKEN-002";

    // Mock bulk coordinator actor recording acquired requests and revocation reasons.
    let (revoke_log_tx, mut revoke_log_rx) = mpsc::channel(16);
    let hook_task = tokio::spawn(async move {
        let mut next = 0usize;
        let mut watches = Vec::new();
        while let Some(ev) = hook_rx.recv().await {
            match ev {
                SftpBulkLeaseEvent::Acquire { request, reply } => {
                    let tok = if next == 0 {
                        expected_token
                    } else {
                        expected_token2
                    };
                    next += 1;
                    watches.push((request.canonical_path.clone(), request.revoked_rx));
                    let _ = reply.send(Ok(tok));
                }
                SftpBulkLeaseEvent::Revoke {
                    transfer_token,
                    handle,
                    reason,
                    ..
                } => {
                    let _ = revoke_log_tx.send((transfer_token, handle, reason)).await;
                }
            }
        }
        watches
    });

    let server = InternalSftpServer::new(
        SftpConfig::new(&root)
            .with_root_jail(&root)
            .with_bulk_lease_hook(hook.clone()),
    )
    .expect("server");

    let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move { server.serve(server_stream).await });

    // Init
    let mut init = BytesMut::new();
    init.put_u32(3);
    send_pkt(&mut client, SSH_FXP_INIT, &init).await;
    let (rtype, _) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_VERSION);

    // 1. Path traversal / symlink escape via oxssh-bulk@oxssh.dev MUST be rejected!
    for (req_id, bad_path) in [(1u32, "../../etc/passwd"), (2, "/escape_bulk")] {
        #[cfg(not(unix))]
        if req_id == 2 {
            continue;
        }
        let mut ext = BytesMut::new();
        ext.put_u32(req_id);
        put_bytes(&mut ext, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Acquire {
            handle: String::new(),
            path: bad_path.to_owned(),
            direction: SftpBulkDirection::Download,
            expected_size: 0,
        }
        .encode(&mut ext);
        send_pkt(&mut client, SSH_FXP_EXTENDED, &ext).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), req_id);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);
    }

    // 2. Open "/payload.bin" for read+write and acquire an exclusive Download bulk lease.
    let mut open = BytesMut::new();
    open.put_u32(10);
    put_bytes(&mut open, b"/payload.bin");
    open.put_u32(SSH_FXF_READ | SSH_FXF_WRITE);
    FileAttrs::default().encode(&mut open);
    send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_HANDLE);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 10);
    let handle = cur.read_string().unwrap();

    let mut acq = BytesMut::new();
    acq.put_u32(11);
    put_bytes(&mut acq, SFTP_EXT_OXSSH_BULK.as_bytes());
    SftpBulkExtRequest::Acquire {
        handle: handle.clone(),
        path: "/payload.bin".into(),
        direction: SftpBulkDirection::Download,
        expected_size: 0,
    }
    .encode(&mut acq);
    send_pkt(&mut client, SSH_FXP_EXTENDED, &acq).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 11);
    let reply = SftpBulkLeaseReply::decode(&mut cur).unwrap();
    assert_eq!(reply.transfer_token, expected_token);
    assert_eq!(reply.handle, handle);
    assert_eq!(reply.canonical_path, "/payload.bin"); // jailed virtual path (never leaks host path!)
    assert_eq!(reply.file_size, 16);
    assert_eq!(reply.direction, SftpBulkDirection::Download);

    // 3. While leased exclusively, normal READ, WRITE, and second Acquire MUST be rejected!
    let mut rd = BytesMut::new();
    rd.put_u32(12);
    put_bytes(&mut rd, handle.as_bytes());
    rd.put_u64(0);
    rd.put_u32(16);
    send_pkt(&mut client, SSH_FXP_READ, &rd).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 12);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

    let mut wr = BytesMut::new();
    wr.put_u32(13);
    put_bytes(&mut wr, handle.as_bytes());
    wr.put_u64(0);
    put_bytes(&mut wr, b"nope");
    send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 13);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

    // 4. Explicit Release unlocks normal READ and notifies hook with Released.
    let mut rel = BytesMut::new();
    rel.put_u32(14);
    put_bytes(&mut rel, SFTP_EXT_OXSSH_BULK.as_bytes());
    SftpBulkExtRequest::Release {
        handle: handle.clone(),
        transfer_token: expected_token,
    }
    .encode(&mut rel);
    send_pkt(&mut client, SSH_FXP_EXTENDED, &rel).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 14);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    let (rev_tok, rev_h, rev_reason) = revoke_log_rx.recv().await.unwrap();
    assert_eq!(rev_tok, expected_token);
    assert_eq!(rev_h, handle);
    assert_eq!(rev_reason, SftpBulkRevokeReason::Released);

    // Normal READ now succeeds!
    let mut rd2 = BytesMut::new();
    rd2.put_u32(15);
    put_bytes(&mut rd2, handle.as_bytes());
    rd2.put_u64(0);
    rd2.put_u32(16);
    send_pkt(&mut client, SSH_FXP_READ, &rd2).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_DATA);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 15);
    assert_eq!(cur.read_bytes().unwrap(), b"0123456789abcdef");

    // 5. Re-acquire lease and close handle via SSH_FXP_CLOSE -> revokes cleanly with HandleClosed!
    let mut acq2 = BytesMut::new();
    acq2.put_u32(16);
    put_bytes(&mut acq2, SFTP_EXT_OXSSH_BULK.as_bytes());
    SftpBulkExtRequest::Acquire {
        handle: handle.clone(),
        path: String::new(),
        direction: SftpBulkDirection::Upload,
        expected_size: 16,
    }
    .encode(&mut acq2);
    send_pkt(&mut client, SSH_FXP_EXTENDED, &acq2).await;
    let (rtype, _) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);

    let mut cl = BytesMut::new();
    cl.put_u32(17);
    put_bytes(&mut cl, handle.as_bytes());
    send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
    let (rtype, _) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);

    let (rev_tok2, rev_h2, rev_reason2) = revoke_log_rx.recv().await.unwrap();
    assert_eq!(rev_tok2, expected_token2);
    assert_eq!(rev_h2, handle);
    assert_eq!(rev_reason2, SftpBulkRevokeReason::HandleClosed);

    // 6. Acquire by path and disconnect without closing -> revokes on disconnect!
    let mut acq3 = BytesMut::new();
    acq3.put_u32(18);
    put_bytes(&mut acq3, SFTP_EXT_OXSSH_BULK.as_bytes());
    SftpBulkExtRequest::Acquire {
        handle: String::new(),
        path: "/payload.bin".into(),
        direction: SftpBulkDirection::Download,
        expected_size: 0,
    }
    .encode(&mut acq3);
    send_pkt(&mut client, SSH_FXP_EXTENDED, &acq3).await;
    let (rtype, _) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);

    drop(client);
    server_task.await.expect("join").expect("clean exit");

    let (_, _, rev_reason3) = revoke_log_rx.recv().await.unwrap();
    assert_eq!(rev_reason3, SftpBulkRevokeReason::SessionDisconnected);

    // 7. Read-only mode MUST reject Upload bulk leases while allowing Download bulk leases!
    let ro_server = InternalSftpServer::new(
        SftpConfig::new(&root)
            .with_root_jail(&root)
            .with_read_only(true),
    )
    .expect("ro server");
    let (mut ro_client, ro_stream) = tokio::io::duplex(32 * 1024);
    let ro_task = tokio::spawn(async move { ro_server.serve(ro_stream).await });

    let mut init = BytesMut::new();
    init.put_u32(3);
    send_pkt(&mut ro_client, SSH_FXP_INIT, &init).await;
    let _ = recv_pkt(&mut ro_client).await;

    let mut up_ro = BytesMut::new();
    up_ro.put_u32(1);
    put_bytes(&mut up_ro, SFTP_EXT_OXSSH_BULK.as_bytes());
    SftpBulkExtRequest::Acquire {
        handle: String::new(),
        path: "/new-upload.bin".into(),
        direction: SftpBulkDirection::Upload,
        expected_size: 100,
    }
    .encode(&mut up_ro);
    send_pkt(&mut ro_client, SSH_FXP_EXTENDED, &up_ro).await;
    let (rtype, rbody) = recv_pkt(&mut ro_client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 1);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);
    assert!(!root.join("new-upload.bin").exists());

    let mut dl_ro = BytesMut::new();
    dl_ro.put_u32(2);
    put_bytes(&mut dl_ro, SFTP_EXT_OXSSH_BULK.as_bytes());
    SftpBulkExtRequest::Acquire {
        handle: String::new(),
        path: "/payload.bin".into(),
        direction: SftpBulkDirection::Download,
        expected_size: 0,
    }
    .encode(&mut dl_ro);
    send_pkt(&mut ro_client, SSH_FXP_EXTENDED, &dl_ro).await;
    let (rtype, rbody) = recv_pkt(&mut ro_client).await;
    assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 2);
    let dl_reply = SftpBulkLeaseReply::decode(&mut cur).unwrap();
    assert_eq!(dl_reply.file_size, 16);
    assert_eq!(dl_reply.direction, SftpBulkDirection::Download);

    drop(ro_client);
    ro_task.await.expect("join").expect("clean exit");
    drop(hook);
    let watches = hook_task.await.unwrap();
    assert_eq!(watches.len(), 3);
    for (_, rx) in watches {
        assert!(
            *rx.borrow(),
            "every lease watch must be flipped to revoked=true"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}
