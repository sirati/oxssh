use super::*;

pub(super) async fn exercise_out_of_order_ranges() {
    use quinn_bulk::{BulkConfig, BulkSidecarDriver, MemoryBulkSink, MemoryBulkSource};
    let (_ep, _peer, client, server) = sidecar_pair().await;
    let driver = BulkSidecarDriver::from_single(client, BulkConfig::default());
    let driver = driver.pipeline(bulk::pipeline_depth(&driver));
    assert!(driver.pipeline_depth() > 1);
    let root = make_temp_dir("oxssh-v3-ranges");
    let sftp = InternalSftpServer::new(test_config(&root)).unwrap();
    let (mut wire, peer) = tokio::io::duplex(64 * 1024);
    let (r, w) = tokio::io::split(peer);
    let server_task = tokio::spawn(bulk::serve(
        sftp,
        r,
        w,
        BulkSidecarDriver::from_single(server, BulkConfig::default()),
    ));
    send_pkt(&mut wire, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, version) = recv_pkt(&mut wire).await;
    assert_eq!(ty, SSH_FXP_VERSION);
    assert!(
        version
            .windows(bulk::RANGES_V3.len())
            .any(|s| s == bulk::RANGES_V3.as_bytes())
    );

    assert!(
        version
            .windows(OPEN_V3.len())
            .any(|s| s == OPEN_V3.as_bytes())
    );
    for direction in [SftpBulkDirection::Upload, SftpBulkDirection::Download] {
        let upload = direction == SftpBulkDirection::Upload;
        let mut request = BytesMut::new();
        request.put_u32(1);
        put_bytes(&mut request, OPEN_V3.as_bytes());
        put_bytes(&mut request, b"data");
        request.put_u32(if upload {
            SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL
        } else {
            SSH_FXF_READ
        });
        FileAttrs::default().encode(&mut request);
        send_pkt(&mut wire, SSH_FXP_EXTENDED, &request).await;
        let (ty, body) = recv_pkt(&mut wire).await;
        assert_eq!(ty, SSH_FXP_EXTENDED_REPLY, "{body:?}");
        assert_eq!(body[..4], 1u32.to_be_bytes());
        let lease = SftpBulkLeaseReply::decode(&mut WireReader::new(&body[4..])).unwrap();
        assert_eq!(lease.direction, direction);
        assert_eq!(lease.file_size, if upload { 0 } else { 8 });

        let base = if upload { 10u32 } else { 20 };
        for i in 0..if upload { 2u32 } else { 3u32 } {
            let mut range = BytesMut::new();
            range.put_u32(base + i);
            put_bytes(&mut range, bulk::RANGES_V3.as_bytes());
            put_bytes(&mut range, lease.handle.as_bytes());
            put_bytes(&mut range, &lease.transfer_token);
            range.put_u32(1);
            range.put_u32(i);
            range.put_u64(u64::from(i) * 4);
            range.put_u32(4);
            send_pkt(&mut wire, SSH_FXP_EXTENDED, &range).await;
        }

        // Queue CLOSE now. It cannot revoke this lease until both finish.
        let mut close = BytesMut::new();
        close.put_u32(30);
        put_bytes(&mut close, lease.handle.as_bytes());
        send_pkt(&mut wire, SSH_FXP_CLOSE, &close).await;
        if !upload {
            let mut expected = vec![base, base + 1, base + 2];
            for _ in 0..3 {
                let (ty, body) = recv_pkt(&mut wire).await;
                assert_eq!(ty, SSH_FXP_EXTENDED_REPLY);
                let mut cur = WireReader::new(&body);
                let id = cur.read_u32().unwrap();
                expected.remove(expected.iter().position(|v| *v == id).unwrap());
                if id == base + 2 {
                    // EOF is inline even with the two earlier transfers held.
                    assert_eq!(cur.read_u8().unwrap(), SSH_FXP_STATUS);
                    let mut reply = WireReader::new(cur.read_bytes().unwrap());
                    assert_eq!(reply.read_u32().unwrap(), 2);
                    assert_eq!(reply.read_u32().unwrap(), SSH_FX_EOF);
                }
                assert_eq!(cur.remaining(), 0);
            }
        }

        // Deliberately do not start transfer zero until one finishes.
        for i in [1u32, 0] {
            let id = base + i;
            let data = if i == 0 { b"abcd" } else { b"efgh" };
            if upload {
                let mut payload = lease.transfer_token.to_vec();
                payload.extend_from_slice(data);
                driver
                    .send_object(id, MemoryBulkSource::new(id, payload))
                    .await
                    .unwrap();
                let (ty, body) = recv_pkt(&mut wire).await;
                assert_eq!(ty, SSH_FXP_EXTENDED_REPLY);
                let mut cur = WireReader::new(&body);
                assert_eq!(cur.read_u32().unwrap(), id);
                assert_eq!(cur.read_u8().unwrap(), SSH_FXP_STATUS);
                let mut reply = WireReader::new(cur.read_bytes().unwrap());
                assert_eq!(reply.read_u32().unwrap(), i);
                assert_eq!(reply.read_u32().unwrap(), SSH_FX_OK);
                let content = std::fs::read(root.join("data")).unwrap();
                assert_eq!(&content[i as usize * 4..][..4], data);
            } else {
                let mut sink = MemoryBulkSink::new();
                driver
                    .receive_transfer_into_sink(id, &mut sink)
                    .await
                    .unwrap();
                let bytes = sink.into_object(id).unwrap();
                assert!(bytes.starts_with(&lease.transfer_token));
                let mut cur = WireReader::new(&bytes[SFTP_BULK_TOKEN_LEN..]);
                assert_eq!(cur.read_u8().unwrap(), SSH_FXP_DATA);
                let mut reply = WireReader::new(cur.read_bytes().unwrap());
                assert_eq!(reply.read_u32().unwrap(), i);
                assert_eq!(reply.read_bytes().unwrap(), data);
            }
        }
        let (ty, body) = recv_pkt(&mut wire).await;
        assert_eq!(ty, SSH_FXP_STATUS);
        let mut reply = WireReader::new(&body);
        assert_eq!(reply.read_u32().unwrap(), 30);
        assert_eq!(reply.read_u32().unwrap(), SSH_FX_OK);
    }
    drop(wire);
    server_task.await.unwrap().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}
