use super::*;

#[test]
fn reconnectable_buffer_survives_disconnect_without_loss_or_duplication() {
    let cfg = StreamBufferConfig {
        max_buffer_bytes: 1024,
        idle_timeout: Duration::from_secs(60),
    };
    let mut client = ReconnectableStreamBuffer::new(cfg);
    let mut server = ReconnectableStreamBuffer::new(cfg);
    let mut delivered_on_server = Vec::new();
    let mut delivered_on_client = Vec::new();

    // Phase 1: normal bidirectional traffic before disconnect.
    let c1 = client.enqueue_outbound(b"GET /status ").expect("c1");
    let d1 = server.accept_inbound(c1.clone()).expect("s accept c1");
    assert!(!d1.duplicate);
    delivered_on_server.extend_from_slice(d1.data.as_deref().unwrap());
    // Ack arrives on client.
    assert_eq!(client.ack_outbound(server.inbound_next_offset()), 12);
    assert_eq!(client.buffered_bytes(), 0);

    let s1 = server.enqueue_outbound(b"HTTP/1.1 ").expect("s1");
    let cs1 = client.accept_inbound(s1.clone()).expect("c accept s1");
    delivered_on_client.extend_from_slice(cs1.data.as_deref().unwrap());
    // Suppose server does NOT receive client's ack for s1 before QUIC drops!

    // Phase 2: QUIC link goes dark! Both sides continue enqueueing locally.
    let t0 = Instant::now();
    client.mark_disconnected(t0);
    server.mark_disconnected(t0);

    let c2 = client.enqueue_outbound(b"HTTP/1.1\r\n").expect("c2");
    let c3 = client.enqueue_outbound(b"Host: oxssh\r\n\r\n").expect("c3");
    // Suppose c2 reached server, but server's ack was lost in transit; c3 was dropped completely.
    let d2 = server.accept_inbound(c2.clone()).expect("s accept c2");
    delivered_on_server.extend_from_slice(d2.data.as_deref().unwrap());

    let _s2 = server.enqueue_outbound(b"200 OK\r\n\r\n").expect("s2");
    let _s_eof = server.enqueue_outbound_eof();

    assert!(!client.is_expired(t0 + Duration::from_secs(30)));
    assert!(client.is_expired(t0 + Duration::from_secs(60)));

    // Phase 3: QUIC reconnects! Exchange resume states.
    let server_state = server.resume_state();
    let client_state = client.resume_state();

    // Even if client blindly re-sends c1 & c2 (duplicates), server MUST deduplicate them!
    let dup1 = server.accept_inbound(c1).expect("dup c1");
    assert!(dup1.duplicate && dup1.data.is_none());
    let dup2 = server.accept_inbound(c2).expect("dup c2");
    assert!(dup2.duplicate && dup2.data.is_none());

    // Client reconciles against server_state -> only c3 is retransmitted!
    let c_replay = client
        .resume_outbound_from_state(server_state)
        .expect("client resume");
    assert_eq!(c_replay.len(), 1);
    assert_eq!(c_replay[0], c3);

    for chunk in c_replay {
        let d = server.accept_inbound(chunk).expect("s accept replay");
        assert!(!d.duplicate);
        if let Some(bytes) = d.data {
            delivered_on_server.extend_from_slice(&bytes);
        }
    }
    client.ack_outbound(server.inbound_next_offset());
    assert_eq!(client.buffered_bytes(), 0);

    // Server reconciles against client_state -> s1 was already received by client,
    // so only s2 + EOF are retransmitted!
    let s_replay = server
        .resume_outbound_from_state(client_state)
        .expect("server resume");
    assert_eq!(s_replay.len(), 2);
    assert_eq!(s_replay[0].payload, b"200 OK\r\n\r\n");
    assert!(s_replay[1].eof);

    let mut saw_server_eof = false;
    for chunk in s_replay {
        let d = client.accept_inbound(chunk).expect("c accept replay");
        if let Some(bytes) = d.data {
            delivered_on_client.extend_from_slice(&bytes);
        }
        if d.eof {
            saw_server_eof = true;
        }
    }
    assert!(saw_server_eof);
    server.ack_outbound_with_eof(client.inbound_next_offset(), client.inbound_eof());
    assert_eq!(server.buffered_bytes(), 0);

    // Exact byte-for-byte integrity across both directions!
    assert_eq!(
        delivered_on_server,
        b"GET /status HTTP/1.1\r\nHost: oxssh\r\n\r\n"
    );
    assert_eq!(delivered_on_client, b"HTTP/1.1 200 OK\r\n\r\n");
}

#[test]
fn partial_overlap_and_mid_chunk_ack_preserve_exact_bytes() {
    let mut sender = ReconnectableStreamBuffer::new(StreamBufferConfig {
        max_buffer_bytes: 32,
        idle_timeout: Duration::from_secs(10),
    });
    let mut receiver = ReconnectableStreamBuffer::new(StreamBufferConfig::default());

    let c1 = sender.enqueue_outbound(b"0123456789").expect("enqueue");
    // Receiver already got first 4 bytes ("0123") via an earlier smaller split.
    let r0 = receiver
        .accept_inbound(StreamChunk {
            seq: 1,
            offset: 0,
            payload: b"0123".to_vec(),
            eof: false,
        })
        .expect("accept prefix");
    assert_eq!(r0.data.as_deref(), Some(b"0123".as_slice()));

    // Retransmitting full c1 overlaps 0..4 and yields ONLY fresh "456789".
    let r1 = receiver.accept_inbound(c1).expect("accept overlap");
    assert!(!r1.duplicate);
    assert_eq!(r1.data.as_deref(), Some(b"456789".as_slice()));
    assert_eq!(receiver.inbound_next_offset(), 10);

    // Mid-chunk ack on sender trims prefix and frees exact bytes.
    assert_eq!(sender.ack_outbound(4), 4);
    assert_eq!(sender.buffered_bytes(), 6);
    let replay = sender.resume_outbound(4).expect("resume mid-chunk");
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].offset, 4);
    assert_eq!(replay[0].payload, b"456789");

    // Gap is rejected.
    let gap_err = receiver.accept_inbound(StreamChunk {
        seq: 99,
        offset: 12,
        payload: b"xx".to_vec(),
        eof: false,
    });
    assert!(matches!(gap_err, Err(OxError::Protocol(_))));

    // Buffer capacity cap enforced.
    let cap_err = sender.enqueue_outbound(&[b'Z'; 30]);
    assert!(matches!(cap_err, Err(OxError::FrameTooLarge { .. })));
}

#[tokio::test]
async fn actor_handle_survives_reconnect_and_expires_after_idle_timeout() {
    let handle = ReconnectableStreamHandle::spawn(StreamBufferConfig {
        max_buffer_bytes: 4096,
        idle_timeout: Duration::from_millis(80),
    });

    let c1 = handle
        .enqueue_outbound(b"alpha-".to_vec())
        .await
        .expect("c1");
    let c2 = handle.enqueue_outbound(b"beta".to_vec()).await.expect("c2");
    assert_eq!(c1.offset, 0);
    assert_eq!(c2.offset, 6);

    // Disconnect and resume before timeout expires.
    handle.mark_disconnected().await.expect("disconnect");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let replay = handle
        .resume_outbound(StreamResumeState {
            received_offset: 6,
            last_inbound_seq: Some(1),
            inbound_eof: false,
            outbound_eof: false,
        })
        .await
        .expect("resume");
    assert_eq!(replay, vec![c2]);

    let snap = handle.snapshot().await.expect("snapshot");
    assert!(!snap.disconnected);
    assert_eq!(snap.outbound_acked_offset, 6);
    assert_eq!(snap.buffered_bytes, 4);

    // Now disconnect and let idle timeout expire -> actor shuts down cleanly.
    handle.mark_disconnected().await.expect("disconnect 2");
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert!(
        matches!(handle.snapshot().await, Err(OxError::ActorClosed(_))),
        "disconnected forward actor must expire after idle_timeout"
    );
}
