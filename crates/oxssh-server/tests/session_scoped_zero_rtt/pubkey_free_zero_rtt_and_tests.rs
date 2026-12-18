use super::*;

#[tokio::test]
async fn pubkey_free_zero_rtt_and_1rtt_session_reconnect_with_strict_scoping_and_revocation() {
    let dir = TempDirGuard::new("oxssh-sess-0rtt-e2e");
    let host_key = HostKeyPair::generate_ed25519("sess0rtt.local").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &[&user_key]))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    // 1. Initial connection using SSH pubkey -> open TWO persistent sessions (A and B).
    let client1 = HandshakeRacer::connect(pubkey_connect_params(port, "alice", user_key))
        .await
        .expect("initial pubkey connect")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (sid_a, secret_a, mut sess_a) = client1
        .open_session(Some("work-a".into()), true)
        .await
        .expect("open persistent session A");
    sess_a
        .request_exec("sh -c 'while IFS= read -r line; do echo \"A:$line\"; [ \"$line\" = quit ] && exit 0; done'")
        .await
        .expect("exec session A");

    let (sid_b, secret_b, mut sess_b) = client1
        .open_session(Some("work-b".into()), true)
        .await
        .expect("open persistent session B");
    sess_b
        .request_exec("sh -c 'while IFS= read -r line; do echo \"B:$line\"; [ \"$line\" = quit ] && exit 0; done'")
        .await
        .expect("exec session B");

    let mut offset_a = 0u64;
    let mut seq_a = 1u64;
    sess_a
        .send_input(seq_a, b"before-drop\n".to_vec())
        .await
        .expect("send input to A");
    seq_a += 1;
    let out_a1 = read_until_marker(&mut sess_a, &mut offset_a, "A:before-drop\n").await;
    assert!(out_a1.contains("A:before-drop\n"));
    sess_a.send_ack(offset_a).await.expect("ack A");

    // 2. Replenish 3 in-memory session-scoped 0-RTT batches (each with 8 unlinkable spearheads) for Session A!
    let mut device_binding = [0u8; 32];
    rand::rng().fill_bytes(&mut device_binding);
    let mut batches_a = replenish_batches(&client1, "alice", sid_a, &secret_a, device_binding, 3).await;
    assert_eq!(batches_a.len(), 3);
    assert_eq!(batches_a[0].envelopes.len(), 8);

    // Confirm ZERO challenge vault file was written to disk.
    assert!(
        !dir.path()
            .join("data")
            .join(oxssh_crypto::SERVER_CHALLENGE_VAULT_FILENAME)
            .exists(),
        "session-scoped challenges must NEVER be persisted to disk"
    );

    // 3. Drop client1 connection completely (simulating sleep/NAT blackout!).
    drop(sess_a);
    drop(sess_b);
    client1.close();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 4. Reconnect in 0-RTT using batch #0 with ZERO pubkey/agent/password auth!
    let batch0 = batches_a.remove(0);
    let client_0rtt = HandshakeRacer::connect(pubkey_free_reconnect_params(
        port,
        "alice",
        sid_a,
        secret_a.clone(),
        Some(&batch0),
    ))
    .await
    .expect("pubkey-free 0-RTT session reconnect must succeed")
    .into_ox_quic()
    .expect("expected OxQuic");

    assert!(
        client_0rtt.used_zero_rtt(),
        "expected true 0-RTT session reconnect (not 1-RTT fallback!)"
    );
    assert_eq!(client_0rtt.resumed_session(), Some(sid_a));

    // 5. STRICT SCOPING CHECKS on the 0-RTT session-scoped connection:
    //    (a) Trying to open a brand new session MUST be REJECTED!
    let open_err = client_0rtt
        .open_session(Some("evil-new".into()), false)
        .await
        .err()
        .expect("session-scoped 0-RTT connection MUST NOT open a new session");
    assert!(
        open_err.to_string().contains("session-scoped"),
        "unexpected error on SessionOpen: {open_err}"
    );

    //    (b) Trying to resume Session B (even knowing Session B's secret!) MUST be REJECTED!
    let cross_resume_err = client_0rtt
        .resume_session(sid_b, secret_b.clone(), 0)
        .await
        .err()
        .expect("session-scoped 0-RTT connection MUST NOT resume another session");
    assert!(
        cross_resume_err.to_string().contains("session-scoped"),
        "unexpected error on cross-session SessionResume: {cross_resume_err}"
    );

    //    (c) Requesting disk-backed login challenges (`ZeroRttDeviceRegister`) MUST be REJECTED!
    assert!(
        client_0rtt
            .request_zero_rtt_challenges(device_binding, 2)
            .await
            .is_err(),
        "session-scoped connection must not obtain general login 0-RTT challenges"
    );

    //    (d) Requesting session challenges for Session B MUST be REJECTED!
    assert!(
        client_0rtt
            .request_session_zero_rtt_challenges(sid_b, &secret_b, device_binding, 1)
            .await
            .is_err(),
        "session-scoped connection must not mint challenges for another session"
    );

    //    (e) SessionList on session-scoped connection only exposes sid_a (never sid_b)!
    let listed = client_0rtt.list_sessions().await.expect("list_sessions");
    assert!(listed.iter().all(|s| s.session_id == sid_a));

    // A resume credential does not grant access to new forwarding services.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward_port = listener.local_addr().unwrap().port();
    assert!(
        client_0rtt
            .open_direct_tcp("127.0.0.1", forward_port, "127.0.0.1", 5555)
            .await
            .is_err(),
        "session-scoped connection must not open TCP forwards"
    );
    drop(listener);

    //    (f) Resuming Session A itself succeeds seamlessly and continues live I/O!
    let (resumed_a, mut sess_a2) = client_0rtt
        .resume_session(sid_a, secret_a.clone(), offset_a)
        .await
        .expect("resuming authorized session A must succeed");
    assert_eq!(resumed_a.session_id, sid_a);
    seq_a = seq_a.max(resumed_a.last_input_seq.saturating_add(1));

    sess_a2
        .send_input(seq_a, b"after-0rtt\n".to_vec())
        .await
        .expect("send input after 0-RTT");
    seq_a += 1;
    let out_a2 = read_until_marker(&mut sess_a2, &mut offset_a, "A:after-0rtt\n").await;
    assert!(out_a2.contains("A:after-0rtt\n"));
    sess_a2.send_ack(offset_a).await.expect("ack A after 0-RTT");

    //    (g) Replenishing fresh session challenges for the SAME Session A succeeds on the 0-RTT connection!
    let extra_batches = replenish_batches(&client_0rtt, "alice", sid_a, &secret_a, device_binding, 1).await;
    assert_eq!(extra_batches.len(), 1);
    batches_a.extend(extra_batches);

    drop(sess_a2);
    client_0rtt.close();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 6. 1-RTT FALLBACK RECONNECT (no 0-RTT batch supplied, pubkey/agent/password disabled):
    //    MUST succeed via `AuthMethodPayload::SessionResume` AND enforce the exact same strict scoping!
    let client_1rtt = HandshakeRacer::connect(pubkey_free_reconnect_params(
        port,
        "alice",
        sid_a,
        secret_a.clone(),
        None,
    ))
    .await
    .expect("pubkey-free 1-RTT SessionResume fallback must succeed")
    .into_ox_quic()
    .expect("expected OxQuic");

    assert!(!client_1rtt.used_zero_rtt());
    assert_eq!(client_1rtt.auth_method(), "session-resume");

    // Also verify transparent 0-RTT -> 1-RTT fallback when a pre-prepared batch is unknown/burned
    // on the server (e.g. after `oxsshd` restart clears RAM pool) with ZERO pubkey/agent calls!
    {
        let fallback_batch = batches_a.remove(0);
        // Burn all server-side RAM challenges for sid_a while keeping Session A itself alive!
        let burned = server.challenge_pool().revoke_session(sid_a).await.unwrap();
        assert!(burned >= 1);

        let client_fallback = HandshakeRacer::connect(pubkey_free_reconnect_params(
            port,
            "alice",
            sid_a,
            secret_a.clone(),
            Some(&fallback_batch),
        ))
        .await
        .expect("burned 0-RTT batch must seamlessly fall back to pubkey-free 1-RTT SessionResume")
        .into_ox_quic()
        .expect("expected OxQuic");
        assert!(!client_fallback.used_zero_rtt());
        assert_eq!(client_fallback.auth_method(), "session-resume");
        // Replenish fresh session challenges again so we verify auto-revocation on exit below!
        let fresh = replenish_batches(&client_fallback, "alice", sid_a, &secret_a, device_binding, 2).await;
        batches_a.extend(fresh);
        client_fallback.close();
    }

    // Strict scoping on 1-RTT `SessionResume` connection too!
    assert!(
        client_1rtt.open_session(Some("evil-1rtt".into()), false).await.is_err(),
        "1-RTT SessionResume connection MUST NOT open a new session"
    );
    assert!(
        client_1rtt.resume_session(sid_b, secret_b.clone(), 0).await.is_err(),
        "1-RTT SessionResume connection MUST NOT resume another session"
    );

    // Resume Session A on 1-RTT connection and cleanly exit the session (`quit`)!
    let (resumed_a3, mut sess_a3) = client_1rtt
        .resume_session(sid_a, secret_a.clone(), offset_a)
        .await
        .expect("resume session A on 1-RTT connection");
    seq_a = seq_a.max(resumed_a3.last_input_seq.saturating_add(1));

    // Confirm remaining unused session A challenges exist in the server pool BEFORE exit.
    assert!(
        server.challenge_pool().stats().await.unwrap().unused_count >= 2,
        "expected unused session A challenges before session exit"
    );

    sess_a3
        .send_input(seq_a, b"quit\n".to_vec())
        .await
        .expect("send quit to session A");
    timeout(Duration::from_secs(5), async {
        loop {
            match sess_a3.recv_message().await.expect("recv exit") {
                Some(OxMessage::ExitStatus { code }) => {
                    assert_eq!(code, 0);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("waiting for session A exit status");

    drop(sess_a3);
    client_1rtt.close();

    // 7. AUTOMATIC REVOCATION ON EXIT: give the async cleanup task a brief moment and verify
    //    ALL remaining session A challenges were burned & zeroized from `ServerChallengePool`!
    timeout(Duration::from_secs(3), async {
        loop {
            if server.challenge_pool().stats().await.unwrap().unused_count == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("session exit must automatically burn & zeroize all remaining session-scoped challenges");

    // Reconnecting with one of the freshly pre-prepared batches for exited Session A MUST fail!
    let stale_batch = batches_a.pop().expect("freshly issued batch before exit");
    assert!(
        HandshakeRacer::connect(pubkey_free_reconnect_params(
            port,
            "alice",
            sid_a,
            secret_a,
            Some(&stale_batch),
        ))
        .await
        .is_err(),
        "reconnecting to an exited session with a burned 0-RTT batch must fail"
    );

    // Clean up Session B and shut down server.
    let _ = server.sessions().terminate(sid_b).await;
    server.shutdown().await;
}
