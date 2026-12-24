use super::*;

#[tokio::test]
async fn forward_grant_mint_bind_resume_and_revoke_enforce_strict_scoping() {
    let dir = TempDirGuard::new("oxssh-fwd-grant-e2e");
    let host_key = HostKeyPair::generate_ed25519("fwdgrant.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();
    let echo_addr = spawn_echo_tcp_server().await;

    // 1. Initial full-account QUIC connection negotiates FORWARD_RESUME_V1 and mints RAM grant.
    let client1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key))
        .await
        .expect("initial pubkey connect")
        .into_ox_quic()
        .expect("expected OxQuic");
    let negotiated = client1
        .negotiate_extensions(&[FORWARD_RESUME_V1])
        .await
        .expect("negotiate FORWARD_RESUME_V1");
    assert!(
        negotiated.supported.iter().any(|ext| ext == FORWARD_RESUME_V1),
        "server must advertise FORWARD_RESUME_V1"
    );
    let (grant_id, grant_secret) = client1
        .mint_forward_grant()
        .await
        .expect("mint RAM-only ForwardGrant");

    // Verify RAM-only: no grant files written anywhere under data/.
    let data_files: Vec<_> = std::fs::read_dir(dir.path().join("data"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !data_files.iter().any(|name| name.contains("grant")),
        "ForwardGrant must stay strictly RAM-only: {data_files:?}"
    );

    let (sid_a, secret_a, sess_a) = start_persistent_sleep_session(&client1, "s-a").await;
    let (sid_b, secret_b, sess_b) = start_persistent_sleep_session(&client1, "s-b").await;

    drop(sess_a);
    drop(sess_b);
    client1.close();

    // 2. Reconnect via bare pubkey-free SessionResume(sid_a): forwarding MUST STILL BE REJECTED!
    let client_resume = HandshakeRacer::connect(session_resume_params(
        port,
        "alice",
        sid_a,
        secret_a.clone(),
    ))
    .await
    .expect("SessionResume reconnect")
    .into_ox_quic()
    .expect("expected OxQuic");

    assert!(
        client_resume
            .open_direct_tcp("127.0.0.1", echo_addr.port(), "127.0.0.1", 5555)
            .await
            .is_err(),
        "bare SessionResume without ForwardGrantBind must reject direct TCP forwarding"
    );
    assert!(
        open_connect_lease(&client_resume, echo_addr).await.is_err(),
        "bare SessionResume without ForwardGrantBind must reject ForwardLease"
    );
    assert!(
        client_resume.mint_forward_grant().await.is_err(),
        "session-scoped connection must not mint new ForwardGrants"
    );

    // 3. Bind RAM-only ForwardGrant on THAT SAME SessionResume QUIC connection!
    client_resume
        .bind_forward_grant(grant_id, &grant_secret)
        .await
        .expect("ForwardGrantBind must succeed on same-user SessionResume connection");

    let tcp_stream = client_resume
        .open_direct_tcp("127.0.0.1", echo_addr.port(), "127.0.0.1", 5556)
        .await
        .expect("direct TCP must succeed after ForwardGrantBind");
    verify_echo_stream(tcp_stream, b"via-bound-session-quic").await;

    let lease_stream = open_connect_lease(&client_resume, echo_addr)
        .await
        .expect("ForwardLease must succeed after ForwardGrantBind");
    verify_lease_echo(lease_stream, b"via-bound-lease").await;

    // Shell resume for sid_a still works on the SAME QUIC connection, while SessionOpen &
    // cross-session SessionResume(sid_b) remain strictly forbidden!
    let (_info, _resumed_a) = client_resume
        .resume_session(sid_a, secret_a.clone(), 0)
        .await
        .expect("resuming sid_a on bound QUIC connection must succeed");
    assert!(
        client_resume.open_session(Some("evil".into()), false).await.is_err(),
        "ForwardGrantBind must NOT unlock SessionOpen"
    );
    assert!(
        client_resume.resume_session(sid_b, secret_b.clone(), 0).await.is_err(),
        "ForwardGrantBind must NOT unlock cross-session SessionResume"
    );
    client_resume.close();

    // 4. Pre-auth a forwarding-only connection with AuthFrame::ForwardResume (zero pubkey/session)!
    let client_fwd = HandshakeRacer::connect(forward_resume_params(
        port,
        "alice",
        grant_id,
        grant_secret.clone(),
    ))
    .await
    .expect("AuthFrame::ForwardResume must succeed")
    .into_ox_quic()
    .expect("expected OxQuic");
    assert_eq!(client_fwd.auth_method(), "forward-resume");

    let fwd_tcp = client_fwd
        .open_direct_tcp("127.0.0.1", echo_addr.port(), "127.0.0.1", 5557)
        .await
        .expect("direct TCP on ForwardResume connection");
    verify_echo_stream(fwd_tcp, b"via-forward-resume-tcp").await;

    let fwd_lease = open_connect_lease(&client_fwd, echo_addr)
        .await
        .expect("ForwardLease on ForwardResume connection");
    verify_lease_echo(fwd_lease, b"via-forward-resume-lease").await;

    // Forwarding-only scope MUST strictly forbid ALL session & zero-RTT registration RPCs!
    assert!(client_fwd.open_session(Some("x".into()), false).await.is_err());
    assert!(client_fwd.resume_session(sid_a, secret_a.clone(), 0).await.is_err());
    assert!(client_fwd.list_sessions().await.is_err());
    assert!(client_fwd.end_session(sid_a).await.is_err());
    assert!(
        server.sessions().get_info(sid_a).await.is_ok(),
        "sid_a must remain alive after rejected forward-grant SessionEnd"
    );
    assert!(client_fwd.request_zero_rtt_challenges([7u8; 32], 1).await.is_err());
    assert!(client_fwd.mint_forward_grant().await.is_err());

    // 5. Revoke grant -> both ForwardResume and ForwardGrantBind must now fail!
    client_fwd
        .revoke_forward_grant(grant_id, grant_secret.clone())
        .await
        .expect("revoke_forward_grant");
    client_fwd.close();

    assert!(
        HandshakeRacer::connect(forward_resume_params(
            port,
            "alice",
            grant_id,
            grant_secret.clone(),
        ))
        .await
        .is_err(),
        "revoked grant must fail AuthFrame::ForwardResume"
    );

    let client_resume2 = HandshakeRacer::connect(session_resume_params(
        port,
        "alice",
        sid_a,
        secret_a,
    ))
    .await
    .expect("SessionResume after revoke")
    .into_ox_quic()
    .expect("expected OxQuic");
    assert!(
        client_resume2
            .bind_forward_grant(grant_id, &grant_secret)
            .await
            .is_err(),
        "revoked grant must fail ForwardGrantBind"
    );
    client_resume2.close();

    let _ = server.sessions().terminate(sid_a).await;
    let _ = server.sessions().terminate(sid_b).await;
    server.shutdown().await;
}

#[tokio::test]
async fn forward_grant_preserves_authorized_keys_restrictions_without_privilege_escalation() {
    let dir = TempDirGuard::new("oxssh-fwd-grant-perms");
    let host_key = HostKeyPair::generate_ed25519("fwdperms.local").unwrap();
    let allowed_echo = spawn_echo_tcp_server().await;
    let blocked_echo = spawn_echo_tcp_server().await;

    let restricted_key = gen_ed25519_key();
    let no_fwd_key = gen_ed25519_key();
    let auth_keys = format!(
        "permitopen=\"127.0.0.1:{}\" {}\nrestrict {}\n",
        allowed_echo.port(),
        restricted_key.public_key().to_openssh().unwrap(),
        no_fwd_key.public_key().to_openssh().unwrap(),
    );

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    // 1. Key with `restrict` (no forwarding permissions) cannot mint a ForwardGrant at all.
    let no_fwd_client = HandshakeRacer::connect(pubkey_params(port, "alice", no_fwd_key))
        .await
        .expect("restrict pubkey connect")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(
        no_fwd_client.mint_forward_grant().await.is_err(),
        "restrict key must not mint a ForwardGrant"
    );
    no_fwd_client.close();

    // 2. Key with `permitopen="127.0.0.1:<allowed>"` preserves permitopen across BOTH
    //    ForwardGrantBind (on SessionResume) and AuthFrame::ForwardResume!
    let client = HandshakeRacer::connect(pubkey_params(port, "alice", restricted_key))
        .await
        .expect("restricted pubkey connect")
        .into_ox_quic()
        .expect("expected OxQuic");
    let (grant_id, grant_secret) = client
        .mint_forward_grant()
        .await
        .expect("mint grant for permitopen key");
    let (sid, secret, sess) = start_persistent_sleep_session(&client, "restricted").await;
    drop(sess);
    client.close();

    // Check SessionResume + ForwardGrantBind:
    let resumed = HandshakeRacer::connect(session_resume_params(port, "alice", sid, secret))
        .await
        .expect("SessionResume")
        .into_ox_quic()
        .expect("expected OxQuic");
    resumed
        .bind_forward_grant(grant_id, &grant_secret)
        .await
        .expect("bind restricted grant");
    let ok_stream = resumed
        .open_direct_tcp("127.0.0.1", allowed_echo.port(), "127.0.0.1", 6001)
        .await
        .expect("allowed permitopen target must succeed after ForwardGrantBind");
    verify_echo_stream(ok_stream, b"allowed-bound").await;
    assert!(
        resumed
            .open_direct_tcp("127.0.0.1", blocked_echo.port(), "127.0.0.1", 6002)
            .await
            .is_err(),
        "blocked target MUST remain rejected after ForwardGrantBind (no privilege escalation!)"
    );
    resumed.close();

    // Check AuthFrame::ForwardResume:
    let fwd = HandshakeRacer::connect(forward_resume_params(
        port,
        "alice",
        grant_id,
        grant_secret,
    ))
    .await
    .expect("ForwardResume")
    .into_ox_quic()
    .expect("expected OxQuic");
    let ok_stream2 = fwd
        .open_direct_tcp("127.0.0.1", allowed_echo.port(), "127.0.0.1", 6003)
        .await
        .expect("allowed permitopen target must succeed on ForwardResume");
    verify_echo_stream(ok_stream2, b"allowed-resume").await;
    assert!(
        fwd.open_direct_tcp("127.0.0.1", blocked_echo.port(), "127.0.0.1", 6004)
            .await
            .is_err(),
        "blocked target MUST remain rejected on ForwardResume"
    );
    fwd.close();

    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}
