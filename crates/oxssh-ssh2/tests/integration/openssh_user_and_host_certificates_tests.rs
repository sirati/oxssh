use super::*;

#[tokio::test]
async fn openssh_user_and_host_certificates_and_known_hosts_policies() {
    let host_ca = gen_ed25519();
    let user_ca = gen_ed25519();
    let host_raw = HostKeyPair::generate_ed25519("cert-host").unwrap();
    let host_cert = sign_cert(
        host_raw.private_key(),
        &host_ca,
        CertType::Host,
        "myhost.internal",
        101,
        "host-cert-1",
    );
    let host_pair = host_raw.with_host_certificate(host_cert).unwrap();

    let user_key = gen_ed25519();
    let user_cert = sign_cert(
        &user_key,
        &user_ca,
        CertType::User,
        "bob",
        555,
        "bob-cert-555",
    );
    let wrong_user_cert = sign_cert(
        &user_key,
        &user_ca,
        CertType::User,
        "mallory",
        556,
        "mallory-cert",
    );

    let revoked_key = gen_ed25519();
    let revoked_cert = sign_cert(
        &revoked_key,
        &user_ca,
        CertType::User,
        "bob",
        999,
        "revoked-cert",
    );
    let mut revoked = RevokedKeys::new();
    revoked.revoke_cert_serial(ssh_fingerprint_sha256(user_ca.public_key()), 999);

    let verifier = AuthorizedKeysVerifier::new()
        .with_trusted_user_cas(vec![user_ca.public_key().clone()])
        .unwrap()
        .with_revoked_keys(revoked);

    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(verifier), false).await;

    // Client trusts `@cert-authority *.internal` -> server presents host cert, client accepts!
    let kh_text = format!(
        "@cert-authority *.internal {}\n",
        host_ca.public_key().to_openssh().unwrap()
    );
    let mut cfg = Ssh2ClientConfig::new("myhost.internal", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = KnownHostsStore::parse(&kh_text);

    // 1. Valid user cert authenticates cleanly.
    let auth_ok = Ssh2AuthConfig::with_certificate("bob", user_key.clone(), user_cert);
    let (client, summary) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_ok)
        .await
        .expect("host cert + user cert auth");
    assert_eq!(summary.method, "publickey(cert)");
    let out = client.exec_capture("echo cert-ok").await.unwrap();
    assert_eq!(out.stdout, b"cert-ok\n");
    client.disconnect().await.unwrap();

    // 2. Wrong principal user cert is rejected.
    let auth_wrong = Ssh2AuthConfig::with_certificate("bob", user_key.clone(), wrong_user_cert);
    let err = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_wrong)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    // 3. Revoked serial user cert is rejected.
    let auth_revoked = Ssh2AuthConfig::with_certificate("bob", revoked_key, revoked_cert);
    let err = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_revoked)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    // 4. Unknown host rejected under HostKeyPolicy::Yes.
    let mut strict_cfg = Ssh2ClientConfig::new("myhost.internal", addr.port());
    strict_cfg.host_key_policy = HostKeyPolicy::Yes;
    let err = Ssh2Client::connect_tcp(addr, strict_cfg).await.unwrap_err();
    assert!(matches!(err, OxError::HostKeyMismatch(_)));

    // 5. HostKeyPolicy::AcceptNew persists hashed entry, then HostKeyPolicy::Yes trusts it.
    let dir = temp_test_dir("tofu");
    let kh_path = dir.join("known_hosts");
    let mut tofu_cfg = Ssh2ClientConfig::new("myhost.internal", addr.port());
    tofu_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    tofu_cfg.known_hosts_write_path = Some(kh_path.clone());
    tofu_cfg.hash_known_hosts = true;
    let c_tofu = Ssh2Client::connect_tcp(addr, tofu_cfg).await.unwrap();
    c_tofu.disconnect().await.unwrap();

    let saved_text = std::fs::read_to_string(&kh_path).unwrap();
    assert!(saved_text.contains("|1|"));

    let mut strict_after = Ssh2ClientConfig::new("myhost.internal", addr.port());
    strict_after.host_key_policy = HostKeyPolicy::Yes;
    strict_after.known_hosts = KnownHostsStore::from_file(&kh_path).unwrap();
    let c_strict = Ssh2Client::connect_tcp(addr, strict_after).await.unwrap();
    c_strict.disconnect().await.unwrap();

    // 6. `@revoked` host key is rejected even with HostKeyPolicy::No.
    let mut revoked_kh = Ssh2ClientConfig::new("myhost.internal", addr.port());
    revoked_kh.host_key_policy = HostKeyPolicy::No;
    revoked_kh.known_hosts = KnownHostsStore::parse(&format!(
        "@revoked * {}\n",
        host_pair.public_key().to_openssh().unwrap()
    ));
    let err = Ssh2Client::connect_tcp(addr, revoked_kh).await.unwrap_err();
    assert!(matches!(err, OxError::HostKeyMismatch(_)));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn direct_tcpip_and_remote_tcpip_forward() {
    let host_pair = HostKeyPair::generate_ed25519("fwd-host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));
    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), false).await;

    // Echo TCP target for `direct-tcpip` (-L).
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .unwrap();

    // 1. Streaming `direct-tcpip` round-trip (multi-chunk 128 KiB payload).
    let direct = client
        .open_direct_tcpip("127.0.0.1", echo_port, "127.0.0.1", 12345)
        .await
        .expect("open direct-tcpip");
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
    let write_payload = payload.clone();
    let (mut rd, mut wr) = tokio::io::split(direct);
    let writer_task = tokio::spawn(async move {
        wr.write_all(&write_payload).await.unwrap();
        wr.flush().await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut echoed = vec![0u8; payload.len()];
    rd.read_exact(&mut echoed).await.unwrap();
    writer_task.await.unwrap();
    assert_eq!(echoed, payload);

    // 2. Remote `-R` `tcpip_forward` with ephemeral port 0.
    let mut remote_fwd = client
        .listen_remote_tcpip("127.0.0.1", 0)
        .await
        .expect("listen remote tcpip");
    let bound_port = remote_fwd.bound_port();
    assert!(bound_port > 0);

    let accept_task = tokio::spawn(async move {
        let mut inbound = remote_fwd.accept().await.expect("inbound forwarded-tcpip");
        assert_eq!(inbound.connected_port, bound_port);
        let mut msg = [0u8; 11];
        inbound.stream.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"hello-rev-R");
        inbound.stream.write_all(b"reply-rev-R").await.unwrap();
        inbound.stream.flush().await.unwrap();
        remote_fwd
    });

    let mut ext_tcp = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
    ext_tcp.write_all(b"hello-rev-R").await.unwrap();
    let mut reply = [0u8; 11];
    ext_tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply-rev-R");

    let remote_fwd = accept_task.await.unwrap();
    remote_fwd.cancel().await.expect("cancel remote tcpip");

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn serve_prefixed_stream_with_peeked_ssh_magic_and_connect_stream() {
    let host_pair = HostKeyPair::generate_ed25519("demux-host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let server_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_pair, Ssh2ServerAuth::authorized_keys(ak));
    let (server, backend) = Ssh2Server::new(server_cfg).unwrap();
    spawn_test_backend(backend, None);

    // Dual-protocol TCP demultiplexer simulation: read 4 bytes, assert "SSH-", pass prefixed stream.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_clone = server.clone();
    tokio::spawn(async move {
        let (mut tcp, peer) = listener.accept().await.unwrap();
        let mut magic = [0u8; 4];
        tcp.read_exact(&mut magic).await.unwrap();
        assert_eq!(&magic, b"SSH-");
        let sess = server_clone
            .serve_prefixed_stream(Bytes::copy_from_slice(&magic), tcp, Some(peer))
            .await
            .expect("serve_prefixed_stream");
        let _ = sess.await;
    });

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("alice", user_key.clone());
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth)
        .await
        .expect("connect to demuxed SSH- server");
    let out = client.exec_capture("echo demux-works").await.unwrap();
    assert_eq!(out.stdout, b"demux-works\n");
    client.disconnect().await.unwrap();

    // Also verify `connect_stream` + `serve_stream` over an in-memory duplex stream (ProxyJump / ProxyCommand).
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_clone2 = server.clone();
    tokio::spawn(async move {
        let sess = server_clone2.serve_stream(server_io, None).await.unwrap();
        let _ = sess.await;
    });
    let (duplex_client, _) = Ssh2Client::connect_stream_and_authenticate(client_io, cfg, &auth)
        .await
        .expect("connect_stream over duplex");
    let out2 = duplex_client.exec_capture("echo via-stream").await.unwrap();
    assert_eq!(out2.stdout, b"via-stream\n");
    duplex_client.disconnect().await.unwrap();
}
