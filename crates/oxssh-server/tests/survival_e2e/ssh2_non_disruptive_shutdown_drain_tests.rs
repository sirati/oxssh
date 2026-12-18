use super::*;

// ============================================================================
// Test 3: Non-Disruptive SSHv2 Shutdown Drain & Immediate Port Rebind
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test3_ssh2_non_disruptive_shutdown_drain_and_immediate_rebind() {
    let tmp = TempDirGuard::new("oxsshd-ssh2-drain");
    let host_key = HostKeyPair::generate_ed25519("drain-host").unwrap();
    let user_key = gen_ed25519_key();

    let server1 = RunningServer::start(make_server_options(
        base_test_server_config(0),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start oxsshd #1");
    let port1 = server1.local_addr().port();

    // 1. Connect an active SSHv2 client to `oxsshd` #1.
    let ssh2_client1 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key.clone(),
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("connect SSHv2 client #1")
    .into_ssh2()
    .expect("expected Ssh2");

    let before = ssh2_client1
        .exec_capture("printf 'BEFORE_DRAIN'")
        .await
        .expect("exec before drain");
    assert_eq!(before.stdout, b"BEFORE_DRAIN");
    assert_eq!(server1.active_ssh2_connections(), 1);

    // 2. Initiate non-disruptive `graceful_restart_with_drain` on `oxsshd` #1 in the background!
    let drain_task = tokio::spawn(async move {
        server1
            .graceful_restart_with_drain(500, Duration::from_secs(10))
            .await
    });

    // 3. `oxsshd` #1 immediately dropped its listening sockets so `oxsshd` #2 binds the EXACT
    //    same port right away while #1 is still draining SSHv2 client #1!
    let server2 = timeout(Duration::from_secs(5), async {
        loop {
            match RunningServer::start(make_server_options(
                base_test_server_config(port1),
                host_key.clone(),
                tmp.path(),
                &[&user_key],
            ))
            .await
            {
                Ok(s) => return s,
                Err(_) => tokio::time::sleep(Duration::from_millis(40)).await,
            }
        }
    })
    .await
    .expect("oxsshd #2 must rebind the same port immediately while #1 drains SSHv2");

    // 4. Existing SSHv2 client #1 on `oxsshd` #1 MUST STILL BE ALIVE and execute commands cleanly!
    let during = ssh2_client1
        .exec_capture("printf 'STILL_ALIVE_DURING_DRAIN'")
        .await
        .expect("active SSHv2 client on draining oxsshd #1 must not be reset");
    assert_eq!(during.stdout, b"STILL_ALIVE_DURING_DRAIN");
    assert_eq!(during.exit_status, Some(0));

    // 5. Meanwhile, a brand-new client connects seamlessly to `oxsshd` #2 on the SAME port!
    let ssh2_client2 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key,
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("new SSHv2 client connects to oxsshd #2 on same port")
    .into_ssh2()
    .expect("expected Ssh2");
    let on_new = ssh2_client2
        .exec_capture("printf 'SERVED_BY_SERVER2'")
        .await
        .expect("exec on oxsshd #2");
    assert_eq!(on_new.stdout, b"SERVED_BY_SERVER2");

    // 6. Disconnect SSHv2 client #1 -> `oxsshd` #1's drain task exits cleanly right away!
    let _ = ssh2_client1.disconnect().await;
    timeout(Duration::from_secs(5), drain_task)
        .await
        .expect("draining oxsshd #1 must finish quickly once active SSHv2 client disconnects")
        .expect("drain task join")
        .expect("graceful_restart_with_drain result");

    let _ = ssh2_client2.disconnect().await;
    server2.shutdown().await;
}

// ============================================================================
// Test 4: Bulk Half-Duplex Stdin Without EOF + Warm TCP QMUX Companion
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test4_bulk_half_duplex_stdin_without_eof_with_warm_tcp_companion() {
    let tmp = TempDirGuard::new("oxsshd-bulk-halfduplex");
    let host_key = HostKeyPair::generate_ed25519("bulk-halfduplex-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start oxsshd");

    let mut params = make_connect_params(
        server.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );
    params.tcp_companion = TcpCompanionMode::Auto;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect Auto with warm TCP companion")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(!client.is_tcp_qmux(), "Direct UDP must win on loopback");

    let mut comp_rx = client.tcp_companion_rx();
    timeout(Duration::from_secs(5), async {
        while !*comp_rx.borrow() {
            comp_rx.changed().await.expect("tcp_companion_rx");
        }
    })
    .await
    .expect("warm TCP QMUX companion must bond");
    assert!(client.has_tcp_companion());

    // Transfer 4 MiB + 13,712 bytes WITHOUT sending stdin EOF, mirroring `nix copy` ->
    // `nix-daemon --stdio` waiting for a stdout reply while stdin stays open.
    const TOTAL_BYTES: usize = 4 * 1024 * 1024 + 13_712;
    let (_sid, _sec, mut sess) = client
        .open_session(None, false)
        .await
        .expect("open ephemeral non-PTY exec");
    let cmd = format!("head -c {TOTAL_BYTES} | wc -c");
    sess.request_exec(&cmd).await.expect("request_exec");

    let (mut writer, mut reader) = sess.split();
    let send_task = tokio::spawn(async move {
        let chunk = vec![0x5Au8; 32 * 1024];
        let mut remaining = TOTAL_BYTES;
        let mut seq = 1u64;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            writer
                .send_input(seq, chunk[..n].to_vec())
                .await
                .expect("send_input");
            seq += 1;
            remaining -= n;
        }
        // Intentionally do NOT call `writer.finish()` (no stdin EOF!).
        writer
    });

    let mut stdout_buf = Vec::new();
    timeout(Duration::from_secs(15), async {
        while let Some(msg) = reader.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData {
                    is_stderr: false,
                    payload,
                    ..
                } => {
                    stdout_buf.extend_from_slice(&payload);
                    if stdout_buf.ends_with(b"\n") {
                        break;
                    }
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("half-duplex bulk transfer without stdin EOF must complete without stalling");

    let _writer = send_task.await.expect("send_task join");
    let count_str = String::from_utf8_lossy(&stdout_buf).trim().to_owned();
    assert_eq!(count_str, TOTAL_BYTES.to_string());
    assert!(client.has_tcp_companion());

    client.close();
    server.shutdown().await;
}
