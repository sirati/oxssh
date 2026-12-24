use super::*;
use oxssh_transport::OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE;

const ECHO_LOOP_CMD: &str =
    "sh -c 'while IFS= read -r line; do echo \"ECHO:$line\"; [ \"$line\" = quit ] && exit 0; done'";

pub(super) fn zero_rtt_only_reconnect_params(
    port: u16,
    username: &str,
    batch: &SealedSpearheadBatch,
) -> ConnectParams {
    let mut auth = UnifiedAuthConfig::new(username);
    auth.pubkey_auth = false;
    auth.try_agent = false;
    auth.identity_files.clear();
    auth.in_memory_keys.clear();
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;
    auth.session_resume = None;

    let mut p = ConnectParams::new("localhost", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p.set_forward_secret_zero_rtt(batch);
    p
}

pub(super) async fn wait_active_quic_connections(server: &RunningServer, expected: usize) {
    timeout(Duration::from_secs(3), async {
        while server.active_quic_connections().await.unwrap() != expected {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for active_quic_connections == {expected}"));
}

pub(super) struct PersistentEchoFixture {
    pub(super) _dir: TempDirGuard,
    pub(super) server: RunningServer,
    pub(super) port: u16,
    pub(super) user_key: PrivateKey,
    pub(super) client: OxQuicClient,
    pub(super) sid: SessionId,
    pub(super) secret: ResumeSecret,
    pub(super) sess: Option<OxSessionStream>,
    pub(super) offset: u64,
    pub(super) seq: u64,
    pub(super) device_binding: [u8; 32],
}

pub(super) async fn setup_persistent_echo(tag: &str, session_name: &str) -> PersistentEchoFixture {
    let dir = TempDirGuard::new(tag);
    let host_key = HostKeyPair::generate_ed25519(format!("{tag}.local")).unwrap();
    let user_key = gen_ed25519_key();
    let server = RunningServer::start(make_server_options(host_key, dir.path(), &[&user_key]))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    let client = HandshakeRacer::connect(pubkey_connect_params(port, "alice", user_key.clone()))
        .await
        .expect("initial pubkey connect")
        .into_ox_quic()
        .expect("expected OxQuic");
    let (sid, secret, mut sess) = client
        .open_session(Some(session_name.into()), true)
        .await
        .expect("open persistent session");
    sess.request_exec(ECHO_LOOP_CMD).await.expect("exec");

    let (mut offset, mut seq) = (0u64, 1u64);
    roundtrip_echo(&mut sess, &mut seq, &mut offset, "init").await;

    let mut device_binding = [0u8; 32];
    rand::rng().fill_bytes(&mut device_binding);

    PersistentEchoFixture {
        _dir: dir,
        server,
        port,
        user_key,
        client,
        sid,
        secret,
        sess: Some(sess),
        offset,
        seq,
        device_binding,
    }
}

pub(super) async fn roundtrip_echo(sess: &mut OxSessionStream, seq: &mut u64, offset: &mut u64, token: &str) {
    sess.send_input(*seq, format!("{token}\n").into_bytes())
        .await
        .expect("send_input");
    *seq += 1;
    let marker = format!("ECHO:{token}\n");
    let out = read_until_marker(sess, offset, &marker).await;
    assert!(out.contains(&marker), "missing {marker:?} in {out:?}");
    sess.send_ack(*offset).await.expect("send_ack");
}

pub(super) async fn connect_zero_rtt_and_resume(
    fx: &mut PersistentEchoFixture,
    batch: &SealedSpearheadBatch,
    echo_token: &str,
) -> (OxQuicClient, OxSessionStream) {
    let client = HandshakeRacer::connect(pubkey_free_reconnect_params(
        fx.port, "alice", fx.sid, fx.secret.clone(), Some(batch),
    ))
    .await
    .expect("0-RTT SessionReconnect must succeed")
    .into_ox_quic()
    .expect("expected OxQuic");
    assert!(client.used_zero_rtt(), "expected true 0-RTT reconnect");
    assert_eq!(client.resumed_session(), Some(fx.sid));

    let (resumed, mut sess) = client
        .resume_session(fx.sid, fx.secret.clone(), fx.offset)
        .await
        .expect("resume_session must succeed");
    fx.seq = fx.seq.max(resumed.last_input_seq.saturating_add(1));
    roundtrip_echo(&mut sess, &mut fx.seq, &mut fx.offset, echo_token).await;
    (client, sess)
}

#[tokio::test]
async fn clean_client_exit_revokes_session_reconnect_while_1rtt_attach_succeeds() {
    let mut fx = setup_persistent_echo("oxssh-clean-detach-revoke", "detach-work").await;
    let batches = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 3,
    )
    .await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 3);

    // Explicit clean client detach (`~.` / CLI shutdown) sends `ApplicationClosed(0, b"client close")`.
    drop(fx.sess.take());
    fx.client.close_graceful().await;
    wait_active_quic_connections(&fx.server, 0).await;

    assert_eq!(
        fx.server.challenge_pool().stats().await.unwrap().unused_count,
        0,
        "clean client detach must immediately revoke RAM-only SessionReconnect challenges"
    );
    assert!(
        HandshakeRacer::connect(zero_rtt_only_reconnect_params(fx.port, "alice", &batches[0]))
            .await
            .is_err(),
        "pre-minted SessionReconnect envelope must be rejected after clean client detach"
    );

    // Fresh 1-RTT pubkey `--attach` still succeeds into the exact same running shell.
    let client_attach =
        HandshakeRacer::connect(pubkey_connect_params(fx.port, "alice", fx.user_key))
            .await
            .expect("fresh 1-RTT pubkey auth must succeed after clean detach")
            .into_ox_quic()
            .expect("expected OxQuic");
    let (resumed, mut sess2) = client_attach
        .resume_session(fx.sid, fx.secret, fx.offset)
        .await
        .expect("1-RTT --attach resume must still succeed");
    fx.seq = fx.seq.max(resumed.last_input_seq.saturating_add(1));
    roundtrip_echo(&mut sess2, &mut fx.seq, &mut fx.offset, "after-1rtt-attach").await;

    drop(sess2);
    client_attach.close_graceful().await;
    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;
}

#[tokio::test]
async fn ungraceful_and_replace_closes_preserve_session_reconnect_challenges() {
    let mut fx = setup_persistent_echo("oxssh-replace-preserve", "keep-alive").await;
    let batches = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 3,
    )
    .await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 3);

    // 1. Reconnect-replace teardown (`b"client replace"`) keeps SessionReconnect challenges intact.
    drop(fx.sess.take());
    fx.client.close();
    wait_active_quic_connections(&fx.server, 0).await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 3);
    let (client2, sess2) = connect_zero_rtt_and_resume(&mut fx, &batches[0], "after-replace").await;

    // 2. Transport-upgrade teardown (`b"transport upgrade"`) keeps remaining challenges intact.
    drop(sess2);
    client2.close_with_reason(OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE);
    wait_active_quic_connections(&fx.server, 0).await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 2);
    let (client3, sess3) = connect_zero_rtt_and_resume(&mut fx, &batches[1], "after-upgrade").await;

    // 3. Ungraceful / empty-reason close also preserves remaining challenges.
    drop(sess3);
    client3.connection().close(0u32.into(), b"");
    wait_active_quic_connections(&fx.server, 0).await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 1);
    let (client4, sess4) = connect_zero_rtt_and_resume(&mut fx, &batches[2], "after-drop").await;

    drop(sess4);
    client4.close();
    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;
}

#[tokio::test]
async fn clean_close_of_old_connection_keeps_challenges_while_replacement_attached() {
    let mut fx = setup_persistent_echo("oxssh-replacement-keeps-0rtt", "handover").await;
    let initial = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 1,
    )
    .await;

    // Replacement connection attaches to `sid` and mints fresh challenges while old conn is live.
    let (client2, sess2) = connect_zero_rtt_and_resume(&mut fx, &initial[0], "new-conn").await;
    let fresh = replenish_batches(
        &client2, "alice", fx.sid, &fx.secret, fx.device_binding, 2,
    )
    .await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 2);
    wait_active_quic_connections(&fx.server, 2).await;

    // Old connection closes cleanly (`b"client close"`): challenges stay valid while `client2` is live.
    drop(fx.sess.take());
    fx.client.close_graceful().await;
    wait_active_quic_connections(&fx.server, 1).await;
    assert_eq!(
        fx.server.challenge_pool().stats().await.unwrap().unused_count,
        2,
        "closing old connection cleanly must NOT revoke challenges while replacement is attached"
    );

    // Replace-close `client2` and verify fresh batch #0 still succeeds in 0-RTT.
    drop(sess2);
    client2.close();
    wait_active_quic_connections(&fx.server, 0).await;
    let (client3, sess3) = connect_zero_rtt_and_resume(&mut fx, &fresh[0], "final").await;

    // Cleanly closing the sole remaining attached connection revokes remaining fresh batch #1.
    drop(sess3);
    client3.close_graceful().await;
    wait_active_quic_connections(&fx.server, 0).await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 0);
    assert!(
        HandshakeRacer::connect(zero_rtt_only_reconnect_params(fx.port, "alice", &fresh[1]))
            .await
            .is_err(),
        "remaining challenge must be rejected after last attached connection cleanly detached"
    );

    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;
}
