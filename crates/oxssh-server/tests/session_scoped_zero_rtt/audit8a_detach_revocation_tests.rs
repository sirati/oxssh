use super::clean_detach_revocation_tests::{
    connect_zero_rtt_and_resume, roundtrip_echo, setup_persistent_echo,
    wait_active_quic_connections, zero_rtt_only_reconnect_params,
};
use super::*;

#[tokio::test]
async fn silent_drop_reconnect_clean_detach_revokes_when_stale_conn_drops() {
    let mut fx = setup_persistent_echo("oxssh-silent-drop-revoke", "blackhole-work").await;
    let initial = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 1,
    )
    .await;

    // `fx.client` stays open with its session stream held, simulating a NAT/Wi-Fi silent blackhole
    // where the stale connection lingers in `ox_conns` until QUIC idle timeout fires.
    let (client2, sess2) = connect_zero_rtt_and_resume(&mut fx, &initial[0], "reconnected").await;
    let fresh = replenish_batches(
        &client2, "alice", fx.sid, &fx.secret, fx.device_binding, 2,
    )
    .await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 2);
    wait_active_quic_connections(&fx.server, 2).await;

    // User cleanly detaches (`~.`) on the newer connection `client2`.
    drop(sess2);
    client2.close_graceful().await;
    wait_active_quic_connections(&fx.server, 1).await;

    // Later, the stale older connection drops ungracefully (non-clean close, e.g. `TimedOut`).
    fx.client.connection().close(0u32.into(), b"");
    drop(fx.sess.take());
    wait_active_quic_connections(&fx.server, 0).await;

    assert_eq!(
        fx.server.challenge_pool().stats().await.unwrap().unused_count,
        0,
        "deferred clean-detach revocation must revoke SessionReconnect challenges once stale older conn drops"
    );
    assert!(
        HandshakeRacer::connect(zero_rtt_only_reconnect_params(fx.port, "alice", &fresh[0]))
            .await
            .is_err(),
        "pre-minted SessionReconnect envelope must be rejected after deferred clean-detach revocation"
    );

    // Fresh 1-RTT pubkey `--attach` still succeeds into the exact same running shell.
    let client_attach =
        HandshakeRacer::connect(pubkey_connect_params(fx.port, "alice", fx.user_key))
            .await
            .expect("1-RTT pubkey attach must still work after clean detach")
            .into_ox_quic()
            .expect("expected OxQuic");
    let (resumed, mut sess3) = client_attach
        .resume_session(fx.sid, fx.secret, fx.offset)
        .await
        .expect("1-RTT resume must still succeed");
    fx.seq = fx.seq.max(resumed.last_input_seq.saturating_add(1));
    roundtrip_echo(&mut sess3, &mut fx.seq, &mut fx.offset, "after-silent-drop-attach").await;

    drop(sess3);
    client_attach.close_graceful().await;
    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;
}

#[tokio::test]
async fn silent_drop_pending_revocation_cleared_by_newer_attach() {
    let mut fx = setup_persistent_echo("oxssh-pending-cleared", "reattach-work").await;
    let initial = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 1,
    )
    .await;

    // `fx.client` stays open (gen 1); `client2` attaches (gen 2) and cleanly detaches (arms pending).
    let (client2, sess2) = connect_zero_rtt_and_resume(&mut fx, &initial[0], "c2").await;
    wait_active_quic_connections(&fx.server, 2).await;
    drop(sess2);
    client2.close_graceful().await;
    wait_active_quic_connections(&fx.server, 1).await;

    // Before stale `fx.client` drops, a genuinely newer `client3` attaches (gen 3) and mints tokens.
    let client3 =
        HandshakeRacer::connect(pubkey_connect_params(fx.port, "alice", fx.user_key.clone()))
            .await
            .expect("newer 1-RTT attach")
            .into_ox_quic()
            .expect("expected OxQuic");
    let (resumed3, mut sess3) = client3
        .resume_session(fx.sid, fx.secret.clone(), fx.offset)
        .await
        .expect("resume on c3");
    fx.seq = fx.seq.max(resumed3.last_input_seq.saturating_add(1));
    roundtrip_echo(&mut sess3, &mut fx.seq, &mut fx.offset, "c3").await;
    let fresh = replenish_batches(
        &client3, "alice", fx.sid, &fx.secret, fx.device_binding, 2,
    )
    .await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 2);

    // Stale `fx.client` drops ungracefully: must NOT revoke `client3`'s fresh challenges.
    fx.client.connection().close(0u32.into(), b"");
    drop(fx.sess.take());
    wait_active_quic_connections(&fx.server, 1).await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 2);

    // `client3` closes ungracefully (`client replace`) and `fresh[0]` still works in 0-RTT.
    drop(sess3);
    client3.close();
    wait_active_quic_connections(&fx.server, 0).await;
    let (client4, sess4) = connect_zero_rtt_and_resume(&mut fx, &fresh[0], "c4").await;

    drop(sess4);
    client4.close_graceful().await;
    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;
}

#[tokio::test]
async fn live_stream_detach_unregisters_session_so_clean_detach_revokes_immediately() {
    let mut fx = setup_persistent_echo("oxssh-live-stream-detach", "mux-work").await;
    let initial = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 1,
    )
    .await;

    let (client2, mut sess2) = connect_zero_rtt_and_resume(&mut fx, &initial[0], "both-attached").await;
    let fresh = replenish_batches(
        &client2, "alice", fx.sid, &fx.secret, fx.device_binding, 2,
    )
    .await;
    assert_eq!(fx.server.challenge_pool().stats().await.unwrap().unused_count, 2);
    wait_active_quic_connections(&fx.server, 2).await;

    // Detach ONLY `fx.client`'s session stream while keeping its QUIC connection open.
    drop(fx.sess.take());
    roundtrip_echo(&mut sess2, &mut fx.seq, &mut fx.offset, "after-c1-stream-drop").await;
    // Allow `UnregisterAttachedSession` from `fx.client`'s exited bridge task to reach runtime.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !fx.client.list_sessions().await.expect("c1 still open").is_empty(),
        "c1 QUIC connection must remain live"
    );

    // Cleanly detach `client2`: challenges must be revoked IMMEDIATELY while `fx.client` is open!
    drop(sess2);
    client2.close_graceful().await;
    wait_active_quic_connections(&fx.server, 1).await;

    assert_eq!(
        fx.server.challenge_pool().stats().await.unwrap().unused_count,
        0,
        "stale detached stream on live c1 must NOT block clean-detach revocation"
    );
    assert!(
        HandshakeRacer::connect(zero_rtt_only_reconnect_params(fx.port, "alice", &fresh[0]))
            .await
            .is_err(),
        "pre-minted envelope must fail immediately after c2 cleanly detached"
    );

    fx.client.close();
    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;
}

#[tokio::test]
async fn live_stream_detach_on_quiet_shell_and_delayed_clean_close_both_work() {
    // Part A: quiet shell live stream detach on `c1` before `c2` attaches does not block `c2`.
    let mut fx = setup_persistent_echo("oxssh-quiet-detach", "quiet-work").await;
    let batches = replenish_batches(
        &fx.client, "alice", fx.sid, &fx.secret, fx.device_binding, 2,
    )
    .await;
    drop(fx.sess.take());
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!fx.client.list_sessions().await.expect("c1 open").is_empty());

    let (client2, sess2) = connect_zero_rtt_and_resume(&mut fx, &batches[0], "quiet-c2").await;
    drop(sess2);
    client2.close_graceful().await;
    wait_active_quic_connections(&fx.server, 1).await;
    assert_eq!(
        fx.server.challenge_pool().stats().await.unwrap().unused_count,
        0,
        "quiet-shell live stream detach on c1 must not block c2 clean-detach revocation"
    );
    fx.client.close();
    let _ = fx.server.sessions().terminate(fx.sid).await;
    fx.server.shutdown().await;

    // Part B: sole connection drops its session stream BEFORE sending `close_graceful()`
    // (as CLI teardown does when revoking forward grants before closing the QUIC connection).
    let mut fx2 = setup_persistent_echo("oxssh-delayed-clean-close", "cli-teardown").await;
    let batches2 = replenish_batches(
        &fx2.client, "alice", fx2.sid, &fx2.secret, fx2.device_binding, 2,
    )
    .await;
    drop(fx2.sess.take());
    tokio::time::sleep(Duration::from_millis(60)).await;
    fx2.client.close_graceful().await;
    wait_active_quic_connections(&fx2.server, 0).await;
    assert_eq!(
        fx2.server.challenge_pool().stats().await.unwrap().unused_count,
        0,
        "delayed clean close after stream drop on sole connection must still revoke challenges"
    );
    assert!(
        HandshakeRacer::connect(zero_rtt_only_reconnect_params(fx2.port, "alice", &batches2[0]))
            .await
            .is_err()
    );
    let _ = fx2.server.sessions().terminate(fx2.sid).await;
    fx2.server.shutdown().await;
}
