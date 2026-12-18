//! Reuse and load-shedding checks against the original challenge pool.
use super::*;
use oxssh_crypto::{SealedSpearheadBatch, ServerChallengePoolHandle};

pub(super) async fn reject_replays(
    port1: u16,
    pool1: &ServerChallengePoolHandle,
    batch1: &SealedSpearheadBatch,
    winner_idx: usize,
    pure_0rtt_auth: &UnifiedAuthConfig,
) {
    let loser_idx = 1 - winner_idx;
    // ---- Step 3: Replaying EITHER spearhead envelope MUST be rejected! ----
    // 3a. Replaying the winning spearhead inside `sibling_window` MUST be rejected with the
    //     collapsed generic 0-RTT error (without leaking replay vs invalid signature on the wire).
    let mut replay_winner = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    replay_winner.connect_host = Some("127.0.0.1".to_owned());
    replay_winner.transport_mode = TransportMode::Quic;
    replay_winner.host_key_policy = HostKeyPolicy::AcceptNew;
    replay_winner.handshake_id = Some(batch1.handshake_id);
    replay_winner.forward_secret_zero_rtt_envelopes =
        Some(vec![batch1.envelopes[winner_idx].clone()]);
    let replay_err = HandshakeRacer::connect(replay_winner)
        .await
        .expect_err("replaying winning spearhead must be rejected");
    assert!(
        matches!(
            replay_err,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ),
        "expected generic 0-RTT rejection for replayed winning spearhead, got {replay_err:?}"
    );

    // 3b. Replaying the sibling spearhead MUST also be rejected (either generic 0-RTT rejection
    //     if the raced sibling already reached the server, or DuplicateHandshake on first arrival
    //     and strictly generic 0-RTT rejection on subsequent replay).
    let mut replay_loser = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    replay_loser.connect_host = Some("127.0.0.1".to_owned());
    replay_loser.transport_mode = TransportMode::Quic;
    replay_loser.host_key_policy = HostKeyPolicy::AcceptNew;
    replay_loser.handshake_id = Some(batch1.handshake_id);
    replay_loser.forward_secret_zero_rtt_envelopes =
        Some(vec![batch1.envelopes[loser_idx].clone()]);
    let err_loser_1 = HandshakeRacer::connect(replay_loser.clone())
        .await
        .expect_err("replaying sibling spearhead must be rejected");
    assert!(
        matches!(
            err_loser_1,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ) || matches!(err_loser_1, OxError::DuplicateHandshake),
        "unexpected error replaying sibling spearhead: {err_loser_1:?}"
    );
    let err_loser_2 = HandshakeRacer::connect(replay_loser)
        .await
        .expect_err("second replay of sibling spearhead must be strictly rejected");
    assert!(
        matches!(
            err_loser_2,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ),
        "expected generic 0-RTT rejection on second replay of sibling spearhead, got {err_loser_2:?}"
    );

    // 3c. Wait past the 600ms sibling window so the claimed challenge is permanently zeroized & burned,
    //     and confirm an attacker replaying the burned envelope without SSH key still fails!
    tokio::time::sleep(Duration::from_millis(700)).await;
    let stats_after_burn = pool1.stats().await.unwrap();
    assert_eq!(stats_after_burn.claimed_count, 0);
    assert!(stats_after_burn.total_burned >= 1);

    let mut post_burn_replay = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    post_burn_replay.connect_host = Some("127.0.0.1".to_owned());
    post_burn_replay.transport_mode = TransportMode::Quic;
    post_burn_replay.host_key_policy = HostKeyPolicy::AcceptNew;
    post_burn_replay.handshake_id = Some(batch1.handshake_id);
    post_burn_replay.forward_secret_zero_rtt_envelopes =
        Some(vec![batch1.envelopes[winner_idx].clone()]);
    assert!(
        HandshakeRacer::connect(post_burn_replay).await.is_err(),
        "post-burn replay without SSH private key must be rejected"
    );
}

pub(super) async fn shed_early_data(
    server1: &DualServer,
    pool1: &ServerChallengePoolHandle,
    vault: &mut ClientChallengeVault,
    issued_fp: &str,
    fresh_intent: &ZeroRttIntent,
    user_key: &PrivateKey,
) {
    let port1 = server1.local_addr().port();
    // ---- Step 4: Under UDP flood load (> 50% MaxStartups = 4), 0-RTT is shed without vault work ----
    let unused_before_flood = pool1.stats().await.unwrap().unused_count;
    let mut flood_permits = Vec::new();
    for octet in 10..15u8 {
        flood_permits.push(
            server1
                .ddos()
                .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)))
                .await
                .unwrap(),
        );
    }
    assert!(server1.ddos().should_require_quic_retry());

    let batch_flood = vault
        .pop_and_seal_spearheads_with_key(issued_fp, "alice", fresh_intent, 2, user_key)
        .unwrap()
        .unwrap();
    let mut flood_params =
        make_connect_params(port1, "alice", user_key.clone(), TransportMode::Quic);
    flood_params.set_forward_secret_zero_rtt(&batch_flood);

    let flood_client = HandshakeRacer::connect(flood_params)
        .await
        .expect("under flood load, client must cleanly fall back from 0-RTT to 1-RTT")
        .into_ox_quic()
        .unwrap();
    assert!(flood_client.ping().await.is_ok());
    // Server MUST NOT have touched/claimed the challenge pool while shedding 0-RTT under flood!
    assert_eq!(
        pool1.stats().await.unwrap().unused_count,
        unused_before_flood,
        "server must skip challenge pool verification completely under UDP flood load"
    );
    flood_client.close();
    drop(flood_permits);
}
