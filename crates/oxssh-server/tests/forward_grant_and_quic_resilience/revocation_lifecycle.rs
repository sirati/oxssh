//! Deterministic E2E regression tests for Audit 2B Findings #9 and #11:
//! - #9: `ForwardGrantOp::Revoke` immediately kills active `ForwardResume` connections and strips
//!   forwarding from active `ForwardGrantBind` connections; `SessionEnded` revokes sole-session
//!   grants while preserving multi-session grants until the final session ends.
//! - #11: Rejected post-auth `ForwardGrantBind` / `ForwardGrantCtrl::Revoke` enforce uniform
//!   `auth_failure_floor` delay and close the connection after 5 failed attempts.

use super::*;
use std::time::Instant;

#[path = "revocation_active_streams.rs"]
mod revocation_active_streams;
#[path = "audit4b_regressions.rs"]
mod audit4b_regressions;
#[path = "audit5b_regressions.rs"]
mod audit5b_regressions;

#[tokio::test]
async fn revoke_immediately_terminates_active_forward_resume_and_unbinds_session_resume() {
    let dir = TempDirGuard::new("oxssh-audit2b-f9-revoke");
    let host_key = HostKeyPair::generate_ed25519("f9rev.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();
    let echo = spawn_echo_tcp_server().await;

    let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (grant_id, grant_secret) = c1.mint_forward_grant().await.unwrap();
    let (sid, s_sec, sess) = start_persistent_sleep_session(&c1, "f9-active").await;
    drop(sess);

    // 1. Open active ForwardResume connection + active SessionResume with ForwardGrantBind.
    let active_fwd =
        HandshakeRacer::connect(forward_resume_params(port, "alice", grant_id, grant_secret.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
    let active_res =
        HandshakeRacer::connect(session_resume_params(port, "alice", sid, s_sec.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
    active_res.bind_forward_grant(grant_id, &grant_secret).await.unwrap();

    // Confirm both can forward before revoke.
    let s1 = active_fwd.open_direct_tcp("127.0.0.1", echo.port(), "127.0.0.1", 8001).await.unwrap();
    verify_echo_stream(s1, b"before-revoke-fwd").await;
    let s2 = active_res.open_direct_tcp("127.0.0.1", echo.port(), "127.0.0.1", 8002).await.unwrap();
    verify_echo_stream(s2, b"before-revoke-res").await;

    // 2. Revoke grant from c1 -> active_fwd closes immediately & active_res loses forwarding!
    c1.revoke_forward_grant(grant_id, grant_secret).await.unwrap();

    timeout(Duration::from_secs(3), active_fwd.connection().closed())
        .await
        .expect("active ForwardResume connection must be closed on Revoke");
    assert!(
        active_res
            .open_direct_tcp("127.0.0.1", echo.port(), "127.0.0.1", 8003)
            .await
            .is_err(),
        "active SessionResume connection must lose direct TCP forwarding on Revoke"
    );
    assert!(
        open_connect_lease(&active_res, echo).await.is_err(),
        "active SessionResume connection must lose ForwardLease forwarding on Revoke"
    );

    active_res.close();
    c1.close();
    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}

#[tokio::test]
async fn session_end_revokes_sole_session_grant_and_preserves_multi_session_until_last() {
    let dir = TempDirGuard::new("oxssh-audit2b-f9-sess");
    let host_key = HostKeyPair::generate_ed25519("f9sess.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    // Mint grant on c1, open two sessions sid1 & sid2 on c1.
    let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key.clone()))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (grant_id, grant_secret) = c1.mint_forward_grant().await.unwrap();
    let (sid1, _sec1, sess1) = start_persistent_sleep_session(&c1, "s1").await;
    let (sid2, _sec2, sess2) = start_persistent_sleep_session(&c1, "s2").await;
    drop(sess1);
    drop(sess2);

    // Active ForwardResume connection stays alive while sid2 remains after ending sid1.
    let active_fwd =
        HandshakeRacer::connect(forward_resume_params(port, "alice", grant_id, grant_secret.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
    c1.end_session(sid1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        active_fwd.connection().close_reason().is_none(),
        "multi-session grant must stay alive while sid2 is still active"
    );
    active_fwd.ping().await.unwrap();

    // Ending final session sid2 revokes grant, closes active_fwd, and blocks new ForwardResume!
    c1.end_session(sid2).await.unwrap();
    timeout(Duration::from_secs(3), active_fwd.connection().closed())
        .await
        .expect("ending final session must revoke grant and close active ForwardResume");
    assert!(
        HandshakeRacer::connect(forward_resume_params(port, "alice", grant_id, grant_secret))
            .await
            .is_err(),
        "grant must be revoked after its last associated session ended"
    );

    c1.close();
    server.shutdown().await;
}

#[tokio::test]
async fn post_auth_forward_grant_failures_enforce_uniform_delay_and_close_after_limit() {
    let dir = TempDirGuard::new("oxssh-audit2b-f11");
    let host_key = HostKeyPair::generate_ed25519("f11.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (sid, s_sec, sess) = start_persistent_sleep_session(&c1, "f11-sess").await;
    drop(sess);
    c1.close();

    let res = HandshakeRacer::connect(session_resume_params(port, "alice", sid, s_sec))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();

    let bogus_id = SessionId([0xAA; 16]);
    let bogus_sec = ResumeSecret([0xBB; 32]);

    // 1. First 4 failures each suffer >= auth_failure_floor (~200ms) uniform delay.
    for attempt in 1..=4 {
        let t0 = Instant::now();
        let err = res.bind_forward_grant(bogus_id, &bogus_sec).await;
        assert!(err.is_err(), "bogus bind attempt {attempt} must fail");
        assert!(
            t0.elapsed() >= Duration::from_millis(180),
            "attempt {attempt} returned too fast ({:?}); uniform auth_failure_floor missing",
            t0.elapsed()
        );
    }

    // 2. 5th failure hits the per-connection limit and closes the QUIC connection!
    let t0 = Instant::now();
    let _ = res.bind_forward_grant(bogus_id, &bogus_sec).await;
    assert!(
        t0.elapsed() >= Duration::from_millis(180),
        "5th failure must still enforce auth_failure_floor"
    );
    timeout(Duration::from_secs(3), res.connection().closed())
        .await
        .expect("connection must be closed after 5 failed ForwardGrant Bind/Revoke attempts");

    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}
