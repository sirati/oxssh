//! Deterministic E2E regression tests for Audit 5B Findings #1 and #2:
//! - #1: Completed ephemeral (`persist = false`) exec/PTY/subsystem sessions and failed
//!   `SessionOpen` attempts on a `-N` connection MUST NOT associate with or revoke a `-N`
//!   `ForwardGrant` (even when minted while an ephemeral session is in flight), while real
//!   `persist = true` sessions still associate and revoke on `SessionEnded`.
//! - #2: Pipelined `SessionResume` + `ForwardGrantCtrl::Mint` on a `FullAccount` connection
//!   always associates the resumed session with the minted grant in both arrival orders.

use super::*;
use oxssh_core::WindowSize;

async fn drain_session_until_eof(sess: &mut oxssh_transport::OxSessionStream) -> Vec<u8> {
    let mut out = Vec::new();
    timeout(Duration::from_secs(5), async {
        loop {
            match sess.recv_message().await.expect("recv session msg") {
                Some(OxMessage::SessionData { payload, .. }) => out.extend_from_slice(&payload),
                Some(OxMessage::ExitStatus { .. } | OxMessage::ErrorNotice { .. }) => {}
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("timed out waiting for ephemeral session EOF");
    out
}

#[tokio::test]
async fn no_command_grant_survives_ephemeral_sessions_and_failed_session_open() {
    let dir = TempDirGuard::new("oxssh-audit5b-ephemeral");
    let host_key = HostKeyPair::generate_ed25519("a5b-eph.local").unwrap();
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
    let (g1, gsec1) = c1.mint_forward_grant().await.unwrap();
    let active_fwd =
        HandshakeRacer::connect(forward_resume_params(port, "alice", g1, gsec1.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();

    // 1. Completed `persist = false` non-PTY exec on minting connection `c1`.
    let (_, _, mut eph_exec) = c1.open_session(None, false).await.unwrap();
    eph_exec.request_exec("printf 'EPH_EXEC\\n'").await.unwrap();
    let out = drain_session_until_eof(&mut eph_exec).await;
    assert!(out.windows(8).any(|w| w == b"EPH_EXEC"));

    // 2. Completed `persist = false` PTY exec (goes through `holder::start` with `persist=false`).
    let (_, _, mut eph_pty) = c1.open_session(None, false).await.unwrap();
    eph_pty
        .request_pty(
            "xterm-256color",
            WindowSize {
                cols: 80,
                rows: 24,
                pixel_width: 0,
                pixel_height: 0,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    eph_pty.request_exec("printf 'EPH_PTY\\n'").await.unwrap();
    let pty_out = drain_session_until_eof(&mut eph_pty).await;
    assert!(pty_out.windows(7).any(|w| w == b"EPH_PTY"));

    // 3. `persist = false` subsystems: both `sftp` (clean EOF) and unknown subsystem (404 error).
    let (_, _, mut sftp_sess) = c1.open_session(None, false).await.unwrap();
    sftp_sess.request_subsystem("sftp").await.unwrap();
    drop(sftp_sess);

    let (_, _, mut bad_sub_eph) = c1.open_session(None, false).await.unwrap();
    bad_sub_eph.request_subsystem("no-such-subsystem").await.unwrap();
    let err_msg = timeout(Duration::from_secs(5), bad_sub_eph.recv_message())
        .await
        .expect("unknown subsystem timeout")
        .expect("recv unknown subsystem");
    assert!(matches!(err_msg, Some(OxMessage::ErrorNotice { code: 404, .. })));

    // 4. Failed `SessionOpen` with `persist = true`: early EOF and unknown subsystem.
    let (_, _, early_eof) = c1.open_session(Some("early-eof".into()), true).await.unwrap();
    drop(early_eof);

    let (_, _, mut bad_sub_persist) = c1
        .open_session(Some("bad-sub-persist".into()), true)
        .await
        .unwrap();
    bad_sub_persist
        .request_subsystem("no-such-persist-subsystem")
        .await
        .unwrap();
    let err_msg2 = timeout(Duration::from_secs(5), bad_sub_persist.recv_message())
        .await
        .expect("unknown persist subsystem timeout")
        .expect("recv unknown persist subsystem");
    assert!(matches!(err_msg2, Some(OxMessage::ErrorNotice { code: 404, .. })));

    // 5. Mint a second `-N` grant `g2` WHILE an ephemeral `persist = false` exec is in flight,
    //    then let the ephemeral exec finish -> `g2` MUST NOT be poisoned or revoked!
    let (_, _, mut inflight_eph) = c1.open_session(None, false).await.unwrap();
    inflight_eph
        .request_exec("printf 'INFLIGHT\\n'; sleep 0.15; printf 'DONE\\n'")
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            match inflight_eph.recv_message().await.unwrap() {
                Some(OxMessage::SessionData { payload, .. })
                    if payload.windows(8).any(|w| w == b"INFLIGHT") =>
                {
                    break;
                }
                Some(_) => {}
                None => panic!("in-flight ephemeral exec ended before INFLIGHT"),
            }
        }
    })
    .await
    .unwrap();
    let (g2, gsec2) = c1.mint_forward_grant().await.unwrap();
    let _ = drain_session_until_eof(&mut inflight_eph).await;

    // Give server runtime a beat to flush any SessionEnded control commands.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Both `-N` grants MUST stay completely valid and active forwarding MUST keep working!
    assert!(
        active_fwd.connection().close_reason().is_none(),
        "-N ForwardResume connection must stay open after ephemeral & failed SessionOpen"
    );
    active_fwd.ping().await.expect("active_fwd ping");
    let s1 = active_fwd
        .open_direct_tcp("127.0.0.1", echo.port(), "127.0.0.1", 8101)
        .await
        .expect("direct tcp after ephemeral sessions");
    verify_echo_stream(s1, b"still-valid-g1").await;

    let fresh_g1 =
        HandshakeRacer::connect(forward_resume_params(port, "alice", g1, gsec1.clone()))
            .await
            .expect("g1 must still accept fresh ForwardResume")
            .into_ox_quic()
            .unwrap();
    let fresh_g2 =
        HandshakeRacer::connect(forward_resume_params(port, "alice", g2, gsec2.clone()))
            .await
            .expect("g2 minted during in-flight ephemeral exec must stay valid")
            .into_ox_quic()
            .unwrap();

    // 6. Opening a real `persist = true` session on `c1` STILL associates and revokes on end.
    let (sid, _ssec, persist_sess) = start_persistent_sleep_session(&c1, "real-persist").await;
    drop(persist_sess);
    c1.end_session(sid).await.unwrap();
    timeout(Duration::from_secs(3), active_fwd.connection().closed())
        .await
        .expect("real persistent session end must revoke g1");
    timeout(Duration::from_secs(3), fresh_g1.connection().closed())
        .await
        .expect("real persistent session end must close fresh_g1");
    timeout(Duration::from_secs(3), fresh_g2.connection().closed())
        .await
        .expect("real persistent session end must close fresh_g2");
    assert!(
        HandshakeRacer::connect(forward_resume_params(port, "alice", g1, gsec1))
            .await
            .is_err()
    );
    assert!(
        HandshakeRacer::connect(forward_resume_params(port, "alice", g2, gsec2))
            .await
            .is_err()
    );

    c1.close();
    server.shutdown().await;
}

#[tokio::test]
async fn pipelined_session_resume_and_mint_associates_grant_for_revocation() {
    let dir = TempDirGuard::new("oxssh-audit5b-pipeline");
    let host_key = HostKeyPair::generate_ed25519("a5b-pipe.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    for round in 0..4 {
        let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        let (sid, sec, sess) =
            start_persistent_sleep_session(&c1, &format!("pipe-{round}")).await;
        drop(sess);
        c1.close();

        let c2 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        // Pipeline `SessionResume` and `ForwardGrantCtrl::Mint` concurrently on two streams!
        let (resumed, minted) =
            tokio::join!(c2.resume_session(sid, sec, 0), c2.mint_forward_grant());
        let (_info, resumed_stream) = resumed.expect("pipelined resume_session");
        let (gid, gsec) = minted.expect("pipelined mint_forward_grant");
        drop(resumed_stream);

        let fwd = HandshakeRacer::connect(forward_resume_params(port, "alice", gid, gsec.clone()))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        c2.end_session(sid).await.unwrap();
        timeout(Duration::from_secs(3), fwd.connection().closed())
            .await
            .expect("pipelined resume+mint grant must revoke on SessionEnded");
        assert!(
            HandshakeRacer::connect(forward_resume_params(port, "alice", gid, gsec))
                .await
                .is_err(),
            "pipelined resume+mint grant must reject ForwardResume after SessionEnded"
        );
        c2.close();
    }

    server.shutdown().await;
}
