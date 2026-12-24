//! Pre-signing rejection and live TLS-bound GeneralLogin checks for Test 11.
use super::*;
use oxssh_transport::{ForwardSecretZeroRttBuilder, SealedBoundZeroRttEnvelope};
use std::path::{Path, PathBuf};

pub(super) fn make_vault_bound_builder(
    cli_dir: PathBuf,
    intent: ZeroRttIntent,
    user_key: PrivateKey,
) -> ForwardSecretZeroRttBuilder {
    Arc::new(move |host_fp, username, attempt_idx, tls_auth_secret| {
        let cli_dir = cli_dir.clone();
        let intent = intent.clone();
        let user_key = user_key.clone();
        Box::pin(async move {
            let mut v = ClientChallengeVault::open_default(&cli_dir)?;
            let Some(mut batch) = v.pop_and_seal_bound_with_key(
                &host_fp,
                &username,
                &intent,
                attempt_idx,
                &tls_auth_secret,
                &user_key,
            )?
            else {
                return Ok(None);
            };
            Ok(batch.envelopes.pop().map(|envelope| SealedBoundZeroRttEnvelope {
                handshake_id: batch.handshake_id,
                envelope,
                auth_key_fingerprint: None,
            }))
        })
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_general_login_bound_and_presign_blocked(
    port1: u16,
    cli_dir: &Path,
    issued_fp: &str,
    user_key: &PrivateKey,
    expected_sid: SessionId,
    expected_secret: &ResumeSecret,
    pure_0rtt_auth: &UnifiedAuthConfig,
    auth_obs_rx1: &mut mpsc::Receiver<(String, Option<String>, Option<SessionId>)>,
) {
    let fresh_intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: Some("fs-0rtt-live-bound".into()),
        pty: None,
    };

    // 2a. Live TLS-bound GeneralLogin FreshConnect (pure 0-RTT, zero 1-RTT creds!) SUCCEEDS in 2 RTT!
    let mut p_fresh = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    p_fresh.connect_host = Some("127.0.0.1".to_owned());
    p_fresh.transport_mode = TransportMode::Quic;
    p_fresh.host_key_policy = HostKeyPolicy::AcceptNew;
    p_fresh.forward_secret_zero_rtt_builder = Some(make_vault_bound_builder(
        cli_dir.to_path_buf(),
        fresh_intent.clone(),
        user_key.clone(),
    ));
    let c_fresh = HandshakeRacer::connect(p_fresh)
        .await
        .expect("live TLS-bound GeneralLogin FreshConnect must succeed in 2 RTT")
        .into_ox_quic()
        .unwrap();
    assert!(c_fresh.used_zero_rtt());
    assert_eq!(c_fresh.auth_method(), "0-rtt(challenge)");
    assert_eq!(c_fresh.resumed_session(), None);
    let (u, cmd, res) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((u.as_str(), cmd.as_deref(), res), ("alice", Some("fs-0rtt-live-bound"), None));
    c_fresh.close();

    // 2b. Live TLS-bound GeneralLogin ResumeSession (pure 0-RTT!) SUCCEEDS and scopes to `expected_sid`!
    let resume_intent = ZeroRttIntent::ResumeSession {
        session_id: expected_sid,
        resume_secret: expected_secret.clone(),
        last_acked_offset: 0,
    };
    let mut p_res = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    p_res.connect_host = Some("127.0.0.1".to_owned());
    p_res.transport_mode = TransportMode::Quic;
    p_res.host_key_policy = HostKeyPolicy::AcceptNew;
    p_res.forward_secret_zero_rtt_builder = Some(make_vault_bound_builder(
        cli_dir.to_path_buf(),
        resume_intent,
        user_key.clone(),
    ));
    let c_res = HandshakeRacer::connect(p_res)
        .await
        .expect("live TLS-bound GeneralLogin ResumeSession must succeed in 2 RTT")
        .into_ox_quic()
        .unwrap();
    assert!(c_res.used_zero_rtt());
    assert_eq!(c_res.resumed_session(), Some(expected_sid));
    let (u2, cmd2, res2) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((u2.as_str(), cmd2, res2), ("alice", None, Some(expected_sid)));
    c_res.close();

    // 2c. Pre-signed UNBOUND (0.5.2) AND wrong-connection TLS secret GeneralLogin MUST BE REJECTED!
    let mut vault = ClientChallengeVault::open_default(cli_dir).unwrap();
    let unbound_batch = vault
        .pop_and_seal_spearheads_with_key(issued_fp, "alice", &fresh_intent, 1, user_key)
        .unwrap()
        .unwrap();
    let wrong_tls_batch = vault
        .pop_and_seal_bound_with_key(issued_fp, "alice", &fresh_intent, 0, &[0x5Au8; 32], user_key)
        .unwrap()
        .unwrap();

    for (label, bad_batch) in [
        ("unbound legacy 0.5.2 GeneralLogin", unbound_batch.clone()),
        ("wrong-connection tls_auth_secret GeneralLogin", wrong_tls_batch),
    ] {
        let mut p_bad = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
        p_bad.connect_host = Some("127.0.0.1".to_owned());
        p_bad.transport_mode = TransportMode::Quic;
        p_bad.host_key_policy = HostKeyPolicy::AcceptNew;
        p_bad.set_forward_secret_zero_rtt(&bad_batch);
        let err = HandshakeRacer::connect(p_bad)
            .await
            .expect_err(&format!("{label} must be rejected"));
        assert!(
            matches!(
                err,
                OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
            ),
            "expected generic 0-RTT AuthFailed for {label}, got {err:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            auth_obs_rx1.try_recv().is_err(),
            "{label} must never grant FullAccount"
        );
    }

    // 2d. Backwards-compatible 0.5.2 fallback: unbound GeneralLogin WITH 1-RTT fallback creds
    //     seamlessly falls back to 1-RTT pubkey auth on the SAME control stream!
    let mut p_fb = make_connect_params(port1, "alice", user_key.clone(), TransportMode::Quic);
    p_fb.set_forward_secret_zero_rtt(&unbound_batch);
    let c_fb = HandshakeRacer::connect(p_fb)
        .await
        .expect("unbound 0.5.2 GeneralLogin must fall back cleanly to 1-RTT pubkey auth")
        .into_ox_quic()
        .unwrap();
    assert!(!c_fb.used_zero_rtt());
    assert_eq!(c_fb.auth_method(), "publickey");
    let (_, fb_cmd, _) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fb_cmd, None);
    c_fb.close();
}
