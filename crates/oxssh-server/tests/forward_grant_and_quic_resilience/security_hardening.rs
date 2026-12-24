//! Deterministic E2E regression tests for Audit 2B Findings #3, #4, and #5:
//! - #3: `ForwardResume` rejects Agent/X11 forwarding; `no-port-forwarding` cannot mint.
//! - #4: `Match Address` `PermitOpen` / `PermitListen` mint-time restrictions stay enforced on
//!   reconnect from an IP with `PermitOpen any` / `PermitListen any`.
//! - #5: `authorized_keys` `from="..."` source-IP restriction, key expiry, `RevokedKeys`, and
//!   key removal are enforced on BOTH `ForwardResume` and `ForwardGrantBind`.

use super::*;
use oxssh_config::ServerMatchBlock;
use std::time::{SystemTime, UNIX_EPOCH};

fn format_utc_expiry(unix_secs: u64) -> String {
    // Howard Hinnant civil-from-days algorithm (UTC, zero external deps).
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[tokio::test]
async fn forward_resume_rejects_agent_and_x11_and_no_port_forwarding_cannot_mint() {
    let dir = TempDirGuard::new("oxssh-audit2b-f3");
    let host_key = HostKeyPair::generate_ed25519("f3.local").unwrap();
    let full_key = gen_ed25519_key();
    let no_port_key = gen_ed25519_key();
    let auth_keys = format!(
        "{}\nno-port-forwarding {}\n",
        full_key.public_key().to_openssh().unwrap(),
        no_port_key.public_key().to_openssh().unwrap(),
    );

    let mut opts = make_server_options(host_key, dir.path(), &auth_keys);
    opts.config.allow_agent_forwarding = true;
    opts.config.x11_forwarding = true;
    let server = RunningServer::start(opts).await.expect("start RunningServer");
    let port = server.local_addr().port();

    // 1. Key with `no-port-forwarding` cannot mint a ForwardGrant (and FORWARD_RESUME_V1 is hidden).
    let restricted = HandshakeRacer::connect(pubkey_params(port, "alice", no_port_key))
        .await
        .expect("no-port-forwarding connect")
        .into_ox_quic()
        .unwrap();
    let ext = restricted.negotiate_extensions(&[FORWARD_RESUME_V1]).await.unwrap();
    assert!(!ext.supported.iter().any(|e| e == FORWARD_RESUME_V1));
    assert!(
        restricted.mint_forward_grant().await.is_err(),
        "no-port-forwarding key must NOT mint a ForwardGrant"
    );
    restricted.close();

    // 2. Full key mints grant -> ForwardResume MUST reject Agent and X11 forwarding!
    let full = HandshakeRacer::connect(pubkey_params(port, "alice", full_key))
        .await
        .expect("full connect")
        .into_ox_quic()
        .unwrap();
    let (grant_id, grant_secret) = full.mint_forward_grant().await.expect("mint grant");
    full.close();

    let fwd = HandshakeRacer::connect(forward_resume_params(port, "alice", grant_id, grant_secret))
        .await
        .expect("ForwardResume connect")
        .into_ox_quic()
        .unwrap();
    assert!(
        fwd.request_agent_forwarding().await.is_err(),
        "ForwardResume connection must reject AgentForwardRequest"
    );
    assert!(
        fwd.request_x11_forwarding(false, "MIT-MAGIC-COOKIE-1", "deadbeef", 0)
            .await
            .is_err(),
        "ForwardResume connection must reject X11ForwardRequest"
    );
    fwd.close();
    server.shutdown().await;
}

#[tokio::test]
async fn match_address_permit_open_and_listen_persist_across_ip_change() {
    let dir = TempDirGuard::new("oxssh-audit2b-f4");
    let host_key = HostKeyPair::generate_ed25519("f4.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();
    let allowed_echo = spawn_echo_tcp_server().await;
    let blocked_echo = spawn_echo_tcp_server().await;

    let mut opts = make_server_options(host_key, dir.path(), &auth_keys);
    opts.config.permit_open = vec!["any".into()];
    opts.config.permit_listen = vec!["any".into()];
    opts.config.match_blocks.push(ServerMatchBlock {
        address: Some(vec!["127.0.0.1".into()]),
        permit_open: Some(vec![format!("127.0.0.1:{}", allowed_echo.port())]),
        permit_listen: Some(vec!["127.0.0.1:0".into()]),
        ..Default::default()
    });
    let server = RunningServer::start(opts).await.expect("start RunningServer");
    let port = server.local_addr().port();

    // Mint grant + open session from 127.0.0.1 (restricted Match Address).
    let mut p1 = pubkey_params(port, "alice", user_key);
    p1.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
    let c1 = HandshakeRacer::connect(p1).await.unwrap().into_ox_quic().unwrap();
    let (grant_id, grant_secret) = c1.mint_forward_grant().await.unwrap();
    let (sid, s_secret, sess) = start_persistent_sleep_session(&c1, "f4-sess").await;
    drop(sess);
    c1.close();

    // Reconnect via ForwardResume from 127.0.0.2 (global PermitOpen any): blocked MUST fail!
    let mut p_fwd = forward_resume_params(port, "alice", grant_id, grant_secret.clone());
    p_fwd.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0));
    let fwd = HandshakeRacer::connect(p_fwd).await.unwrap().into_ox_quic().unwrap();
    let ok = fwd
        .open_direct_tcp("127.0.0.1", allowed_echo.port(), "127.0.0.1", 7001)
        .await
        .expect("mint-allowed target must succeed");
    verify_echo_stream(ok, b"f4-allowed-fwd").await;
    assert!(
        fwd.open_direct_tcp("127.0.0.1", blocked_echo.port(), "127.0.0.1", 7002)
            .await
            .is_err(),
        "mint-time Match Address PermitOpen must block non-allowed target after IP change"
    );
    fwd.close();

    // Reconnect via SessionResume + ForwardGrantBind from 127.0.0.2: blocked MUST also fail!
    let mut p_res = session_resume_params(port, "alice", sid, s_secret);
    p_res.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0));
    let res = HandshakeRacer::connect(p_res).await.unwrap().into_ox_quic().unwrap();
    res.bind_forward_grant(grant_id, &grant_secret).await.unwrap();
    assert!(
        res.open_direct_tcp("127.0.0.1", blocked_echo.port(), "127.0.0.1", 7003)
            .await
            .is_err(),
        "mint-time PermitOpen must remain enforced after ForwardGrantBind from unrestricted IP"
    );
    res.close();

    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}

#[tokio::test]
async fn forward_grant_enforces_from_ip_key_expiry_revocation_and_removal() {
    let dir = TempDirGuard::new("oxssh-audit2b-f5");
    let host_key = HostKeyPair::generate_ed25519("f5.local").unwrap();
    let from_key = gen_ed25519_key();
    let expiring_key = gen_ed25519_key();
    let revocable_key = gen_ed25519_key();
    let removable_key = gen_ed25519_key();

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let expiry_str = format_utc_expiry(now + 2);

    let auth_file = dir.path().join("authorized_keys");
    let revoked_file = dir.path().join("revoked_keys");
    let initial_lines = format!(
        "from=\"127.0.0.1\" {}\nexpiry-time=\"{expiry_str}\" {}\n{}\n{}\n",
        from_key.public_key().to_openssh().unwrap(),
        expiring_key.public_key().to_openssh().unwrap(),
        revocable_key.public_key().to_openssh().unwrap(),
        removable_key.public_key().to_openssh().unwrap(),
    );
    std::fs::write(&auth_file, &initial_lines).unwrap();
    std::fs::write(&revoked_file, "").unwrap();

    let mut opts = make_server_options(host_key, dir.path(), "");
    opts.auth_overrides.static_authorized_keys = None;
    opts.config.authorized_keys_files = vec![auth_file.to_string_lossy().into_owned()];
    opts.config.revoked_keys = Some(revoked_file.clone());
    let server = RunningServer::start(opts).await.expect("start RunningServer");
    let port = server.local_addr().port();

    // 1. Mint grants for all 4 keys from 127.0.0.1 + a persistent session for ForwardGrantBind tests.
    let mut p_from = pubkey_params(port, "alice", from_key.clone());
    p_from.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
    let c_from = HandshakeRacer::connect(p_from).await.unwrap().into_ox_quic().unwrap();
    let (gid_from, sec_from) = c_from.mint_forward_grant().await.unwrap();
    let (sid, s_sec, sess) = start_persistent_sleep_session(&c_from, "f5-sess").await;
    drop(sess);
    c_from.close();

    let c_exp = HandshakeRacer::connect(pubkey_params(port, "alice", expiring_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (gid_exp, sec_exp) = c_exp.mint_forward_grant().await.unwrap();
    c_exp.close();

    let c_rev = HandshakeRacer::connect(pubkey_params(port, "alice", revocable_key.clone()))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (gid_rev, sec_rev) = c_rev.mint_forward_grant().await.unwrap();
    c_rev.close();

    let c_rem = HandshakeRacer::connect(pubkey_params(port, "alice", removable_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (gid_rem, sec_rem) = c_rem.mint_forward_grant().await.unwrap();
    c_rem.close();

    // 2. from="127.0.0.1" succeeds from 127.0.0.1, rejected from 127.0.0.2 on BOTH Resume & Bind!
    let mut p_ok_ip = forward_resume_params(port, "alice", gid_from, sec_from.clone());
    p_ok_ip.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0));
    let ok_from = HandshakeRacer::connect(p_ok_ip).await.unwrap().into_ox_quic().unwrap();
    ok_from.close();

    let mut p_bad_ip = forward_resume_params(port, "alice", gid_from, sec_from.clone());
    p_bad_ip.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0));
    assert!(HandshakeRacer::connect(p_bad_ip).await.is_err(), "from= must reject 127.0.0.2");

    let mut p_bind_ip = session_resume_params(port, "alice", sid, s_sec.clone());
    p_bind_ip.local_bind_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0));
    let res_ip = HandshakeRacer::connect(p_bind_ip).await.unwrap().into_ox_quic().unwrap();
    assert!(res_ip.bind_forward_grant(gid_from, &sec_from).await.is_err());
    res_ip.close();

    // 3. Revoke `revocable_key` in RevokedKeys & remove `removable_key` from authorized_keys.
    std::fs::write(&revoked_file, format!("{}\n", revocable_key.public_key().to_openssh().unwrap()))
        .unwrap();
    let trimmed_auth = format!(
        "from=\"127.0.0.1\" {}\n{}\n",
        from_key.public_key().to_openssh().unwrap(),
        revocable_key.public_key().to_openssh().unwrap(),
    );
    std::fs::write(&auth_file, trimmed_auth).unwrap();

    // 4. Wait past `expiry-time` (+2s -> wait 2.6s) and check all 3 rejections on Resume & Bind.
    tokio::time::sleep(Duration::from_millis(2600)).await;
    let res_check = HandshakeRacer::connect(session_resume_params(port, "alice", sid, s_sec))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    for (label, gid, sec) in [
        ("expired key", gid_exp, sec_exp),
        ("revoked key", gid_rev, sec_rev),
        ("removed key", gid_rem, sec_rem),
    ] {
        assert!(
            HandshakeRacer::connect(forward_resume_params(port, "alice", gid, sec.clone()))
                .await
                .is_err(),
            "{label} must be rejected on AuthFrame::ForwardResume"
        );
        assert!(
            res_check.bind_forward_grant(gid, &sec).await.is_err(),
            "{label} must be rejected on ForwardGrantBind"
        );
    }
    res_check.close();

    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}
