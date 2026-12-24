//! Challenge-denial helpers for `login_policy.rs`.
use super::*;

pub(super) async fn deny_bound_challenge(
    addr: SocketAddr,
    challenge: &IssuedChallenge,
    host: &HostKeyPair,
    binding: &[u8; 32],
    key: &PrivateKey,
    id: HandshakeId,
    intent: ZeroRttIntent,
) {
    let (conn, _endpoint, _socket) = dial_raw_quic_for_test(addr).await;
    let tls_secret = oxssh_transport::export_oxssh_auth_secret(&conn).unwrap();
    let envelope = oxssh_crypto::seal_forward_secret_zero_rtt_bound(
        challenge,
        &host.x25519_public_bytes(),
        host.fingerprint_sha256(),
        binding,
        id,
        0,
        "alice",
        intent,
        &tls_secret,
        key,
    )
    .unwrap();
    send_challenge_expect_deny(&conn, envelope).await;
}

pub(super) async fn deny_challenge(addr: SocketAddr, envelope: Vec<u8>) {
    let (conn, _endpoint, _socket) = dial_raw_quic_for_test(addr).await;
    send_challenge_expect_deny(&conn, envelope).await;
}

async fn send_challenge_expect_deny(conn: &quinn::Connection, envelope: Vec<u8>) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_message(
        &mut send,
        &OxMessage::ZeroRttChallengeHello {
            version: oxssh_proto::OXSSH_PROTO_VERSION,
            capabilities: Capabilities::all(),
            envelope,
        },
    )
    .await
    .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), read_message(&mut recv))
        .await
        .unwrap()
        .unwrap();
    match reply {
        OxMessage::ServerHello {
            accepted: false, ..
        } => (),
        OxMessage::ServerHello {
            accepted: true,
            resumed_session: None,
            ..
        } => {
            let auth = tokio::time::timeout(Duration::from_secs(3), read_message(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(auth, OxMessage::AuthResult { ok: false, .. }));
        }
        other => panic!("expected generic rejection, got {other:?}"),
    }
}
