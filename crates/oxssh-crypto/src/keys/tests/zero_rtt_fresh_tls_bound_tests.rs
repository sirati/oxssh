use super::*;
use ssh_key::{Algorithm, PrivateKey};

#[test]
fn zero_rtt_fresh_tls_bound_sign_verify_and_rejects_wrong_or_unbound_secrets() {
    let mut rng = UnwrapErr(SysRng);
    let ed_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let ecdsa_key = PrivateKey::random(
        &mut rng,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .unwrap();

    let hid = HandshakeId([0x41; 16]);
    let nonce = [0x42; 16];
    let srv_pub = [0x43; 32];
    let secret_a = [0xAA; 32];
    let secret_b = [0xBB; 32];
    let ts = 1_750_000_000_000u64;

    for key in [&ed_key, &ecdsa_key] {
        let bound_sig = sign_zero_rtt_fresh_bound(
            key, hid, 0, ts, &nonce, &srv_pub, "alice", &secret_a,
        )
        .unwrap();

        // Matching live `tls_auth_secret` succeeds.
        verify_zero_rtt_fresh_bound(
            key.public_key(),
            hid,
            0,
            ts,
            &nonce,
            &srv_pub,
            "alice",
            &secret_a,
            &bound_sig,
        )
        .expect("bound v1 fresh signature must verify for matching tls_auth_secret");

        // Different connection's `tls_auth_secret` MUST fail.
        assert!(
            verify_zero_rtt_fresh_bound(
                key.public_key(),
                hid,
                0,
                ts,
                &nonce,
                &srv_pub,
                "alice",
                &secret_b,
                &bound_sig,
            )
            .is_err(),
            "bound v1 fresh signature must be rejected on a different TLS connection"
        );

        // Legacy unbound signature MUST be rejected by `verify_zero_rtt_fresh_bound`.
        let unbound_sig = sign_zero_rtt_fresh(key, hid, 0, ts, &nonce, &srv_pub, "alice").unwrap();
        assert!(
            verify_zero_rtt_fresh_bound(
                key.public_key(),
                hid,
                0,
                ts,
                &nonce,
                &srv_pub,
                "alice",
                &secret_a,
                &unbound_sig,
            )
            .is_err(),
            "legacy unbound v1 signature must fail TLS-bound verifier"
        );

        // Bound signature MUST NOT verify under legacy unbound verifier either (domain separated).
        assert!(
            verify_zero_rtt_fresh(
                key.public_key(),
                hid,
                0,
                ts,
                &nonce,
                &srv_pub,
                "alice",
                &bound_sig,
            )
            .is_err(),
            "TLS-bound v1 signature must be domain-separated from legacy unbound verifier"
        );
    }

    // External signer closure helper (`sign_zero_rtt_fresh_with_signer_bound`) matches local key.
    let agent_sig = sign_zero_rtt_fresh_with_signer_bound(
        ed_key.public_key(),
        hid,
        1,
        ts,
        &nonce,
        &srv_pub,
        "alice",
        &secret_a,
        |signed_data| {
            let expected = zero_rtt_fresh_agent_sign_data_bound(
                hid, 1, ts, &nonce, &srv_pub, "alice", &secret_a,
            )?;
            assert_eq!(signed_data, expected.as_slice());
            let transcript = build_zero_rtt_fresh_transcript_bound(
                hid, 1, ts, &nonce, &srv_pub, "alice", &secret_a,
            )?;
            let sshsig = ed_key
                .sign(ZERO_RTT_FRESH_TLS_BOUND_DOMAIN, HashAlg::Sha512, &transcript)
                .map_err(|e| OxError::Crypto(e.to_string()))?;
            Ok(sshsig.signature().clone())
        },
    )
    .unwrap();
    verify_zero_rtt_fresh_bound(
        ed_key.public_key(),
        hid,
        1,
        ts,
        &nonce,
        &srv_pub,
        "alice",
        &secret_a,
        &agent_sig,
    )
    .expect("signer-bound v1 fresh signature must verify");
}
