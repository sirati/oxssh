use super::*;

#[test]
fn jwt_conversation_bound_ed25519_ecdsa_rsa_roundtrip_and_replay_rejection() {
    let mut rng = UnwrapErr(SysRng);
    let conv_id = [0x5a; SSH3_CONVERSATION_ID_LEN];
    let wrong_conv_id = [0xa5; SSH3_CONVERSATION_ID_LEN];
    let now = 1_700_000_000u64;

    let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
    let rsa_priv = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-test").unwrap();

    let keys = vec![
        PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap(),
        generate_test_p256_key(),
        rsa_priv,
    ];

    for privkey in &keys {
        let token = sign_ssh3_jwt_at(privkey, "alice", &conv_id, now, 60, None).unwrap();

        // Valid verification succeeds.
        let claims = verify_ssh3_jwt_at(
            &token,
            privkey.public_key(),
            &conv_id,
            Some("alice"),
            now + 10,
            30,
            300,
        )
        .unwrap();
        assert_eq!(claims.effective_username(), "alice");
        let mut identity = claims.clone();
        identity.iss = "ssh3-alice".into();
        assert_eq!(identity.effective_username(), "ssh3-alice");
        identity.sub = "ssh3-bob".into();
        assert_eq!(identity.effective_username(), "");
        identity.iss = "bob".into();
        assert_eq!(identity.effective_username(), "bob");

        // Wrong TLS exporter conversation ID MUST fail (anti-replay across connections).
        assert!(
            verify_ssh3_jwt_at(
                &token,
                privkey.public_key(),
                &wrong_conv_id,
                Some("alice"),
                now + 10,
                30,
                300,
            )
            .is_err()
        );

        // Expired token MUST fail.
        assert!(
            verify_ssh3_jwt_at(
                &token,
                privkey.public_key(),
                &conv_id,
                Some("alice"),
                now + 200,
                30,
                300,
            )
            .is_err()
        );

        // Wrong username MUST fail.
        assert!(
            verify_ssh3_jwt_at(
                &token,
                privkey.public_key(),
                &conv_id,
                Some("bob"),
                now + 10,
                30,
                300,
            )
            .is_err()
        );

        // Tampered signature MUST fail.
        let mut tampered = token.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(
            verify_ssh3_jwt_at(
                &tampered,
                privkey.public_key(),
                &conv_id,
                Some("alice"),
                now + 10,
                30,
                300,
            )
            .is_err()
        );
    }
}

#[test]
fn jwt_expiration_is_exclusive_with_and_without_skew() {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let id = [1; SSH3_CONVERSATION_ID_LEN];
    let token = sign_ssh3_jwt_at(&key, "alice", &id, 100, 60, None).unwrap();
    for skew in [0, 30] {
        let verify = |now| verify_ssh3_jwt_at(&token, key.public_key(), &id, None, now, skew, 300);
        assert!(verify(159 + skew).is_ok());
        assert!(verify(160 + skew).is_err());
    }
}

#[test]
fn jwt_alg_none_rejected() {
    let mut rng = UnwrapErr(SysRng);
    let privkey = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let conv_id = [0x11; 32];
    let now = 1_700_000_000u64;

    let header = BASE64URL_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let claims = BASE64URL_NO_PAD.encode(
        serde_json::to_vec(&Ssh3JwtClaims {
            iss: "alice".into(),
            sub: "ssh3".into(),
            aud: None,
            iat: now,
            exp: now + 60,
            jti: None,
            client_id: BASE64_STANDARD.encode(conv_id),
        })
        .unwrap(),
    );
    let forged = format!("{header}.{claims}.");
    assert!(
        verify_ssh3_jwt_at(&forged, privkey.public_key(), &conv_id, None, now, 30, 300).is_err()
    );
}

#[test]
fn auth_header_roundtrip_and_redacted_debug() {
    let basic = Ssh3AuthHeader::Basic {
        username: "alice".into(),
        password: "super-secret-password".into(),
    };
    let encoded = basic.to_header_value();
    assert!(encoded.starts_with("Basic "));
    assert_eq!(Ssh3AuthHeader::parse(&encoded).unwrap(), basic);
    let dbg = format!("{basic:?}");
    assert!(!dbg.contains("super-secret-password"));

    let bearer = Ssh3AuthHeader::Bearer("eyJ.secret.token".into());
    let encoded = bearer.to_header_value();
    assert_eq!(encoded, "Bearer eyJ.secret.token");
    assert_eq!(Ssh3AuthHeader::parse(&encoded).unwrap(), bearer);
    let dbg = format!("{bearer:?}");
    assert!(!dbg.contains("eyJ.secret.token"));
}
