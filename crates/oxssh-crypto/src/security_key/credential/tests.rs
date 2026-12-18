//! Synthetic CTAP signatures only. These tests never enumerate USB devices.
use super::*;
use authenticator::ctap2::{
    attestation::{AuthenticatorData, AuthenticatorDataFlags},
    server::RpIdHash,
};
use p256::ecdsa::signature::Signer;
use ssh_encoding::Encode;
use ssh_key::{LineEnding, private, public};

const APP: &str = "ssh:interop";
const MESSAGE: &[u8] = b"ssh user authentication request";
const ID: &[u8] = b"public-test-handle";
const COUNTER: u32 = 0x1234_5678;

fn ed_key(app: &str, id: &[u8], flags: u8) -> PrivateKey {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let public = public::SkEd25519::new(
        public::Ed25519PublicKey(signer.verifying_key().to_bytes()),
        app,
    );
    let sk = private::SkEd25519::new(public, flags, id).unwrap();
    PrivateKey::new(KeypairData::SkEd25519(sk), "test").unwrap()
}

fn p256_key(flags: u8) -> PrivateKey {
    let signer = p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
    let point = signer.verifying_key().to_sec1_point(false);
    let public = public::SkEcdsaSha2NistP256::new(point, APP);
    let sk = private::SkEcdsaSha2NistP256::new(public, flags, ID).unwrap();
    PrivateKey::new(KeypairData::SkEcdsaSha2NistP256(sk), "test").unwrap()
}

/// Generate the authenticator's side of the assertion independently of
/// SSH framing. P-256 returns ASN.1 DER and Ed25519 returns 64 raw bytes.
fn fixture(algorithm: Algorithm, flags: u8) -> Assertion {
    let auth_data = AuthenticatorData {
        rp_id_hash: RpIdHash(Sha256::digest(APP.as_bytes()).into()),
        flags: AuthenticatorDataFlags::from_bits(flags).unwrap(),
        counter: COUNTER,
        credential_data: None,
        extensions: Default::default(),
    };
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(MESSAGE));
    let signature = match algorithm {
        Algorithm::SkEd25519 => ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .sign(&signed)
            .to_bytes()
            .to_vec(),
        Algorithm::SkEcdsaSha2NistP256 => {
            let key = p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
            let signature: p256::ecdsa::Signature = key.sign(&signed);
            signature.to_der().as_bytes().to_vec()
        }
        _ => unreachable!(),
    };
    Assertion {
        credentials: Some(PublicKeyCredentialDescriptor {
            id: ID.to_vec(),
            transports: Vec::new(),
        }),
        auth_data,
        signature,
        user: None,
    }
}

#[test]
fn signed_ed25519_and_p256_assertions_round_trip_ssh_wire() {
    for key in [ed_key(APP, ID, UP | UV | RESIDENT), p256_key(UP | UV)] {
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let key = PrivateKey::from_openssh(&*pem).unwrap();
        assert!(is_security_key(&key));
        let credential = Credential::from_key(&key).unwrap();
        let args = credential.request(MESSAGE);
        assert_eq!(args.relying_party_id, APP);
        assert_eq!(
            args.client_data_hash,
            <[u8; 32]>::from(Sha256::digest(MESSAGE))
        );
        assert!(args.user_presence_req);
        assert_eq!(
            args.user_verification_req,
            UserVerificationRequirement::Required
        );
        assert_eq!(args.allow_list.len(), 1);
        assert_eq!(args.allow_list[0].id, ID);
        assert!(!args.use_ctap1_fallback);
        let sig = credential
            .finish(MESSAGE, fixture(key.algorithm(), UP | UV))
            .unwrap();
        assert_eq!(sig.algorithm(), key.algorithm());
        let wire = sig.encode_vec().unwrap();
        assert!(wire.ends_with(&[UP | UV, 0x12, 0x34, 0x56, 0x78]));
        let decoded = Signature::try_from(wire.as_slice()).unwrap();
        Verifier::verify(key.public_key(), MESSAGE, &decoded).unwrap();
        assert!(Verifier::verify(key.public_key(), b"changed", &decoded).is_err());
    }
}

#[test]
fn reject_tampering_and_missing_required_proofs_for_both_algorithms() {
    for key in [ed_key(APP, ID, UP | UV), p256_key(UP | UV)] {
        let credential = Credential::from_key(&key).unwrap();
        let valid = || fixture(key.algorithm(), UP | UV);
        for flags in [0, UP, UV] {
            assert!(
                credential
                    .finish(MESSAGE, fixture(key.algorithm(), flags))
                    .is_err()
            );
        }
        let mut reply = valid();
        reply.auth_data.counter += 1;
        assert!(credential.finish(MESSAGE, reply).is_err());
        let mut reply = valid();
        reply.auth_data.rp_id_hash.0[1] ^= 1;
        assert!(credential.finish(MESSAGE, reply).is_err());
        let mut reply = valid();
        reply.credentials.as_mut().unwrap().id[0] ^= 1;
        assert!(credential.finish(MESSAGE, reply).is_err());
        let mut reply = valid();
        reply.signature[0] ^= 1;
        assert!(credential.finish(MESSAGE, reply).is_err());
        let mut reply = valid();
        reply.credentials = None;
        assert!(credential.finish(MESSAGE, reply).is_ok());
        assert!(credential.finish(b"wrong message", valid()).is_err());
    }
}

#[test]
fn only_explicit_ssh_credentials_and_requested_flags() {
    for key in [
        ed_key("example.org", ID, UP),
        ed_key("ssh:\0", ID, UP),
        ed_key(APP, &[], UP),
        ed_key(APP, ID, 0x80),
    ] {
        assert!(Credential::from_key(&key).is_err());
    }
    let key = ed_key(APP, ID, 0);
    let credential = Credential::from_key(&key).unwrap();
    let args = credential.request(MESSAGE);
    assert!(!args.user_presence_req);
    assert_eq!(
        args.user_verification_req,
        UserVerificationRequirement::Discouraged
    );
    credential
        .finish(MESSAGE, fixture(key.algorithm(), 0))
        .unwrap();

    // Non-SK private keys and oversized application/handle metadata are rejected.
    let software = crate::HostKeyPair::generate_ed25519("software").unwrap();
    assert!(!is_security_key(software.private_key()));
    assert!(Credential::from_key(software.private_key()).is_err());
    let long_app = format!("ssh:{}", "a".repeat(1021));
    assert!(Credential::from_key(&ed_key(&long_app, ID, UP)).is_err());
    let long_id = vec![0x11u8; 4097];
    let public = public::SkEd25519::new(public::Ed25519PublicKey([7; 32]), APP);
    assert!(private::SkEd25519::new(public, UP, long_id).is_err());
}

#[test]
fn rejects_attested_or_extension_flags_and_malformed_raw_signatures() {
    let ed = ed_key(APP, ID, UP);
    let ed_cred = Credential::from_key(&ed).unwrap();
    let mut short_ed = fixture(Algorithm::SkEd25519, UP);
    short_ed.signature.pop();
    assert!(ed_cred.finish(MESSAGE, short_ed).is_err());

    let p256 = p256_key(UP);
    let p256_cred = Credential::from_key(&p256).unwrap();
    let mut bad_der = fixture(Algorithm::SkEcdsaSha2NistP256, UP);
    bad_der.signature = vec![0x30, 0x01, 0x00];
    assert!(p256_cred.finish(MESSAGE, bad_der).is_err());

    for (key, cred) in [(&ed, &ed_cred), (&p256, &p256_cred)] {
        for forbidden_flag in [0x40u8, 0x80u8] {
            let mut reply = fixture(key.algorithm(), UP);
            reply.auth_data.flags = AuthenticatorDataFlags::from_bits(UP | forbidden_flag).unwrap();
            assert!(cred.finish(MESSAGE, reply).is_err());
        }
    }
}
