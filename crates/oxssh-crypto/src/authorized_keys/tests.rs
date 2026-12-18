use super::*;
use ssh_encoding::Encode;
use ssh_key::PrivateKey;
use ssh_key::certificate::Builder as CertBuilder;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;

fn gen_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

mod enforces_options_restrict_cidr_from_tests;
mod escaped_quotes_ipv4_mapped_v6_tests;
mod user_certificate_validation_critical_options_tests;

#[test]
fn unsupported_sha1_revocations_are_not_silently_discarded() {
    let mut krl = KRL_MAGIC.to_vec();
    krl.extend_from_slice(&KRL_FORMAT_VERSION.to_be_bytes());
    krl.extend_from_slice(&[0; 32]);
    RevokedKeys::parse_bytes(&krl).unwrap();
    krl.push(KRL_SECTION_FINGERPRINT_SHA1);
    krl.extend_from_slice(&24_u32.to_be_bytes());
    krl.extend_from_slice(&20_u32.to_be_bytes());
    krl.extend_from_slice(&[0; 20]);
    assert!(RevokedKeys::parse_bytes(&krl).is_err());
}

#[test]
fn certificate_revocation_is_distinct_from_subject_revocation() {
    let ca = gen_key();
    let user = gen_key();
    let sign = |serial| {
        let mut rng = UnwrapErr(SysRng);
        let mut b = CertBuilder::new_with_random_nonce(
            &mut rng,
            user.public_key().key_data().clone(),
            1000,
            2000,
        )
        .unwrap();
        b.valid_principal("user").unwrap().serial(serial).unwrap();
        b.sign(&ca).unwrap()
    };
    let first = sign(1);
    let other = sign(2);
    let list = RevokedKeys::parse_text(&first.to_openssh().unwrap()).unwrap();
    assert!(list.is_certificate_revoked(&first));
    assert!(!list.is_certificate_revoked(&other));
    assert!(!list.is_key_revoked(user.public_key()));
}
