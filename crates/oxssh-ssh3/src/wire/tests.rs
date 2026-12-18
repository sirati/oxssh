use super::*;
use ssh_key::Algorithm;
use ssh_key::getrandom::SysRng;
use ssh_key::private::{EcdsaPrivateKey, RsaKeypair};
use ssh_key::rand_core::UnwrapErr;

fn generate_test_p256_key() -> PrivateKey {
    use aws_lc_rs::encoding::AsBigEndian as _;
    use aws_lc_rs::signature::KeyPair as _;
    let aws_p256 = AwsEcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let raw_priv = aws_p256.private_key().as_be_bytes().unwrap();
    let mut priv256 = [0u8; 32];
    let slice = raw_priv.as_ref();
    priv256[32 - slice.len()..].copy_from_slice(slice);
    let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP256(p) => p,
        _ => unreachable!(),
    };
    PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
            public: pub256,
            private: EcdsaPrivateKey::from(priv256),
        }),
        "p256-test",
    )
    .unwrap()
}

mod jwt_tests;
mod roundtrip_tests;
