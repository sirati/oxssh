use super::*;
use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::KeyPair as AwsKeyPair;
use oxssh_proto::{ZeroRttIntent, ZeroRttPlaintext, open_zero_rtt, seal_zero_rtt};
use ssh_key::private::{EcdsaPrivateKey, RsaKeypair};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let dir = std::env::temp_dir().join(format!("oxssh-crypto-{label}-{}", hex::encode(r)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

mod load_encrypted_private_key_with_tests;
mod supports_rsa_2048_and_mldsa44_tests;
mod zero_rtt_fresh_tls_bound_tests;
