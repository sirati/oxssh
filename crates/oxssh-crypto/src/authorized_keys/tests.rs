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
