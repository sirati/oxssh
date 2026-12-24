//! SSH key management, deterministic 0-RTT X25519 key derivation, and domain-separated
//! authentication signatures bound to TLS 1.3 exporters and 0-RTT handshake transcripts.
//!
//! Supported algorithms:
//! - Ed25519 (`ssh-ed25519`)
//! - ECDSA NIST P-256, P-384, P-521 (`ecdsa-sha2-nistp{256,384,521}`)
//! - RSA >= 2048 bits (`ssh-rsa` / `rsa-sha2-256` / `rsa-sha2-512`)
//! - Post-quantum composite ML-DSA (`ssh-mldsa44-ed25519`, and `ssh-mldsa87-p384` when enabled)
//! - FIDO/SK public keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`)
//! - OpenSSH user and host certificates (`*-cert-v01@openssh.com`, `*-cert`)
//!
//! Explicitly rejected:
//! - DSA (`ssh-dss`)
//! - RSA with modulus < 2048 bits
//! - Legacy SHA-1 RSA signatures (`ssh-rsa` signature algorithm)
//! - Unknown / opaque key types

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_P521_SHA512_FIXED, ECDSA_P521_SHA512_FIXED_SIGNING,
    EcdsaKeyPair as AwsEcdsaKeyPair, UnparsedPublicKey,
};
use oxssh_core::{HandshakeId, OxError, Result};
use rand::RngCore;
use ssh_encoding::{Decode, Decoder, Encode, Mpint, MpintRef};
use ssh_key::certificate::CertType;
use ssh_key::getrandom::SysRng;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData};
use ssh_key::public::{EcdsaPublicKey, KeyData, RsaPublicKey};
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{
    Algorithm, Certificate, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey, Signature,
    SshSig,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

/// Minimum permitted RSA modulus length in bits.
pub const MIN_RSA_BITS: u32 = 2048;

/// Domain separation label for TLS-exporter-bound authentication signatures.
pub const AUTH_BINDING_DOMAIN: &str = "oxssh-v1-auth-binding";

/// Domain separation label for 0-RTT `FreshConnect` authentication signatures.
pub const ZERO_RTT_FRESH_DOMAIN: &str = "oxssh-v1-0rtt-fresh-connect";

/// Domain separation label binding a server's ephemeral TLS certificate SPKI to its SSH host key.
pub const TLS_CERT_BINDING_DOMAIN: &str = "oxssh-v1-tls-cert-binding";

const X25519_HOST_KDF_CONTEXT: &str = "oxssh-v1-host-x25519-static-secret";

/// Server SSH host key pair paired with a deterministic static X25519 keypair
/// derived via BLAKE3 KDF for 0-RTT envelope sealing/unsealing, plus an optional
/// OpenSSH host certificate.
#[derive(Clone)]
pub struct HostKeyPair {
    private_key: PrivateKey,
    host_certificate: Option<Certificate>,
    x25519_secret: Zeroizing<[u8; 32]>,
    x25519_public: [u8; 32],
    fingerprint_sha256: String,
}

#[cfg(test)]
mod tests;

mod identities;
pub use identities::*;
mod host_key_pair;
pub use host_key_pair::*;
mod read_key_material;
pub use read_key_material::*;
mod verify_domain_message;
pub use verify_domain_message::*;
mod zero_rtt_bound;
pub use zero_rtt_bound::*;
mod atomic;
pub(crate) use atomic::*;
