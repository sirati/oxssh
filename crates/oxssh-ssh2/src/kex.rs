//! Post-quantum hybrid SSHv2 algorithm preferences and negotiation metadata.
//!
//! Configures `russh::Preferred` with post-quantum hybrid KEX algorithms first
//! (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, ML-KEM NISTP),
//! modern AEAD ciphers (`chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`,
//! `aes128-gcm@openssh.com`) ahead of `aes*-ctr`, SHA-2 EtM MACs, and modern host
//! key algorithms (Ed25519, ECDSA NIST-P, RSA-SHA2-512/256, ML-DSA), excluding
//! deprecated SHA-1, DSA, CBC, and 3DES primitives.

use std::borrow::Cow;
use std::collections::BTreeMap;

use oxssh_core::{OxError, Result};
use russh::{Names, Preferred, cipher, compression, kex, mac};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg};

mod compatibility;
pub use compatibility::{compat_algorithm_names, resolve_compat_overrides};

/// Default SSHv2 KEX preference order: post-quantum hybrid KEX first, followed
/// by modern classical curves and strong DH groups, plus RFC 8308 `ext-info`
/// and OpenSSH strict KEX (CVE-2023-48795 Terrapin mitigation).
pub const OXSSH_KEX_ORDER: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::SNTRUP761X25519_SHA512,
    kex::MLKEM768NISTP256_SHA256,
    kex::MLKEM1024NISTP384_SHA384,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::DH_G14_SHA256,
    kex::DH_G17_SHA512,
    kex::DH_G15_SHA512,
    kex::DH_GEX_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// Strict post-quantum-only KEX preference order (used when `require_post_quantum`
/// is enabled). Classical-only KEX algorithms are omitted completely.
pub const OXSSH_PQ_ONLY_KEX_ORDER: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::SNTRUP761X25519_SHA512,
    kex::MLKEM768NISTP256_SHA256,
    kex::MLKEM1024NISTP384_SHA384,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// Modern AEAD ciphers preferred first, followed by AES-CTR for OpenSSH fallback.
pub const OXSSH_CIPHER_ORDER: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];

/// SHA-2 MAC algorithms (Encrypt-then-MAC preferred). SHA-1 is excluded.
pub const OXSSH_MAC_ORDER: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
];

/// Supported host key & signature algorithms (no DSA, no legacy SHA-1 `ssh-rsa`).
pub const OXSSH_KEY_ORDER: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::MlDsa44Ed25519,
    Algorithm::MlDsa87P384,
];

/// Host certificate algorithms advertised by clients when `@cert-authority`
/// trust anchors are configured.
pub const OXSSH_HOST_CERT_ALGORITHMS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
];

/// Compression preference list (uncompressed only for CRIME/BREACH resistance).
pub const OXSSH_COMPRESSION_ORDER: &[compression::Name] = &[compression::NONE];

/// Snapshot of algorithms negotiated during an SSHv2 key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedAlgorithms {
    pub kex: String,
    pub host_key_algorithm: String,
    pub client_to_server_cipher: String,
    pub server_to_client_cipher: String,
    pub client_to_server_mac: String,
    pub server_to_client_mac: String,
    pub strict_kex: bool,
    pub is_post_quantum: bool,
}

#[cfg(test)]
mod tests;

mod apply_compat_overrides;
pub use apply_compat_overrides::*;

impl NegotiatedAlgorithms {
    /// Capture negotiated algorithm names from `russh::Names`.
    pub fn from_russh_names(names: &Names) -> Self {
        let kex = names.kex.as_ref().to_owned();
        let is_post_quantum = is_post_quantum_kex(&names.kex);
        Self {
            kex,
            host_key_algorithm: names.key.to_string(),
            client_to_server_cipher: names.client_cipher.as_ref().to_owned(),
            server_to_client_cipher: names.server_cipher.as_ref().to_owned(),
            client_to_server_mac: names.client_mac.as_ref().to_owned(),
            server_to_client_mac: names.server_mac.as_ref().to_owned(),
            strict_kex: names.strict_kex(),
            is_post_quantum,
        }
    }
}
