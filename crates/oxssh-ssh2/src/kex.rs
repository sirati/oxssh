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

/// Default post-quantum-first `russh::Preferred` algorithm configuration.
pub fn default_preferred() -> Preferred {
    preferred_algorithms(false, false)
}

/// Post-quantum-only `russh::Preferred` algorithm configuration.
pub fn post_quantum_only_preferred() -> Preferred {
    preferred_algorithms(true, false)
}

/// Construct a `russh::Preferred` table with post-quantum hybrid KEX first.
///
/// - When `require_post_quantum` is `true`, only hybrid PQ KEX algorithms are offered.
/// - When `advertise_host_certs` is `true` (client side with `@cert-authority`),
///   OpenSSH host certificate algorithms (`*-cert-v01@openssh.com`) are advertised
///   ahead of raw host keys.
pub fn preferred_algorithms(require_post_quantum: bool, advertise_host_certs: bool) -> Preferred {
    Preferred {
        kex: Cow::Borrowed(if require_post_quantum {
            OXSSH_PQ_ONLY_KEX_ORDER
        } else {
            OXSSH_KEX_ORDER
        }),
        key: Cow::Borrowed(OXSSH_KEY_ORDER),
        host_key_certificates: Cow::Borrowed(if advertise_host_certs {
            OXSSH_HOST_CERT_ALGORITHMS
        } else {
            &[]
        }),
        cipher: Cow::Borrowed(OXSSH_CIPHER_ORDER),
        mac: Cow::Borrowed(OXSSH_MAC_ORDER),
        compression: Cow::Borrowed(OXSSH_COMPRESSION_ORDER),
    }
}

pub(crate) fn require_pq_kex(preferred: &mut Preferred) -> Result<()> {
    preferred.kex.to_mut().retain(|k| OXSSH_PQ_ONLY_KEX_ORDER.contains(k));
    if !preferred.kex.iter().any(is_post_quantum_kex) {
        return Err(OxError::Config("no post-quantum KEX configured".into()));
    }
    Ok(())
}

/// Apply optional OpenSSH `ssh_config` compatibility overrides (`kexalgorithms`,
/// `ciphers`, `macs`, `hostkeyalgorithms`) onto a base [`Preferred`] list.
///
/// Extension pseudo-KEX entries (`ext-info-*`, `kex-strict-*`) are always preserved
/// when customizing KEX lists. Deprecated algorithms (SHA-1 RSA, DSA, SHA-1 MAC)
/// are rejected.
pub fn apply_compat_overrides(
    mut base: Preferred,
    compat_options: &BTreeMap<String, String>,
) -> Result<Preferred> {
    if let Some(kex_spec) = compat_options.get("kexalgorithms") {
        let mut parsed = Vec::new();
        for name in kex_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let k = kex::Name::try_from(name).map_err(|()| {
                OxError::Config(format!("unsupported KexAlgorithm override: {name}"))
            })?;
            if k == kex::NONE || name.ends_with("-sha1") {
                return Err(OxError::Config(
                    "insecure KEX algorithm is not permitted".into(),
                ));
            }
            if !parsed.contains(&k) {
                parsed.push(k);
            }
        }
        if parsed.is_empty() {
            return Err(OxError::Config("empty KexAlgorithms list".into()));
        }
        for ext in [
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ] {
            if !parsed.contains(&ext) {
                parsed.push(ext);
            }
        }
        base.kex = Cow::Owned(parsed);
    }

    if let Some(cipher_spec) = compat_options.get("ciphers") {
        let mut parsed = Vec::new();
        for name in cipher_spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let c = cipher::Name::try_from(name)
                .map_err(|()| OxError::Config(format!("unsupported Cipher override: {name}")))?;
            if c == cipher::NONE || c == cipher::CLEAR {
                return Err(OxError::Config(format!(
                    "insecure cipher '{name}' is not permitted"
                )));
            }
            if !parsed.contains(&c) {
                parsed.push(c);
            }
        }
        if parsed.is_empty() {
            return Err(OxError::Config("empty Ciphers list".into()));
        }
        base.cipher = Cow::Owned(parsed);
    }

    if let Some(mac_spec) = compat_options.get("macs") {
        let mut parsed = Vec::new();
        for name in mac_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let m = mac::Name::try_from(name)
                .map_err(|()| OxError::Config(format!("unsupported MAC override: {name}")))?;
            if !OXSSH_MAC_ORDER.contains(&m) {
                return Err(OxError::Config(
                    "unsupported or insecure MAC algorithm is not permitted".into(),
                ));
            }
            if !parsed.contains(&m) {
                parsed.push(m);
            }
        }
        if parsed.is_empty() {
            return Err(OxError::Config("empty MACs list".into()));
        }
        base.mac = Cow::Owned(parsed);
    }

    if let Some(hk_spec) = compat_options.get("hostkeyalgorithms") {
        let mut keys = Vec::new();
        let mut certs = Vec::new();
        for name in hk_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if name.ends_with("-cert-v01@openssh.com") {
                let alg = Algorithm::new_certificate(name).map_err(|_| {
                    OxError::Config(format!("unsupported host key certificate algorithm: {name}"))
                })?;
                validate_ssh2_sig_algorithm(&alg)?;
                if !certs.contains(&alg) {
                    certs.push(alg);
                }
            } else {
                let alg = Algorithm::new(name).map_err(|_| {
                    OxError::Config(format!("unsupported HostKeyAlgorithm override: {name}"))
                })?;
                validate_ssh2_sig_algorithm(&alg)?;
                if !keys.contains(&alg) {
                    keys.push(alg);
                }
            }
        }
        if keys.is_empty() && certs.is_empty() {
            return Err(OxError::Config("empty HostKeyAlgorithms list".into()));
        }
        // A replacement list also clears any omitted category.
        base.key = Cow::Owned(keys);
        base.host_key_certificates = Cow::Owned(certs);
    }

    Ok(base)
}

/// Reject weak or deprecated signature algorithms (DSA and SHA-1 RSA).
pub fn validate_ssh2_sig_algorithm(alg: &Algorithm) -> Result<()> {
    match alg {
        Algorithm::Dsa => Err(OxError::Crypto(
            "DSA (ssh-dss) is insecure and rejected".into(),
        )),
        Algorithm::Rsa { hash: None } => Err(OxError::Crypto(
            "legacy SHA-1 RSA (ssh-rsa) is insecure and rejected".into(),
        )),
        Algorithm::Other(other) => Err(OxError::Crypto(format!(
            "unsupported SSH signature algorithm: {other:?}"
        ))),
        _ => Ok(()),
    }
}

/// Returns `true` if `kex_name` is a post-quantum hybrid key exchange algorithm.
pub fn is_post_quantum_kex_name(kex_name: &str) -> bool {
    matches!(
        kex_name,
        "mlkem768x25519-sha256"
            | "sntrup761x25519-sha512@openssh.com"
            | "sntrup761x25519-sha512"
            | "mlkem768nistp256-sha256"
            | "mlkem1024nistp384-sha384"
    )
}

/// Returns `true` if `name` is a post-quantum hybrid `russh::kex::Name`.
pub fn is_post_quantum_kex(name: &kex::Name) -> bool {
    is_post_quantum_kex_name(name.as_ref())
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_preferred_places_post_quantum_and_aead_first() {
        let pref = default_preferred();
        assert_eq!(pref.kex[0], kex::MLKEM768X25519_SHA256);
        assert_eq!(pref.kex[1], kex::SNTRUP761X25519_SHA512_OPENSSH);
        assert!(pref.kex.contains(&kex::CURVE25519));
        assert!(pref.kex.contains(&kex::CURVE25519_PRE_RFC_8731));
        assert!(pref.kex.contains(&kex::ECDH_SHA2_NISTP256));
        assert!(pref.kex.contains(&kex::ECDH_SHA2_NISTP384));
        assert!(pref.kex.contains(&kex::ECDH_SHA2_NISTP521));
        assert!(pref.kex.contains(&kex::DH_G16_SHA512));
        assert!(pref.kex.contains(&kex::DH_G18_SHA512));
        assert!(pref.kex.contains(&kex::DH_G14_SHA256));
        assert!(pref.kex.contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT));
        assert!(pref.kex.contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER));

        assert_eq!(pref.cipher[0], cipher::CHACHA20_POLY1305);
        assert_eq!(pref.cipher[1], cipher::AES_256_GCM);
        assert_eq!(pref.cipher[2], cipher::AES_128_GCM);
        assert_eq!(pref.cipher[3], cipher::AES_256_CTR);

        // No weak SHA-1 RSA or DSA in host key preference list.
        assert!(!pref.key.contains(&Algorithm::Dsa));
        assert!(!pref.key.contains(&Algorithm::Rsa { hash: None }));
        assert!(pref.key.contains(&Algorithm::Ed25519));
        assert!(pref.key.contains(&Algorithm::MlDsa44Ed25519));
        assert!(pref.key.contains(&Algorithm::MlDsa87P384));
        assert!(pref.host_key_certificates.is_empty());
    }

    #[test]
    fn pq_only_excludes_classical_kex() {
        let pref = post_quantum_only_preferred();
        assert!(pref.kex.contains(&kex::MLKEM768X25519_SHA256));
        assert!(pref.kex.contains(&kex::SNTRUP761X25519_SHA512_OPENSSH));
        assert!(!pref.kex.contains(&kex::CURVE25519));
        assert!(!pref.kex.contains(&kex::DH_G14_SHA256));
    }

    #[test]
    fn overrides_respect_algorithm_restrictions() {
        for (option, value) in [
            ("macs", "hmac-sha1"),
            ("macs", "hmac-sha1-etm@openssh.com"),
            ("kexalgorithms", "diffie-hellman-group14-sha1"),
        ] {
            let options = BTreeMap::from([(option.into(), value.into())]);
            assert!(apply_compat_overrides(default_preferred(), &options).is_err());
        }
        for (name, cert) in [
            ("ssh-ed25519", false),
            ("ssh-ed25519-cert-v01@openssh.com", true),
        ] {
            let options = BTreeMap::from([("hostkeyalgorithms".into(), name.into())]);
            let pref = apply_compat_overrides(preferred_algorithms(false, true), &options).unwrap();
            assert_eq!(pref.key.is_empty(), cert);
            assert_eq!(pref.host_key_certificates.is_empty(), !cert);
        }
    }

    #[test]
    fn pq_policy_filters_custom_preferences_and_requires_real_kex() {
        let mut pref = default_preferred();
        require_pq_kex(&mut pref).unwrap();
        assert_eq!(pref.kex.as_ref(), OXSSH_PQ_ONLY_KEX_ORDER);
        pref.kex = Cow::Owned(vec![kex::CURVE25519, kex::EXTENSION_SUPPORT_AS_CLIENT]);
        assert!(require_pq_kex(&mut pref).is_err());
    }

    #[test]
    fn host_cert_advertising_and_compat_overrides() {
        let pref = preferred_algorithms(false, true);
        assert!(pref.host_key_certificates.contains(&Algorithm::Ed25519));

        let mut overrides = BTreeMap::new();
        overrides.insert(
            "kexalgorithms".into(),
            "sntrup761x25519-sha512@openssh.com,curve25519-sha256".into(),
        );
        overrides.insert("ciphers".into(), "aes256-gcm@openssh.com".into());
        let custom = apply_compat_overrides(default_preferred(), &overrides).unwrap();
        assert_eq!(custom.kex[0], kex::SNTRUP761X25519_SHA512_OPENSSH);
        assert_eq!(custom.kex[1], kex::CURVE25519);
        assert!(custom.kex.contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT));
        assert_eq!(custom.cipher.as_ref(), &[cipher::AES_256_GCM]);

        // Weak overrides must be rejected.
        let mut bad = BTreeMap::new();
        bad.insert("hostkeyalgorithms".into(), "ssh-rsa".into());
        assert!(apply_compat_overrides(default_preferred(), &bad).is_err());
    }
}
