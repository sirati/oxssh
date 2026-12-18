use super::*;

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
    preferred
        .kex
        .to_mut()
        .retain(|k| OXSSH_PQ_ONLY_KEX_ORDER.contains(k));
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
                    OxError::Config(format!(
                        "unsupported host key certificate algorithm: {name}"
                    ))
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
