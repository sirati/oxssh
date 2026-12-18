use super::*;

impl std::fmt::Debug for HostKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostKeyPair")
            .field("algorithm", &self.private_key.algorithm())
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("has_certificate", &self.host_certificate.is_some())
            .field("x25519_public", &hex::encode(self.x25519_public))
            .finish_non_exhaustive()
    }
}

impl HostKeyPair {
    /// Wrap an already-loaded (and unencrypted) OpenSSH `PrivateKey`, validating its algorithm
    /// and deriving its deterministic static X25519 keypair.
    pub fn from_private_key(private_key: PrivateKey) -> Result<Self> {
        validate_private_key(&private_key)?;
        let (x25519_secret, x25519_public) = derive_x25519_from_private_key(&private_key)?;
        let fingerprint_sha256 = ssh_fingerprint_sha256(private_key.public_key());
        Ok(Self {
            private_key,
            host_certificate: None,
            x25519_secret,
            x25519_public,
            fingerprint_sha256,
        })
    }

    /// Generate a fresh in-memory Ed25519 host key pair.
    pub fn generate_ed25519(comment: impl Into<String>) -> Result<Self> {
        let mut rng = UnwrapErr(SysRng);
        let mut key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|e| OxError::Crypto(format!("failed to generate Ed25519 host key: {e}")))?;
        key.set_comment(comment.into());
        Self::from_private_key(key)
    }

    /// Load an existing host private key from disk (optionally decrypting with `passphrase`).
    pub fn load(path: impl AsRef<Path>, passphrase: Option<&str>) -> Result<Self> {
        let key = load_private_key(path, passphrase)?;
        Self::from_private_key(key)
    }

    /// Load a host key from `path`, or atomically generate and persist a new Ed25519 host key
    /// with strict `0600` permissions on Unix if the file does not exist.
    ///
    /// Also writes a companion `<path>.pub` file when generating a new key.
    pub fn load_or_generate(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path.try_exists()? {
            return Self::load(path, None);
        }

        let host_pair = Self::generate_ed25519("oxsshd-host-key")?;
        if !write_private_key_atomic(path, &host_pair.private_key)? {
            return Self::load(path, None);
        }

        // Write companion `.pub` file (best-effort alongside newly generated key).
        let mut pub_os = path.as_os_str().to_os_string();
        pub_os.push(".pub");
        let pub_path = std::path::PathBuf::from(pub_os);
        let pub_text = format!("{}\n", host_pair.openssh_public_key()?);
        let _ = write_file_atomic(&pub_path, pub_text.as_bytes(), false);

        Ok(host_pair)
    }

    /// Attach a signed OpenSSH host certificate to this host key pair.
    ///
    /// Verifies that `cert` is a `CertType::Host` certificate whose subject key matches
    /// this host key pair's public key and whose subject/CA keys pass algorithm validation.
    pub fn with_host_certificate(mut self, cert: Certificate) -> Result<Self> {
        if cert.cert_type() != CertType::Host {
            return Err(OxError::Crypto(
                "expected OpenSSH host certificate, got user certificate".into(),
            ));
        }
        validate_certificate_keys(&cert)?;
        if cert.public_key() != self.private_key.public_key().key_data() {
            return Err(OxError::Crypto(
                "host certificate public key does not match host private key".into(),
            ));
        }
        self.host_certificate = Some(cert);
        Ok(self)
    }

    /// Underlying OpenSSH private key.
    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// Underlying OpenSSH public key (always the raw host key, not the certificate).
    pub fn public_key(&self) -> &PublicKey {
        self.private_key.public_key()
    }

    /// Optional OpenSSH host certificate attached to this host key pair.
    pub fn host_certificate(&self) -> Option<&Certificate> {
        self.host_certificate.as_ref()
    }

    /// Public identity presented to clients (host certificate if configured, else plain host key).
    pub fn presented_public_key(&self) -> PublicKey {
        match &self.host_certificate {
            Some(cert) => {
                PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), cert.comment())
            }
            None => self.private_key.public_key().clone(),
        }
    }

    /// OpenSSH SHA-256 fingerprint (`SHA256:...`) of the host public key.
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    /// OpenSSH single-line encoding of the host public key (or host certificate if attached).
    pub fn openssh_public_key(&self) -> Result<String> {
        match &self.host_certificate {
            Some(cert) => cert
                .to_openssh()
                .map_err(|e| OxError::Crypto(format!("failed to encode host certificate: {e}"))),
            None => self
                .private_key
                .public_key()
                .to_openssh()
                .map_err(|e| OxError::Crypto(format!("failed to encode host public key: {e}"))),
        }
    }

    /// Deterministic static X25519 secret key bytes for 0-RTT envelope unsealing.
    pub fn x25519_secret_bytes(&self) -> &[u8; 32] {
        &self.x25519_secret
    }

    /// Deterministic static X25519 public key bytes advertised to authenticated clients
    /// for future 0-RTT envelope sealing.
    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        self.x25519_public
    }
}

/// Derive a deterministic static X25519 secret/public pair from an unencrypted OpenSSH private key
/// using BLAKE3's domain-separated key derivation mode.
///
/// The derivation hashes the canonical `KeypairData` encoding (independent of PEM framing,
/// checkints, or comments) so the derived X25519 key is stable across restarts for any supported
/// SSH host key algorithm.
pub fn derive_x25519_from_private_key(
    private_key: &PrivateKey,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    validate_private_key(private_key)?;

    let encoded_len = private_key
        .key_data()
        .encoded_len()
        .map_err(|e| OxError::Crypto(format!("failed to size host keypair data: {e}")))?;
    let mut keypair_bytes = Zeroizing::new(Vec::with_capacity(encoded_len));
    private_key
        .key_data()
        .encode(&mut *keypair_bytes)
        .map_err(|e| OxError::Crypto(format!("failed to encode host keypair data: {e}")))?;

    let mut hasher = blake3::Hasher::new_derive_key(X25519_HOST_KDF_CONTEXT);
    hasher.update(&keypair_bytes);
    let secret_bytes = Zeroizing::new(*hasher.finalize().as_bytes());

    let static_secret = X25519StaticSecret::from(*secret_bytes);
    let public = X25519PublicKey::from(&static_secret);
    Ok((secret_bytes, *public.as_bytes()))
}

/// Exact bit length of an RSA public key's modulus `n`.
pub fn rsa_modulus_bits(rsa: &RsaPublicKey) -> u32 {
    let bytes = rsa.n().as_bytes();
    let Some(&first) = bytes.first() else {
        return 0;
    };
    let total_bits = u32::try_from(bytes.len())
        .unwrap_or(u32::MAX / 8)
        .saturating_mul(8);
    total_bits.saturating_sub(first.leading_zeros())
}

/// Validate a raw SSH `KeyData` against OxSSH's algorithm policy.
///
/// Accepts Ed25519, ECDSA (P-256/384/521), RSA >= 2048 bits, ML-DSA composite keys,
/// FIDO/SK keys, and certificates whose subject and CA keys both satisfy policy.
/// Rejects DSA, RSA < 2048 bits, and unknown/opaque algorithms.
pub fn validate_key_data(key_data: &KeyData) -> Result<()> {
    match key_data {
        KeyData::Dsa(_) => Err(OxError::Crypto(
            "DSA keys (ssh-dss) are insecure and rejected".into(),
        )),
        KeyData::Rsa(rsa) => {
            let bits = rsa_modulus_bits(rsa);
            if bits < MIN_RSA_BITS {
                return Err(OxError::Crypto(format!(
                    "RSA key size {bits} bits is below minimum {MIN_RSA_BITS} bits"
                )));
            }
            Ok(())
        }
        KeyData::Ed25519(key) => {
            let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key.0)
                .map_err(|_| OxError::Crypto("invalid Ed25519 public key".into()))?;
            if verifying.is_weak() {
                return Err(OxError::Crypto("weak Ed25519 public key".into()));
            }
            Ok(())
        }
        KeyData::SkEd25519(key) => validate_key_data(&KeyData::Ed25519(*key.public_key())),
        KeyData::Ecdsa(_) | KeyData::SkEcdsaSha2NistP256(_) => Ok(()),
        KeyData::MlDsa44Ed25519(_) => Ok(()),
        KeyData::Certificate(cert) => validate_certificate_keys(cert),
        KeyData::Other(other) => Err(OxError::Crypto(format!(
            "unsupported SSH key algorithm: {}",
            other.algorithm()
        ))),
        other => {
            // Forward compatibility for other ssh-key variants (e.g., MlDsa87P384 when p384 feature is enabled).
            let alg = other.algorithm();
            if matches!(alg, Algorithm::Dsa) {
                return Err(OxError::Crypto(
                    "DSA keys (ssh-dss) are insecure and rejected".into(),
                ));
            }
            if matches!(alg, Algorithm::Other(_)) {
                return Err(OxError::Crypto(format!(
                    "unsupported SSH key algorithm: {alg}"
                )));
            }
            Ok(())
        }
    }
}

/// Validate both the subject public key and the signing CA key of an OpenSSH certificate.
pub fn validate_certificate_keys(cert: &Certificate) -> Result<()> {
    validate_key_data(cert.public_key())
        .map_err(|e| OxError::Crypto(format!("certificate subject key rejected: {e}")))?;
    if cert.signature_key().is_certificate() {
        return Err(OxError::Crypto(
            "certificate CA signing key cannot itself be a certificate".into(),
        ));
    }
    validate_key_data(cert.signature_key())
        .map_err(|e| OxError::Crypto(format!("certificate CA key rejected: {e}")))?;
    Ok(())
}

/// Validate an OpenSSH `PublicKey` (plain key or certificate-wrapped key).
pub fn validate_public_key(pubkey: &PublicKey) -> Result<()> {
    validate_key_data(pubkey.key_data())
}

/// Validate an unencrypted OpenSSH `PrivateKey`.
pub fn validate_private_key(privkey: &PrivateKey) -> Result<()> {
    if privkey.is_encrypted() {
        return Err(OxError::AuthFailed(
            "private key is encrypted and requires a passphrase".into(),
        ));
    }
    match privkey.key_data() {
        KeypairData::Dsa(_) => {
            return Err(OxError::Crypto(
                "DSA private keys (ssh-dss) are insecure and rejected".into(),
            ));
        }
        KeypairData::Encrypted(_) => {
            return Err(OxError::AuthFailed(
                "private key is encrypted and requires a passphrase".into(),
            ));
        }
        KeypairData::Other(other) => {
            return Err(OxError::Crypto(format!(
                "unsupported private key algorithm: {}",
                other.algorithm()
            )));
        }
        _ => {}
    }
    validate_public_key(privkey.public_key())
}
