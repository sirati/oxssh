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
use ssh_key::{Algorithm, Certificate, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig};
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

/// Compute the canonical OpenSSH SHA-256 fingerprint (`SHA256:...`) for `KeyData`.
///
/// For certificates, computes the fingerprint of the underlying subject public key
/// (matching `ssh-keygen -lf` behavior for host/user identity).
pub fn key_data_fingerprint_sha256(key_data: &KeyData) -> String {
    match key_data.certificate() {
        Some(cert) => cert.public_key().fingerprint(HashAlg::Sha256).to_string(),
        None => key_data.fingerprint(HashAlg::Sha256).to_string(),
    }
}

/// Compute the canonical OpenSSH SHA-256 fingerprint (`SHA256:...`) for a `PublicKey`.
pub fn ssh_fingerprint_sha256(pubkey: &PublicKey) -> String {
    key_data_fingerprint_sha256(pubkey.key_data())
}

/// Format an OpenSSH public key or certificate-wrapped `PublicKey` back to OpenSSH single-line form.
pub fn format_openssh_pubkey(pubkey: &PublicKey) -> Result<String> {
    if let Some(cert) = pubkey.key_data().certificate() {
        cert.to_openssh()
            .map_err(|e| OxError::Crypto(format!("failed to encode OpenSSH certificate: {e}")))
    } else {
        pubkey
            .to_openssh()
            .map_err(|e| OxError::Crypto(format!("failed to encode OpenSSH public key: {e}")))
    }
}

/// Parse an OpenSSH public key OR OpenSSH user/host certificate from text,
/// enforcing key algorithm and minimum RSA key size (>= 2048 bits) policy.
///
/// Certificates are returned as a `PublicKey` whose `key_data()` is `KeyData::Certificate(...)`.
pub fn parse_openssh_pubkey(input: &str) -> Result<PublicKey> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(OxError::Crypto("empty OpenSSH public key".into()));
    }
    let first_token = trimmed
        .split_whitespace()
        .next()
        .ok_or_else(|| OxError::Crypto("empty OpenSSH public key".into()))?;

    if Algorithm::new_certificate(first_token).is_ok() {
        let cert = Certificate::from_openssh(trimmed)
            .map_err(|e| OxError::Crypto(format!("invalid OpenSSH certificate: {e}")))?;
        validate_certificate_keys(&cert)?;
        let comment = cert.comment().to_owned();
        Ok(PublicKey::new(KeyData::Certificate(Box::new(cert)), comment))
    } else {
        let pk = PublicKey::from_openssh(trimmed)
            .map_err(|e| OxError::Crypto(format!("invalid OpenSSH public key: {e}")))?;
        validate_public_key(&pk)?;
        Ok(pk)
    }
}

/// Parse an OpenSSH user or host certificate from text, validating both subject and CA keys.
pub fn parse_openssh_certificate(input: &str) -> Result<Certificate> {
    let cert = Certificate::from_openssh(input.trim())
        .map_err(|e| OxError::Crypto(format!("invalid OpenSSH certificate: {e}")))?;
    validate_certificate_keys(&cert)?;
    Ok(cert)
}

/// Read a key through one checked descriptor. Configured identity paths
/// may be symlinks to managed secrets. Internally generated secrets may not.
pub(crate) fn read_key_material(
    path: &Path, limit: u64, private: bool, generated: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        if generated { flags |= OFlags::NOFOLLOW; }
        fs::File::from(open(path, flags, Mode::empty()).map_err(std::io::Error::from)?)
    };
    #[cfg(not(unix))]
    let file = {
        let _ = private;
        if generated && !path.symlink_metadata()?.is_file() {
            return Err(OxError::PermissionDenied("invalid secret file".into()));
        }
        fs::File::open(path)?
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err(OxError::Crypto("invalid key file type or length".into()));
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 || meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(OxError::PermissionDenied(format!(
                "private key must be owned by the current account and accessible only to it: {}",
                path.display()
            )));
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(OxError::Crypto("oversized key material".into()));
    }
    Ok(bytes)
}

fn key_text(path: &Path, private: bool) -> Result<Zeroizing<String>> {
    let bytes = read_key_material(path, 1024 * 1024, private, false)?;
    let pem = std::str::from_utf8(&bytes).map_err(|_| OxError::Crypto("invalid key encoding".into()))?;
    Ok(Zeroizing::new(pem.to_owned()))
}

/// Extract the public component of an encrypted or unencrypted identity.
pub fn identity_public_component(path: &Path) -> Result<PublicKey> {
    let pem = key_text(path, true)?;
    let key = PrivateKey::from_openssh(&*pem)
        .map_err(|_| OxError::Crypto("invalid OpenSSH identity".into()))?;
    validate_public_key(key.public_key())?;
    Ok(key.public_key().clone())
}

/// Read PEM for asynchronous passphrase callbacks without blocking the reactor.
pub async fn read_private_key_text(path: &Path) -> Result<Zeroizing<String>> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || key_text(&path, true)).await
        .map_err(|_| OxError::Crypto("private key reader stopped".into()))?
}

/// Load and validate an OpenSSH public key (or certificate) from `path`.
pub fn load_public_key(path: impl AsRef<Path>) -> Result<PublicKey> {
    let content = key_text(path.as_ref(), false)?;
    parse_openssh_pubkey(&content)
}

/// Load, optionally decrypt, and validate an OpenSSH private key from `path`.
pub fn load_private_key(path: impl AsRef<Path>, passphrase: Option<&str>) -> Result<PrivateKey> {
    let pem = key_text(path.as_ref(), true)?;
    let key = PrivateKey::from_openssh(&*pem)
        .map_err(|e| OxError::Crypto(format!("failed to parse OpenSSH private key: {e}")))?;

    let key = if key.is_encrypted() {
        let pass = passphrase.ok_or_else(|| {
            OxError::AuthFailed("private key is encrypted and no passphrase was provided".into())
        })?;
        key.decrypt(pass)
            .map_err(|e| OxError::AuthFailed(format!("failed to decrypt private key: {e}")))?
    } else {
        key
    };

    validate_private_key(&key)?;
    Ok(key)
}

// ============================================================================
// Domain-separated transcripts & signing / verification
// ============================================================================

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| OxError::Crypto("transcript field exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Build the canonical length-prefixed transcript for TLS-bound public key authentication.
pub fn build_tls_binding_transcript(
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
    username: &str,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(
        AUTH_BINDING_DOMAIN.len() + 32 + host_key_fp.len() + username.len() + 16,
    );
    push_len_prefixed(&mut buf, AUTH_BINDING_DOMAIN.as_bytes())?;
    buf.extend_from_slice(exporter_secret);
    push_len_prefixed(&mut buf, host_key_fp.as_bytes())?;
    push_len_prefixed(&mut buf, username.as_bytes())?;
    Ok(buf)
}

/// Build the exact `SSHSIG` enveloped signed-data bytes for TLS binding, useful when delegating
/// signing to an external signer such as `ssh-agent` or a FIDO2 hardware key.
pub fn tls_binding_signed_data(
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
    username: &str,
) -> Result<Vec<u8>> {
    let transcript = build_tls_binding_transcript(exporter_secret, host_key_fp, username)?;
    SshSig::signed_data(AUTH_BINDING_DOMAIN, HashAlg::Sha512, &transcript)
        .map_err(|e| OxError::Crypto(format!("failed to build SSHSIG signed data: {e}")))
}

/// Assemble an encoded `SSHSIG` TLS-binding blob from a raw [`ssh_key::Signature`] produced
/// by an external signer (such as `ssh-agent`) over [`tls_binding_signed_data`].
pub fn build_tls_binding_sshsig(
    pubkey: &PublicKey,
    signature: ssh_key::Signature,
) -> Result<Vec<u8>> {
    validate_public_key(pubkey)?;
    let sshsig = SshSig::new(
        pubkey.key_data().clone(),
        AUTH_BINDING_DOMAIN,
        HashAlg::Sha512,
        signature,
    )
    .map_err(|e| OxError::Crypto(format!("SSHSIG assembly failed: {e}")))?;
    sshsig
        .encode_vec()
        .map_err(|e| OxError::Crypto(format!("failed to encode SSHSIG: {e}")))
}

/// Sign a TLS-exporter authentication binding using `privkey` with domain separation
/// `"oxssh-v1-auth-binding"`.
///
/// The resulting signature uses OpenSSH's `SSHSIG` envelope format, ensuring it can NEVER be
/// replayed across TLS connections, to different hosts/users, or as a standard OpenSSH login.
pub fn sign_tls_binding(
    privkey: &PrivateKey,
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
    username: &str,
) -> Result<Vec<u8>> {
    let transcript = build_tls_binding_transcript(exporter_secret, host_key_fp, username)?;
    sign_domain_message(privkey, AUTH_BINDING_DOMAIN, &transcript)
}

/// Return a deterministic valid Ed25519 public key used on rejected/parse-error auth paths so
/// cryptographic signature verification work executes uniformly.
pub fn dummy_ed25519_public_key() -> PublicKey {
    let kp = Ed25519Keypair::from_seed(&[0x42u8; 32]);
    PublicKey::from(kp.public)
}

/// Return a validly framed `SSHSIG` blob matching [`dummy_ed25519_public_key`] and
/// `AUTH_BINDING_DOMAIN` with a deliberately invalid 64-byte Ed25519 signature so
/// [`verify_tls_binding`] executes full Ed25519 verification before failing.
pub fn dummy_tls_binding_signature() -> Vec<u8> {
    let pk = dummy_ed25519_public_key();
    let sig = Signature::new(Algorithm::Ed25519, vec![0xA5u8; 64])
        .expect("64-byte Ed25519 dummy signature is structurally valid");
    SshSig::new(
        pk.key_data().clone(),
        AUTH_BINDING_DOMAIN,
        HashAlg::Sha512,
        sig,
    )
    .expect("dummy TLS binding SSHSIG construction")
    .encode_vec()
    .expect("dummy TLS binding SSHSIG encoding")
}

/// Return a validly framed `SSHSIG` blob matching [`dummy_ed25519_public_key`] and
/// `ZERO_RTT_FRESH_DOMAIN` with a deliberately invalid 64-byte Ed25519 signature so
/// [`verify_zero_rtt_fresh`] executes full Ed25519 verification before failing.
pub fn dummy_zero_rtt_fresh_signature() -> Vec<u8> {
    let pk = dummy_ed25519_public_key();
    let sig = Signature::new(Algorithm::Ed25519, vec![0x5Au8; 64])
        .expect("64-byte Ed25519 dummy signature is structurally valid");
    SshSig::new(
        pk.key_data().clone(),
        ZERO_RTT_FRESH_DOMAIN,
        HashAlg::Sha512,
        sig,
    )
    .expect("dummy 0-RTT fresh SSHSIG construction")
    .encode_vec()
    .expect("dummy 0-RTT fresh SSHSIG encoding")
}

/// Constant-time equality for arbitrary-length byte slices using SHA-256 digests and
/// `aws_lc_rs::constant_time::verify_slices_are_equal` (hides slice length differences).
pub fn ct_eq_sha256(a: &[u8], b: &[u8]) -> bool {
    let da = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, a);
    let db = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    aws_lc_rs::constant_time::verify_slices_are_equal(da.as_ref(), db.as_ref()).is_ok()
}

/// Verify a TLS-exporter authentication binding signature against `pubkey`.
pub fn verify_tls_binding(
    pubkey: &PublicKey,
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
    username: &str,
    sig: &[u8],
) -> Result<()> {
    let transcript = build_tls_binding_transcript(exporter_secret, host_key_fp, username)?;
    verify_domain_message(pubkey, AUTH_BINDING_DOMAIN, &transcript, sig)
}

/// Build the canonical transcript for 0-RTT `FreshConnect` client authentication.
pub fn build_zero_rtt_fresh_transcript(
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(ZERO_RTT_FRESH_DOMAIN.len() + 80 + username.len());
    push_len_prefixed(&mut buf, ZERO_RTT_FRESH_DOMAIN.as_bytes())?;
    buf.extend_from_slice(&handshake_id.0);
    buf.push(attempt_idx);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_x25519_pub);
    push_len_prefixed(&mut buf, username.as_bytes())?;
    Ok(buf)
}

/// Sign a 0-RTT `FreshConnect` transcript using `privkey`.
pub fn sign_zero_rtt_fresh(
    privkey: &PrivateKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
) -> Result<Vec<u8>> {
    let transcript = build_zero_rtt_fresh_transcript(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
    )?;
    sign_domain_message(privkey, ZERO_RTT_FRESH_DOMAIN, &transcript)
}

/// Verify a 0-RTT `FreshConnect` signature against `pubkey`.
#[allow(clippy::too_many_arguments)]
pub fn verify_zero_rtt_fresh(
    pubkey: &PublicKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    sig: &[u8],
) -> Result<()> {
    let transcript = build_zero_rtt_fresh_transcript(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
    )?;
    verify_domain_message(pubkey, ZERO_RTT_FRESH_DOMAIN, &transcript, sig)
}

/// Sign an arbitrary message under `domain` using OpenSSH `SSHSIG` framing,
/// supporting Ed25519, RSA >= 2048, ML-DSA, and ECDSA (P-256/P-384/P-521 via aws-lc-rs).
pub(crate) fn sign_domain_message(
    privkey: &PrivateKey,
    domain: &str,
    msg: &[u8],
) -> Result<Vec<u8>> {
    validate_private_key(privkey)?;

    let sshsig = match privkey.key_data() {
        KeypairData::Ecdsa(ecdsa_kp) => {
            let signed_data = SshSig::signed_data(domain, HashAlg::Sha512, msg)
                .map_err(|e| OxError::Crypto(format!("SSHSIG envelope failed: {e}")))?;
            let sig = sign_ecdsa_aws_lc(ecdsa_kp, &signed_data)?;
            SshSig::new(
                privkey.public_key().key_data().clone(),
                domain,
                HashAlg::Sha512,
                sig,
            )
            .map_err(|e| OxError::Crypto(format!("SSHSIG build failed: {e}")))?
        }
        _ => privkey
            .sign(domain, HashAlg::Sha512, msg)
            .map_err(|e| OxError::Crypto(format!("SSH signature generation failed: {e}")))?,
    };

    sshsig
        .encode_vec()
        .map_err(|e| OxError::Crypto(format!("failed to encode SSHSIG: {e}")))
}

/// Verify an `SSHSIG`-encoded domain-separated signature against `pubkey`
/// (extracting the subject key if `pubkey` wraps a `Certificate`).
pub(crate) fn verify_domain_message(
    pubkey: &PublicKey,
    domain: &str,
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    validate_public_key(pubkey)?;

    let mut decoder = Decoder::new(sig)
        .map_err(|e| OxError::AuthFailed(format!("malformed signature blob: {e}")))?;
    let sshsig = SshSig::decode(&mut decoder)
        .map_err(|e| OxError::AuthFailed(format!("failed to decode SSHSIG: {e}")))?;
    let sshsig = decoder
        .finish(sshsig)
        .map_err(|e| OxError::AuthFailed(format!("trailing bytes in signature blob: {e}")))?;

    // Reject weak signature algorithms (DSA, SHA-1 RSA).
    match sshsig.algorithm() {
        Algorithm::Dsa => {
            return Err(OxError::AuthFailed("DSA signatures are rejected".into()));
        }
        Algorithm::Rsa { hash: None } => {
            return Err(OxError::AuthFailed(
                "legacy SHA-1 RSA signatures (ssh-rsa) are rejected".into(),
            ));
        }
        _ => {}
    }

    let subject_key_data = match pubkey.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => pubkey.key_data(),
    };

    if subject_key_data != sshsig.public_key() {
        return Err(OxError::AuthFailed(
            "signature public key does not match expected key".into(),
        ));
    }
    if sshsig.namespace() != domain {
        return Err(OxError::AuthFailed(format!(
            "signature domain mismatch: expected {domain}, got {}",
            sshsig.namespace()
        )));
    }

    match subject_key_data {
        KeyData::Ecdsa(ecdsa_pub) => {
            let signed_data = SshSig::signed_data(domain, sshsig.hash_alg(), msg)
                .map_err(|e| OxError::AuthFailed(format!("SSHSIG envelope failed: {e}")))?;
            verify_ecdsa_aws_lc(ecdsa_pub, &signed_data, sshsig.signature())
        }
        _ => {
            let subject_pk = PublicKey::from(subject_key_data.clone());
            subject_pk
                .verify(domain, msg, &sshsig)
                .map_err(|_| OxError::AuthFailed("SSH signature verification failed".into()))
        }
    }
}

/// Verify an OpenSSH certificate's CA signature and validity window at `now_unix`,
/// supporting ECDSA CAs via `aws-lc-rs` even when `ssh-key`'s optional RustCrypto curve
/// crates are not enabled.
pub(crate) fn verify_certificate_signature_and_validity(
    cert: &Certificate,
    now_unix: u64,
    trusted_ca_fps: &[ssh_key::Fingerprint],
) -> Result<()> {
    validate_certificate_keys(cert)?;

    let ca_fp = cert.signature_key().fingerprint(HashAlg::Sha256);
    if !trusted_ca_fps.iter().any(|fp| fp == &ca_fp) {
        return Err(OxError::AuthFailed(
            "certificate signing CA is not trusted".into(),
        ));
    }

    if !(cert.valid_after() <= now_unix && now_unix < cert.valid_before()) {
        return Err(OxError::AuthFailed(format!(
            "certificate is outside validity window ({}..{}, now={now_unix})",
            cert.valid_after(),
            cert.valid_before()
        )));
    }

    // Reject weak CA signature algorithms (DSA or legacy SHA-1 RSA).
    match cert.signature().algorithm() {
        Algorithm::Dsa => {
            return Err(OxError::AuthFailed("DSA CA signatures are rejected".into()));
        }
        Algorithm::Rsa { hash: None } => {
            return Err(OxError::AuthFailed(
                "legacy SHA-1 RSA CA signatures are rejected".into(),
            ));
        }
        _ => {}
    }

    match cert.signature_key() {
        KeyData::Ecdsa(ecdsa_ca) => {
            let full_bytes = cert
                .to_bytes()
                .map_err(|e| OxError::Crypto(format!("failed to serialize certificate: {e}")))?;
            let sig_prefixed_len = cert
                .signature()
                .encoded_len_prefixed()
                .map_err(|e| OxError::Crypto(format!("failed to size certificate sig: {e}")))?;
            if sig_prefixed_len > full_bytes.len() {
                return Err(OxError::AuthFailed("malformed certificate signature".into()));
            }
            let tbs = &full_bytes[..full_bytes.len() - sig_prefixed_len];
            verify_ecdsa_aws_lc(ecdsa_ca, tbs, cert.signature())
        }
        _ => cert
            .validate_at(now_unix, trusted_ca_fps)
            .map_err(|_| OxError::AuthFailed("certificate CA signature verification failed".into())),
    }
}

// ============================================================================
// aws-lc-rs ECDSA signing & verification (P-256 / P-384 / P-521)
// ============================================================================

fn ecdsa_field_size(curve: EcdsaCurve) -> usize {
    match curve {
        EcdsaCurve::NistP256 => 32,
        EcdsaCurve::NistP384 => 48,
        EcdsaCurve::NistP521 => 66,
    }
}

pub(crate) fn sign_ecdsa_aws_lc(kp: &EcdsaKeypair, msg: &[u8]) -> Result<Signature> {
    let (alg, curve, priv_bytes, pub_bytes) = match kp {
        EcdsaKeypair::NistP256 { public, private } => (
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            EcdsaCurve::NistP256,
            private.as_slice(),
            public.as_bytes(),
        ),
        EcdsaKeypair::NistP384 { public, private } => (
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            EcdsaCurve::NistP384,
            private.as_slice(),
            public.as_bytes(),
        ),
        EcdsaKeypair::NistP521 { public, private } => (
            &ECDSA_P521_SHA512_FIXED_SIGNING,
            EcdsaCurve::NistP521,
            private.as_slice(),
            public.as_bytes(),
        ),
    };

    let aws_kp = AwsEcdsaKeyPair::from_private_key_and_public_key(alg, priv_bytes, pub_bytes)
        .map_err(|e| OxError::Crypto(format!("invalid ECDSA keypair: {e}")))?;
    let rng = SystemRandom::new();
    let fixed_sig = aws_kp
        .sign(&rng, msg)
        .map_err(|_| OxError::Crypto("ECDSA signing failed".into()))?;

    let field_len = ecdsa_field_size(curve);
    let raw = fixed_sig.as_ref();
    if raw.len() != field_len * 2 {
        return Err(OxError::Crypto(
            "unexpected ECDSA fixed signature length".into(),
        ));
    }

    let r = MpintRef::from_bytes(&raw[..field_len])
        .map_err(|e| OxError::Crypto(format!("ECDSA r encode failed: {e}")))?;
    let s = MpintRef::from_bytes(&raw[field_len..])
        .map_err(|e| OxError::Crypto(format!("ECDSA s encode failed: {e}")))?;

    let mut ssh_sig_data = Vec::with_capacity(field_len * 2 + 10);
    r.encode(&mut ssh_sig_data)
        .map_err(|e| OxError::Crypto(format!("ECDSA r write failed: {e}")))?;
    s.encode(&mut ssh_sig_data)
        .map_err(|e| OxError::Crypto(format!("ECDSA s write failed: {e}")))?;

    Signature::new(Algorithm::Ecdsa { curve }, ssh_sig_data)
        .map_err(|e| OxError::Crypto(format!("failed to construct SSH ECDSA signature: {e}")))
}

pub(crate) fn verify_ecdsa_aws_lc(pub_key: &EcdsaPublicKey, msg: &[u8], sig: &Signature) -> Result<()> {
    let curve = pub_key.curve();
    if sig.algorithm() != (Algorithm::Ecdsa { curve }) {
        return Err(OxError::AuthFailed(
            "ECDSA signature algorithm does not match key curve".into(),
        ));
    }

    let field_len = ecdsa_field_size(curve);
    let mut decoder = Decoder::new(sig.as_bytes())
        .map_err(|e| OxError::AuthFailed(format!("malformed ECDSA signature: {e}")))?;
    let r = Mpint::decode(&mut decoder)
        .map_err(|e| OxError::AuthFailed(format!("malformed ECDSA r component: {e}")))?;
    let s = Mpint::decode(&mut decoder)
        .map_err(|e| OxError::AuthFailed(format!("malformed ECDSA s component: {e}")))?;
    decoder
        .finish(())
        .map_err(|e| OxError::AuthFailed(format!("trailing bytes in ECDSA signature: {e}")))?;

    let r_bytes = r.as_bytes();
    let s_bytes = s.as_bytes();
    if r_bytes.is_empty()
        || s_bytes.is_empty()
        || r_bytes.len() > field_len
        || s_bytes.len() > field_len
    {
        return Err(OxError::AuthFailed(
            "ECDSA signature scalar out of range for curve".into(),
        ));
    }

    let mut fixed = vec![0u8; field_len * 2];
    fixed[field_len - r_bytes.len()..field_len].copy_from_slice(r_bytes);
    fixed[2 * field_len - s_bytes.len()..].copy_from_slice(s_bytes);

    let alg = match curve {
        EcdsaCurve::NistP256 => &ECDSA_P256_SHA256_FIXED,
        EcdsaCurve::NistP384 => &ECDSA_P384_SHA384_FIXED,
        EcdsaCurve::NistP521 => &ECDSA_P521_SHA512_FIXED,
    };

    UnparsedPublicKey::new(alg, pub_key.as_sec1_bytes())
        .verify(msg, &fixed)
        .map_err(|_| OxError::AuthFailed("ECDSA signature verification failed".into()))
}

// ============================================================================
// Atomic secret file persistence (0600 on Unix, portable on Windows)
// ============================================================================

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    persist_file_atomic(path, bytes, secret, true).map(|_| ())
}

/// Publish a complete key without replacing a concurrent creator's key.
/// Returns false when the destination already exists.
pub(crate) fn create_secret_atomic(path: &Path, bytes: &[u8]) -> Result<bool> {
    persist_file_atomic(path, bytes, true, false)
}

fn persist_file_atomic(path: &Path, bytes: &[u8], secret: bool, replace: bool) -> Result<bool> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("oxssh");
    let tmp_name = format!(".{file_name}.{}.tmp", hex::encode(suffix));
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| std::path::PathBuf::from(&tmp_name));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;

    let mut file = opts.open(&tmp_path)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(file);

    if !replace {
        // Link the synced inode in one step without overwriting an existing file.
        let result = fs::hard_link(&tmp_path, path);
        fs::remove_file(&tmp_path)?;
        return match result {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        };
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(true)
}

fn write_private_key_atomic(path: &Path, private_key: &PrivateKey) -> Result<bool> {
    let pem = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| OxError::Crypto(format!("failed to encode OpenSSH private key: {e}")))?;
    create_secret_atomic(path, pem.as_bytes())
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn rejects_small_order_ed25519_keys() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        for bytes in [identity, [0; 32]] {
            let key = ssh_key::public::Ed25519PublicKey(bytes);
            assert!(validate_key_data(&KeyData::Ed25519(key)).is_err());
            let sk = ssh_key::public::SkEd25519::new(key, "ssh:");
            assert!(validate_key_data(&KeyData::SkEd25519(sk)).is_err());
        }
    }

    #[test]
    fn secret_creation_never_replaces_existing_key() {
        let dir = unique_temp_dir("key-create");
        let path = dir.join("key");
        assert!(create_secret_atomic(&path, b"first").unwrap());
        assert!(!create_secret_atomic(&path, b"second").unwrap());
        assert_eq!(fs::read(path).unwrap(), b"first");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_host_key_creation_returns_one_identity() {
        let dir = unique_temp_dir("concurrent-host");
        let path = dir.join("host");
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| {
                    barrier.wait();
                    HostKeyPair::load_or_generate(&path).unwrap()
                }))
                .collect();
            let keys: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            let persisted = HostKeyPair::load(&path, None).unwrap();
            for key in keys {
                assert_eq!(key.public_key(), persisted.public_key());
            }
            assert_eq!(load_public_key(dir.join("host.pub")).unwrap(), *persisted.public_key());
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn host_key_load_or_generate_persists_with_0600_and_deterministic_x25519() {
        let dir = unique_temp_dir("hostkey");
        let path = dir.join("ssh_host_ed25519_key");

        let hk1 = HostKeyPair::load_or_generate(&path).unwrap();
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reloading yields identical fingerprint and deterministic X25519 keypair.
        let hk2 = HostKeyPair::load_or_generate(&path).unwrap();
        assert_eq!(hk1.fingerprint_sha256(), hk2.fingerprint_sha256());
        assert_eq!(hk1.x25519_public_bytes(), hk2.x25519_public_bytes());
        assert_eq!(hk1.x25519_secret_bytes(), hk2.x25519_secret_bytes());

        // Round-trip 0-RTT envelope with derived X25519 pair!
        let pt = ZeroRttPlaintext {
            handshake_id: HandshakeId([7u8; 16]),
            attempt_idx: 0,
            timestamp_ms: 1_700_000_000_000,
            client_nonce: [9u8; 16],
            username: "alice".into(),
            intent: ZeroRttIntent::FreshConnect {
                public_key_openssh: hk1.openssh_public_key().unwrap(),
                signature_blob: vec![1, 2, 3],
                initial_command: Some("uptime".into()),
                pty: None,
            },
        };
        let env = seal_zero_rtt(&pt, &hk1.x25519_public_bytes()).unwrap();
        let opened = open_zero_rtt(&env, hk2.x25519_secret_bytes()).unwrap();
        assert_eq!(opened, pt);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_binding_sign_verify_and_anti_replay() {
        let mut rng = UnwrapErr(SysRng);
        let privkey = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let pubkey = privkey.public_key();
        let exporter = [0x42u8; 32];
        let fp = "SHA256:abcdef1234567890";

        let sig = sign_tls_binding(&privkey, &exporter, fp, "alice").unwrap();
        verify_tls_binding(pubkey, &exporter, fp, "alice", &sig).unwrap();

        // Different exporter secret MUST fail (cross-connection replay).
        let mut other_exporter = exporter;
        other_exporter[0] ^= 0xff;
        assert!(verify_tls_binding(pubkey, &other_exporter, fp, "alice", &sig).is_err());

        // Different host fingerprint MUST fail (MITM relay).
        assert!(verify_tls_binding(pubkey, &exporter, "SHA256:other", "alice", &sig).is_err());

        // Different username MUST fail.
        assert!(verify_tls_binding(pubkey, &exporter, fp, "bob", &sig).is_err());

        // Different key MUST fail.
        let other_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        assert!(verify_tls_binding(other_key.public_key(), &exporter, fp, "alice", &sig).is_err());
    }

    #[test]
    fn zero_rtt_fresh_sign_verify_and_tamper_rejection() {
        let mut rng = UnwrapErr(SysRng);
        let privkey = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let pubkey = privkey.public_key();
        let hid = HandshakeId([0x11u8; 16]);
        let nonce = [0x22u8; 16];
        let srv_pub = [0x33u8; 32];
        let ts = 1_700_000_123_456u64;

        let sig = sign_zero_rtt_fresh(&privkey, hid, 0, ts, &nonce, &srv_pub, "alice").unwrap();
        verify_zero_rtt_fresh(pubkey, hid, 0, ts, &nonce, &srv_pub, "alice", &sig).unwrap();

        // Wrong attempt_idx fails.
        assert!(verify_zero_rtt_fresh(pubkey, hid, 1, ts, &nonce, &srv_pub, "alice", &sig).is_err());
        // Wrong server X25519 pubkey fails.
        assert!(
            verify_zero_rtt_fresh(pubkey, hid, 0, ts, &nonce, &[0x44u8; 32], "alice", &sig).is_err()
        );
        // Wrong timestamp fails.
        assert!(
            verify_zero_rtt_fresh(pubkey, hid, 0, ts + 1, &nonce, &srv_pub, "alice", &sig).is_err()
        );
    }

    #[test]
    fn rejects_dsa_and_rsa_below_2048() {
        // Construct a synthetic DSA public key and ensure validation rejects it.
        let dsa_pk = ssh_key::public::DsaPublicKey::new(
            Mpint::from_bytes(&[1u8; 128]).unwrap(),
            Mpint::from_bytes(&[1u8; 20]).unwrap(),
            Mpint::from_bytes(&[2u8; 128]).unwrap(),
            Mpint::from_bytes(&[3u8; 128]).unwrap(),
        )
        .unwrap();
        let dsa_openssh = PublicKey::from(KeyData::Dsa(dsa_pk)).to_openssh().unwrap();
        assert!(parse_openssh_pubkey(&dsa_openssh).is_err());

        // Construct a 1024-bit RSA public key and ensure validation rejects it.
        let mut n_1024 = vec![0x80u8; 128]; // 128 * 8 = 1024 bits
        n_1024[127] = 0x01;
        let rsa_1024 =
            RsaPublicKey::new(Mpint::from_bytes(&[1, 0, 1]).unwrap(), Mpint::from_bytes(&n_1024).unwrap())
                .unwrap();
        assert_eq!(rsa_modulus_bits(&rsa_1024), 1024);
        let rsa_1024_openssh = PublicKey::from(KeyData::Rsa(rsa_1024)).to_openssh().unwrap();
        assert!(parse_openssh_pubkey(&rsa_1024_openssh).is_err());

        // Construct a 2048-bit RSA public key and ensure validation accepts it.
        let mut n_2048 = vec![0x80u8; 256]; // 256 * 8 = 2048 bits
        n_2048[255] = 0x01;
        let rsa_2048 =
            RsaPublicKey::new(Mpint::from_bytes(&[1, 0, 1]).unwrap(), Mpint::from_bytes(&n_2048).unwrap())
                .unwrap();
        assert_eq!(rsa_modulus_bits(&rsa_2048), 2048);
        let rsa_2048_openssh = PublicKey::from(KeyData::Rsa(rsa_2048)).to_openssh().unwrap();
        assert!(parse_openssh_pubkey(&rsa_2048_openssh).is_ok());
    }

    #[test]
    fn supports_rsa_2048_and_mldsa44_ed25519_and_ecdsa_p256_sign_verify() {
        let mut rng = UnwrapErr(SysRng);

        // RSA 2048
        let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
        let rsa_priv = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-test").unwrap();
        let sig = sign_tls_binding(&rsa_priv, &[1u8; 32], "SHA256:fp", "alice").unwrap();
        verify_tls_binding(rsa_priv.public_key(), &[1u8; 32], "SHA256:fp", "alice", &sig).unwrap();

        // ML-DSA44-Ed25519 composite PQ key
        let pq_priv = PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap();
        let pq_pub_str = pq_priv.public_key().to_openssh().unwrap();
        let pq_pub = parse_openssh_pubkey(&pq_pub_str).unwrap();
        let pq_sig = sign_tls_binding(&pq_priv, &[2u8; 32], "SHA256:fp", "alice").unwrap();
        verify_tls_binding(&pq_pub, &[2u8; 32], "SHA256:fp", "alice", &pq_sig).unwrap();

        // ECDSA P-256, P-384, and P-521 via aws-lc-rs
        let aws_p256 = AwsEcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let priv256: [u8; 32] = aws_p256.private_key().as_be_bytes().unwrap().as_ref().try_into().unwrap();
        let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
            EcdsaPublicKey::NistP256(p) => p,
            _ => unreachable!(),
        };
        let ec256_priv = PrivateKey::new(
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
                public: pub256,
                private: EcdsaPrivateKey::from(priv256),
            }),
            "p256",
        )
        .unwrap();
        let sig256 = sign_tls_binding(&ec256_priv, &[3u8; 32], "SHA256:fp", "alice").unwrap();
        verify_tls_binding(ec256_priv.public_key(), &[3u8; 32], "SHA256:fp", "alice", &sig256).unwrap();

        let aws_p384 = AwsEcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let priv384: [u8; 48] = aws_p384.private_key().as_be_bytes().unwrap().as_ref().try_into().unwrap();
        let pub384 = match EcdsaPublicKey::from_sec1_bytes(aws_p384.public_key().as_ref()).unwrap() {
            EcdsaPublicKey::NistP384(p) => p,
            _ => unreachable!(),
        };
        let ec384_priv = PrivateKey::new(
            KeypairData::Ecdsa(EcdsaKeypair::NistP384 {
                public: pub384,
                private: EcdsaPrivateKey::from(priv384),
            }),
            "p384",
        )
        .unwrap();
        let sig384 = sign_tls_binding(&ec384_priv, &[4u8; 32], "SHA256:fp", "alice").unwrap();
        verify_tls_binding(ec384_priv.public_key(), &[4u8; 32], "SHA256:fp", "alice", &sig384).unwrap();

        let aws_p521 = AwsEcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING).unwrap();
        let priv521_raw = aws_p521.private_key().as_be_bytes().unwrap();
        let mut priv521 = [0u8; 66];
        let src = priv521_raw.as_ref();
        priv521[66 - src.len()..].copy_from_slice(src);
        let pub521 = match EcdsaPublicKey::from_sec1_bytes(aws_p521.public_key().as_ref()).unwrap() {
            EcdsaPublicKey::NistP521(p) => p,
            _ => unreachable!(),
        };
        let ec521_priv = PrivateKey::new(
            KeypairData::Ecdsa(EcdsaKeypair::NistP521 {
                public: pub521,
                private: EcdsaPrivateKey::from(priv521),
            }),
            "p521",
        )
        .unwrap();
        let sig521 = sign_tls_binding(&ec521_priv, &[5u8; 32], "SHA256:fp", "alice").unwrap();
        verify_tls_binding(ec521_priv.public_key(), &[5u8; 32], "SHA256:fp", "alice", &sig521).unwrap();
    }

    #[test]
    fn parse_and_verify_openssh_certificate_roundtrip() {
        let mut rng = UnwrapErr(SysRng);
        let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();

        let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rng,
            user_key.public_key().key_data().clone(),
            100,
            200,
        )
        .unwrap();
        builder
            .cert_type(CertType::User)
            .unwrap()
            .valid_principal("alice")
            .unwrap();
        let cert = builder.sign(&ca_key).unwrap();
        let cert_openssh = cert.to_openssh().unwrap();

        let parsed = parse_openssh_pubkey(&cert_openssh).unwrap();
        assert!(parsed.key_data().is_certificate());
        assert_eq!(format_openssh_pubkey(&parsed).unwrap(), cert_openssh);

        // TLS binding signature created by the subject private key verifies against the parsed cert PublicKey.
        let sig = sign_tls_binding(&user_key, &[9u8; 32], "SHA256:host", "alice").unwrap();
        verify_tls_binding(&parsed, &[9u8; 32], "SHA256:host", "alice", &sig).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_keys_require_owner_only_access_and_generated_secrets_reject_links() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_temp_dir("private-modes");
        let path = dir.join("secret");
        assert!(create_secret_atomic(&path, b"private").unwrap());
        let alias = dir.join("alias");
        symlink(&path, &alias).unwrap();
        assert!(read_key_material(&alias, 32, true, true).is_err());
        assert!(read_key_material(&alias, 32, true, false).is_ok());
        assert!(read_key_material(&path, 4, true, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(key_text(&path, true).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_encrypted_private_key_with_passphrase() {
        let dir = unique_temp_dir("enc-key");
        let path = dir.join("id_ed25519");

        let mut rng = UnwrapErr(SysRng);
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let enc = key.encrypt(&mut SysRng, "correct-horse-battery").unwrap();
        write_private_key_atomic(&path, &enc).unwrap();

        // Missing passphrase rejected.
        assert!(load_private_key(&path, None).is_err());
        // Wrong passphrase rejected.
        assert!(load_private_key(&path, Some("wrong")).is_err());
        // Correct passphrase succeeds.
        let loaded = load_private_key(&path, Some("correct-horse-battery")).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());

        let _ = fs::remove_dir_all(&dir);
    }
}
