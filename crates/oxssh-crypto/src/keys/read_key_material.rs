use super::*;

mod private;
pub use private::load_private_key_with_prompt;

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
        Ok(PublicKey::new(
            KeyData::Certificate(Box::new(cert)),
            comment,
        ))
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
    path: &Path,
    limit: u64,
    private: bool,
    generated: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        if generated {
            flags |= OFlags::NOFOLLOW;
        }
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

pub(super) fn key_text(path: &Path, private: bool) -> Result<Zeroizing<String>> {
    let bytes = read_key_material(path, 1024 * 1024, private, false)?;
    let pem =
        std::str::from_utf8(&bytes).map_err(|_| OxError::Crypto("invalid key encoding".into()))?;
    Ok(Zeroizing::new(pem.to_owned()))
}

/// Extract the public component of an encrypted OpenSSH identity, or
/// any supported unencrypted identity.
pub fn identity_public_component(path: &Path) -> Result<PublicKey> {
    private::Identity::parse(key_text(path, true)?)?.public()
}

/// Read PEM for asynchronous passphrase callbacks without blocking the reactor.
pub async fn read_private_key_text(path: &Path) -> Result<Zeroizing<String>> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || key_text(&path, true))
        .await
        .map_err(|_| OxError::Crypto("private key reader stopped".into()))?
}

/// Load a certificate via the same bounded, regular-file reader as public keys.
pub fn load_openssh_certificate(path: impl AsRef<Path>) -> Result<Certificate> {
    parse_openssh_certificate(&key_text(path.as_ref(), false)?)
}

/// A companion certificate can never select a different signing identity.
pub fn matching_identity_certificate(
    path: &Path,
    key: &PublicKey,
    explicit: &[Certificate],
) -> Option<Certificate> {
    let matches = |c: &Certificate| c.cert_type().is_user() && c.public_key() == key.key_data();
    if let Some(cert) = explicit.iter().find(|c| matches(c)) {
        return Some(cert.clone());
    }
    let mut companion = path.as_os_str().to_os_string();
    companion.push("-cert.pub");
    load_openssh_certificate(companion).ok().filter(matches)
}

/// Load and validate an OpenSSH public key (or certificate) from `path`.
pub fn load_public_key(path: impl AsRef<Path>) -> Result<PublicKey> {
    let content = key_text(path.as_ref(), false)?;
    parse_openssh_pubkey(&content)
}

/// Load and validate an OpenSSH, PKCS#1 RSA, SEC1 EC or PKCS#8 private key.
pub fn load_private_key(path: impl AsRef<Path>, passphrase: Option<&str>) -> Result<PrivateKey> {
    private::Identity::parse(key_text(path.as_ref(), true)?)?.unlock(passphrase)
}

// ============================================================================
// Domain-separated transcripts & signing / verification
// ============================================================================

pub(super) fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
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
