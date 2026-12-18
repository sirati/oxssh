use super::*;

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

pub(crate) fn verify_ecdsa_aws_lc(
    pub_key: &EcdsaPublicKey,
    msg: &[u8],
    sig: &Signature,
) -> Result<()> {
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

pub(super) fn persist_file_atomic(
    path: &Path,
    bytes: &[u8],
    secret: bool,
    replace: bool,
) -> Result<bool> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("oxssh");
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

pub(super) fn write_private_key_atomic(path: &Path, private_key: &PrivateKey) -> Result<bool> {
    let pem = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| OxError::Crypto(format!("failed to encode OpenSSH private key: {e}")))?;
    create_secret_atomic(path, pem.as_bytes())
}
