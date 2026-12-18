use super::*;

pub(super) async fn load_client_private_key(
    path: &Path,
    passphrase_provider: Option<&PassphraseCallback>,
    batch_mode: bool,
) -> Result<PrivateKey> {
    let pem = oxssh_crypto::read_private_key_text(path).await?;

    // First try OpenSSH private key format directly (covers Ed25519, ECDSA, RSA, ML-DSA).
    if let Ok(key) = PrivateKey::from_openssh(&*pem) {
        let decrypted = if key.is_encrypted() {
            if batch_mode {
                return Err(OxError::AuthFailed(format!(
                    "key {} is encrypted and BatchMode is enabled",
                    path.display()
                )));
            }
            let provider = passphrase_provider.ok_or_else(|| {
                OxError::AuthFailed(format!(
                    "key {} is encrypted and no passphrase provider is configured",
                    path.display()
                ))
            })?;
            let pass = provider(path.to_path_buf()).await.ok_or_else(|| {
                OxError::AuthFailed(format!("passphrase entry cancelled for {}", path.display()))
            })?;
            key.decrypt(&*pass).map_err(|e| {
                OxError::AuthFailed(format!("failed to decrypt key {}: {e}", path.display()))
            })?
        } else {
            key
        };
        validate_private_key(&decrypted)?;
        return Ok(decrypted);
    }

    // Fallback: PKCS#1 / PKCS#8 PEM via russh::keys::decode_secret_key.
    match russh::keys::decode_secret_key(&pem, None) {
        Ok(key) => {
            validate_private_key(&key)?;
            Ok(key)
        }
        Err(russh::keys::Error::KeyIsEncrypted) => {
            if batch_mode {
                return Err(OxError::AuthFailed(format!(
                    "key {} is encrypted and BatchMode is enabled",
                    path.display()
                )));
            }
            let provider = passphrase_provider.ok_or_else(|| {
                OxError::AuthFailed(format!(
                    "key {} is encrypted and no passphrase provider is configured",
                    path.display()
                ))
            })?;
            let pass = provider(path.to_path_buf()).await.ok_or_else(|| {
                OxError::AuthFailed(format!("passphrase entry cancelled for {}", path.display()))
            })?;
            let key = russh::keys::decode_secret_key(&pem, Some(&*pass)).map_err(|e| {
                OxError::AuthFailed(format!("failed to decrypt key {}: {e}", path.display()))
            })?;
            validate_private_key(&key)?;
            Ok(key)
        }
        Err(e) => Err(OxError::Crypto(format!(
            "failed to parse private key {}: {e}",
            path.display()
        ))),
    }
}

pub(super) fn load_identity_public_key(path: &Path) -> Option<PublicKey> {
    let mut pub_os = path.as_os_str().to_os_string();
    pub_os.push(".pub");
    let pub_path = PathBuf::from(pub_os);
    if let Ok(pk) = oxssh_crypto::keys::load_public_key(&pub_path) {
        return Some(pk);
    }
    if let Ok(pk) = oxssh_crypto::keys::load_public_key(path) {
        return Some(pk);
    }
    // Public material is also embedded in encrypted OpenSSH private keys.
    if let Ok(pk) = oxssh_crypto::keys::identity_public_component(path) {
        return Some(pk);
    }
    if let Ok(sk) = oxssh_crypto::keys::load_private_key(path, None) {
        return Some(sk.public_key().clone());
    }
    None
}

pub(super) fn load_filter_public_keys(
    in_memory: &[InMemoryIdentity],
    identity_files: &[PathBuf],
) -> Vec<PublicKey> {
    let mut out = Vec::new();
    for ident in in_memory {
        out.push(ident.private_key.public_key().clone());
    }
    for path in identity_files {
        if let Some(pk) = load_identity_public_key(path) {
            out.push(pk);
        }
    }
    out
}

pub(super) fn load_certificate_files(paths: &[PathBuf]) -> Vec<Certificate> {
    let mut certs = Vec::new();
    for path in paths {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(cert) = parse_openssh_certificate(&text)
        {
            certs.push(cert);
        }
    }
    certs
}

pub(super) fn find_matching_certificate(
    key_path: &Path,
    pubkey: &PublicKey,
    explicit_certs: &[Certificate],
) -> Option<Certificate> {
    for cert in explicit_certs {
        if cert.public_key() == pubkey.key_data() && cert.cert_type().is_user() {
            return Some(cert.clone());
        }
    }
    let mut cert_os = key_path.as_os_str().to_os_string();
    cert_os.push("-cert.pub");
    let companion = PathBuf::from(cert_os);
    if let Ok(text) = std::fs::read_to_string(&companion)
        && let Ok(cert) = parse_openssh_certificate(&text)
        && cert.public_key() == pubkey.key_data()
        && cert.cert_type().is_user()
    {
        return Some(cert);
    }
    None
}
