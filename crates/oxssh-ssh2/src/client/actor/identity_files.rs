use super::*;

pub(super) async fn load_client_private_key(
    path: &Path,
    passphrase_provider: Option<&PassphraseCallback>,
    batch_mode: bool,
) -> Result<PrivateKey> {
    oxssh_crypto::load_private_key_with_prompt(path, || async {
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
        provider(path.to_path_buf()).await.ok_or_else(|| {
            OxError::AuthFailed(format!("passphrase entry cancelled for {}", path.display()))
        })
    })
    .await
}

pub(super) use oxssh_crypto::identity_public_key as load_identity_public_key;

pub(super) fn load_filter_public_keys(
    in_memory: &[InMemoryIdentity],
    identity_files: &[PathBuf],
) -> Vec<PublicKey> {
    let mut out = Vec::new();
    for ident in in_memory {
        out.push(ident.private_key.public_key().clone());
    }
    out.extend(oxssh_crypto::configured_public_keys(identity_files));
    out
}

pub(super) fn load_certificate_files(paths: &[PathBuf]) -> Vec<Certificate> {
    paths
        .iter()
        .filter_map(|path| oxssh_crypto::load_openssh_certificate(path).ok())
        .collect()
}

pub(super) fn find_matching_certificate(
    key_path: &Path,
    pubkey: &PublicKey,
    explicit_certs: &[Certificate],
) -> Option<Certificate> {
    oxssh_crypto::matching_identity_certificate(key_path, pubkey, explicit_certs)
}
