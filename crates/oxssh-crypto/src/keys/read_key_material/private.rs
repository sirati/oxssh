//! Shared parsing for host keys and identities. Decode from the same
//! permission-checked bytes even if an asynchronous prompt is required.
use super::*;
use std::future::Future;

mod pem;
#[cfg(test)]
mod tests;

pub(super) enum Identity {
    OpenSsh(Box<PrivateKey>),
    Pem(pem::KeyFile),
    Putty(Zeroizing<String>),
}

impl Identity {
    pub(super) fn parse(text: Zeroizing<String>) -> Result<Self> {
        let trimmed = text.trim();
        if trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
            let key = PrivateKey::from_openssh(trimmed)
                .map_err(|_| OxError::Crypto("invalid OpenSSH private key".into()))?;
            return Ok(Self::OpenSsh(Box::new(key)));
        }
        // Preserve the SSH2 client's existing PuTTY import support.
        if trimmed.starts_with("PuTTY-User-Key-File-") {
            return Ok(Self::Putty(text));
        }
        pem::KeyFile::parse(trimmed).map(Self::Pem)
    }

    fn encrypted(&self) -> bool {
        match self {
            Self::OpenSsh(key) => key.is_encrypted(),
            Self::Pem(file) => file.encrypted(),
            Self::Putty(text) => text.lines().any(|line| {
                line.strip_prefix("Encryption: ")
                    .is_some_and(|algo| algo != "none")
            }),
        }
    }

    pub(super) fn public(self) -> Result<PublicKey> {
        if let Self::OpenSsh(key) = self {
            validate_public_key(key.public_key())?;
            return Ok(key.public_key().clone());
        }
        Ok(self.unlock(None)?.public_key().clone())
    }

    pub(super) fn unlock(self, passphrase: Option<&str>) -> Result<PrivateKey> {
        let pass = if self.encrypted() {
            Some(passphrase.ok_or_else(|| {
                OxError::AuthFailed("encrypted private key requires a passphrase".into())
            })?)
        } else {
            None
        };
        let key = match self {
            Self::OpenSsh(key) => match pass {
                Some(password) => key.decrypt(password).map_err(|_| decryption_failed())?,
                None => *key,
            },
            Self::Pem(file) => file.decode(pass)?,
            Self::Putty(text) => PrivateKey::from_ppk(text.trim(), pass.map(str::to_owned))
                .map_err(|_| OxError::Crypto("invalid or locked PuTTY private key".into()))?,
        };
        validate_private_key(&key)?;
        Ok(key)
    }
}

fn decryption_failed() -> OxError {
    OxError::AuthFailed("private key decryption failed".into())
}

/// Load an identity without blocking the async runtime on file I/O or KDF
/// work. Request the passphrase once, only for encrypted material.
pub async fn load_private_key_with_prompt<F, Fut>(path: &Path, prompt: F) -> Result<PrivateKey>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Zeroizing<String>>>,
{
    let path = path.to_owned();
    let identity = tokio::task::spawn_blocking(move || Identity::parse(key_text(&path, true)?))
        .await
        .map_err(|_| OxError::Crypto("private key reader stopped".into()))??;
    let passphrase = if identity.encrypted() {
        Some(prompt().await?)
    } else {
        None
    };
    tokio::task::spawn_blocking(move || identity.unlock(passphrase.as_ref().map(|p| p.as_str())))
        .await
        .map_err(|_| OxError::Crypto("private key decoder stopped".into()))?
}
