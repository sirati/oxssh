use super::*;

impl ServerChallengePool {
    pub(super) fn sweep_expired_claimed(&mut self) {
        let window = self.config.sibling_window;
        let expired_ids: Vec<[u8; 16]> = self
            .records
            .iter()
            .filter_map(|(&id, rec)| match rec.state {
                ChallengeState::Unused => None,
                ChallengeState::Claimed { claimed_at, .. } if claimed_at.elapsed() >= window => {
                    Some(id)
                }
                ChallengeState::Claimed { .. } => None,
            })
            .collect();
        let mut removed = 0usize;
        for id in expired_ids {
            if self.remove_record(&id).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.total_burned = self.total_burned.saturating_add(removed as u64);
        }
    }

    pub(super) fn handle_revoke_user(&mut self, username: &str) -> Result<usize> {
        let revoked_ids: Vec<[u8; 16]> = self
            .records
            .iter()
            .filter_map(|(&id, rec)| (rec.username == username).then_some(id))
            .collect();
        let mut removed = 0usize;
        for id in revoked_ids {
            if self.remove_record(&id).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.total_burned = self.total_burned.saturating_add(removed as u64);
        }
        // Retry even if a previous failed flush already removed the records in RAM.
        self.persist_vault()?;
        Ok(removed)
    }

    pub(super) fn handle_revoke_session(&mut self, session_id: SessionId) -> usize {
        let revoked_ids: Vec<[u8; 16]> = self
            .records
            .iter()
            .filter_map(|(&id, rec)| match rec.scope {
                ChallengeScope::SessionReconnect {
                    session_id: sid, ..
                } if sid == session_id => Some(id),
                _ => None,
            })
            .collect();
        let mut removed = 0usize;
        for id in revoked_ids {
            if self.remove_record(&id).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.total_burned = self.total_burned.saturating_add(removed as u64);
        }
        removed
    }

    pub(super) fn compute_stats(&self) -> ChallengePoolStats {
        let mut unused_count = 0usize;
        let mut claimed_count = 0usize;
        for rec in self.records.values() {
            match rec.state {
                ChallengeState::Unused => unused_count += 1,
                ChallengeState::Claimed { .. } => claimed_count += 1,
            }
        }
        ChallengePoolStats {
            unused_count,
            claimed_count,
            total_issued: self.total_issued,
            total_burned: self.total_burned,
        }
    }
}

// ============================================================================
// Client-Side Pluggable Sealed Challenge Vault (`VaultSealer` + `ClientChallengeVault`)
// ============================================================================

/// Pluggable at-rest sealer backend for [`ClientChallengeVault`].
pub trait VaultSealer: Send + Sync + fmt::Debug {
    /// Encrypt and authenticate `plaintext` for at-rest storage.
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    /// Decrypt and authenticate `ciphertext` previously produced by [`Self::seal`].
    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
    /// Stable identifier of the active sealing backend (`"local-file"`, `"tpm2"`, etc.).
    fn backend_name(&self) -> &'static str;
}

impl fmt::Debug for LocalFileSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalFileSealer")
            .field("key_path", &self.key_path)
            .finish_non_exhaustive()
    }
}

impl LocalFileSealer {
    /// Load or atomically create a `0600` 32-byte ChaCha20Poly1305 wrapping key under `config_dir`.
    pub fn open_or_create(config_dir: impl AsRef<Path>) -> Result<Self> {
        let key_path = config_dir.as_ref().join(CLIENT_LOCAL_SEALER_KEY_FILENAME);
        let mut key = Zeroizing::new([0u8; 32]);
        if !key_path.try_exists()? {
            fill_random(&mut *key)?;
            if create_secret_atomic(&key_path, &*key)? {
                return Ok(Self { key, key_path });
            }
        }
        let raw = crate::keys::read_key_material(&key_path, 32, true, true)?;
        if raw.len() != key.len() {
            return Err(OxError::Crypto(format!(
                "invalid client vault wrapping key length at {}",
                key_path.display()
            )));
        }
        key.copy_from_slice(&raw);
        Ok(Self { key, key_path })
    }

    /// Create an ephemeral in-memory `LocalFileSealer` with a fresh random key (useful in tests).
    pub fn ephemeral() -> Result<Self> {
        let mut arr = Zeroizing::new([0u8; 32]);
        fill_random(&mut *arr)?;
        Ok(Self {
            key: arr,
            key_path: PathBuf::new(),
        })
    }
}

impl VaultSealer for LocalFileSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&*self.key)
            .map_err(|e| OxError::Crypto(format!("local sealer init: {e}")))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: LOCAL_SEALER_AAD,
                },
            )
            .map_err(|_| OxError::Crypto("local vault seal failed".into()))?;
        let mut out = Vec::with_capacity(LOCAL_SEALER_MAGIC.len() + 12 + ct.len());
        out.extend_from_slice(LOCAL_SEALER_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < LOCAL_SEALER_MAGIC.len() + 12 + AEAD_TAG_BYTES
            || &ciphertext[..LOCAL_SEALER_MAGIC.len()] != LOCAL_SEALER_MAGIC
        {
            return Err(OxError::Crypto("invalid local vault header".into()));
        }
        let nonce = &ciphertext[LOCAL_SEALER_MAGIC.len()..LOCAL_SEALER_MAGIC.len() + 12];
        let ct = &ciphertext[LOCAL_SEALER_MAGIC.len() + 12..];
        let cipher = ChaCha20Poly1305::new_from_slice(&*self.key)
            .map_err(|e| OxError::Crypto(format!("local sealer init: {e}")))?;
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: LOCAL_SEALER_AAD,
                },
            )
            .map_err(|_| OxError::Crypto("local vault authentication failed".into()))
    }

    fn backend_name(&self) -> &'static str {
        "local-file"
    }
}
