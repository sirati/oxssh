use super::*;

/// Return the default [`VaultSealer`] ([`LocalFileSealer`], reporting `"local-file"`).
///
/// Never claims hardware or OS sealing (`"tpm2"`, `"macos-keychain"`, `"windows-dpapi"`) when
/// wrapping the vault with a local `0600` key file. Real Linux TPM 2.0 sealing for RAM-only
/// session reconnect pools lives in `oxssh-client/src/session_reconnect/tpm2_linux.rs`.
pub fn default_vault_sealer(config_dir: impl AsRef<Path>) -> Result<Arc<dyn VaultSealer>> {
    Ok(Arc::new(LocalFileSealer::open_or_create(
        config_dir.as_ref(),
    )?))
}

impl Drop for ClientVaultPlaintext {
    fn drop(&mut self) {
        self.client_device_secret.zeroize();
    }
}

/// Batch of unlinkable parallel spearhead envelopes produced from ONE popped single-use challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedSpearheadBatch {
    /// Fresh random handshake ID shared across all parallel routes.
    pub handshake_id: HandshakeId,
    /// The consumed `challenge_id` (already permanently deleted from the client's disk vault).
    pub challenge_id: [u8; 16],
    /// `K` distinct unlinkable [`ForwardSecretZeroRttEnvelope`] wire payloads (`attempt_idx = 0..K`).
    pub envelopes: Vec<Vec<u8>>,
    /// Number of unused challenges remaining in the client vault for this host.
    pub remaining_challenges: usize,
}

impl fmt::Debug for ClientChallengeVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientChallengeVault")
            .field("vault_path", &self.vault_path)
            .field("backend", &self.sealer.backend_name())
            .field("host_count", &self.hosts.len())
            .finish_non_exhaustive()
    }
}

impl ClientChallengeVault {
    /// Open an existing sealed client vault under `config_dir` or create a fresh one with a new
    /// random `client_device_secret`.
    pub fn open_or_create(
        config_dir: impl AsRef<Path>,
        sealer: Arc<dyn VaultSealer>,
    ) -> Result<Self> {
        let vault_path = config_dir.as_ref().join(CLIENT_CHALLENGE_VAULT_FILENAME);
        let _lock = ClientVaultFileLock::acquire(&vault_path)?;
        if vault_path.try_exists()? {
            let ct = fs::read(&vault_path)?;
            let pt = Zeroizing::new(sealer.unseal(&ct)?);
            let data: ClientVaultPlaintext = decode_payload(&pt)?;
            if data.version != FORWARD_SECRET_ZERO_RTT_VERSION {
                return Err(OxError::Crypto(format!(
                    "unsupported client 0-RTT vault version {}",
                    data.version
                )));
            }
            return Ok(Self {
                vault_path,
                sealer,
                client_device_secret: Zeroizing::new(data.client_device_secret),
                hosts: data.hosts.clone(),
            });
        }

        let mut secret = Zeroizing::new([0u8; 32]);
        fill_random(&mut *secret)?;
        let vault = Self {
            vault_path,
            sealer,
            client_device_secret: secret,
            hosts: HashMap::new(),
        };
        vault.persist()?;
        Ok(vault)
    }

    /// Open or create using [`default_vault_sealer`] (`0600` [`LocalFileSealer`]).
    pub fn open_default(config_dir: impl AsRef<Path>) -> Result<Self> {
        let sealer = default_vault_sealer(config_dir.as_ref())?;
        Self::open_or_create(config_dir, sealer)
    }

    /// Active sealing backend name (`"local-file"` for the built-in default sealer).
    pub fn backend_name(&self) -> &'static str {
        self.sealer.backend_name()
    }

    /// Derive the server-scoped 32-byte `client_device_binding` registered with the server for
    /// `host_key_fingerprint`.
    pub fn device_binding_for_host(&self, host_key_fingerprint: &str) -> [u8; 32] {
        derive_host_device_binding(&self.client_device_secret, host_key_fingerprint)
    }

    /// Number of unused single-use challenges currently pooled for `host_key_fingerprint`.
    pub fn unused_count(&self, host_key_fingerprint: &str) -> usize {
        self.hosts
            .get(host_key_fingerprint)
            .map_or(0, |b| b.challenges.len())
    }

    /// Store newly replenished challenges in plain-vault mode (protected at rest by [`VaultSealer`]
    /// — suitable for `ssh-agent` / 1Password / FIDO2 / ECDSA / RSA keys).
    pub fn store_challenges_plain(
        &mut self,
        host_key_fingerprint: &str,
        server_host_x25519_pub: [u8; 32],
        challenges: Vec<IssuedChallenge>,
        max_per_host: usize,
    ) -> Result<()> {
        let items: Vec<StoredClientChallenge> = challenges
            .into_iter()
            .map(|c| StoredClientChallenge {
                challenge_id: c.challenge_id,
                secret: ClientChallengeSecret::Plain(c.challenge_secret),
                server_eph_x25519_pub: c.server_eph_x25519_pub,
            })
            .collect();
        self.store_client_challenges(
            host_key_fingerprint,
            server_host_x25519_pub,
            items,
            max_per_host,
        )
    }

    /// Store newly replenished challenges after encrypting every `challenge_secret` directly to
    /// `client_ed25519_pub` (unreadable on disk without the client's Ed25519 SSH private key!).
    pub fn store_challenges_encrypted_ed25519(
        &mut self,
        host_key_fingerprint: &str,
        server_host_x25519_pub: [u8; 32],
        challenges: Vec<IssuedChallenge>,
        client_ed25519_pub: &[u8; 32],
        max_per_host: usize,
    ) -> Result<()> {
        let mut items = Vec::with_capacity(challenges.len());
        for c in challenges {
            let enc = seal_challenge_for_client_ed25519(&c.challenge_secret, client_ed25519_pub)?;
            items.push(StoredClientChallenge {
                challenge_id: c.challenge_id,
                secret: ClientChallengeSecret::EncryptedEd25519(enc),
                server_eph_x25519_pub: c.server_eph_x25519_pub,
            });
        }
        self.store_client_challenges(
            host_key_fingerprint,
            server_host_x25519_pub,
            items,
            max_per_host,
        )
    }

    /// Store pre-constructed [`StoredClientChallenge`] entries for `host_key_fingerprint`.
    pub fn store_client_challenges(
        &mut self,
        host_key_fingerprint: &str,
        server_host_x25519_pub: [u8; 32],
        challenges: Vec<StoredClientChallenge>,
        max_per_host: usize,
    ) -> Result<()> {
        let _lock = ClientVaultFileLock::acquire(&self.vault_path)?;
        self.reload_from_disk_locked()?;
        let cap = max_per_host.max(1);
        let bucket = self
            .hosts
            .entry(host_key_fingerprint.to_owned())
            .or_insert_with(|| HostChallengeBucket {
                server_host_x25519_pub,
                challenges: VecDeque::new(),
            });
        // If the host's static X25519 key changed, flush any stale entries first.
        if bucket.server_host_x25519_pub != server_host_x25519_pub {
            bucket.challenges.clear();
            bucket.server_host_x25519_pub = server_host_x25519_pub;
        }
        for c in challenges {
            bucket.challenges.push_back(c);
        }
        while bucket.challenges.len() > cap {
            bucket.challenges.pop_front();
        }
        self.persist()
    }

    /// Remove all cached challenges for `host_key_fingerprint` and persist immediately.
    pub fn clear_host(&mut self, host_key_fingerprint: &str) -> Result<()> {
        let _lock = ClientVaultFileLock::acquire(&self.vault_path)?;
        self.reload_from_disk_locked()?;
        self.hosts.remove(host_key_fingerprint);
        self.persist()
    }

    /// Pop ONE single-use challenge for `host_key_fingerprint`, **immediately delete it from disk
    /// BEFORE returning**, sign the mandatory live SSH proof ONCE with `client_privkey`, and seal
    /// `route_count` distinct unlinkable [`ForwardSecretZeroRttEnvelope`] payloads (`attempt_idx = 0..route_count`).
    ///
    /// Returns `Ok(None)` if no unused challenges remain for `host_key_fingerprint`.
    pub fn pop_and_seal_spearheads_with_key(
        &mut self,
        host_key_fingerprint: &str,
        username: &str,
        intent: &ZeroRttIntent,
        route_count: u8,
        client_privkey: &PrivateKey,
    ) -> Result<Option<SealedSpearheadBatch>> {
        validate_private_key(client_privkey)?;
        let ed25519_priv = client_privkey
            .key_data()
            .ed25519()
            .map(|kp| kp.private.to_bytes());
        self.pop_and_seal_spearheads_with_signer(
            host_key_fingerprint,
            username,
            intent,
            route_count,
            ed25519_priv.as_ref(),
            |challenge_id, handshake_id, host_fp, user, intent| {
                sign_zero_rtt_challenge_proof(
                    client_privkey,
                    challenge_id,
                    handshake_id,
                    host_fp,
                    user,
                    intent,
                )
            },
        )
    }
}
