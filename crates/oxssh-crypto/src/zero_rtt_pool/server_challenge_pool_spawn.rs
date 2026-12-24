use super::*;

impl ServerChallengePool {
    /// Spawn a new [`ServerChallengePool`] actor bound to `host_key`.
    ///
    /// If `config.data_dir` contains a previously persisted `zero_rtt_challenges.bin`:
    /// - Valid vaults encrypted under this exact `host_key` are restored cleanly.
    /// - Vaults encrypted under a previous/rotated host key fail decryption, are logged, and
    ///   all stale challenges are automatically invalidated and scrubbed!
    pub fn spawn(
        host_key: &HostKeyPair,
        config: ServerChallengePoolConfig,
    ) -> Result<ServerChallengePoolHandle> {
        let server_host_x25519_secret = Zeroizing::new(*host_key.x25519_secret_bytes());
        let host_key_fingerprint = host_key.fingerprint_sha256().to_owned();
        let vault_key = derive_server_vault_key(&server_host_x25519_secret, &host_key_fingerprint)?;

        let vault_lock = config
            .data_dir
            .as_deref()
            .map(Self::lock_vault)
            .transpose()?;
        let mut actor = Self {
            _vault_lock: vault_lock,
            server_host_x25519_secret,
            host_key_fingerprint: host_key_fingerprint.clone(),
            vault_key,
            config,
            records: HashMap::new(),
            shards: HashMap::new(),
            next_seq: 1,
            total_issued: 0,
            total_burned: 0,
        };
        actor.load_vault_if_present()?;

        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            actor.run(rx).await;
        });

        Ok(ServerChallengePoolHandle {
            tx,
            host_key_fingerprint,
        })
    }

    #[cfg(unix)]
    pub(super) fn lock_vault(dir: &Path) -> Result<fs::File> {
        use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
        fs::create_dir_all(dir)?;
        let lock = open(
            dir.join("zero_rtt_challenges.lock"),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(std::io::Error::from)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(std::io::Error::from)?;
        Ok(lock.into())
    }

    #[cfg(not(unix))]
    pub(super) fn lock_vault(_dir: &Path) -> Result<fs::File> {
        Err(OxError::Config(
            "durable challenge vault locking unavailable; use a RAM-only pool".into(),
        ))
    }

    /// Insert a challenge record into `records` and its 10-bit `shards` bucket (1x RAM).
    pub(super) fn insert_record(&mut self, rec: StoredChallenge) {
        let cid = rec.challenge_id;
        let shard = challenge_shard_id(&cid);
        let bucket = self.shards.entry(shard).or_default();
        if !bucket.contains(&cid) {
            bucket.push(cid);
        }
        self.records.insert(cid, rec);
    }

    /// Remove a challenge record from `records` and `shards`, and immediately zeroize its
    /// `challenge_secret`, `server_eph_x25519_priv`, `client_device_binding`, and any
    /// `resume_secret_digest`. Returns `Some(is_general_login)` if the record existed.
    pub(super) fn remove_record(&mut self, challenge_id: &[u8; 16]) -> Option<bool> {
        let rec = self.records.remove(challenge_id)?;
        let is_general = matches!(rec.scope, ChallengeScope::GeneralLogin { .. });
        let shard = challenge_shard_id(&rec.challenge_id);
        if let Some(bucket) = self.shards.get_mut(&shard) {
            if let Some(pos) = bucket.iter().position(|id| id == &rec.challenge_id) {
                bucket.swap_remove(pos);
            }
            if bucket.is_empty() {
                self.shards.remove(&shard);
            }
        }
        drop(rec);
        Some(is_general)
    }

    pub(super) fn vault_path(&self) -> Option<PathBuf> {
        self.config
            .data_dir
            .as_ref()
            .map(|d| d.join(SERVER_CHALLENGE_VAULT_FILENAME))
    }

    pub(super) fn vault_aad(&self) -> Vec<u8> {
        let mut aad =
            Vec::with_capacity(SERVER_VAULT_MAGIC.len() + self.host_key_fingerprint.len());
        aad.extend_from_slice(SERVER_VAULT_MAGIC);
        aad.extend_from_slice(self.host_key_fingerprint.as_bytes());
        aad
    }

    pub(super) fn load_vault_if_present(&mut self) -> Result<()> {
        let Some(path) = self.vault_path() else {
            return Ok(());
        };
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        if raw.len() < SERVER_VAULT_MAGIC.len() + 12 + AEAD_TAG_BYTES
            || &raw[..SERVER_VAULT_MAGIC.len()] != SERVER_VAULT_MAGIC
        {
            tracing::warn!(
                path = %path.display(),
                "invalid 0-RTT server vault header; invalidating stale challenges"
            );
            return self.persist_vault();
        }

        let nonce = &raw[SERVER_VAULT_MAGIC.len()..SERVER_VAULT_MAGIC.len() + 12];
        let ct = &raw[SERVER_VAULT_MAGIC.len() + 12..];
        let aad = self.vault_aad();

        let cipher = ChaCha20Poly1305::new_from_slice(&*self.vault_key)
            .map_err(|e| OxError::Crypto(format!("vault chacha init: {e}")))?;
        let pt = match cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad }) {
            Ok(b) => Zeroizing::new(b),
            Err(_) => {
                // Host key was rotated/replaced (or vault tampered): automatically invalidate all old challenges!
                tracing::warn!(
                    path = %path.display(),
                    "0-RTT challenge vault decryption failed (host key rotated?); invalidating all prior challenges"
                );
                return self.persist_vault();
            }
        };

        let persisted = match decode_payload::<PersistedServerVault>(&pt) {
            Ok(v)
                if v.version == FORWARD_SECRET_ZERO_RTT_VERSION
                    && v.host_key_fingerprint == self.host_key_fingerprint =>
            {
                v
            }
            _ => {
                tracing::warn!(
                    path = %path.display(),
                    "0-RTT challenge vault metadata mismatch; invalidating stale challenges"
                );
                return self.persist_vault();
            }
        };

        self.next_seq = persisted.next_seq.max(1);
        for rec in &persisted.records {
            let Ok(parsed_pk) = parse_openssh_pubkey(&rec.client_ssh_pubkey_openssh) else {
                continue;
            };
            if ssh_fingerprint_sha256(&parsed_pk) != rec.ssh_pubkey_fingerprint {
                continue;
            }
            self.insert_record(StoredChallenge {
                challenge_id: rec.challenge_id,
                challenge_secret: Zeroizing::new(rec.challenge_secret),
                server_eph_x25519_priv: Zeroizing::new(rec.server_eph_x25519_priv),
                username: rec.username.clone(),
                scope: ChallengeScope::GeneralLogin {
                    client_ssh_pubkey_openssh: rec.client_ssh_pubkey_openssh.clone(),
                    client_ssh_pubkey: parsed_pk,
                    ssh_pubkey_fingerprint: rec.ssh_pubkey_fingerprint.clone(),
                },
                client_device_binding: Zeroizing::new(rec.client_device_binding),
                issued_seq: rec.issued_seq,
                state: ChallengeState::Unused,
            });
        }
        Ok(())
    }

    /// Persist ONLY `Unused` [`ChallengeScope::GeneralLogin`] challenges encrypted under `K_vault`
    /// (atomic `0600` temp-rename).
    ///
    /// Both `Claimed` challenges and ALL [`ChallengeScope::SessionReconnect`] challenges are
    /// strictly omitted so session-scoped reconnect credentials NEVER touch disk and a crash/restart
    /// can never resurrect a used challenge.
    pub(super) fn persist_vault(&self) -> Result<()> {
        let Some(path) = self.vault_path() else {
            return Ok(());
        };

        let mut records = Vec::new();
        for rec in self.records.values() {
            if matches!(rec.state, ChallengeState::Unused)
                && let ChallengeScope::GeneralLogin {
                    client_ssh_pubkey_openssh,
                    ssh_pubkey_fingerprint,
                    ..
                } = &rec.scope
            {
                records.push(PersistedChallengeRecord {
                    challenge_id: rec.challenge_id,
                    challenge_secret: *rec.challenge_secret,
                    server_eph_x25519_priv: *rec.server_eph_x25519_priv,
                    username: rec.username.clone(),
                    client_ssh_pubkey_openssh: client_ssh_pubkey_openssh.clone(),
                    ssh_pubkey_fingerprint: ssh_pubkey_fingerprint.clone(),
                    client_device_binding: *rec.client_device_binding,
                    issued_seq: rec.issued_seq,
                });
            }
        }

        let vault = PersistedServerVault {
            version: FORWARD_SECRET_ZERO_RTT_VERSION,
            host_key_fingerprint: self.host_key_fingerprint.clone(),
            next_seq: self.next_seq,
            records,
        };
        let plaintext = Zeroizing::new(encode_payload(&vault)?);

        let mut nonce = [0u8; 12];
        fill_random(&mut nonce)?;
        let aad = self.vault_aad();
        let cipher = ChaCha20Poly1305::new_from_slice(&*self.vault_key)
            .map_err(|e| OxError::Crypto(format!("vault chacha init: {e}")))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| OxError::Crypto("server challenge vault encrypt failed".into()))?;

        let mut blob = Vec::with_capacity(SERVER_VAULT_MAGIC.len() + 12 + ct.len());
        blob.extend_from_slice(SERVER_VAULT_MAGIC);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);

        write_challenge_vault(&path, &blob)
    }
}

#[cfg(unix)]
impl Drop for ServerChallengePool {
    fn drop(&mut self) {
        if let Some(lock) = self._vault_lock.take() {
            // Explicitly unlock before closing so a concurrently forked child process that has not
            // yet reached `execve` (holding a pre-CLOEXEC duplicate FD to the same open file
            // description) cannot briefly pin the `flock` past `shutdown()`.
            let _ = rustix::fs::flock(&lock, rustix::fs::FlockOperation::Unlock);
        }
    }
}
