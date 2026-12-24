use super::*;

#[cfg(unix)]
pub(super) struct ClientVaultFileLock(fs::File);

#[cfg(unix)]
impl ClientVaultFileLock {
    pub(super) fn acquire(vault_path: &Path) -> Result<Self> {
        use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
        let dir = vault_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let lock_path = vault_path.with_extension("lock");
        let fd = open(
            &lock_path,
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(std::io::Error::from)?;
        loop {
            match flock(&fd, FlockOperation::LockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(std::io::Error::from(err).into()),
            }
        }
        Ok(Self(fd.into()))
    }
}

#[cfg(unix)]
impl Drop for ClientVaultFileLock {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(not(unix))]
pub(super) struct ClientVaultFileLock;

#[cfg(not(unix))]
impl ClientVaultFileLock {
    pub(super) fn acquire(_vault_path: &Path) -> Result<Self> {
        Ok(Self)
    }
}

impl ClientChallengeVault {
    pub(super) fn reload_from_disk_locked(&mut self) -> Result<()> {
        if !self.vault_path.try_exists()? {
            return Ok(());
        }
        let ct = fs::read(&self.vault_path)?;
        let pt = Zeroizing::new(self.sealer.unseal(&ct)?);
        let data: ClientVaultPlaintext = decode_payload(&pt)?;
        if data.version != FORWARD_SECRET_ZERO_RTT_VERSION {
            return Err(OxError::Crypto(format!(
                "unsupported client 0-RTT vault version {}",
                data.version
            )));
        }
        self.client_device_secret = Zeroizing::new(data.client_device_secret);
        self.hosts = data.hosts.clone();
        Ok(())
    }

    pub(super) fn restore_popped_challenge(
        &mut self,
        host_key_fingerprint: &str,
        server_host_x25519_pub: [u8; 32],
        popped: StoredClientChallenge,
    ) -> Result<()> {
        let _lock = ClientVaultFileLock::acquire(&self.vault_path)?;
        self.reload_from_disk_locked()?;
        let bucket = self
            .hosts
            .entry(host_key_fingerprint.to_owned())
            .or_insert_with(|| HostChallengeBucket {
                server_host_x25519_pub,
                challenges: VecDeque::new(),
            });
        if bucket.server_host_x25519_pub == server_host_x25519_pub
            && !bucket
                .challenges
                .iter()
                .any(|c| c.challenge_id == popped.challenge_id)
        {
            bucket.challenges.push_front(popped);
        }
        self.persist()
    }

    /// Pop ONE single-use challenge for `host_key_fingerprint`, **immediately delete it from disk
    /// BEFORE returning**, invoke `sign_proof` ONCE (e.g. via `ssh-agent` / 1Password / YubiKey),
    /// and seal `route_count` distinct unlinkable [`ForwardSecretZeroRttEnvelope`] payloads.
    ///
    /// If the popped challenge was sealed via `ClientChallengeSecret::EncryptedEd25519`,
    /// `ed25519_decrypt_priv` is required to decrypt `challenge_secret` in memory (and fails closed
    /// without deleting if decryption fails before burn, OR fails cleanly without transmitting).
    pub fn pop_and_seal_spearheads_with_signer<F>(
        &mut self,
        host_key_fingerprint: &str,
        username: &str,
        intent: &ZeroRttIntent,
        route_count: u8,
        ed25519_decrypt_priv: Option<&[u8; 32]>,
        sign_proof: F,
    ) -> Result<Option<SealedSpearheadBatch>>
    where
        F: FnOnce(&[u8; 16], &HandshakeId, &str, &str, &ZeroRttIntent) -> Result<Vec<u8>>,
    {
        if route_count == 0 {
            return Err(OxError::Protocol("route_count 0 must be in 1..=255".into()));
        }

        let Some(entry) =
            self.pop_and_persist_for_bound(host_key_fingerprint, ed25519_decrypt_priv)?
        else {
            return Ok(None);
        };

        // Generate fresh random `handshake_id` shared across all `K` parallel routes.
        let mut hid_bytes = [0u8; 16];
        fill_random(&mut hid_bytes)?;
        let handshake_id = HandshakeId(hid_bytes);

        // Obtain mandatory live SSH private key proof ONCE (single agent/YubiKey/1Password call).
        // If signing fails before any network send, re-lock and restore the unused challenge.
        let ssh_signature = match sign_proof(
            &entry.popped.challenge_id,
            &handshake_id,
            host_key_fingerprint,
            username,
            intent,
        ) {
            Ok(sig) if !sig.is_empty() => sig,
            Ok(_) => {
                let _ = self.restore_popped_challenge(
                    host_key_fingerprint,
                    entry.server_host_x25519_pub,
                    entry.popped,
                );
                return Err(OxError::AuthFailed(
                    "empty SSH signature returned for 0-RTT proof".into(),
                ));
            }
            Err(e) => {
                let _ = self.restore_popped_challenge(
                    host_key_fingerprint,
                    entry.server_host_x25519_pub,
                    entry.popped,
                );
                return Err(e);
            }
        };

        let issued = IssuedChallenge {
            challenge_id: entry.popped.challenge_id,
            challenge_secret: *entry.unsealed_secret,
            server_eph_x25519_pub: entry.popped.server_eph_x25519_pub,
        };
        let device_binding = self.device_binding_for_host(host_key_fingerprint);

        let mut envelopes = Vec::with_capacity(route_count as usize);
        for attempt_idx in 0..route_count {
            let env = seal_forward_secret_zero_rtt(
                &issued,
                &entry.server_host_x25519_pub,
                &device_binding,
                handshake_id,
                attempt_idx,
                username,
                ssh_signature.clone(),
                intent.clone(),
            )?;
            envelopes.push(env);
        }

        // `issued` and `unsealed_secret` are automatically zeroized on drop here.
        Ok(Some(SealedSpearheadBatch {
            handshake_id,
            challenge_id: issued.challenge_id,
            envelopes,
            remaining_challenges: entry.remaining_challenges,
        }))
    }

    pub(super) fn persist(&self) -> Result<()> {
        let pt_struct = ClientVaultPlaintext {
            version: FORWARD_SECRET_ZERO_RTT_VERSION,
            client_device_secret: *self.client_device_secret,
            hosts: self.hosts.clone(),
        };
        let plaintext = Zeroizing::new(encode_payload(&pt_struct)?);
        let sealed = self.sealer.seal(&plaintext)?;
        write_challenge_vault(&self.vault_path, &sealed)
    }
}
