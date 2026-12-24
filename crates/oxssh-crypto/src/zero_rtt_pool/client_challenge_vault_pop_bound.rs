use super::*;
use std::future::Future;

pub(super) struct PoppedBoundChallenge {
    pub(super) popped: StoredClientChallenge,
    pub(super) server_host_x25519_pub: [u8; 32],
    pub(super) remaining_challenges: usize,
    pub(super) unsealed_secret: Zeroizing<[u8; 32]>,
}

impl ClientChallengeVault {
    /// Exclusively lock `zero_rtt_vault.lock`, reload the latest on-disk vault state, pop one
    /// single-use challenge, unseal its secret, and atomically persist the updated vault BEFORE
    /// unlocking and invoking any (possibly slow/async) signer.
    pub(super) fn pop_and_persist_for_bound(
        &mut self,
        host_key_fingerprint: &str,
        ed25519_decrypt_priv: Option<&[u8; 32]>,
    ) -> Result<Option<PoppedBoundChallenge>> {
        let _lock = ClientVaultFileLock::acquire(&self.vault_path)?;
        self.reload_from_disk_locked()?;
        let Some(bucket) = self.hosts.get_mut(host_key_fingerprint) else {
            return Ok(None);
        };
        let Some(popped) = bucket.challenges.pop_front() else {
            return Ok(None);
        };
        let server_host_x25519_pub = bucket.server_host_x25519_pub;
        let remaining_challenges = bucket.challenges.len();

        let unsealed_secret = match &popped.secret {
            ClientChallengeSecret::Plain(raw) => Zeroizing::new(*raw),
            ClientChallengeSecret::EncryptedEd25519(enc) => match ed25519_decrypt_priv {
                Some(sk) => match unseal_challenge_with_client_ed25519(enc, sk) {
                    Ok(s) => s,
                    Err(e) => {
                        if let Some(b) = self.hosts.get_mut(host_key_fingerprint) {
                            b.challenges.push_front(popped);
                        }
                        return Err(e);
                    }
                },
                None => {
                    if let Some(b) = self.hosts.get_mut(host_key_fingerprint) {
                        b.challenges.push_front(popped);
                    }
                    return Err(OxError::AuthFailed(
                        "Ed25519-sealed 0-RTT challenge requires unlocked client Ed25519 private key"
                            .into(),
                    ));
                }
            },
        };
        self.persist()?;
        Ok(Some(PoppedBoundChallenge {
            popped,
            server_host_x25519_pub,
            remaining_challenges,
            unsealed_secret,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_bound_seal(
        &self,
        host_key_fingerprint: &str,
        username: &str,
        intent: &ZeroRttIntent,
        attempt_idx: u8,
        entry: PoppedBoundChallenge,
        handshake_id: HandshakeId,
        ssh_signature: Vec<u8>,
    ) -> Result<SealedSpearheadBatch> {
        let issued = IssuedChallenge {
            challenge_id: entry.popped.challenge_id,
            challenge_secret: *entry.unsealed_secret,
            server_eph_x25519_pub: entry.popped.server_eph_x25519_pub,
        };
        let device_binding = self.device_binding_for_host(host_key_fingerprint);
        let env = seal_forward_secret_zero_rtt(
            &issued,
            &entry.server_host_x25519_pub,
            &device_binding,
            handshake_id,
            attempt_idx,
            username,
            ssh_signature,
            intent.clone(),
        )?;
        Ok(SealedSpearheadBatch {
            handshake_id,
            challenge_id: issued.challenge_id,
            envelopes: vec![env],
            remaining_challenges: entry.remaining_challenges,
        })
    }

    /// Pop ONE single-use challenge for `host_key_fingerprint`, persist the burn immediately under
    /// an exclusive advisory file lock, invoke `sign_proof` ONCE with the live connection's
    /// `tls_auth_secret` (restoring the challenge if local signing fails), and return a sealed
    /// single-envelope [`SealedSpearheadBatch`].
    #[allow(clippy::too_many_arguments)]
    pub fn pop_and_seal_bound_with_signer<F>(
        &mut self,
        host_key_fingerprint: &str,
        username: &str,
        intent: &ZeroRttIntent,
        attempt_idx: u8,
        tls_auth_secret: &[u8; 32],
        ed25519_decrypt_priv: Option<&[u8; 32]>,
        sign_proof: F,
    ) -> Result<Option<SealedSpearheadBatch>>
    where
        F: FnOnce(
            &[u8; 16],
            &HandshakeId,
            &str,
            &str,
            &ZeroRttIntent,
            &[u8; 32],
        ) -> Result<Vec<u8>>,
    {
        let Some(entry) =
            self.pop_and_persist_for_bound(host_key_fingerprint, ed25519_decrypt_priv)?
        else {
            return Ok(None);
        };

        let mut hid_bytes = [0u8; 16];
        fill_random(&mut hid_bytes)?;
        let handshake_id = HandshakeId(hid_bytes);

        let ssh_signature = match sign_proof(
            &entry.popped.challenge_id,
            &handshake_id,
            host_key_fingerprint,
            username,
            intent,
            tls_auth_secret,
        ) {
            Ok(sig) if !sig.is_empty() => sig,
            Ok(_) => {
                let _ = self.restore_popped_challenge(
                    host_key_fingerprint,
                    entry.server_host_x25519_pub,
                    entry.popped,
                );
                return Err(OxError::AuthFailed(
                    "empty SSH signature returned for bound 0-RTT proof".into(),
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

        self.finish_bound_seal(
            host_key_fingerprint,
            username,
            intent,
            attempt_idx,
            entry,
            handshake_id,
            ssh_signature,
        )
        .map(Some)
    }

    /// Async variant of [`Self::pop_and_seal_bound_with_signer`] for non-blocking `ssh-agent`
    /// signing without blocking runtime threads.
    #[allow(clippy::too_many_arguments)]
    pub async fn pop_and_seal_bound_with_async_signer<F, Fut>(
        &mut self,
        host_key_fingerprint: &str,
        username: &str,
        intent: &ZeroRttIntent,
        attempt_idx: u8,
        tls_auth_secret: &[u8; 32],
        ed25519_decrypt_priv: Option<&[u8; 32]>,
        sign_proof: F,
    ) -> Result<Option<SealedSpearheadBatch>>
    where
        F: FnOnce([u8; 16], HandshakeId, String, String, ZeroRttIntent, [u8; 32]) -> Fut,
        Fut: Future<Output = Result<Vec<u8>>>,
    {
        let Some(entry) =
            self.pop_and_persist_for_bound(host_key_fingerprint, ed25519_decrypt_priv)?
        else {
            return Ok(None);
        };

        let mut hid_bytes = [0u8; 16];
        fill_random(&mut hid_bytes)?;
        let handshake_id = HandshakeId(hid_bytes);

        let ssh_signature = match sign_proof(
            entry.popped.challenge_id,
            handshake_id,
            host_key_fingerprint.to_owned(),
            username.to_owned(),
            intent.clone(),
            *tls_auth_secret,
        )
        .await
        {
            Ok(sig) if !sig.is_empty() => sig,
            Ok(_) => {
                let _ = self.restore_popped_challenge(
                    host_key_fingerprint,
                    entry.server_host_x25519_pub,
                    entry.popped,
                );
                return Err(OxError::AuthFailed(
                    "empty SSH signature returned for bound 0-RTT proof".into(),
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

        self.finish_bound_seal(
            host_key_fingerprint,
            username,
            intent,
            attempt_idx,
            entry,
            handshake_id,
            ssh_signature,
        )
        .map(Some)
    }

    /// Pop ONE single-use challenge for `host_key_fingerprint`, sign the TLS-exporter-bound proof
    /// with `client_privkey`, burn the challenge on disk, and seal one envelope for `attempt_idx`.
    pub fn pop_and_seal_bound_with_key(
        &mut self,
        host_key_fingerprint: &str,
        username: &str,
        intent: &ZeroRttIntent,
        attempt_idx: u8,
        tls_auth_secret: &[u8; 32],
        client_privkey: &PrivateKey,
    ) -> Result<Option<SealedSpearheadBatch>> {
        validate_private_key(client_privkey)?;
        let ed25519_priv = client_privkey
            .key_data()
            .ed25519()
            .map(|kp| kp.private.to_bytes());
        self.pop_and_seal_bound_with_signer(
            host_key_fingerprint,
            username,
            intent,
            attempt_idx,
            tls_auth_secret,
            ed25519_priv.as_ref(),
            |challenge_id, handshake_id, host_fp, user, intent, secret| {
                sign_zero_rtt_challenge_proof_bound(
                    client_privkey,
                    challenge_id,
                    handshake_id,
                    host_fp,
                    user,
                    intent,
                    secret,
                )
            },
        )
    }
}
