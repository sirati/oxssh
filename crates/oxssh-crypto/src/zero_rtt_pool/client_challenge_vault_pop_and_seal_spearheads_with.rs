use super::*;

impl ClientChallengeVault {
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

        let Some(bucket) = self.hosts.get_mut(host_key_fingerprint) else {
            return Ok(None);
        };
        let Some(popped) = bucket.challenges.pop_front() else {
            return Ok(None);
        };
        let server_host_x25519_pub = bucket.server_host_x25519_pub;
        let remaining_challenges = bucket.challenges.len();

        // First unseal `challenge_secret` in memory — if the user's Ed25519 key is wrong/locked,
        // restore the untouched challenge and return an auth error without sending anything.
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

        // Generate fresh random `handshake_id` shared across all `K` parallel routes.
        let mut hid_bytes = [0u8; 16];
        fill_random(&mut hid_bytes)?;
        let handshake_id = HandshakeId(hid_bytes);

        // Obtain mandatory live SSH private key proof ONCE (single agent/YubiKey/1Password call).
        // If signing fails (e.g. YubiKey unplugged or 1Password locked), restore the unused challenge
        // and fail closed so 0-RTT is never attempted!
        let ssh_signature = match sign_proof(
            &popped.challenge_id,
            &handshake_id,
            host_key_fingerprint,
            username,
            intent,
        ) {
            Ok(sig) if !sig.is_empty() => sig,
            Ok(_) => {
                if let Some(b) = self.hosts.get_mut(host_key_fingerprint) {
                    b.challenges.push_front(popped);
                }
                return Err(OxError::AuthFailed(
                    "empty SSH signature returned for 0-RTT proof".into(),
                ));
            }
            Err(e) => {
                if let Some(b) = self.hosts.get_mut(host_key_fingerprint) {
                    b.challenges.push_front(popped);
                }
                return Err(e);
            }
        };

        // Immediately persist vault WITHOUT the popped challenge BEFORE returning envelopes to transmit!
        self.persist()?;

        let issued = IssuedChallenge {
            challenge_id: popped.challenge_id,
            challenge_secret: *unsealed_secret,
            server_eph_x25519_pub: popped.server_eph_x25519_pub,
        };
        let device_binding = self.device_binding_for_host(host_key_fingerprint);

        let mut envelopes = Vec::with_capacity(route_count as usize);
        for attempt_idx in 0..route_count {
            let env = seal_forward_secret_zero_rtt(
                &issued,
                &server_host_x25519_pub,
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
            remaining_challenges,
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
