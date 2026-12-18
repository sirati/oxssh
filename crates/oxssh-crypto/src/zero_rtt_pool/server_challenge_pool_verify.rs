use super::*;

impl ServerChallengePool {
    pub(super) fn handle_verify(&mut self, envelope_bytes: &[u8]) -> Result<ChallengeVerifyOutcome> {
        let Ok(envelope) = ForwardSecretZeroRttEnvelope::from_bytes(envelope_bytes) else {
            self.run_dummy_sig_work();
            return Ok(ChallengeVerifyOutcome::InvalidEnvelope);
        };

        let Ok((shard_id, blinded_tag, dh_static)) =
            open_forward_secret_zero_rtt_outer(&envelope, &self.server_host_x25519_secret)
        else {
            self.run_dummy_inner_and_sig_work(&envelope, &[0x11u8; 32]);
            return Ok(ChallengeVerifyOutcome::InvalidEnvelope);
        };

        // O(1) shard lookup + constant-time 64-bit blinded tag match across the full shard list.
        let matched_id = self.shards.get(&shard_id).and_then(|bucket| {
            let mut found = None;
            for cid in bucket {
                if let Some(rec) = self.records.get(cid) {
                    let expected_tag =
                        compute_blinded_tag(&rec.challenge_secret, &envelope.client_eph_x25519_pub);
                    if verify_slices_are_equal(&expected_tag, &blinded_tag).is_ok() && found.is_none() {
                        found = Some(*cid);
                    }
                }
            }
            found
        });
        let Some(challenge_id) = matched_id else {
            // Execute dummy X25519 + AEAD decrypt + dummy Ed25519 verify so unmatched tags match
            // active-record compute work.
            self.run_dummy_inner_and_sig_work(&envelope, &dh_static);
            return Ok(ChallengeVerifyOutcome::UnknownOrBurned);
        };

        enum VerifiedScopeMeta {
            GeneralLogin {
                client_ssh_pubkey_openssh: String,
                ssh_pubkey_fingerprint: String,
            },
            SessionReconnect {
                session_id: SessionId,
            },
        }

        // Decrypt inner forward-secret body, verify `client_device_proof`, compare username and
        // handshake_id in constant time, and verify the live SSH signature or session reconnect
        // proof BEFORE checking `expired_claimed` or applying any state transitions.
        let (
            body,
            username,
            scope_meta,
            username_ok,
            proof_ok,
            scope_intent_ok,
            sig_ok,
            expired_claimed,
            handshake_id_ok,
        ) = {
            let Some(rec) = self.records.get(&challenge_id) else {
                self.run_dummy_inner_and_sig_work(&envelope, &dh_static);
                return Ok(ChallengeVerifyOutcome::UnknownOrBurned);
            };
            let Ok(body) = open_forward_secret_zero_rtt_inner(
                &envelope,
                &dh_static,
                &rec.server_eph_x25519_priv,
                &rec.challenge_secret,
            ) else {
                self.run_dummy_sig_work();
                return Ok(ChallengeVerifyOutcome::InvalidEnvelope);
            };

            let username_ok = ct_eq_sha256(body.username.as_bytes(), rec.username.as_bytes());

            let expected_proof = compute_client_device_proof(
                &rec.client_device_binding,
                body.handshake_id,
                body.attempt_idx,
                &challenge_id,
            );
            let proof_ok = verify_slices_are_equal(&body.client_device_proof, &expected_proof).is_ok();

            let (expired_claimed, handshake_id_ok) = match rec.state {
                ChallengeState::Unused => (
                    false,
                    verify_slices_are_equal(&body.handshake_id.0, &body.handshake_id.0).is_ok(),
                ),
                ChallengeState::Claimed {
                    handshake_id: existing,
                    claimed_at,
                    ..
                } => (
                    claimed_at.elapsed() > self.config.sibling_window,
                    verify_slices_are_equal(&body.handshake_id.0, &existing.0).is_ok(),
                ),
            };

            let (scope_meta, scope_intent_ok, sig_ok) = match &rec.scope {
                ChallengeScope::GeneralLogin {
                    client_ssh_pubkey_openssh,
                    client_ssh_pubkey,
                    ssh_pubkey_fingerprint,
                } => {
                    // Mandatory live SSH private key proof verification (binding `body.intent` too!).
                    let sig_ok = verify_zero_rtt_challenge_proof(
                        client_ssh_pubkey,
                        &challenge_id,
                        &body.handshake_id,
                        &self.host_key_fingerprint,
                        &rec.username,
                        &body.intent,
                        &body.ssh_signature,
                    )
                    .is_ok();
                    if !sig_ok && body.ssh_signature.len() < 64 {
                        self.run_dummy_sig_work();
                    }
                    (
                        VerifiedScopeMeta::GeneralLogin {
                            client_ssh_pubkey_openssh: client_ssh_pubkey_openssh.clone(),
                            ssh_pubkey_fingerprint: ssh_pubkey_fingerprint.clone(),
                        },
                        match &body.intent {
                            // v2 carries the live proof separately. Never accept a second,
                            // potentially conflicting legacy authentication identity.
                            ZeroRttIntent::FreshConnect {
                                public_key_openssh,
                                signature_blob,
                                ..
                            } => public_key_openssh.is_empty() && signature_blob.is_empty(),
                            ZeroRttIntent::ResumeSession { .. } => true,
                        },
                        sig_ok,
                    )
                }
                ChallengeScope::SessionReconnect {
                    session_id: expected_sid,
                    resume_secret_digest,
                } => {
                    // Strict session scoping: ONLY `ZeroRttIntent::ResumeSession` matching
                    // `expected_sid` is permitted. `FreshConnect` or another `session_id` is
                    // hard-rejected as `InvalidEnvelope`.
                    let (intent_ok, session_sig_ok) = match &body.intent {
                        ZeroRttIntent::ResumeSession {
                            session_id: intent_sid,
                            resume_secret,
                            ..
                        } => {
                            let sid_ok = verify_slices_are_equal(&intent_sid.0, &expected_sid.0).is_ok();
                            let presented_digest = blake3::hash(&resume_secret.0);
                            let secret_ok = verify_slices_are_equal(
                                presented_digest.as_bytes(),
                                &resume_secret_digest[..],
                            )
                            .is_ok();
                            let expected_session_proof = compute_session_reconnect_proof(
                                resume_secret,
                                &challenge_id,
                                &body.handshake_id,
                                &self.host_key_fingerprint,
                                &rec.username,
                                &body.intent,
                            );
                            let proof_match = expected_session_proof
                                .as_ref()
                                .is_ok_and(|p| verify_slices_are_equal(&body.ssh_signature, p).is_ok());
                            (sid_ok, secret_ok & proof_match)
                        }
                        ZeroRttIntent::FreshConnect { .. } => (false, false),
                    };
                    (
                        VerifiedScopeMeta::SessionReconnect {
                            session_id: *expected_sid,
                        },
                        intent_ok,
                        session_sig_ok,
                    )
                }
            };

            (
                body,
                rec.username.clone(),
                scope_meta,
                username_ok,
                proof_ok,
                scope_intent_ok,
                sig_ok,
                expired_claimed,
                handshake_id_ok,
            )
        };

        if expired_claimed {
            // Immediately zeroize & burn expired claimed record and remove it from its shard.
            if self.remove_record(&challenge_id).is_some() {
                self.total_burned = self.total_burned.saturating_add(1);
            }
            return Ok(ChallengeVerifyOutcome::ReplayRejected);
        }

        if !(username_ok & proof_ok & scope_intent_ok) {
            return Ok(ChallengeVerifyOutcome::InvalidEnvelope);
        }
        if !sig_ok {
            return Ok(ChallengeVerifyOutcome::InvalidClientSignature);
        }

        // State machine transition using full 256-bit attempt bitmask (`attempt_idx = 0..=255`).
        let word_idx = (body.attempt_idx >> 6) as usize;
        let bit = 1u64 << (body.attempt_idx & 63);
        let rec = self
            .records
            .get_mut(&challenge_id)
            .expect("record verified present above");

        match &mut rec.state {
            ChallengeState::Unused => {
                let mut seen_attempts_mask = [0u64; 4];
                seen_attempts_mask[word_idx] = bit;
                rec.state = ChallengeState::Claimed {
                    handshake_id: body.handshake_id,
                    seen_attempts_mask,
                    claimed_at: Instant::now(),
                };
                match scope_meta {
                    VerifiedScopeMeta::GeneralLogin {
                        client_ssh_pubkey_openssh,
                        ssh_pubkey_fingerprint,
                    } => {
                        // Immediately persist vault WITHOUT this claimed challenge so a server
                        // restart can never replay it.
                        if let Err(e) = self.persist_vault() {
                            // Never leave a sibling-eligible claim after a failed commit.
                            self.remove_record(&challenge_id);
                            self.total_burned = self.total_burned.saturating_add(1);
                            return Err(e);
                        }
                        Ok(ChallengeVerifyOutcome::AcceptPrimary {
                            body,
                            client_ssh_pubkey_openssh,
                            ssh_pubkey_fingerprint,
                            username,
                            challenge_id,
                        })
                    }
                    VerifiedScopeMeta::SessionReconnect { session_id } => {
                        // Session-scoped challenges live strictly in RAM (never persisted to disk).
                        Ok(ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
                            body,
                            username,
                            session_id,
                            challenge_id,
                        })
                    }
                }
            }
            ChallengeState::Claimed {
                seen_attempts_mask,
                claimed_at,
                ..
            } => {
                if claimed_at.elapsed() > self.config.sibling_window {
                    if self.remove_record(&challenge_id).is_some() {
                        self.total_burned = self.total_burned.saturating_add(1);
                    }
                    return Ok(ChallengeVerifyOutcome::ReplayRejected);
                }
                if !handshake_id_ok || (seen_attempts_mask[word_idx] & bit) != 0 {
                    return Ok(ChallengeVerifyOutcome::ReplayRejected);
                }
                seen_attempts_mask[word_idx] |= bit;
                match scope_meta {
                    VerifiedScopeMeta::GeneralLogin {
                        client_ssh_pubkey_openssh,
                        ssh_pubkey_fingerprint,
                    } => Ok(ChallengeVerifyOutcome::AcceptSibling {
                        body,
                        client_ssh_pubkey_openssh,
                        ssh_pubkey_fingerprint,
                        username,
                        challenge_id,
                    }),
                    VerifiedScopeMeta::SessionReconnect { session_id } => {
                        Ok(ChallengeVerifyOutcome::AcceptSessionReconnectSibling {
                            body,
                            username,
                            session_id,
                            challenge_id,
                        })
                    }
                }
            }
        }
    }
}
