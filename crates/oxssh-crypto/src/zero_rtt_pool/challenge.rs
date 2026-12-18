use super::*;

/// Encrypt a 32-byte `challenge_secret` directly to a client's Ed25519 SSH public key
/// (birational Edwards->Montgomery X25519 + HKDF-SHA256 + ChaCha20Poly1305).
pub fn seal_challenge_for_client_ed25519(
    challenge_secret: &[u8; 32],
    client_ed25519_pub: &[u8; 32],
) -> Result<EncryptedChallengeSecret> {
    let vk = Ed25519VerifyingKey::from_bytes(client_ed25519_pub)
        .map_err(|e| OxError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
    let client_x25519_pub = vk.to_montgomery().to_bytes();

    let (eph_sk, eph_pk) = generate_x25519_keypair()?;
    let shared = x25519_dh_checked(&eph_sk, &client_x25519_pub)?;

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&eph_pk);
    salt[32..].copy_from_slice(&client_x25519_pub);
    let (key, nonce) = hkdf_derive_key_and_nonce(Some(&salt), &*shared, CHALLENGE_SEAL_KDF_INFO)?;

    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&eph_pk);
    aad[32..].copy_from_slice(client_ed25519_pub);

    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| OxError::Crypto(format!("chacha init failed: {e}")))?;
    let ct_vec = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: challenge_secret.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| OxError::Crypto("challenge seal encryption failed".into()))?;
    let ciphertext: [u8; 48] = ct_vec
        .try_into()
        .map_err(|_| OxError::Crypto("unexpected challenge ciphertext length".into()))?;

    Ok(EncryptedChallengeSecret { eph_pk, ciphertext })
}

/// Decrypt an [`EncryptedChallengeSecret`] using the client's 32-byte Ed25519 private seed
/// (RFC 8032 SHA-512 expansion -> X25519 scalar + HKDF-SHA256 + ChaCha20Poly1305).
pub fn unseal_challenge_with_client_ed25519(
    enc: &EncryptedChallengeSecret,
    client_ed25519_priv: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let sk = Ed25519SigningKey::from_bytes(client_ed25519_priv);
    let vk = sk.verifying_key();
    let client_ed25519_pub = vk.to_bytes();
    let client_x25519_pub = vk.to_montgomery().to_bytes();

    // Per RFC 8032 / ed25519-dalek: `to_scalar_bytes()` yields the exact X25519 StaticSecret bytes
    // corresponding to `verifying_key().to_montgomery()`.
    let client_x25519_sk = Zeroizing::new(sk.to_scalar_bytes());
    let shared = x25519_dh_checked(&client_x25519_sk, &enc.eph_pk)?;

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&enc.eph_pk);
    salt[32..].copy_from_slice(&client_x25519_pub);
    let (key, nonce) = hkdf_derive_key_and_nonce(Some(&salt), &*shared, CHALLENGE_SEAL_KDF_INFO)?;

    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&enc.eph_pk);
    aad[32..].copy_from_slice(&client_ed25519_pub);

    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| OxError::Crypto(format!("chacha init failed: {e}")))?;
    let pt_vec = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &enc.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                OxError::AuthFailed(
                    "failed to unseal challenge secret with client Ed25519 key".into(),
                )
            })?,
    );
    let mut secret = Zeroizing::new([0u8; 32]);
    if pt_vec.len() != 32 {
        return Err(OxError::Crypto(
            "invalid unsealed challenge secret length".into(),
        ));
    }
    secret.copy_from_slice(&pt_vec);
    Ok(secret)
}

/// Seal a `challenge_secret` to an OpenSSH [`PublicKey`] if it is Ed25519, or wrap as
/// [`ClientChallengeSecret::Plain`] for other key types.
pub fn seal_challenge_for_ssh_pubkey(
    challenge_secret: &[u8; 32],
    pubkey: &PublicKey,
) -> Result<ClientChallengeSecret> {
    validate_public_key(pubkey)?;
    let subject = match pubkey.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => pubkey.key_data(),
    };
    if let Some(ed_pub) = subject.ed25519() {
        let enc = seal_challenge_for_client_ed25519(challenge_secret, ed_pub.as_ref())?;
        Ok(ClientChallengeSecret::EncryptedEd25519(enc))
    } else {
        Ok(ClientChallengeSecret::Plain(*challenge_secret))
    }
}

/// Unseal a [`ClientChallengeSecret`] in memory using an optional client [`PrivateKey`].
pub fn unseal_client_challenge_secret(
    secret: &ClientChallengeSecret,
    privkey: Option<&PrivateKey>,
) -> Result<Zeroizing<[u8; 32]>> {
    match secret {
        ClientChallengeSecret::Plain(raw) => Ok(Zeroizing::new(*raw)),
        ClientChallengeSecret::EncryptedEd25519(enc) => {
            let pk = privkey.ok_or_else(|| {
                OxError::AuthFailed(
                    "Ed25519-sealed 0-RTT challenge requires unlocked client Ed25519 private key"
                        .into(),
                )
            })?;
            validate_private_key(pk)?;
            let ed_kp = pk.key_data().ed25519().ok_or_else(|| {
                OxError::AuthFailed(
                    "Ed25519-sealed 0-RTT challenge requires an Ed25519 private key".into(),
                )
            })?;
            unseal_challenge_with_client_ed25519(enc, ed_kp.private.as_ref())
        }
    }
}

// ============================================================================
// Mandatory Live SSH Private Key Proof (`ssh_signature`)
// ============================================================================

/// Build the deterministic domain-separated signing transcript for the live SSH private key proof
/// embedded inside every 0-RTT envelope:
/// `"oxssh-0rtt-proof-v2\0" || challenge_id || handshake_id || server_host_key_fp || "\0" || username || "\0" || blake3(encode_payload(intent))`.
///
/// Notice `attempt_idx` is intentionally excluded so the client signs **once** (single YubiKey
/// touch / 1Password unlock / `ssh-agent` call) and reuses that signature across all parallel
/// spearhead routes (`attempt_idx = 0..=255`), while cryptographically binding `intent` so an
/// attacker cannot swap `FreshConnect` / `ResumeSession` or alter `session_id` / `initial_command`.
pub fn zero_rtt_challenge_sign_transcript(
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
) -> Result<Vec<u8>> {
    let encoded_intent = encode_payload(intent)?;
    let intent_hash = blake3::hash(&encoded_intent);
    let mut out =
        Vec::with_capacity(20 + 16 + 16 + server_host_key_fp.len() + 1 + username.len() + 1 + 32);
    out.extend_from_slice(b"oxssh-0rtt-proof-v2\0");
    out.extend_from_slice(challenge_id);
    out.extend_from_slice(&handshake_id.0);
    out.extend_from_slice(server_host_key_fp.as_bytes());
    out.push(0);
    out.extend_from_slice(username.as_bytes());
    out.push(0);
    out.extend_from_slice(intent_hash.as_bytes());
    Ok(out)
}

/// Compute the 32-byte BLAKE3 digest of a persistent session's `resume_secret` for
/// constant-time binding in in-memory session-scoped 0-RTT challenges.
pub fn session_resume_secret_digest(resume_secret: &ResumeSecret) -> [u8; 32] {
    *blake3::hash(&resume_secret.0).as_bytes()
}

/// Compute the domain-separated 32-byte keyed BLAKE3 proof for a session-scoped forward-secret
/// 0-RTT reconnect envelope (`blake3::keyed_hash(&resume_secret.0, ZERO_RTT_SESSION_PROOF_DOMAIN || transcript)`).
///
/// Cryptographically binds `(challenge_id, handshake_id, server_host_key_fp, username, intent)`
/// to the live session's 256-bit `resume_secret` without any SSH private key or agent call.
pub fn compute_session_reconnect_proof(
    resume_secret: &ResumeSecret,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
) -> Result<[u8; 32]> {
    let transcript = zero_rtt_challenge_sign_transcript(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
    )?;
    let mut msg = Vec::with_capacity(ZERO_RTT_SESSION_PROOF_DOMAIN.len() + transcript.len());
    msg.extend_from_slice(ZERO_RTT_SESSION_PROOF_DOMAIN);
    msg.extend_from_slice(&transcript);
    Ok(*blake3::keyed_hash(&resume_secret.0, &msg).as_bytes())
}

/// Pre-solve and seal a full parallel spearhead batch (`route_count` unlinkable
/// [`ForwardSecretZeroRttEnvelope`] payloads, e.g. 8 routes for UDP0/UDP1/IPv4/IPv6/alt-hosts)
/// from one single-use session-scoped challenge using only `resume_secret` (ZERO SSH private key
/// or agent calls).
#[allow(clippy::too_many_arguments)]
pub fn seal_session_reconnect_spearhead_batch(
    challenge: &IssuedChallenge,
    server_host_x25519_pub: &[u8; 32],
    host_key_fingerprint: &str,
    client_device_binding: &[u8; 32],
    username: &str,
    session_id: SessionId,
    resume_secret: &ResumeSecret,
    route_count: u8,
) -> Result<SealedSpearheadBatch> {
    if route_count == 0 {
        return Err(OxError::Protocol("route_count 0 must be in 1..=255".into()));
    }

    let mut hid_bytes = [0u8; 16];
    fill_random(&mut hid_bytes)?;
    let handshake_id = HandshakeId(hid_bytes);

    let intent = ZeroRttIntent::ResumeSession {
        session_id,
        resume_secret: resume_secret.clone(),
        last_acked_offset: 0,
    };
    let proof = compute_session_reconnect_proof(
        resume_secret,
        &challenge.challenge_id,
        &handshake_id,
        host_key_fingerprint,
        username,
        &intent,
    )?;

    let mut envelopes = Vec::with_capacity(route_count as usize);
    for attempt_idx in 0..route_count {
        let env = seal_forward_secret_zero_rtt(
            challenge,
            server_host_x25519_pub,
            client_device_binding,
            handshake_id,
            attempt_idx,
            username,
            proof.to_vec(),
            intent.clone(),
        )?;
        envelopes.push(env);
    }

    Ok(SealedSpearheadBatch {
        handshake_id,
        challenge_id: challenge.challenge_id,
        envelopes,
        remaining_challenges: 0,
    })
}

/// Build the exact `SSHSIG` enveloped byte buffer to sign via an external signer such as
/// `ssh-agent`, 1Password, or a FIDO2 hardware key.
///
/// When the agent returns an OpenSSH `Signature`, pass `sig.as_bytes()` as `ssh_signature`
/// (compact raw bytes: 64 B for Ed25519, ~72 B for ECDSA P-256).
pub fn zero_rtt_challenge_agent_sign_data(
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
) -> Result<Vec<u8>> {
    let transcript = zero_rtt_challenge_sign_transcript(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
    )?;
    SshSig::signed_data(ZERO_RTT_PROOF_DOMAIN, HashAlg::Sha512, &transcript)
        .map_err(|e| OxError::Crypto(format!("failed to construct 0-RTT SSHSIG data: {e}")))
}
