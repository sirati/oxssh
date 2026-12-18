use super::*;

impl From<IssuedChallengeWire> for IssuedChallenge {
    fn from(w: IssuedChallengeWire) -> Self {
        Self {
            challenge_id: w.challenge_id,
            challenge_secret: w.challenge_secret,
            server_eph_x25519_pub: w.server_eph_x25519_pub,
        }
    }
}

/// Forward-secret inner plaintext body encrypted inside [`ForwardSecretZeroRttEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardSecretZeroRttBody {
    /// Fresh random handshake ID shared across all parallel routes of this reconnect.
    pub handshake_id: HandshakeId,
    /// Unique per-route attempt index (`0..=255`: UDP0, UDP1, IPv6, AltTarget, flaky retries, etc.).
    pub attempt_idx: u8,
    /// `blake3::keyed_hash(&client_device_binding, handshake_id || attempt_idx || challenge_id)`.
    pub client_device_proof: [u8; 32],
    /// Target SSH username.
    pub username: String,
    /// Mandatory compact live SSH private key signature over
    /// `zero_rtt_challenge_sign_transcript(challenge_id, handshake_id, server_host_key_fp, username, intent)`.
    pub ssh_signature: Vec<u8>,
    /// Session resume or fresh connect intent.
    pub intent: ZeroRttIntent,
}

/// 2-layer nested dual-DH X25519 + ChaCha20Poly1305 forward-secret 0-RTT envelope.
///
/// Compact wire layout (`<= MAX_ZERO_RTT_ENVELOPE_BYTES` = 768 B; ~252 B for Ed25519 resume):
/// `version (1 B) || client_eph_x25519_pub (32 B) || outer_ct (26 B) || inner_ct (var)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSecretZeroRttEnvelope {
    pub version: u8,
    pub client_eph_x25519_pub: [u8; 32],
    pub outer_ct: [u8; 26],
    pub inner_ct: Vec<u8>,
}

impl ForwardSecretZeroRttEnvelope {
    /// Serialize into compact raw wire bytes, strictly enforcing `<= MAX_ZERO_RTT_ENVELOPE_BYTES`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let total = ENVELOPE_HEADER_BYTES + self.inner_ct.len();
        if total > MAX_ZERO_RTT_ENVELOPE_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: total,
                max: MAX_ZERO_RTT_ENVELOPE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.push(self.version);
        out.extend_from_slice(&self.client_eph_x25519_pub);
        out.extend_from_slice(&self.outer_ct);
        out.extend_from_slice(&self.inner_ct);
        Ok(out)
    }

    /// Decode from raw wire bytes, enforcing version and `<= MAX_ZERO_RTT_ENVELOPE_BYTES`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ZERO_RTT_ENVELOPE_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: bytes.len(),
                max: MAX_ZERO_RTT_ENVELOPE_BYTES,
            });
        }
        if bytes.len() < ENVELOPE_HEADER_BYTES + AEAD_TAG_BYTES {
            return Err(OxError::Protocol(
                "truncated forward-secret 0-RTT envelope".into(),
            ));
        }
        let version = bytes[0];
        if version != FORWARD_SECRET_ZERO_RTT_VERSION {
            return Err(OxError::Protocol(format!(
                "unsupported forward-secret 0-RTT envelope version {version}"
            )));
        }
        let mut client_eph_x25519_pub = [0u8; 32];
        client_eph_x25519_pub.copy_from_slice(&bytes[1..33]);
        let mut outer_ct = [0u8; 26];
        outer_ct.copy_from_slice(&bytes[33..59]);
        let inner_ct = bytes[59..].to_vec();
        Ok(Self {
            version,
            client_eph_x25519_pub,
            outer_ct,
            inner_ct,
        })
    }
}

pub(super) fn build_outer_aad(version: u8, eph_pk: &[u8; 32]) -> [u8; 33] {
    let mut aad = [0u8; 33];
    aad[0] = version;
    aad[1..33].copy_from_slice(eph_pk);
    aad
}

pub(super) fn build_inner_aad(version: u8, eph_pk: &[u8; 32], outer_ct: &[u8; 26]) -> [u8; 59] {
    let mut aad = [0u8; 59];
    aad[0] = version;
    aad[1..33].copy_from_slice(eph_pk);
    aad[33..59].copy_from_slice(outer_ct);
    aad
}

/// Seal a single unlinkable [`ForwardSecretZeroRttEnvelope`] for one parallel route (`attempt_idx`)
/// using a fresh random ephemeral X25519 keypair, returning compact encoded wire bytes
/// (`<= MAX_ZERO_RTT_ENVELOPE_BYTES`).
#[allow(clippy::too_many_arguments)]
pub fn seal_forward_secret_zero_rtt(
    challenge: &IssuedChallenge,
    server_host_x25519_pub: &[u8; 32],
    client_device_binding: &[u8; 32],
    handshake_id: HandshakeId,
    attempt_idx: u8,
    username: &str,
    ssh_signature: Vec<u8>,
    intent: ZeroRttIntent,
) -> Result<Vec<u8>> {
    if ssh_signature.is_empty() {
        return Err(OxError::Crypto(
            "ssh_signature must not be empty when sealing 0-RTT envelope".into(),
        ));
    }

    let client_device_proof = compute_client_device_proof(
        client_device_binding,
        handshake_id,
        attempt_idx,
        &challenge.challenge_id,
    );

    let body = ForwardSecretZeroRttBody {
        handshake_id,
        attempt_idx,
        client_device_proof,
        username: username.to_owned(),
        ssh_signature,
        intent,
    };
    let raw_body = Zeroizing::new(encode_payload(&body)?);
    if ENVELOPE_HEADER_BYTES + raw_body.len() + AEAD_TAG_BYTES > MAX_ZERO_RTT_ENVELOPE_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: ENVELOPE_HEADER_BYTES + raw_body.len() + AEAD_TAG_BYTES,
            max: MAX_ZERO_RTT_ENVELOPE_BYTES,
        });
    }

    // Fresh random ephemeral X25519 keypair per packet (100% unlinkable across parallel routes).
    let (eph_sk, eph_pk) = generate_x25519_keypair()?;
    let dh_static = x25519_dh_checked(&eph_sk, server_host_x25519_pub)?;
    let dh_eph = x25519_dh_checked(&eph_sk, &challenge.server_eph_x25519_pub)?;

    // Layer 1: Outer header AEAD encrypting `(shard_id: u16, blinded_tag: [u8; 8])` (10 B pt +
    // 16 B tag = 26 B). Zero cleartext challenge IDs, 1x server RAM, and per-packet blinded tags
    // preventing post-compromise correlation across parallel routes for all `attempt_idx = 0..=255`.
    let shard_id = challenge_shard_id(&challenge.challenge_id);
    let blinded_tag = compute_blinded_tag(&challenge.challenge_secret, &eph_pk);
    let mut outer_pt = [0u8; 10];
    outer_pt[..2].copy_from_slice(&shard_id.to_be_bytes());
    outer_pt[2..10].copy_from_slice(&blinded_tag);

    let (k_outer, n_outer) = hkdf_derive_key_and_nonce(Some(&eph_pk), &*dh_static, OUTER_KDF_INFO)?;
    let outer_aad = build_outer_aad(FORWARD_SECRET_ZERO_RTT_VERSION, &eph_pk);
    let outer_cipher = ChaCha20Poly1305::new_from_slice(&*k_outer)
        .map_err(|e| OxError::Crypto(format!("outer chacha init: {e}")))?;
    let outer_vec = outer_cipher
        .encrypt(
            Nonce::from_slice(&n_outer),
            Payload {
                msg: &outer_pt,
                aad: &outer_aad,
            },
        )
        .map_err(|_| OxError::Crypto("0-RTT outer header seal failed".into()))?;
    let outer_ct: [u8; 26] = outer_vec
        .try_into()
        .map_err(|_| OxError::Crypto("unexpected outer_ct length".into()))?;

    // Layer 2: Inner forward-secret body AEAD combining static DH + ephemeral DH + challenge_secret.
    let mut inner_ikm = Zeroizing::new([0u8; 96]);
    inner_ikm[..32].copy_from_slice(&*dh_static);
    inner_ikm[32..64].copy_from_slice(&*dh_eph);
    inner_ikm[64..96].copy_from_slice(&challenge.challenge_secret);

    let (k_inner, n_inner) = hkdf_derive_key_and_nonce(Some(&eph_pk), &*inner_ikm, INNER_KDF_INFO)?;
    let inner_aad = build_inner_aad(FORWARD_SECRET_ZERO_RTT_VERSION, &eph_pk, &outer_ct);
    let inner_cipher = ChaCha20Poly1305::new_from_slice(&*k_inner)
        .map_err(|e| OxError::Crypto(format!("inner chacha init: {e}")))?;
    let inner_ct = inner_cipher
        .encrypt(
            Nonce::from_slice(&n_inner),
            Payload {
                msg: &raw_body,
                aad: &inner_aad,
            },
        )
        .map_err(|_| OxError::Crypto("0-RTT inner body seal failed".into()))?;

    let envelope = ForwardSecretZeroRttEnvelope {
        version: FORWARD_SECRET_ZERO_RTT_VERSION,
        client_eph_x25519_pub: eph_pk,
        outer_ct,
        inner_ct,
    };
    envelope.to_bytes()
}

/// Decrypt the outer header of a [`ForwardSecretZeroRttEnvelope`] using the server's static X25519
/// host secret, returning `(shard_id, blinded_tag, dh_static)`.
pub fn open_forward_secret_zero_rtt_outer(
    envelope: &ForwardSecretZeroRttEnvelope,
    server_host_x25519_secret: &[u8; 32],
) -> Result<(u16, [u8; 8], Zeroizing<[u8; 32]>)> {
    if envelope.version != FORWARD_SECRET_ZERO_RTT_VERSION {
        return Err(OxError::Protocol(format!(
            "unsupported forward-secret 0-RTT envelope version {}",
            envelope.version
        )));
    }
    let dh_static = x25519_dh_checked(server_host_x25519_secret, &envelope.client_eph_x25519_pub)?;
    let (k_outer, n_outer) = hkdf_derive_key_and_nonce(
        Some(&envelope.client_eph_x25519_pub),
        &*dh_static,
        OUTER_KDF_INFO,
    )?;
    let outer_aad = build_outer_aad(envelope.version, &envelope.client_eph_x25519_pub);
    let outer_cipher = ChaCha20Poly1305::new_from_slice(&*k_outer)
        .map_err(|e| OxError::Crypto(format!("outer chacha init: {e}")))?;
    let pt = outer_cipher
        .decrypt(
            Nonce::from_slice(&n_outer),
            Payload {
                msg: &envelope.outer_ct,
                aad: &outer_aad,
            },
        )
        .map_err(|_| OxError::Crypto("0-RTT outer header authentication failed".into()))?;
    if pt.len() != 10 {
        return Err(OxError::Crypto(
            "invalid decrypted outer header length".into(),
        ));
    }
    let shard_id = u16::from_be_bytes([pt[0], pt[1]]);
    if shard_id >= CHALLENGE_SHARD_COUNT {
        return Err(OxError::Crypto("outer shard_id out of range".into()));
    }
    let mut blinded_tag = [0u8; 8];
    blinded_tag.copy_from_slice(&pt[2..10]);
    Ok((shard_id, blinded_tag, dh_static))
}
