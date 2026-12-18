use super::*;

// ============================================================================
// Low-level cryptographic helpers (HKDF, random bytes, device proof, Ed25519 seal)
// ============================================================================

pub(super) fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| OxError::Crypto("OS CSPRNG failure".into()))
}

pub(super) fn generate_x25519_keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    fill_random(&mut *sk_bytes)?;
    let secret = X25519StaticSecret::from(*sk_bytes);
    let public = X25519PublicKey::from(&secret);
    Ok((sk_bytes, *public.as_bytes()))
}

pub(super) fn x25519_dh_checked(sk: &[u8; 32], pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let secret = X25519StaticSecret::from(*sk);
    let peer = X25519PublicKey::from(*pk);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(OxError::Crypto("non-contributory X25519 public key".into()));
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

pub(super) fn hkdf_derive_key_and_nonce(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12])> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(info, &mut *okm)
        .map_err(|_| OxError::Crypto("HKDF-SHA256 expand failed".into()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm[32..44]);
    Ok((key, nonce))
}

pub(super) fn derive_server_vault_key(
    server_host_x25519_secret: &[u8; 32],
    host_key_fingerprint: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(
        Some(host_key_fingerprint.as_bytes()),
        server_host_x25519_secret,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(SERVER_VAULT_KDF_INFO, &mut *key)
        .map_err(|_| OxError::Crypto("HKDF-SHA256 vault key derivation failed".into()))?;
    Ok(key)
}

/// Derive a server-scoped device binding key from the client's master device secret and the
/// target server's SSH host key fingerprint.
///
/// The master `client_device_secret` never leaves the client's sealed vault; each server receives
/// an unlinkable 32-byte binding key via [`oxssh_proto::OxMessage::ZeroRttDeviceRegister`].
pub fn derive_host_device_binding(
    client_device_secret: &[u8; 32],
    host_key_fingerprint: &str,
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(DEVICE_BINDING_PREFIX.len() + host_key_fingerprint.len());
    msg.extend_from_slice(DEVICE_BINDING_PREFIX.as_bytes());
    msg.extend_from_slice(host_key_fingerprint.as_bytes());
    *blake3::keyed_hash(client_device_secret, &msg).as_bytes()
}

/// Compute `client_device_proof = blake3::keyed_hash(device_binding_key, handshake_id || attempt_idx || challenge_id)`.
pub fn compute_client_device_proof(
    device_binding_key: &[u8; 32],
    handshake_id: HandshakeId,
    attempt_idx: u8,
    challenge_id: &[u8; 16],
) -> [u8; 32] {
    let mut input = [0u8; 33];
    input[..16].copy_from_slice(&handshake_id.0);
    input[16] = attempt_idx;
    input[17..33].copy_from_slice(challenge_id);
    *blake3::keyed_hash(device_binding_key, &input).as_bytes()
}

/// Derive the 10-bit lookup shard ID (`0..1024`) deterministically from `challenge_id`:
/// `u16::from_be_bytes([challenge_id[0], challenge_id[1]]) & 0x03FF`.
///
/// Because `challenge_id` carries 128 bits of CSPRNG entropy, this distributes challenges uniformly
/// across 1,024 shards with zero wire-schema changes to [`IssuedChallenge`].
#[inline]
pub fn challenge_shard_id(challenge_id: &[u8; 16]) -> u16 {
    u16::from_be_bytes([challenge_id[0], challenge_id[1]]) & CHALLENGE_SHARD_MASK
}

/// Compute the per-packet 64-bit blinded lookup tag encrypted inside the outer header:
/// `blake3::keyed_hash(challenge_secret, b"oxssh-0rtt-tag-v2\0" || client_eph_x25519_pub)[..8]`.
///
/// Because every parallel spearhead generates a fresh random `client_eph_x25519_pub`, the decrypted
/// outer tag is an independent pseudorandom 64-bit value per packet — preventing post-compromise
/// correlation across parallel routes even if `server_host_priv` is leaked later, while requiring
/// only 1x RAM on the server and supporting the full `attempt_idx = 0..=255` range.
pub fn compute_blinded_tag(
    challenge_secret: &[u8; 32],
    client_eph_x25519_pub: &[u8; 32],
) -> [u8; 8] {
    let mut input = [0u8; 18 + 32];
    input[..18].copy_from_slice(BLINDED_TAG_DOMAIN);
    input[18..50].copy_from_slice(client_eph_x25519_pub);
    let hash = blake3::keyed_hash(challenge_secret, &input);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&hash.as_bytes()[..8]);
    tag
}

// ============================================================================
// Client-Public-Key Challenge Encryption (Ed25519 Edwards -> Montgomery X25519)
// ============================================================================

/// A 32-byte `challenge_secret` encrypted to a client's Ed25519 SSH public key using
/// birational Edwards->Montgomery X25519 + HKDF-SHA256 + ChaCha20Poly1305.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChallengeSecret {
    pub eph_pk: [u8; 32],
    #[serde(with = "serde_bytes_48")]
    pub ciphertext: [u8; 48],
}

impl fmt::Debug for EncryptedChallengeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedChallengeSecret")
            .field("eph_pk", &hex::encode(self.eph_pk))
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Client-side stored challenge secret representation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientChallengeSecret {
    /// Raw 32-byte secret (encrypted at rest by [`VaultSealer`] — used for non-Ed25519 keys or
    /// `ssh-agent`-only keys where raw decryption is unavailable).
    Plain([u8; 32]),
    /// Sealed directly to the client's Ed25519 SSH public key so cached disk state is unreadable
    /// without the client's Ed25519 private key.
    EncryptedEd25519(EncryptedChallengeSecret),
}

impl fmt::Debug for ClientChallengeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("ClientChallengeSecret::Plain([REDACTED])"),
            Self::EncryptedEd25519(enc) => f
                .debug_tuple("ClientChallengeSecret::EncryptedEd25519")
                .field(enc)
                .finish(),
        }
    }
}

impl Drop for ClientChallengeSecret {
    fn drop(&mut self) {
        if let Self::Plain(bytes) = self {
            bytes.zeroize();
        }
    }
}
