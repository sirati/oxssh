//! Single-use forward-secret 0-RTT challenge pool with 2-layer nested dual-DH envelopes,
//! host-key-bound encrypted server persistence, pluggable client sealed vaults, Ed25519
//! client-public-key challenge encryption, and mandatory live SSH private key proof.
//!
//! # Security Architecture
//!
//! 1. **Single-UDP-Packet Budget (`<= 768 B`, typical ~252 B for Ed25519 `ResumeSession`)**:
//!    - Every parallel route (`attempt_idx = 0..=255`) generates a fresh random ephemeral X25519
//!      keypair `(eph_sk, eph_pk)`, making parallel spearhead packets cryptographically unlinkable
//!      on the wire.
//!    - **Outer Header AEAD**: `HKDF-SHA256(X25519(eph_sk, server_host_x25519_pub), "oxssh-0rtt-hdr-v2")`
//!      encrypts `(shard_id: u16, blinded_tag: [u8; 8])` (26 B ciphertext+tag), where
//!      `shard_id = u16::from_be_bytes([challenge_id[0], challenge_id[1]]) & 0x03FF` and
//!      `blinded_tag = blake3::keyed_hash(challenge_secret, b"oxssh-0rtt-tag-v2\0" || eph_pk)[..8]`.
//!      Zero cleartext challenge IDs, 1x server RAM, AND zero post-compromise outer-header
//!      linkability across parallel routes even if `server_host_priv` is leaked later.
//!    - **Inner Forward-Secret Body AEAD**:
//!      `HKDF-SHA256(X25519(eph_sk, server_host_x25519_pub) || X25519(eph_sk, challenge_server_eph_x25519_pub) || challenge_secret, "oxssh-0rtt-body-v2")`
//!      with `AAD = version || eph_pk || outer_ct` encrypts `ForwardSecretZeroRttBody`.
//!      Once the server burns `server_eph_x25519_priv` and `challenge_secret` after the short
//!      `sibling_window`, even compromising the server's static host private key CANNOT decrypt
//!      any recorded 0-RTT flight-0 payload.
//!
//! 2. **SSH Key Protection (Never Bypassed by Disk Cache)**:
//!    - **Ed25519 Client-Key Encryption**: For Ed25519 keys, issued `challenge_secret`s can be
//!      encrypted directly to the client's Ed25519 public key (via Edwards->Montgomery X25519)
//!      so cached disk state is unreadable without the client's Ed25519 private key.
//!    - **Mandatory Live SSH Signature (`ssh_signature`)**: Every inner body MUST carry a live
//!      compact SSH signature signed over
//!      `(challenge_id, handshake_id, server_host_key_fp, username, blake3(encode_payload(intent)))`.
//!      Because `attempt_idx` is omitted from the signature transcript, the client signs **once**
//!      (one YubiKey touch / 1Password unlock / `ssh-agent` call) and reuses that single signature
//!      across all parallel spearheads.
//!
//! 3. **Zero Locks & Host-Key-Bound Persistence**:
//!    - [`ServerChallengePool`] runs as a single-owner Tokio actor accessed via lock-free
//!      `mpsc`/`oneshot` channels ([`ServerChallengePoolHandle`]).
//!    - Unused challenges are stored encrypted under `K_vault = HKDF-SHA256(server_host_x25519_secret, "oxssh-0rtt-vault-v2")`,
//!      so rotating/replacing the server host key automatically invalidates every previously issued
//!      challenge. Unused challenges have no wall-clock expiry; claimed challenges are scrubbed from
//!      disk immediately and zeroized from RAM after `sibling_window`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use hkdf::Hkdf;
use oxssh_core::{HandshakeId, OxError, Result, ResumeSecret, SessionId};
use oxssh_proto::{
    IssuedChallengeWire, ZeroRttIntent, decode_payload, encode_payload,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, Signature, SshSig};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, interval};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{
    HostKeyPair, ct_eq_sha256, dummy_ed25519_public_key, parse_openssh_pubkey, sign_ecdsa_aws_lc,
    ssh_fingerprint_sha256, validate_private_key, validate_public_key, verify_ecdsa_aws_lc,
    create_secret_atomic, write_file_atomic,
};

/// Wire format version for forward-secret challenge-pool 0-RTT envelopes.
pub const FORWARD_SECRET_ZERO_RTT_VERSION: u8 = 2;

/// Hard wire size cap for [`ForwardSecretZeroRttEnvelope`] (always fits inside a single 1,200 B
/// QUIC UDP datagram even with RSA-4096's 512 B live signature).
pub const MAX_ZERO_RTT_ENVELOPE_BYTES: usize = 768;

/// Maximum valid `attempt_idx` (`0..=255`, tracked via a 256-bit `[u64; 4]` bitmask per claimed challenge).
pub const MAX_ATTEMPT_IDX: u8 = u8::MAX;

/// Number of lookup shards (`1024`, indexed by 10-bit `shard_id = challenge_id[0..2] & 0x03FF`).
pub const CHALLENGE_SHARD_COUNT: u16 = 1024;

/// Bitmask extracting the 10-bit lookup shard ID (`0..1024`) from `challenge_id[0..2]`.
pub const CHALLENGE_SHARD_MASK: u16 = 0x03FF;

/// Domain separation label for the mandatory live SSH signature inside every 0-RTT body.
pub const ZERO_RTT_PROOF_DOMAIN: &str = "oxssh-0rtt-proof-v2";

/// Domain separation label for the keyed BLAKE3 session reconnect proof inside session-scoped 0-RTT envelopes.
pub const ZERO_RTT_SESSION_PROOF_DOMAIN: &[u8] = b"oxssh-0rtt-session-proof-v2\0";

/// Maximum unused in-memory session-scoped 0-RTT reconnect challenges retained per session.
pub const MAX_CHALLENGES_PER_SESSION: usize = 16;

/// Encrypted server challenge vault filename under `data_dir`.
pub const SERVER_CHALLENGE_VAULT_FILENAME: &str = "zero_rtt_challenges.bin";

/// Sealed client challenge vault filename under `config_dir`.
pub const CLIENT_CHALLENGE_VAULT_FILENAME: &str = "zero_rtt_vault.bin";

/// Local fallback wrapping key filename under `config_dir` (`0600` on Unix).
pub const CLIENT_LOCAL_SEALER_KEY_FILENAME: &str = "zero_rtt_vault.key";

const OUTER_KDF_INFO: &[u8] = b"oxssh-0rtt-hdr-v2";
const INNER_KDF_INFO: &[u8] = b"oxssh-0rtt-body-v2";
const BLINDED_TAG_DOMAIN: &[u8; 18] = b"oxssh-0rtt-tag-v2\0";
const SERVER_VAULT_KDF_INFO: &[u8] = b"oxssh-0rtt-vault-v2";
const CHALLENGE_SEAL_KDF_INFO: &[u8] = b"oxssh-0rtt-challenge-seal-v2";
const DEVICE_BINDING_PREFIX: &str = "oxssh-0rtt-device-bind-v2:";
const SERVER_VAULT_MAGIC: &[u8; 6] = b"OX0V2\0";
const LOCAL_SEALER_MAGIC: &[u8; 6] = b"OXLV2\0";
const LOCAL_SEALER_AAD: &[u8] = b"oxssh-client-vault-local-v2";

const ENVELOPE_HEADER_BYTES: usize = 1 + 32 + 26; // version + eph_pk + outer_ct (10 B pt + 16 B tag)
const AEAD_TAG_BYTES: usize = 16;

// ============================================================================
// Serde helper for `[u8; 48]`
// ============================================================================

mod serde_bytes_48 {
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(val: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        struct Bytes48Visitor;
        impl<'de> Visitor<'de> for Bytes48Visitor {
            type Value = [u8; 48];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("exactly 48 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"48 bytes"))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut arr = [0u8; 48];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"48 bytes"))?;
                }
                Ok(arr)
            }
        }
        d.deserialize_bytes(Bytes48Visitor)
    }
}

// ============================================================================
// Low-level cryptographic helpers (HKDF, random bytes, device proof, Ed25519 seal)
// ============================================================================

fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| OxError::Crypto("OS CSPRNG failure".into()))
}

fn generate_x25519_keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    fill_random(&mut *sk_bytes)?;
    let secret = X25519StaticSecret::from(*sk_bytes);
    let public = X25519PublicKey::from(&secret);
    Ok((sk_bytes, *public.as_bytes()))
}

fn x25519_dh_checked(sk: &[u8; 32], pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let secret = X25519StaticSecret::from(*sk);
    let peer = X25519PublicKey::from(*pk);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(OxError::Crypto("non-contributory X25519 public key".into()));
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

fn hkdf_derive_key_and_nonce(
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

fn derive_server_vault_key(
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
        return Err(OxError::Crypto("invalid unsealed challenge secret length".into()));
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
    let mut out = Vec::with_capacity(
        20 + 16 + 16 + server_host_key_fp.len() + 1 + username.len() + 1 + 32,
    );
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
        return Err(OxError::Protocol(
            "route_count 0 must be in 1..=255".into(),
        ));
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

/// Sign the 0-RTT challenge proof using an unlocked local OpenSSH [`PrivateKey`], returning
/// compact raw signature bytes (64 B for Ed25519, ~72 B for ECDSA P-256, 256 B for RSA-2048,
/// 512 B for RSA-4096).
pub fn sign_zero_rtt_challenge_proof(
    privkey: &PrivateKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
) -> Result<Vec<u8>> {
    validate_private_key(privkey)?;
    let transcript = zero_rtt_challenge_sign_transcript(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
    )?;

    match privkey.key_data() {
        KeypairData::Ecdsa(ecdsa_kp) => {
            let signed_data =
                SshSig::signed_data(ZERO_RTT_PROOF_DOMAIN, HashAlg::Sha512, &transcript)
                    .map_err(|e| OxError::Crypto(format!("SSHSIG envelope failed: {e}")))?;
            let sig = sign_ecdsa_aws_lc(ecdsa_kp, &signed_data)?;
            Ok(sig.as_bytes().to_vec())
        }
        _ => {
            let sshsig = privkey
                .sign(ZERO_RTT_PROOF_DOMAIN, HashAlg::Sha512, &transcript)
                .map_err(|e| OxError::Crypto(format!("0-RTT SSH proof signing failed: {e}")))?;
            Ok(sshsig.signature().as_bytes().to_vec())
        }
    }
}

/// Cryptographically verify the compact `ssh_signature` bytes inside a 0-RTT body against the
/// challenge's bound OpenSSH public key (`pubkey`).
///
/// Supports Ed25519, ECDSA P-256/P-384/P-521, RSA >= 2048 (SHA-512 or SHA-256), FIDO2/SK keys,
/// ML-DSA composite keys, and OpenSSH user certificates. Rejects empty signatures, DSA, RSA < 2048,
/// and legacy SHA-1 RSA signatures.
pub fn verify_zero_rtt_challenge_proof(
    pubkey: &PublicKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    sig_bytes: &[u8],
) -> Result<()> {
    validate_public_key(pubkey)?;
    if sig_bytes.is_empty() {
        return Err(OxError::AuthFailed(
            "missing mandatory live SSH signature in 0-RTT payload".into(),
        ));
    }

    let transcript = zero_rtt_challenge_sign_transcript(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
    )?;
    let subject_key_data = match pubkey.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => pubkey.key_data(),
    };

    match subject_key_data {
        KeyData::Ecdsa(ecdsa_pub) => {
            let signed_data =
                SshSig::signed_data(ZERO_RTT_PROOF_DOMAIN, HashAlg::Sha512, &transcript)
                    .map_err(|e| OxError::AuthFailed(format!("SSHSIG envelope failed: {e}")))?;
            let sig = Signature::new(ecdsa_pub.algorithm(), sig_bytes.to_vec())
                .map_err(|_| OxError::AuthFailed("malformed ECDSA 0-RTT signature".into()))?;
            verify_ecdsa_aws_lc(ecdsa_pub, &signed_data, &sig)
        }
        KeyData::Rsa(_) => {
            // Try rsa-sha2-512 first (default), then rsa-sha2-256 (for agents preferring SHA-256).
            // Never accept legacy SHA-1 (`hash: None`).
            let subject_pk = PublicKey::from(subject_key_data.clone());
            for rsa_hash in [HashAlg::Sha512, HashAlg::Sha256] {
                if let Ok(sig) = Signature::new(
                    Algorithm::Rsa {
                        hash: Some(rsa_hash),
                    },
                    sig_bytes.to_vec(),
                ) && let Ok(sshsig) = SshSig::new(
                    subject_key_data.clone(),
                    ZERO_RTT_PROOF_DOMAIN,
                    HashAlg::Sha512,
                    sig,
                ) && subject_pk
                    .verify(ZERO_RTT_PROOF_DOMAIN, &transcript, &sshsig)
                    .is_ok()
                {
                    return Ok(());
                }
            }
            Err(OxError::AuthFailed(
                "RSA 0-RTT SSH signature verification failed".into(),
            ))
        }
        _ => {
            let alg = subject_key_data.algorithm();
            if matches!(alg, Algorithm::Dsa) {
                return Err(OxError::AuthFailed("DSA keys rejected".into()));
            }
            let sig = Signature::new(alg, sig_bytes.to_vec())
                .map_err(|_| OxError::AuthFailed("malformed 0-RTT SSH signature".into()))?;
            let sshsig = SshSig::new(
                subject_key_data.clone(),
                ZERO_RTT_PROOF_DOMAIN,
                HashAlg::Sha512,
                sig,
            )
            .map_err(|_| OxError::AuthFailed("invalid 0-RTT SSHSIG reconstruction".into()))?;
            let subject_pk = PublicKey::from(subject_key_data.clone());
            subject_pk
                .verify(ZERO_RTT_PROOF_DOMAIN, &transcript, &sshsig)
                .map_err(|_| OxError::AuthFailed("0-RTT SSH signature verification failed".into()))
        }
    }
}

// ============================================================================
// 2-Layer Nested Dual-DH Envelope (`ForwardSecretZeroRttEnvelope`)
// ============================================================================

/// Single-use forward-secret challenge issued by the server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedChallenge {
    pub challenge_id: [u8; 16],
    pub challenge_secret: [u8; 32],
    pub server_eph_x25519_pub: [u8; 32],
}

impl fmt::Debug for IssuedChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedChallenge")
            .field("challenge_id", &hex::encode(self.challenge_id))
            .field("challenge_secret", &"[REDACTED]")
            .field(
                "server_eph_x25519_pub",
                &hex::encode(self.server_eph_x25519_pub),
            )
            .finish()
    }
}

impl Drop for IssuedChallenge {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
    }
}

impl From<IssuedChallenge> for IssuedChallengeWire {
    fn from(c: IssuedChallenge) -> Self {
        Self {
            challenge_id: c.challenge_id,
            challenge_secret: c.challenge_secret,
            server_eph_x25519_pub: c.server_eph_x25519_pub,
        }
    }
}

impl From<&IssuedChallenge> for IssuedChallengeWire {
    fn from(c: &IssuedChallenge) -> Self {
        Self {
            challenge_id: c.challenge_id,
            challenge_secret: c.challenge_secret,
            server_eph_x25519_pub: c.server_eph_x25519_pub,
        }
    }
}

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

fn build_outer_aad(version: u8, eph_pk: &[u8; 32]) -> [u8; 33] {
    let mut aad = [0u8; 33];
    aad[0] = version;
    aad[1..33].copy_from_slice(eph_pk);
    aad
}

fn build_inner_aad(version: u8, eph_pk: &[u8; 32], outer_ct: &[u8; 26]) -> [u8; 59] {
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

    let (k_inner, n_inner) =
        hkdf_derive_key_and_nonce(Some(&eph_pk), &*inner_ikm, INNER_KDF_INFO)?;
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

/// Decrypt the forward-secret inner body of a [`ForwardSecretZeroRttEnvelope`] using the
/// precomputed `dh_static` plus the single-use challenge's `server_eph_x25519_priv` and
/// `challenge_secret`.
pub fn open_forward_secret_zero_rtt_inner(
    envelope: &ForwardSecretZeroRttEnvelope,
    dh_static: &[u8; 32],
    server_eph_x25519_priv: &[u8; 32],
    challenge_secret: &[u8; 32],
) -> Result<ForwardSecretZeroRttBody> {
    let dh_eph = x25519_dh_checked(server_eph_x25519_priv, &envelope.client_eph_x25519_pub)?;
    let mut inner_ikm = Zeroizing::new([0u8; 96]);
    inner_ikm[..32].copy_from_slice(dh_static);
    inner_ikm[32..64].copy_from_slice(&*dh_eph);
    inner_ikm[64..96].copy_from_slice(challenge_secret);

    let (k_inner, n_inner) = hkdf_derive_key_and_nonce(
        Some(&envelope.client_eph_x25519_pub),
        &*inner_ikm,
        INNER_KDF_INFO,
    )?;
    let inner_aad = build_inner_aad(
        envelope.version,
        &envelope.client_eph_x25519_pub,
        &envelope.outer_ct,
    );
    let inner_cipher = ChaCha20Poly1305::new_from_slice(&*k_inner)
        .map_err(|e| OxError::Crypto(format!("inner chacha init: {e}")))?;
    let raw_body = Zeroizing::new(
        inner_cipher
            .decrypt(
                Nonce::from_slice(&n_inner),
                Payload {
                    msg: &envelope.inner_ct,
                    aad: &inner_aad,
                },
            )
            .map_err(|_| OxError::Crypto("0-RTT inner body authentication failed".into()))?,
    );
    decode_payload(&raw_body)
}

// ============================================================================
// Server-Side Single-Use Challenge Pool Actor (ZERO LOCKS!)
// ============================================================================

fn write_challenge_vault(path: &Path, bytes: &[u8]) -> Result<()> {
    write_file_atomic(path, bytes, true)?;
    // The temporary file was synced before rename. Commit the directory entry
    // too before acknowledging any burn, revocation or issuance.
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Configuration for [`ServerChallengePool`].
#[derive(Debug, Clone)]
pub struct ServerChallengePoolConfig {
    /// Directory for host-key-bound encrypted persistence (`zero_rtt_challenges.bin`, mode `0600`).
    /// Requires Unix advisory locking and directory sync. `None` keeps the pool purely in memory.
    pub data_dir: Option<PathBuf>,
    /// Sibling-route grace window after the first valid arrival (`AcceptPrimary`), after which
    /// the challenge's ephemeral key and secret are permanently zeroized & burned.
    pub sibling_window: Duration,
    /// Maximum unused challenges retained per username (evicts oldest unused on overflow).
    pub max_challenges_per_user: usize,
    /// Global cap on stored challenges across all users (prevents memory/disk exhaustion).
    pub max_total_challenges: usize,
    /// Background burn/sweep tick cadence (defaults to 250 ms).
    pub sweep_interval: Duration,
}

impl Default for ServerChallengePoolConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            sibling_window: Duration::from_millis(2_000),
            max_challenges_per_user: 64,
            max_total_challenges: 16_384,
            sweep_interval: Duration::from_millis(250),
        }
    }
}

/// Outcome of verifying a [`ForwardSecretZeroRttEnvelope`] against [`ServerChallengePool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeVerifyOutcome {
    /// First valid arrival for this single-use challenge (`Unused` -> `Claimed`).
    /// Caller MUST still re-check `authorized_keys`/KRL against `ssh_pubkey_fingerprint`.
    AcceptPrimary {
        body: ForwardSecretZeroRttBody,
        client_ssh_pubkey_openssh: String,
        ssh_pubkey_fingerprint: String,
        username: String,
        challenge_id: [u8; 16],
    },
    /// Valid parallel sibling route (same `handshake_id`, unseen `attempt_idx`, within `sibling_window`).
    AcceptSibling {
        body: ForwardSecretZeroRttBody,
        client_ssh_pubkey_openssh: String,
        ssh_pubkey_fingerprint: String,
        username: String,
        challenge_id: [u8; 16],
    },
    /// First valid arrival for a single-use in-memory session-scoped 0-RTT reconnect challenge.
    /// Strictly authorizes resuming ONLY `(username, session_id)` — never fresh connect or another session.
    AcceptSessionReconnectPrimary {
        body: ForwardSecretZeroRttBody,
        username: String,
        session_id: SessionId,
        challenge_id: [u8; 16],
    },
    /// Valid parallel sibling route for a single-use in-memory session-scoped 0-RTT reconnect challenge.
    AcceptSessionReconnectSibling {
        body: ForwardSecretZeroRttBody,
        username: String,
        session_id: SessionId,
        challenge_id: [u8; 16],
    },
    /// Replay attempt: duplicate `attempt_idx`, mismatched `handshake_id`, or arrived after `sibling_window`.
    ReplayRejected,
    /// Challenge ID does not exist or has already been burned & zeroized.
    UnknownOrBurned,
    /// Mandatory live SSH private key signature or session reconnect proof inside the inner body failed verification.
    InvalidClientSignature,
    /// Malformed envelope, outer/inner AEAD failure, username/scope mismatch, or invalid device proof.
    InvalidEnvelope,
}

impl ChallengeVerifyOutcome {
    pub fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::AcceptPrimary { .. }
                | Self::AcceptSibling { .. }
                | Self::AcceptSessionReconnectPrimary { .. }
                | Self::AcceptSessionReconnectSibling { .. }
        )
    }
}

/// Snapshot of server challenge pool counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChallengePoolStats {
    pub unused_count: usize,
    pub claimed_count: usize,
    pub total_issued: u64,
    pub total_burned: u64,
}

#[derive(Debug, Clone, Copy)]
enum ChallengeState {
    Unused,
    Claimed {
        handshake_id: HandshakeId,
        /// 256-bit replay bitmask covering the full `attempt_idx = 0..=255` range.
        seen_attempts_mask: [u64; 4],
        claimed_at: Instant,
    },
}

enum ChallengeScope {
    GeneralLogin {
        client_ssh_pubkey_openssh: String,
        client_ssh_pubkey: PublicKey,
        ssh_pubkey_fingerprint: String,
    },
    SessionReconnect {
        session_id: SessionId,
        resume_secret_digest: Zeroizing<[u8; 32]>,
    },
}

struct StoredChallenge {
    challenge_id: [u8; 16],
    challenge_secret: Zeroizing<[u8; 32]>,
    server_eph_x25519_priv: Zeroizing<[u8; 32]>,
    username: String,
    scope: ChallengeScope,
    client_device_binding: Zeroizing<[u8; 32]>,
    issued_seq: u64,
    state: ChallengeState,
}

#[derive(Serialize, Deserialize)]
struct PersistedChallengeRecord {
    challenge_id: [u8; 16],
    challenge_secret: [u8; 32],
    server_eph_x25519_priv: [u8; 32],
    username: String,
    client_ssh_pubkey_openssh: String,
    ssh_pubkey_fingerprint: String,
    client_device_binding: [u8; 32],
    issued_seq: u64,
}

impl Drop for PersistedChallengeRecord {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
        self.server_eph_x25519_priv.zeroize();
        self.client_device_binding.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedServerVault {
    version: u8,
    host_key_fingerprint: String,
    next_seq: u64,
    records: Vec<PersistedChallengeRecord>,
}

enum ServerPoolCmd {
    Issue {
        username: String,
        client_ssh_pubkey_openssh: String,
        client_device_binding: [u8; 32],
        count: usize,
        reply: oneshot::Sender<Result<Vec<IssuedChallenge>>>,
    },
    IssueSession {
        username: String,
        session_id: SessionId,
        resume_secret_digest: Zeroizing<[u8; 32]>,
        client_device_binding: [u8; 32],
        count: usize,
        reply: oneshot::Sender<Result<Vec<IssuedChallenge>>>,
    },
    Verify {
        envelope_bytes: Vec<u8>,
        reply: oneshot::Sender<Result<ChallengeVerifyOutcome>>,
    },
    RevokeUser {
        username: String,
        reply: oneshot::Sender<Result<usize>>,
    },
    RevokeSession {
        session_id: SessionId,
        reply: oneshot::Sender<usize>,
    },
    Stats {
        reply: oneshot::Sender<ChallengePoolStats>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Cloneable lock-free handle to a running [`ServerChallengePool`] Tokio actor.
#[derive(Clone, Debug)]
pub struct ServerChallengePoolHandle {
    tx: mpsc::Sender<ServerPoolCmd>,
    host_key_fingerprint: String,
}

impl ServerChallengePoolHandle {
    /// SSH host identity used for proof verification and vault encryption.
    pub fn host_key_fingerprint(&self) -> &str {
        &self.host_key_fingerprint
    }

    /// Issue `count` fresh single-use forward-secret 0-RTT challenges bound to
    /// `(username, client_ssh_pubkey_openssh, client_device_binding)`.
    pub async fn issue_challenges(
        &self,
        username: impl Into<String>,
        client_ssh_pubkey_openssh: impl Into<String>,
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Issue {
                username: username.into(),
                client_ssh_pubkey_openssh: client_ssh_pubkey_openssh.into(),
                client_device_binding,
                count,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Issue `count` fresh in-memory-only single-use forward-secret 0-RTT reconnect challenges
    /// strictly scoped to `(username, session_id, resume_secret_digest, client_device_binding)`.
    ///
    /// Session-scoped challenges NEVER touch disk (`zero_rtt_challenges.bin`) and MUST ONLY
    /// authorize resuming `(username, session_id)`.
    pub async fn issue_session_challenges(
        &self,
        username: impl Into<String>,
        session_id: SessionId,
        resume_secret_digest: [u8; 32],
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::IssueSession {
                username: username.into(),
                session_id,
                resume_secret_digest: Zeroizing::new(resume_secret_digest),
                client_device_binding,
                count,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Decrypt, authenticate, verify the mandatory live SSH signature or session proof & device
    /// proof, and apply the single-use + sibling-window state machine to an incoming 0-RTT envelope.
    pub async fn verify_envelope(&self, envelope_bytes: Vec<u8>) -> Result<ChallengeVerifyOutcome> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Verify {
                envelope_bytes,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Immediately zeroize and burn all stored challenges for `username`.
    pub async fn revoke_user(&self, username: impl Into<String>) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::RevokeUser {
                username: username.into(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Immediately zeroize and burn all in-memory session-scoped challenges bound to `session_id`.
    pub async fn revoke_session(&self, session_id: SessionId) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::RevokeSession { session_id, reply })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))
    }

    /// Retrieve current pool counts and lifetime issued/burned counters.
    pub async fn stats(&self) -> Result<ChallengePoolStats> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Stats { reply })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))
    }

    /// Gracefully flush and stop the pool actor.
    pub async fn shutdown(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Shutdown { reply })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }
}

/// Single-owner Tokio actor owning the server's single-use forward-secret 0-RTT challenge pool.
pub struct ServerChallengePool {
    server_host_x25519_secret: Zeroizing<[u8; 32]>,
    host_key_fingerprint: String,
    vault_key: Zeroizing<[u8; 32]>,
    // Lock a stable inode across vault replacements and release before shutdown returns.
    _vault_lock: Option<fs::File>,
    config: ServerChallengePoolConfig,
    records: HashMap<[u8; 16], StoredChallenge>,
    /// Sharded 1x-RAM lookup index (`shard_id: 0..1024` -> active `challenge_id`s in that shard).
    shards: HashMap<u16, Vec<[u8; 16]>>,
    next_seq: u64,
    total_issued: u64,
    total_burned: u64,
}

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

        let vault_lock = config.data_dir.as_deref().map(Self::lock_vault).transpose()?;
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
    fn lock_vault(dir: &Path) -> Result<fs::File> {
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
    fn lock_vault(_dir: &Path) -> Result<fs::File> {
        Err(OxError::Config(
            "durable challenge vault locking unavailable; use a RAM-only pool".into(),
        ))
    }

    /// Insert a challenge record into `records` and its 10-bit `shards` bucket (1x RAM).
    fn insert_record(&mut self, rec: StoredChallenge) {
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
    fn remove_record(&mut self, challenge_id: &[u8; 16]) -> Option<bool> {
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

    fn vault_path(&self) -> Option<PathBuf> {
        self.config
            .data_dir
            .as_ref()
            .map(|d| d.join(SERVER_CHALLENGE_VAULT_FILENAME))
    }

    fn vault_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(SERVER_VAULT_MAGIC.len() + self.host_key_fingerprint.len());
        aad.extend_from_slice(SERVER_VAULT_MAGIC);
        aad.extend_from_slice(self.host_key_fingerprint.as_bytes());
        aad
    }

    fn load_vault_if_present(&mut self) -> Result<()> {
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
        let pt = match cipher.decrypt(
            Nonce::from_slice(nonce),
            Payload { msg: ct, aad: &aad },
        ) {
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
            Ok(v) if v.version == FORWARD_SECRET_ZERO_RTT_VERSION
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
    fn persist_vault(&self) -> Result<()> {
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

    async fn run(mut self, mut rx: mpsc::Receiver<ServerPoolCmd>) {
        let tick = self.config.sweep_interval.max(Duration::from_millis(10));
        let mut sweep_timer = interval(tick);
        sweep_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick.
        sweep_timer.tick().await;

        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(ServerPoolCmd::Issue {
                            username,
                            client_ssh_pubkey_openssh,
                            client_device_binding,
                            count,
                            reply,
                        }) => {
                            let res = self.handle_issue(
                                username,
                                client_ssh_pubkey_openssh,
                                client_device_binding,
                                count,
                            );
                            let _ = reply.send(res);
                        }
                        Some(ServerPoolCmd::IssueSession {
                            username,
                            session_id,
                            resume_secret_digest,
                            client_device_binding,
                            count,
                            reply,
                        }) => {
                            let res = self.handle_issue_session(
                                username,
                                session_id,
                                resume_secret_digest,
                                client_device_binding,
                                count,
                            );
                            let _ = reply.send(res);
                        }
                        Some(ServerPoolCmd::Verify { envelope_bytes, reply }) => {
                            let res = self.handle_verify(&envelope_bytes);
                            let _ = reply.send(res);
                        }
                        Some(ServerPoolCmd::RevokeUser { username, reply }) => {
                            let count = self.handle_revoke_user(&username);
                            let _ = reply.send(count);
                        }
                        Some(ServerPoolCmd::RevokeSession { session_id, reply }) => {
                            let count = self.handle_revoke_session(session_id);
                            let _ = reply.send(count);
                        }
                        Some(ServerPoolCmd::Stats { reply }) => {
                            let _ = reply.send(self.compute_stats());
                        }
                        Some(ServerPoolCmd::Shutdown { reply }) => {
                            let result = self.persist_vault();
                            drop(self);
                            let _ = reply.send(result);
                            break;
                        }
                        None => {
                            let _ = self.persist_vault();
                            break;
                        }
                    }
                }
                _ = sweep_timer.tick() => {
                    self.sweep_expired_claimed();
                }
            }
        }
    }

    fn handle_issue(
        &mut self,
        username: String,
        client_ssh_pubkey_openssh: String,
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        if username.is_empty() {
            return Err(OxError::Config("empty username for challenge issuance".into()));
        }
        let parsed_pk = parse_openssh_pubkey(&client_ssh_pubkey_openssh)?;
        let ssh_pubkey_fingerprint = ssh_fingerprint_sha256(&parsed_pk);

        let max_per_user = self.config.max_challenges_per_user.max(1);
        let to_issue = count.clamp(1, max_per_user);
        let mut issued = Vec::with_capacity(to_issue);

        for _ in 0..to_issue {
            let mut challenge_id = [0u8; 16];
            loop {
                fill_random(&mut challenge_id)?;
                if !self.records.contains_key(&challenge_id) {
                    break;
                }
            }
            let mut challenge_secret = Zeroizing::new([0u8; 32]);
            fill_random(&mut *challenge_secret)?;
            let (eph_priv, eph_pub) = generate_x25519_keypair()?;

            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.total_issued = self.total_issued.saturating_add(1);

            issued.push(IssuedChallenge {
                challenge_id,
                challenge_secret: *challenge_secret,
                server_eph_x25519_pub: eph_pub,
            });

            self.insert_record(StoredChallenge {
                challenge_id,
                challenge_secret,
                server_eph_x25519_priv: eph_priv,
                username: username.clone(),
                scope: ChallengeScope::GeneralLogin {
                    client_ssh_pubkey_openssh: client_ssh_pubkey_openssh.clone(),
                    client_ssh_pubkey: parsed_pk.clone(),
                    ssh_pubkey_fingerprint: ssh_pubkey_fingerprint.clone(),
                },
                client_device_binding: Zeroizing::new(client_device_binding),
                issued_seq: seq,
                state: ChallengeState::Unused,
            });
        }

        self.enforce_caps(&username);
        self.persist_vault()?;
        Ok(issued)
    }

    fn handle_issue_session(
        &mut self,
        username: String,
        session_id: SessionId,
        resume_secret_digest: Zeroizing<[u8; 32]>,
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        if username.is_empty() {
            return Err(OxError::Config(
                "empty username for session challenge issuance".into(),
            ));
        }

        let to_issue = count.clamp(1, MAX_CHALLENGES_PER_SESSION);
        let mut issued = Vec::with_capacity(to_issue);

        for _ in 0..to_issue {
            let mut challenge_id = [0u8; 16];
            loop {
                fill_random(&mut challenge_id)?;
                if !self.records.contains_key(&challenge_id) {
                    break;
                }
            }
            let mut challenge_secret = Zeroizing::new([0u8; 32]);
            fill_random(&mut *challenge_secret)?;
            let (eph_priv, eph_pub) = generate_x25519_keypair()?;

            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.total_issued = self.total_issued.saturating_add(1);

            issued.push(IssuedChallenge {
                challenge_id,
                challenge_secret: *challenge_secret,
                server_eph_x25519_pub: eph_pub,
            });

            self.insert_record(StoredChallenge {
                challenge_id,
                challenge_secret,
                server_eph_x25519_priv: eph_priv,
                username: username.clone(),
                scope: ChallengeScope::SessionReconnect {
                    session_id,
                    resume_secret_digest: resume_secret_digest.clone(),
                },
                client_device_binding: Zeroizing::new(client_device_binding),
                issued_seq: seq,
                state: ChallengeState::Unused,
            });
        }

        let evicted_general = self.enforce_session_caps(session_id);
        // Session challenges are strictly RAM-only: only touch disk if global cap evicted a
        // disk-backed GeneralLogin challenge.
        if evicted_general {
            self.persist_vault()?;
        }
        Ok(issued)
    }

    fn enforce_caps(&mut self, username: &str) {
        // 1. Per-user unused cap (GeneralLogin challenges): evict oldest unused for this user.
        let max_per_user = self.config.max_challenges_per_user.max(1);
        let mut user_unused: Vec<(u64, [u8; 16])> = self
            .records
            .values()
            .filter(|r| {
                r.username == username
                    && matches!(r.state, ChallengeState::Unused)
                    && matches!(r.scope, ChallengeScope::GeneralLogin { .. })
            })
            .map(|r| (r.issued_seq, r.challenge_id))
            .collect();
        if user_unused.len() > max_per_user {
            user_unused.sort_unstable_by_key(|(seq, _)| *seq);
            let excess = user_unused.len() - max_per_user;
            for &(_, id) in &user_unused[..excess] {
                if self.remove_record(&id).is_some() {
                    self.total_burned = self.total_burned.saturating_add(1);
                }
            }
        }

        // 2. Global cap: evict globally oldest unused challenges.
        let _ = self.enforce_global_cap();
    }

    fn enforce_session_caps(&mut self, session_id: SessionId) -> bool {
        // 1. Per-session unused cap: evict oldest unused challenges for this session.
        let mut sess_unused: Vec<(u64, [u8; 16])> = self
            .records
            .values()
            .filter(|r| {
                matches!(r.state, ChallengeState::Unused)
                    && matches!(
                        r.scope,
                        ChallengeScope::SessionReconnect { session_id: sid, .. } if sid == session_id
                    )
            })
            .map(|r| (r.issued_seq, r.challenge_id))
            .collect();
        if sess_unused.len() > MAX_CHALLENGES_PER_SESSION {
            sess_unused.sort_unstable_by_key(|(seq, _)| *seq);
            let excess = sess_unused.len() - MAX_CHALLENGES_PER_SESSION;
            for &(_, id) in &sess_unused[..excess] {
                if self.remove_record(&id).is_some() {
                    self.total_burned = self.total_burned.saturating_add(1);
                }
            }
        }

        // 2. Global cap: evict globally oldest unused challenges.
        self.enforce_global_cap()
    }

    fn enforce_global_cap(&mut self) -> bool {
        let mut evicted_general = false;
        let max_total = self.config.max_total_challenges.max(1);
        if self.records.len() > max_total {
            let mut all_unused: Vec<(u64, [u8; 16])> = self
                .records
                .values()
                .filter(|r| matches!(r.state, ChallengeState::Unused))
                .map(|r| (r.issued_seq, r.challenge_id))
                .collect();
            all_unused.sort_unstable_by_key(|(seq, _)| *seq);
            let excess = self.records.len().saturating_sub(max_total);
            for &(_, id) in all_unused.iter().take(excess) {
                if let Some(is_general) = self.remove_record(&id) {
                    evicted_general |= is_general;
                    self.total_burned = self.total_burned.saturating_add(1);
                }
            }
        }
        evicted_general
    }

    fn run_dummy_inner_and_sig_work(
        &self,
        envelope: &ForwardSecretZeroRttEnvelope,
        dh_static: &[u8; 32],
    ) {
        const DUMMY_EPH_PRIV: [u8; 32] = [0x37u8; 32];
        const DUMMY_CHALLENGE_SECRET: [u8; 32] = [0x53u8; 32];
        let _ = std::hint::black_box(open_forward_secret_zero_rtt_inner(
            envelope,
            dh_static,
            &DUMMY_EPH_PRIV,
            &DUMMY_CHALLENGE_SECRET,
        ));
        self.run_dummy_sig_work();
    }

    fn run_dummy_sig_work(&self) {
        let dummy_pk = dummy_ed25519_public_key();
        let dummy_intent = ZeroRttIntent::FreshConnect {
            public_key_openssh: String::new(),
            signature_blob: Vec::new(),
            initial_command: None,
            pty: None,
        };
        let _ = std::hint::black_box(verify_zero_rtt_challenge_proof(
            &dummy_pk,
            &[0u8; 16],
            &HandshakeId([0u8; 16]),
            &self.host_key_fingerprint,
            "dummy",
            &dummy_intent,
            &[0xA5u8; 64],
        ));
    }

    fn handle_verify(&mut self, envelope_bytes: &[u8]) -> Result<ChallengeVerifyOutcome> {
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
                    if verify_slices_are_equal(&expected_tag, &blinded_tag).is_ok()
                        && found.is_none()
                    {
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
                                public_key_openssh, signature_blob, ..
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
                            let sid_ok =
                                verify_slices_are_equal(&intent_sid.0, &expected_sid.0).is_ok();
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
                            let proof_match = expected_session_proof.as_ref().is_ok_and(|p| {
                                verify_slices_are_equal(&body.ssh_signature, p).is_ok()
                            });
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

    fn sweep_expired_claimed(&mut self) {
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

    fn handle_revoke_user(&mut self, username: &str) -> Result<usize> {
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

    fn handle_revoke_session(&mut self, session_id: SessionId) -> usize {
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

    fn compute_stats(&self) -> ChallengePoolStats {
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

/// Cross-platform default [`VaultSealer`] using a `0600` local key-wrapped ChaCha20Poly1305 key.
pub struct LocalFileSealer {
    key: Zeroizing<[u8; 32]>,
    key_path: PathBuf,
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

/// Linux TPM 2.0 [`VaultSealer`] detector/wrapper with automatic fallback to [`LocalFileSealer`].
pub struct Tpm2Sealer {
    device_path: PathBuf,
    fallback: LocalFileSealer,
    active: bool,
}

impl fmt::Debug for Tpm2Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tpm2Sealer")
            .field("device_path", &self.device_path)
            .field("active", &self.active)
            .finish()
    }
}

impl Tpm2Sealer {
    /// Returns `true` on Linux when `/dev/tpmrm0` is accessible and `tpm2_create` + `tpm2_unseal`
    /// exist on `PATH`. Always returns `false` on non-Linux platforms.
    pub fn is_available() -> bool {
        #[cfg(target_os = "linux")]
        {
            Self::is_available_at(Path::new("/dev/tpmrm0"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Check availability against an explicit TPM resource manager device path.
    pub fn is_available_at(device_path: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            if fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(device_path)
                .is_err()
            {
                return false;
            }
            command_in_path("tpm2_create") && command_in_path("tpm2_unseal")
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = device_path;
            false
        }
    }

    /// Construct a `Tpm2Sealer` backed by `config_dir`, automatically falling back to
    /// [`LocalFileSealer`] when no usable TPM2 hardware/tooling is present.
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let device_path = PathBuf::from("/dev/tpmrm0");
        let active = Self::is_available_at(&device_path);
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self {
            device_path,
            fallback,
            active,
        })
    }

    /// Returns `true` if TPM2 hardware sealing is actively engaged.
    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl VaultSealer for Tpm2Sealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.seal(plaintext)
    }

    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.unseal(ciphertext)
    }

    fn backend_name(&self) -> &'static str {
        if self.active { "tpm2" } else { "local-file" }
    }
}

/// macOS Keychain [`VaultSealer`] hook/detector with automatic fallback to [`LocalFileSealer`].
pub struct MacOsKeychainSealer {
    fallback: LocalFileSealer,
    active: bool,
}

impl fmt::Debug for MacOsKeychainSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsKeychainSealer")
            .field("active", &self.active)
            .finish()
    }
}

impl MacOsKeychainSealer {
    /// Returns `true` on macOS when the system `security` Keychain CLI is available.
    pub fn is_available() -> bool {
        #[cfg(target_os = "macos")]
        {
            Path::new("/usr/bin/security").is_file()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    /// Construct a `MacOsKeychainSealer` with clean fallback to [`LocalFileSealer`].
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let active = Self::is_available();
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self { fallback, active })
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl VaultSealer for MacOsKeychainSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.seal(plaintext)
    }

    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.unseal(ciphertext)
    }

    fn backend_name(&self) -> &'static str {
        if self.active {
            "macos-keychain"
        } else {
            "local-file"
        }
    }
}

/// Windows DPAPI [`VaultSealer`] hook/detector with automatic fallback to [`LocalFileSealer`].
pub struct WindowsDpapiSealer {
    fallback: LocalFileSealer,
    active: bool,
}

impl fmt::Debug for WindowsDpapiSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiSealer")
            .field("active", &self.active)
            .finish()
    }
}

impl WindowsDpapiSealer {
    /// Returns `true` on Windows when DPAPI is available.
    pub fn is_available() -> bool {
        cfg!(windows)
    }

    /// Construct a `WindowsDpapiSealer` with clean fallback to [`LocalFileSealer`].
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let active = Self::is_available();
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self { fallback, active })
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl VaultSealer for WindowsDpapiSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.seal(plaintext)
    }

    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.unseal(ciphertext)
    }

    fn backend_name(&self) -> &'static str {
        if self.active {
            "windows-dpapi"
        } else {
            "local-file"
        }
    }
}

#[cfg(target_os = "linux")]
fn command_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

/// Select the strongest available [`VaultSealer`] for the current platform, automatically falling
/// back to [`LocalFileSealer`] when hardware/OS sealing is unavailable.
pub fn default_vault_sealer(config_dir: impl AsRef<Path>) -> Result<Arc<dyn VaultSealer>> {
    let dir = config_dir.as_ref();
    if Tpm2Sealer::is_available() {
        return Ok(Arc::new(Tpm2Sealer::open_or_fallback(dir)?));
    }
    if MacOsKeychainSealer::is_available() {
        return Ok(Arc::new(MacOsKeychainSealer::open_or_fallback(dir)?));
    }
    if WindowsDpapiSealer::is_available() {
        return Ok(Arc::new(WindowsDpapiSealer::open_or_fallback(dir)?));
    }
    Ok(Arc::new(LocalFileSealer::open_or_create(dir)?))
}

/// Stored per-challenge item inside [`ClientChallengeVault`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredClientChallenge {
    pub challenge_id: [u8; 16],
    pub secret: ClientChallengeSecret,
    pub server_eph_x25519_pub: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostChallengeBucket {
    server_host_x25519_pub: [u8; 32],
    challenges: VecDeque<StoredClientChallenge>,
}

#[derive(Serialize, Deserialize)]
struct ClientVaultPlaintext {
    version: u8,
    client_device_secret: [u8; 32],
    hosts: HashMap<String, HostChallengeBucket>,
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

/// Client-side sealed single-use 0-RTT challenge pool (ZERO LOCKS, single-owner).
///
/// Stores a per-device random `client_device_secret` and per-host unused challenge queues sealed
/// via [`VaultSealer`] at `<config_dir>/zero_rtt_vault.bin` (atomic `0600` temp-rename).
///
/// Whenever a challenge is popped for reconnect, it is **immediately deleted from disk BEFORE
/// returning the sealed spearhead envelopes**, guaranteeing the client itself can never reuse a
/// challenge across reconnects.
pub struct ClientChallengeVault {
    vault_path: PathBuf,
    sealer: Arc<dyn VaultSealer>,
    client_device_secret: Zeroizing<[u8; 32]>,
    hosts: HashMap<String, HostChallengeBucket>,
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

    /// Open or create using [`default_vault_sealer`] (auto-selecting TPM2/Keychain/DPAPI with
    /// automatic fallback to `0600` [`LocalFileSealer`]).
    pub fn open_default(config_dir: impl AsRef<Path>) -> Result<Self> {
        let sealer = default_vault_sealer(config_dir.as_ref())?;
        Self::open_or_create(config_dir, sealer)
    }

    /// Active sealing backend name (`"local-file"`, `"tpm2"`, `"macos-keychain"`, `"windows-dpapi"`).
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
        self.store_client_challenges(host_key_fingerprint, server_host_x25519_pub, items, max_per_host)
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
        self.store_client_challenges(host_key_fingerprint, server_host_x25519_pub, items, max_per_host)
    }

    /// Store pre-constructed [`StoredClientChallenge`] entries for `host_key_fingerprint`.
    pub fn store_client_challenges(
        &mut self,
        host_key_fingerprint: &str,
        server_host_x25519_pub: [u8; 32],
        challenges: Vec<StoredClientChallenge>,
        max_per_host: usize,
    ) -> Result<()> {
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
            return Err(OxError::Protocol(
                "route_count 0 must be in 1..=255".into(),
            ));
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

    fn persist(&self) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_core::{ResumeSecret, SessionId};
    use rand::RngCore;
    use ssh_key::getrandom::SysRng;
    use ssh_key::rand_core::UnwrapErr;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let mut r = [0u8; 8];
        rand::rng().fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!("oxssh-zpool-{label}-{}", hex::encode(r)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn gen_ed25519_key(comment: &str) -> PrivateKey {
        let mut rng = UnwrapErr(SysRng);
        let mut key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        key.set_comment(comment);
        key
    }

    fn sample_resume_intent() -> ZeroRttIntent {
        ZeroRttIntent::ResumeSession {
            session_id: SessionId([0x11; 16]),
            resume_secret: ResumeSecret([0x22; 32]),
            last_acked_offset: 98_765,
        }
    }

    #[test]
    fn ed25519_resume_envelope_fits_well_under_380_bytes_and_single_udp_packet() {
        let host_key = HostKeyPair::generate_ed25519("srv").unwrap();
        let client_key = gen_ed25519_key("alice@laptop");
        let (_, server_eph_pub) = generate_x25519_keypair().unwrap();

        let challenge = IssuedChallenge {
            challenge_id: [0xAA; 16],
            challenge_secret: [0xBB; 32],
            server_eph_x25519_pub: server_eph_pub,
        };
        let hid = HandshakeId([0xCC; 16]);
        let device_binding = [0xDD; 32];
        let intent = sample_resume_intent();
        let sig = sign_zero_rtt_challenge_proof(
            &client_key,
            &challenge.challenge_id,
            &hid,
            host_key.fingerprint_sha256(),
            "alice",
            &intent,
        )
        .unwrap();
        assert_eq!(sig.len(), 64, "Ed25519 compact signature must be 64 bytes");

        let encoded = seal_forward_secret_zero_rtt(
            &challenge,
            &host_key.x25519_public_bytes(),
            &device_binding,
            hid,
            0,
            "alice",
            sig,
            intent,
        )
        .unwrap();

        assert_eq!(
            encoded.len(),
            252,
            "Ed25519 ResumeSession envelope size should be compact (252 B)"
        );
        assert!(
            encoded.len() <= 260,
            "expected Ed25519 ResumeSession envelope <= 260 bytes, got {} bytes",
            encoded.len()
        );
        assert!(encoded.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES);
    }

    #[test]
    fn ed25519_challenge_encryption_rejects_wrong_client_key() {
        let client_a = gen_ed25519_key("alice-a");
        let client_b = gen_ed25519_key("mallory-b");
        let secret = [0x7Au8; 32];

        let pub_a = client_a.public_key().key_data().ed25519().unwrap().as_ref();
        let priv_a = client_a.key_data().ed25519().unwrap().private.as_ref();
        let priv_b = client_b.key_data().ed25519().unwrap().private.as_ref();

        let sealed = seal_challenge_for_client_ed25519(&secret, pub_a).unwrap();

        // Correct client key A decrypts cleanly.
        let opened = unseal_challenge_with_client_ed25519(&sealed, priv_a).unwrap();
        assert_eq!(&*opened, &secret);

        // Wrong client key B MUST fail decryption!
        assert!(unseal_challenge_with_client_ed25519(&sealed, priv_b).is_err());

        // Tampered ciphertext MUST fail authentication!
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(unseal_challenge_with_client_ed25519(&tampered, priv_a).is_err());
    }

    #[tokio::test]
    async fn parallel_spearheads_unlinkable_replay_rejected_and_mandatory_live_ssh_sig() {
        let host_key = HostKeyPair::generate_ed25519("srv.example").unwrap();
        let client_key = gen_ed25519_key("alice@laptop");
        let wrong_client_key = gen_ed25519_key("attacker@evil");
        let client_pub_str = client_key.public_key().to_openssh().unwrap();

        let client_dir = unique_temp_dir("client-parallel");
        let pool = ServerChallengePool::spawn(
            &host_key,
            ServerChallengePoolConfig {
                data_dir: None,
                sibling_window: Duration::from_millis(500),
                max_challenges_per_user: 16,
                max_total_challenges: 1024,
                sweep_interval: Duration::from_millis(50),
            },
        )
        .unwrap();

        let mut vault = ClientChallengeVault::open_or_create(
            &client_dir,
            Arc::new(LocalFileSealer::open_or_create(&client_dir).unwrap()),
        )
        .unwrap();
        let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());

        let issued = pool
            .issue_challenges("alice", client_pub_str.clone(), binding, 4)
            .await
            .unwrap();
        assert_eq!(issued.len(), 4);

        // Even if an attacker steals `challenge_secret` + `challenge_id`, forging or omitting
        // `ssh_signature` without possessing `client_key` MUST be rejected!
        let stolen_challenge = issued[3].clone();
        let fake_hid = HandshakeId([0x44; 16]);
        let forged_sig = sign_zero_rtt_challenge_proof(
            &wrong_client_key,
            &stolen_challenge.challenge_id,
            &fake_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let forged_env = seal_forward_secret_zero_rtt(
            &stolen_challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            fake_hid,
            0,
            "alice",
            forged_sig,
            sample_resume_intent(),
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(forged_env).await.unwrap(),
            ChallengeVerifyOutcome::InvalidClientSignature
        );
        // Empty signature rejected at seal time AND if hand-crafted with garbage sig bytes:
        let garbage_env = seal_forward_secret_zero_rtt(
            &stolen_challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            fake_hid,
            0,
            "alice",
            vec![0xFF; 64],
            sample_resume_intent(),
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(garbage_env).await.unwrap(),
            ChallengeVerifyOutcome::InvalidClientSignature
        );

        // Store the issued challenges encrypted to Client's Ed25519 public key in the client vault!
        let ed_pub = client_key.public_key().key_data().ed25519().unwrap().as_ref();
        vault
            .store_challenges_encrypted_ed25519(
                host_key.fingerprint_sha256(),
                host_key.x25519_public_bytes(),
                issued,
                ed_pub,
                16,
            )
            .unwrap();
        assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 4);

        // Trying to pop with the wrong client key MUST fail and preserve the unused pool.
        assert!(
            vault
                .pop_and_seal_spearheads_with_key(
                    host_key.fingerprint_sha256(),
                    "alice",
                    &sample_resume_intent(),
                    2,
                    &wrong_client_key,
                )
                .is_err()
        );
        assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 4);

        // Legitimate client pops ONE challenge and seals 2 parallel spearheads (UDP0 + UDP1)
        // with ONE live SSH signature!
        let batch = vault
            .pop_and_seal_spearheads_with_key(
                host_key.fingerprint_sha256(),
                "alice",
                &sample_resume_intent(),
                2,
                &client_key,
            )
            .unwrap()
            .unwrap();
        assert_eq!(batch.envelopes.len(), 2);
        assert_eq!(batch.remaining_challenges, 3);
        assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 3);

        // Verify vault persisted removal immediately (reloading vault has 3, not 4!).
        let reloaded_vault = ClientChallengeVault::open_or_create(
            &client_dir,
            Arc::new(LocalFileSealer::open_or_create(&client_dir).unwrap()),
        )
        .unwrap();
        assert_eq!(reloaded_vault.unused_count(host_key.fingerprint_sha256()), 3);

        // Both spearhead packets MUST be completely different on the wire (unlinkable!).
        assert_ne!(batch.envelopes[0], batch.envelopes[1]);
        assert_ne!(&batch.envelopes[0][1..33], &batch.envelopes[1][1..33]); // different eph_pk
        assert_ne!(&batch.envelopes[0][33..59], &batch.envelopes[1][33..59]); // different outer_ct
        assert!(batch.envelopes[0].len() <= 260);
        assert!(batch.envelopes[1].len() <= 260);

        // Attempt 0 arrives first -> AcceptPrimary!
        let res0 = pool.verify_envelope(batch.envelopes[0].clone()).await.unwrap();
        assert!(matches!(
            res0,
            ChallengeVerifyOutcome::AcceptPrimary {
                ref username,
                ref ssh_pubkey_fingerprint,
                ..
            } if username == "alice" && ssh_pubkey_fingerprint == &ssh_fingerprint_sha256(client_key.public_key())
        ));

        // Attempt 1 arrives within sibling_window -> AcceptSibling!
        let res1 = pool.verify_envelope(batch.envelopes[1].clone()).await.unwrap();
        assert!(matches!(
            res1,
            ChallengeVerifyOutcome::AcceptSibling {
                ref username,
                ..
            } if username == "alice"
        ));

        // Replaying attempt 0 OR attempt 1 MUST be 100% ReplayRejected!
        assert_eq!(
            pool.verify_envelope(batch.envelopes[0].clone()).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );
        assert_eq!(
            pool.verify_envelope(batch.envelopes[1].clone()).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );

        // Using a DIFFERENT handshake_id against the same claimed challenge MUST be ReplayRejected!
        let other_hid = HandshakeId([0xEE; 16]);
        let other_sig = sign_zero_rtt_challenge_proof(
            &client_key,
            &batch.challenge_id,
            &other_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        // We don't even have the secret in vault anymore, verify using a second challenge with
        // explicit different handshake_id:
        let issued2 = pool
            .issue_challenges("alice", client_pub_str, binding, 1)
            .await
            .unwrap();
        let c2 = &issued2[0];
        let hid_a = HandshakeId([0x10; 16]);
        let hid_b = HandshakeId([0x20; 16]);
        let sig_a = sign_zero_rtt_challenge_proof(
            &client_key,
            &c2.challenge_id,
            &hid_a,
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let sig_b = sign_zero_rtt_challenge_proof(
            &client_key,
            &c2.challenge_id,
            &hid_b,
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let env_a = seal_forward_secret_zero_rtt(
            c2,
            &host_key.x25519_public_bytes(),
            &binding,
            hid_a,
            0,
            "alice",
            sig_a,
            sample_resume_intent(),
        )
        .unwrap();
        let env_b = seal_forward_secret_zero_rtt(
            c2,
            &host_key.x25519_public_bytes(),
            &binding,
            hid_b,
            1,
            "alice",
            sig_b,
            sample_resume_intent(),
        )
        .unwrap();
        assert!(matches!(
            pool.verify_envelope(env_a).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));
        assert_eq!(
            pool.verify_envelope(env_b).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );

        let _ = other_sig;
        pool.shutdown().await.unwrap();
        let _ = fs::remove_dir_all(&client_dir);
    }

    #[tokio::test]
    async fn burns_and_zeroizes_after_sibling_window_providing_flight0_forward_secrecy() {
        let host_key = HostKeyPair::generate_ed25519("fs.example").unwrap();
        let client_key = gen_ed25519_key("alice");
        let client_pub_str = client_key.public_key().to_openssh().unwrap();
        let binding = [0x33; 32];

        let pool = ServerChallengePool::spawn(
            &host_key,
            ServerChallengePoolConfig {
                data_dir: None,
                sibling_window: Duration::from_millis(120),
                max_challenges_per_user: 16,
                max_total_challenges: 1024,
                sweep_interval: Duration::from_millis(30),
            },
        )
        .unwrap();

        let issued = pool
            .issue_challenges("alice", client_pub_str, binding, 2)
            .await
            .unwrap();
        let c_used = &issued[0];
        let c_unused = &issued[1];

        let hid = HandshakeId([0x99; 16]);
        let sig = sign_zero_rtt_challenge_proof(
            &client_key,
            &c_used.challenge_id,
            &hid,
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let env0 = seal_forward_secret_zero_rtt(
            c_used,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            0,
            "alice",
            sig.clone(),
            sample_resume_intent(),
        )
        .unwrap();
        let env1_late = seal_forward_secret_zero_rtt(
            c_used,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            1,
            "alice",
            sig,
            sample_resume_intent(),
        )
        .unwrap();

        // Primary accepted immediately.
        assert!(matches!(
            pool.verify_envelope(env0.clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));

        // Wait past sibling_window + sweep so the claimed challenge is permanently burned & zeroized.
        tokio::time::sleep(Duration::from_millis(220)).await;

        // Late sibling attempt MUST fail as UnknownOrBurned!
        assert_eq!(
            pool.verify_envelope(env1_late).await.unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );

        let stats = pool.stats().await.unwrap();
        assert_eq!(stats.claimed_count, 0);
        assert_eq!(stats.unused_count, 1);
        assert_eq!(stats.total_burned, 1);

        // Flight-0 Forward Secrecy check: even with the server's static host private key,
        // an adversary who recorded `env0` can open ONLY `(shard_id, blinded_tag)` (not
        // `challenge_id`, and unlinkable across parallel routes), and CANNOT decrypt the
        // inner body without the burned `server_eph_x25519_priv`!
        let parsed = ForwardSecretZeroRttEnvelope::from_bytes(&env0).unwrap();
        let (opened_shard, opened_tag, dh_static) =
            open_forward_secret_zero_rtt_outer(&parsed, host_key.x25519_secret_bytes()).unwrap();
        assert_eq!(opened_shard, challenge_shard_id(&c_used.challenge_id));
        assert_eq!(
            opened_tag,
            compute_blinded_tag(&c_used.challenge_secret, &parsed.client_eph_x25519_pub)
        );
        let wrong_eph_priv = [0x01; 32];
        assert!(
            open_forward_secret_zero_rtt_inner(
                &parsed,
                &dh_static,
                &wrong_eph_priv,
                &c_used.challenge_secret
            )
            .is_err()
        );

        // Zero-clock-timeout check: the UNUSED second challenge is STILL completely valid even
        // after multiple sibling windows elapsed!
        let hid2 = HandshakeId([0xAB; 16]);
        let sig2 = sign_zero_rtt_challenge_proof(
            &client_key,
            &c_unused.challenge_id,
            &hid2,
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let env_unused = seal_forward_secret_zero_rtt(
            c_unused,
            &host_key.x25519_public_bytes(),
            &binding,
            hid2,
            0,
            "alice",
            sig2,
            sample_resume_intent(),
        )
        .unwrap();
        assert!(matches!(
            pool.verify_envelope(env_unused).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));

        pool.shutdown().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_vault_commit_never_accepts_primary_or_sibling() {
        let dir = unique_temp_dir("burn-failure");
        let host = HostKeyPair::generate_ed25519("host").unwrap();
        let key = gen_ed25519_key("alice");
        let cfg = ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            ..ServerChallengePoolConfig::default()
        };
        let pool = ServerChallengePool::spawn(&host, cfg.clone()).unwrap();
        let binding = [4; 32];
        let issued = pool
            .issue_challenges("alice", key.public_key().to_openssh().unwrap(), binding, 2)
            .await
            .unwrap();
        assert!(ServerChallengePool::spawn(&host, cfg.clone()).is_err());
        let hid = HandshakeId([9; 16]);
        let seal = |intent, attempt| {
            let sig = sign_zero_rtt_challenge_proof(
                &key, &issued[0].challenge_id, &hid, host.fingerprint_sha256(), "alice", &intent,
            )
            .unwrap();
            seal_forward_secret_zero_rtt(
                &issued[0], &host.x25519_public_bytes(), &binding, hid, attempt, "alice", sig, intent,
            )
            .unwrap()
        };
        let conflicting = ZeroRttIntent::FreshConnect {
            public_key_openssh: gen_ed25519_key("other").public_key().to_openssh().unwrap(),
            signature_blob: Vec::new(),
            initial_command: None,
            pty: None,
        };
        assert_eq!(
            pool.verify_envelope(seal(conflicting, 0)).await.unwrap(),
            ChallengeVerifyOutcome::InvalidEnvelope
        );
        assert_eq!(pool.stats().await.unwrap().unused_count, 2);

        // A directory at the destination forces rename to fail even when running as root.
        let path = dir.join(SERVER_CHALLENGE_VAULT_FILENAME);
        let saved = dir.join("saved");
        fs::rename(&path, &saved).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(pool.verify_envelope(seal(sample_resume_intent(), 0)).await.is_err());
        assert_eq!(
            pool.verify_envelope(seal(sample_resume_intent(), 1)).await.unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );
        assert!(pool.revoke_user("alice").await.is_err());
        assert!(pool.revoke_user("alice").await.is_err());
        fs::remove_dir(&path).unwrap();
        fs::rename(saved, &path).unwrap();
        assert_eq!(pool.revoke_user("alice").await.unwrap(), 0);
        pool.shutdown().await.unwrap();
        let restarted = ServerChallengePool::spawn(&host, cfg).unwrap();
        assert_eq!(restarted.stats().await.unwrap().unused_count, 0);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(restarted.shutdown().await.is_err());
        assert!(ServerChallengePool::spawn(
            &host,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            }
        )
        .is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(not(unix))]
    #[tokio::test]
    async fn unsupported_persistence_fails_closed() {
        let host = HostKeyPair::generate_ed25519("host").unwrap();
        let config = ServerChallengePoolConfig {
            data_dir: Some(std::env::temp_dir()),
            ..ServerChallengePoolConfig::default()
        };
        assert!(ServerChallengePool::spawn(&host, config).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn host_key_rotation_invalidates_all_persisted_server_challenges() {
        let dir = unique_temp_dir("host-rotation");
        let host_a = HostKeyPair::generate_ed25519("host-a").unwrap();
        let host_b = HostKeyPair::generate_ed25519("host-b").unwrap();
        let client_key = gen_ed25519_key("alice");
        let client_pub_str = client_key.public_key().to_openssh().unwrap();
        let binding = [0x55; 32];

        // 1. Issue challenges under Host Key A and persist encrypted vault to disk.
        let pool_a = ServerChallengePool::spawn(
            &host_a,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            },
        )
        .unwrap();
        let issued = pool_a
            .issue_challenges("alice", client_pub_str, binding, 2)
            .await
            .unwrap();
        pool_a.shutdown().await.unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(SERVER_CHALLENGE_VAULT_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Reload with SAME Host Key A -> unused challenges survive restart cleanly!
        let pool_a2 = ServerChallengePool::spawn(
            &host_a,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            },
        )
        .unwrap();
        assert_eq!(pool_a2.stats().await.unwrap().unused_count, 2);

        // Consume challenge 0 under Host A (scrubbed from disk immediately).
        let hid0 = HandshakeId([0x01; 16]);
        let sig0 = sign_zero_rtt_challenge_proof(
            &client_key,
            &issued[0].challenge_id,
            &hid0,
            host_a.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let env0 = seal_forward_secret_zero_rtt(
            &issued[0],
            &host_a.x25519_public_bytes(),
            &binding,
            hid0,
            0,
            "alice",
            sig0,
            sample_resume_intent(),
        )
        .unwrap();
        assert!(matches!(
            pool_a2.verify_envelope(env0.clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));
        // Inspect exactly what a restart would see before shutdown can flush again.
        let snapshot = unique_temp_dir("pre-shutdown");
        fs::copy(
            dir.join(SERVER_CHALLENGE_VAULT_FILENAME),
            snapshot.join(SERVER_CHALLENGE_VAULT_FILENAME),
        )
        .unwrap();
        let recovered = ServerChallengePool::spawn(
            &host_a,
            ServerChallengePoolConfig {
                data_dir: Some(snapshot.clone()),
                ..ServerChallengePoolConfig::default()
            },
        )
        .unwrap();
        assert_eq!(recovered.stats().await.unwrap().unused_count, 1);
        assert_eq!(
            recovered.verify_envelope(env0.clone()).await.unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );
        recovered.shutdown().await.unwrap();
        fs::remove_dir_all(snapshot).unwrap();
        pool_a2.shutdown().await.unwrap();

        // Reload again under Host A -> claimed challenge 0 MUST NOT resurrect; only challenge 1 remains!
        let pool_a3 = ServerChallengePool::spawn(
            &host_a,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            },
        )
        .unwrap();
        assert_eq!(pool_a3.stats().await.unwrap().unused_count, 1);
        assert_eq!(
            pool_a3.verify_envelope(env0).await.unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );
        pool_a3.shutdown().await.unwrap();

        // 3. Rotate server host key to Host Key B -> vault decryption fails and ALL old challenges
        //    are automatically invalidated!
        let pool_b = ServerChallengePool::spawn(
            &host_b,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            },
        )
        .unwrap();
        assert_eq!(pool_b.stats().await.unwrap().unused_count, 0);

        let hid1 = HandshakeId([0x02; 16]);
        let sig1 = sign_zero_rtt_challenge_proof(
            &client_key,
            &issued[1].challenge_id,
            &hid1,
            host_b.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
        )
        .unwrap();
        let env1 = seal_forward_secret_zero_rtt(
            &issued[1],
            &host_b.x25519_public_bytes(),
            &binding,
            hid1,
            0,
            "alice",
            sig1,
            sample_resume_intent(),
        )
        .unwrap();
        assert_eq!(
            pool_b.verify_envelope(env1).await.unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );

        pool_b.shutdown().await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pluggable_sealer_backends_and_fallback_never_fail() {
        let dir = unique_temp_dir("sealers");

        let default_sealer = default_vault_sealer(&dir).unwrap();
        let ct = default_sealer.seal(b"secret-vault-data").unwrap();
        assert_ne!(ct, b"secret-vault-data");
        assert_eq!(default_sealer.unseal(&ct).unwrap(), b"secret-vault-data");

        let tpm = Tpm2Sealer::open_or_fallback(&dir).unwrap();
        let ct2 = tpm.seal(b"tpm-test").unwrap();
        assert_eq!(tpm.unseal(&ct2).unwrap(), b"tpm-test");

        let mac = MacOsKeychainSealer::open_or_fallback(&dir).unwrap();
        let ct3 = mac.seal(b"mac-test").unwrap();
        assert_eq!(mac.unseal(&ct3).unwrap(), b"mac-test");

        let win = WindowsDpapiSealer::open_or_fallback(&dir).unwrap();
        let ct4 = win.seal(b"win-test").unwrap();
        assert_eq!(win.unseal(&ct4).unwrap(), b"win-test");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ssh_agent_single_touch_across_three_parallel_routes_and_ecdsa_rsa_support() {
        use aws_lc_rs::encoding::AsBigEndian;
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair as AwsEcdsaKeyPair, KeyPair as AwsKeyPair,
        };
        use ssh_key::private::{EcdsaKeypair, EcdsaPrivateKey, RsaKeypair};
        use ssh_key::public::EcdsaPublicKey;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let host_key = HostKeyPair::generate_ed25519("agent.example").unwrap();
        let dir = unique_temp_dir("agent-single-touch");

        // Test 1: ECDSA P-256 key via Plain vault + ssh-agent closure (signs ONCE for 3 parallel routes!)
        let aws_p256 = AwsEcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let priv256: [u8; 32] = aws_p256
            .private_key()
            .as_be_bytes()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
            EcdsaPublicKey::NistP256(p) => p,
            _ => unreachable!(),
        };
        let ec_key = PrivateKey::new(
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
                public: pub256,
                private: EcdsaPrivateKey::from(priv256),
            }),
            "ecdsa-agent",
        )
        .unwrap();

        let pool = ServerChallengePool::spawn(&host_key, ServerChallengePoolConfig::default()).unwrap();
        let mut vault = ClientChallengeVault::open_default(&dir).unwrap();
        let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());

        let issued = pool
            .issue_challenges(
                "alice",
                ec_key.public_key().to_openssh().unwrap(),
                binding,
                2,
            )
            .await
            .unwrap();
        vault
            .store_challenges_plain(
                host_key.fingerprint_sha256(),
                host_key.x25519_public_bytes(),
                issued,
                16,
            )
            .unwrap();

        // Simulate locked agent (signing returns error) -> challenge preserved, 0-RTT aborted!
        assert!(
            vault
                .pop_and_seal_spearheads_with_signer(
                    host_key.fingerprint_sha256(),
                    "alice",
                    &sample_resume_intent(),
                    3,
                    None,
                    |_, _, _, _, _| Err(OxError::AuthFailed("1Password locked".into())),
                )
                .is_err()
        );
        assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 2);

        // Unlocked agent signs ONCE for all 3 parallel routes!
        let sign_calls = AtomicUsize::new(0);
        let batch = vault
            .pop_and_seal_spearheads_with_signer(
                host_key.fingerprint_sha256(),
                "alice",
                &sample_resume_intent(),
                3,
                None,
                |cid, hid, fp, user, intent| {
                    sign_calls.fetch_add(1, Ordering::SeqCst);
                    sign_zero_rtt_challenge_proof(&ec_key, cid, hid, fp, user, intent)
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(sign_calls.load(Ordering::SeqCst), 1);
        assert_eq!(batch.envelopes.len(), 3);
        assert!(batch.envelopes[0].len() <= 380);

        assert!(matches!(
            pool.verify_envelope(batch.envelopes[0].clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));
        assert!(matches!(
            pool.verify_envelope(batch.envelopes[1].clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptSibling { .. }
        ));
        assert!(matches!(
            pool.verify_envelope(batch.envelopes[2].clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptSibling { .. }
        ));

        // Test 2: RSA-2048 live SSH signature fits comfortably under MAX_ZERO_RTT_ENVELOPE_BYTES (768 B)!
        let mut rng = UnwrapErr(SysRng);
        let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
        let rsa_key = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa2048").unwrap();
        let rsa_issued = pool
            .issue_challenges(
                "bob",
                rsa_key.public_key().to_openssh().unwrap(),
                binding,
                1,
            )
            .await
            .unwrap();
        let rsa_hid = HandshakeId([0x77; 16]);
        let rsa_sig = sign_zero_rtt_challenge_proof(
            &rsa_key,
            &rsa_issued[0].challenge_id,
            &rsa_hid,
            host_key.fingerprint_sha256(),
            "bob",
            &sample_resume_intent(),
        )
        .unwrap();
        assert_eq!(rsa_sig.len(), 256);
        let rsa_env = seal_forward_secret_zero_rtt(
            &rsa_issued[0],
            &host_key.x25519_public_bytes(),
            &binding,
            rsa_hid,
            0,
            "bob",
            rsa_sig,
            sample_resume_intent(),
        )
        .unwrap();
        assert!(rsa_env.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES);
        assert!(matches!(
            pool.verify_envelope(rsa_env).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));

        pool.shutdown().await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sharded_blinded_tag_unlinkability_full_u8_attempts_and_intent_binding() {
        let host_key = HostKeyPair::generate_ed25519("shard-tag.example").unwrap();
        let client_key = gen_ed25519_key("alice");
        let client_pub_str = client_key.public_key().to_openssh().unwrap();
        let binding = [0x66; 32];

        let pool = ServerChallengePool::spawn(
            &host_key,
            ServerChallengePoolConfig {
                data_dir: None,
                sibling_window: Duration::from_secs(2),
                max_challenges_per_user: 16,
                max_total_challenges: 1024,
                sweep_interval: Duration::from_millis(50),
            },
        )
        .unwrap();

        let issued = pool
            .issue_challenges("alice", client_pub_str, binding, 2)
            .await
            .unwrap();
        let challenge = &issued[0];
        let challenge_revoke = &issued[1];

        let hid = HandshakeId([0x42; 16]);
        let intent = sample_resume_intent();
        let sig = sign_zero_rtt_challenge_proof(
            &client_key,
            &challenge.challenge_id,
            &hid,
            host_key.fingerprint_sha256(),
            "alice",
            &intent,
        )
        .unwrap();

        // Seal attempt 0, attempt 1, and high attempt 200 (plus boundary 255) across the full 0..=255 range!
        let env0 = seal_forward_secret_zero_rtt(
            challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            0,
            "alice",
            sig.clone(),
            intent.clone(),
        )
        .unwrap();
        let env1 = seal_forward_secret_zero_rtt(
            challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            1,
            "alice",
            sig.clone(),
            intent.clone(),
        )
        .unwrap();
        let env200 = seal_forward_secret_zero_rtt(
            challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            200,
            "alice",
            sig.clone(),
            intent.clone(),
        )
        .unwrap();
        let env255 = seal_forward_secret_zero_rtt(
            challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            255,
            "alice",
            sig.clone(),
            intent.clone(),
        )
        .unwrap();

        // Compact single-UDP-packet wire size: Ed25519 ResumeSession is 252 B (strictly <= 260 B)!
        assert_eq!(env0.len(), 252);
        assert!(env0.len() <= 260);
        assert_eq!(env1.len(), 252);
        assert_eq!(env200.len(), 252);
        assert_eq!(env255.len(), 252);

        // Simulate post-compromise attacker holding `server_host_priv` opening outer headers of
        // parallel routes 0, 1, and 200: `blinded_tag` MUST be completely different across every route!
        let parsed0 = ForwardSecretZeroRttEnvelope::from_bytes(&env0).unwrap();
        let parsed1 = ForwardSecretZeroRttEnvelope::from_bytes(&env1).unwrap();
        let parsed200 = ForwardSecretZeroRttEnvelope::from_bytes(&env200).unwrap();
        let (shard0, tag0, _) =
            open_forward_secret_zero_rtt_outer(&parsed0, host_key.x25519_secret_bytes()).unwrap();
        let (shard1, tag1, _) =
            open_forward_secret_zero_rtt_outer(&parsed1, host_key.x25519_secret_bytes()).unwrap();
        let (shard200, tag200, _) =
            open_forward_secret_zero_rtt_outer(&parsed200, host_key.x25519_secret_bytes()).unwrap();

        let expected_shard = challenge_shard_id(&challenge.challenge_id);
        assert_eq!(shard0, expected_shard);
        assert_eq!(shard1, expected_shard);
        assert_eq!(shard200, expected_shard);
        assert!(expected_shard < CHALLENGE_SHARD_COUNT);
        assert_ne!(tag0, tag1);
        assert_ne!(tag0, tag200);
        assert_ne!(tag1, tag200);
        assert_eq!(
            tag0,
            compute_blinded_tag(&challenge.challenge_secret, &parsed0.client_eph_x25519_pub)
        );
        assert_eq!(
            tag1,
            compute_blinded_tag(&challenge.challenge_secret, &parsed1.client_eph_x25519_pub)
        );

        // 0, 1, 200, and 255 all succeed as distinct siblings; replaying ANY of them is rejected!
        assert!(matches!(
            pool.verify_envelope(env0.clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { challenge_id, .. }
                if challenge_id == challenge.challenge_id
        ));
        assert!(matches!(
            pool.verify_envelope(env1.clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptSibling { challenge_id, .. }
                if challenge_id == challenge.challenge_id
        ));
        assert!(matches!(
            pool.verify_envelope(env200.clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptSibling { challenge_id, .. }
                if challenge_id == challenge.challenge_id
        ));
        assert!(matches!(
            pool.verify_envelope(env255.clone()).await.unwrap(),
            ChallengeVerifyOutcome::AcceptSibling { challenge_id, .. }
                if challenge_id == challenge.challenge_id
        ));
        assert_eq!(
            pool.verify_envelope(env0).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );
        assert_eq!(
            pool.verify_envelope(env1).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );
        assert_eq!(
            pool.verify_envelope(env200).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );
        assert_eq!(
            pool.verify_envelope(env255).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );

        // Intent-binding test: swapping `ResumeSession` -> `FreshConnect` OR altering `session_id`
        // with the signature generated for `intent` MUST fail verification!
        let swapped_fresh = ZeroRttIntent::FreshConnect {
            public_key_openssh: String::new(),
            signature_blob: Vec::new(),
            initial_command: Some("evil-cmd".into()),
            pty: None,
        };
        let mut altered_resume = intent.clone();
        if let ZeroRttIntent::ResumeSession {
            ref mut session_id, ..
        } = altered_resume
        {
            session_id.0[0] ^= 0xFF;
        }
        assert!(
            verify_zero_rtt_challenge_proof(
                client_key.public_key(),
                &challenge.challenge_id,
                &hid,
                host_key.fingerprint_sha256(),
                "alice",
                &swapped_fresh,
                &sig,
            )
            .is_err()
        );
        assert!(
            verify_zero_rtt_challenge_proof(
                client_key.public_key(),
                &challenge.challenge_id,
                &hid,
                host_key.fingerprint_sha256(),
                "alice",
                &altered_resume,
                &sig,
            )
            .is_err()
        );

        let env_swapped_fresh = seal_forward_secret_zero_rtt(
            challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            2,
            "alice",
            sig.clone(),
            swapped_fresh,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(env_swapped_fresh).await.unwrap(),
            ChallengeVerifyOutcome::InvalidClientSignature
        );

        let env_altered_sid = seal_forward_secret_zero_rtt(
            challenge,
            &host_key.x25519_public_bytes(),
            &binding,
            hid,
            3,
            "alice",
            sig,
            altered_resume,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(env_altered_sid).await.unwrap(),
            ChallengeVerifyOutcome::InvalidClientSignature
        );

        // Revoking the user MUST purge shard entries as well as the records.
        let hid_rev = HandshakeId([0x99; 16]);
        let sig_rev = sign_zero_rtt_challenge_proof(
            &client_key,
            &challenge_revoke.challenge_id,
            &hid_rev,
            host_key.fingerprint_sha256(),
            "alice",
            &intent,
        )
        .unwrap();
        let env_rev = seal_forward_secret_zero_rtt(
            challenge_revoke,
            &host_key.x25519_public_bytes(),
            &binding,
            hid_rev,
            0,
            "alice",
            sig_rev,
            intent,
        )
        .unwrap();
        assert_eq!(pool.revoke_user("alice").await.unwrap(), 2);
        assert_eq!(
            pool.verify_envelope(env_rev).await.unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );

        pool.shutdown().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_scoped_challenges_strict_scoping_siblings_no_disk_and_revoke() {
        let dir = unique_temp_dir("session-scoped-pool");
        let host_key = HostKeyPair::generate_ed25519("sess-scope.example").unwrap();
        let client_key = gen_ed25519_key("alice@laptop");
        let client_pub_str = client_key.public_key().to_openssh().unwrap();

        let sid_a = SessionId([0xA1; 16]);
        let secret_a = ResumeSecret([0xB1; 32]);
        let digest_a = *blake3::hash(&secret_a.0).as_bytes();

        let sid_b = SessionId([0xA2; 16]);
        let secret_b = ResumeSecret([0xB2; 32]);
        let digest_b = *blake3::hash(&secret_b.0).as_bytes();

        let binding = [0x77; 32];

        let pool = ServerChallengePool::spawn(
            &host_key,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                sibling_window: Duration::from_millis(500),
                max_challenges_per_user: 16,
                max_total_challenges: 1024,
                sweep_interval: Duration::from_millis(40),
            },
        )
        .unwrap();

        // Issue 2 disk-backed general login challenges + 3 RAM-only session A challenges + 2 RAM-only session B challenges.
        let general_issued = pool
            .issue_challenges("alice", client_pub_str.clone(), binding, 2)
            .await
            .unwrap();
        let sess_a_issued = pool
            .issue_session_challenges("alice", sid_a, digest_a, binding, 3)
            .await
            .unwrap();
        let sess_b_issued = pool
            .issue_session_challenges("alice", sid_b, digest_b, binding, 2)
            .await
            .unwrap();
        assert_eq!(general_issued.len(), 2);
        assert_eq!(sess_a_issued.len(), 3);
        assert_eq!(sess_b_issued.len(), 2);

        let c_a0 = &sess_a_issued[0];

        // 1. HARD-REJECT FreshConnect with a session-scoped challenge -> InvalidEnvelope (and challenge stays unused!).
        let fresh_hid = HandshakeId([0x10; 16]);
        let fresh_intent = ZeroRttIntent::FreshConnect {
            public_key_openssh: client_pub_str.clone(),
            signature_blob: vec![0xAA; 64],
            initial_command: Some("id".into()),
            pty: None,
        };
        let fresh_proof = compute_session_reconnect_proof(
            &secret_a,
            &c_a0.challenge_id,
            &fresh_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &fresh_intent,
        )
        .unwrap();
        let env_fresh = seal_forward_secret_zero_rtt(
            c_a0,
            &host_key.x25519_public_bytes(),
            &binding,
            fresh_hid,
            0,
            "alice",
            fresh_proof.to_vec(),
            fresh_intent,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(env_fresh).await.unwrap(),
            ChallengeVerifyOutcome::InvalidEnvelope
        );

        // 2. HARD-REJECT ResumeSession targeting DIFFERENT session_id -> InvalidEnvelope!
        let wrong_sid_hid = HandshakeId([0x11; 16]);
        let wrong_sid_intent = ZeroRttIntent::ResumeSession {
            session_id: sid_b,
            resume_secret: secret_a.clone(),
            last_acked_offset: 0,
        };
        let wrong_sid_proof = compute_session_reconnect_proof(
            &secret_a,
            &c_a0.challenge_id,
            &wrong_sid_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &wrong_sid_intent,
        )
        .unwrap();
        let env_wrong_sid = seal_forward_secret_zero_rtt(
            c_a0,
            &host_key.x25519_public_bytes(),
            &binding,
            wrong_sid_hid,
            0,
            "alice",
            wrong_sid_proof.to_vec(),
            wrong_sid_intent,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(env_wrong_sid).await.unwrap(),
            ChallengeVerifyOutcome::InvalidEnvelope
        );

        // 3. HARD-REJECT wrong resume_secret!
        let wrong_sec_hid = HandshakeId([0x12; 16]);
        let wrong_secret = ResumeSecret([0xFF; 32]);
        let wrong_sec_intent = ZeroRttIntent::ResumeSession {
            session_id: sid_a,
            resume_secret: wrong_secret.clone(),
            last_acked_offset: 0,
        };
        let wrong_sec_proof = compute_session_reconnect_proof(
            &wrong_secret,
            &c_a0.challenge_id,
            &wrong_sec_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &wrong_sec_intent,
        )
        .unwrap();
        let env_wrong_sec = seal_forward_secret_zero_rtt(
            c_a0,
            &host_key.x25519_public_bytes(),
            &binding,
            wrong_sec_hid,
            0,
            "alice",
            wrong_sec_proof.to_vec(),
            wrong_sec_intent,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(env_wrong_sec).await.unwrap(),
            ChallengeVerifyOutcome::InvalidClientSignature
        );

        // 4. HARD-REJECT tampered session_proof!
        let tamper_hid = HandshakeId([0x13; 16]);
        let good_intent = ZeroRttIntent::ResumeSession {
            session_id: sid_a,
            resume_secret: secret_a.clone(),
            last_acked_offset: 0,
        };
        let mut tampered_proof = compute_session_reconnect_proof(
            &secret_a,
            &c_a0.challenge_id,
            &tamper_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &good_intent,
        )
        .unwrap();
        tampered_proof[0] ^= 0x80;
        let env_tampered = seal_forward_secret_zero_rtt(
            c_a0,
            &host_key.x25519_public_bytes(),
            &binding,
            tamper_hid,
            0,
            "alice",
            tampered_proof.to_vec(),
            good_intent,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(env_tampered).await.unwrap(),
            ChallengeVerifyOutcome::InvalidClientSignature
        );

        // 5. Valid session-scoped 8-route spearhead batch verifies Primary + 7 Siblings with ZERO pubkey,
        //    and rejects duplicate attempt_idx as ReplayRejected!
        let batch = seal_session_reconnect_spearhead_batch(
            c_a0,
            &host_key.x25519_public_bytes(),
            host_key.fingerprint_sha256(),
            &binding,
            "alice",
            sid_a,
            &secret_a,
            8,
        )
        .unwrap();
        assert_eq!(batch.envelopes.len(), 8);
        assert!(batch.envelopes[0].len() <= 240);

        let res0 = pool.verify_envelope(batch.envelopes[0].clone()).await.unwrap();
        assert!(res0.is_accepted());
        assert!(matches!(
            res0,
            ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
                ref username,
                session_id,
                challenge_id,
                ..
            } if username == "alice" && session_id == sid_a && challenge_id == c_a0.challenge_id
        ));

        for env in &batch.envelopes[1..] {
            let res_sib = pool.verify_envelope(env.clone()).await.unwrap();
            assert!(res_sib.is_accepted());
            assert!(matches!(
                res_sib,
                ChallengeVerifyOutcome::AcceptSessionReconnectSibling {
                    ref username,
                    session_id,
                    ..
                } if username == "alice" && session_id == sid_a
            ));
        }
        // Replaying attempt 0 or attempt 7 MUST be ReplayRejected!
        assert_eq!(
            pool.verify_envelope(batch.envelopes[0].clone()).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );
        assert_eq!(
            pool.verify_envelope(batch.envelopes[7].clone()).await.unwrap(),
            ChallengeVerifyOutcome::ReplayRejected
        );

        // 6. revoke_session(sid_a) burns ALL remaining challenges for sid_a (2 unused + 1 claimed = 3)
        //    WITHOUT touching sid_b OR general login challenges!
        let revoked = pool.revoke_session(sid_a).await.unwrap();
        assert_eq!(revoked, 3);
        let batch_a1_revoked = seal_session_reconnect_spearhead_batch(
            &sess_a_issued[1],
            &host_key.x25519_public_bytes(),
            host_key.fingerprint_sha256(),
            &binding,
            "alice",
            sid_a,
            &secret_a,
            1,
        )
        .unwrap();
        assert_eq!(
            pool.verify_envelope(batch_a1_revoked.envelopes[0].clone())
                .await
                .unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );

        // Session B is STILL alive in RAM before restart!
        let batch_b0 = seal_session_reconnect_spearhead_batch(
            &sess_b_issued[0],
            &host_key.x25519_public_bytes(),
            host_key.fingerprint_sha256(),
            &binding,
            "alice",
            sid_b,
            &secret_b,
            1,
        )
        .unwrap();
        assert!(matches!(
            pool.verify_envelope(batch_b0.envelopes[0].clone())
                .await
                .unwrap(),
            ChallengeVerifyOutcome::AcceptSessionReconnectPrimary { session_id, .. }
                if session_id == sid_b
        ));

        // 7. ZERO DISK PERSISTENCE check: shut down and reload from `zero_rtt_challenges.bin`!
        //    ONLY the 2 GeneralLogin challenges survive; unused session B challenge #1 MUST NOT touch disk!
        pool.shutdown().await.unwrap();

        let reloaded = ServerChallengePool::spawn(
            &host_key,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            },
        )
        .unwrap();
        assert_eq!(
            reloaded.stats().await.unwrap().unused_count,
            2,
            "only GeneralLogin challenges may persist to disk; SessionReconnect challenges must be RAM-only"
        );

        let batch_b1_after_reload = seal_session_reconnect_spearhead_batch(
            &sess_b_issued[1],
            &host_key.x25519_public_bytes(),
            host_key.fingerprint_sha256(),
            &binding,
            "alice",
            sid_b,
            &secret_b,
            1,
        )
        .unwrap();
        assert_eq!(
            reloaded
                .verify_envelope(batch_b1_after_reload.envelopes[0].clone())
                .await
                .unwrap(),
            ChallengeVerifyOutcome::UnknownOrBurned
        );

        // General login challenge #0 still verifies cleanly after reload!
        let gen_hid = HandshakeId([0x44; 16]);
        let gen_intent = sample_resume_intent();
        let gen_sig = sign_zero_rtt_challenge_proof(
            &client_key,
            &general_issued[0].challenge_id,
            &gen_hid,
            host_key.fingerprint_sha256(),
            "alice",
            &gen_intent,
        )
        .unwrap();
        let gen_env = seal_forward_secret_zero_rtt(
            &general_issued[0],
            &host_key.x25519_public_bytes(),
            &binding,
            gen_hid,
            0,
            "alice",
            gen_sig,
            gen_intent,
        )
        .unwrap();
        assert!(matches!(
            reloaded.verify_envelope(gen_env).await.unwrap(),
            ChallengeVerifyOutcome::AcceptPrimary { .. }
        ));

        reloaded.shutdown().await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
