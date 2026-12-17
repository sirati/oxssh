//! Secure 0-RTT pre-encrypted handshake & resume payloads.
//!
//! Because a returning client already knows the remote server's public key
//! (or server X25519 key derived from its Ed25519 SSH host key), the client
//! seals an authenticated payload containing:
//! - `handshake_id`: shared across both redundant UDP sockets so the server
//!   deduplicates them cleanly without spawning two sessions;
//! - `attempt_idx`: 0 or 1, cryptographically bound in AAD so each redundant
//!   packet has a distinct single-use anti-replay tuple;
//! - `timestamp_ms`: checked against a strict replay window (`±30s`);
//! - `client_nonce`: 128-bit randomness;
//! - `intent`: session resume secret or pre-authenticated fresh connect intent.

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use oxssh_core::{
    HandshakeId, MAX_ZERO_RTT_TOKEN_BYTES, OxError, Result, ResumeSecret, SessionId, WindowSize,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::wire::{decode_payload, encode_payload};

pub const ZERO_RTT_ENVELOPE_VERSION: u8 = 1;
const KDF_CONTEXT: &str = "oxssh-v1-0rtt-envelope-key";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZeroRttIntent {
    /// Instant 0-RTT reattach to an already-authenticated persistent session.
    ResumeSession {
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    },
    /// 0-RTT fresh connect carrying client public-key signature over
    /// `(handshake_id || attempt_idx || timestamp_ms || client_nonce || server_x25519_pub || username)`.
    /// In a forward-secret v2 envelope both legacy credential fields must be empty.
    /// The challenge supplies the key and the separate live signature covers the intent.
    FreshConnect {
        public_key_openssh: String,
        signature_blob: Vec<u8>,
        initial_command: Option<String>,
        pty: Option<WindowSize>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroRttPlaintext {
    pub handshake_id: HandshakeId,
    pub attempt_idx: u8,
    pub timestamp_ms: u64,
    pub client_nonce: [u8; 16],
    pub username: String,
    pub intent: ZeroRttIntent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroRttEnvelope {
    pub version: u8,
    pub handshake_id: HandshakeId,
    pub attempt_idx: u8,
    pub ephemeral_x25519_pub: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

fn build_aad(version: u8, handshake_id: HandshakeId, attempt_idx: u8, eph_pub: &[u8; 32]) -> [u8; 50] {
    let mut aad = [0u8; 50];
    aad[0] = version;
    aad[1..17].copy_from_slice(&handshake_id.0);
    aad[17] = attempt_idx;
    aad[18..50].copy_from_slice(eph_pub);
    aad
}

fn derive_aead_key(shared: &[u8; 32], eph_pub: &[u8; 32], server_pub: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(KDF_CONTEXT);
    hasher.update(shared);
    hasher.update(eph_pub);
    hasher.update(server_pub);
    *hasher.finalize().as_bytes()
}

/// Seal a 0-RTT plaintext payload to the server's static X25519 public key.
pub fn seal_zero_rtt(
    plaintext: &ZeroRttPlaintext,
    server_x25519_pub: &[u8; 32],
) -> Result<ZeroRttEnvelope> {
    let raw = Zeroizing::new(encode_payload(plaintext)?);
    if raw.len() > MAX_ZERO_RTT_TOKEN_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: raw.len(),
            max: MAX_ZERO_RTT_TOKEN_BYTES,
        });
    }

    let mut eph_bytes = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut eph_bytes);
    rng.fill_bytes(&mut nonce_bytes);

    let eph_secret = StaticSecret::from(eph_bytes);
    eph_bytes.zeroize();
    let eph_pub = PublicKey::from(&eph_secret);
    let server_pub = PublicKey::from(*server_x25519_pub);

    let dh = eph_secret.diffie_hellman(&server_pub);
    if !dh.was_contributory() {
        return Err(OxError::Crypto("non-contributory X25519 public key".into()));
    }
    let mut shared = dh.to_bytes();
    let mut key = derive_aead_key(&shared, eph_pub.as_bytes(), server_x25519_pub);
    shared.zeroize();

    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| OxError::Crypto(format!("chacha init: {e}")))?;
    key.zeroize();

    let aad = build_aad(
        ZERO_RTT_ENVELOPE_VERSION,
        plaintext.handshake_id,
        plaintext.attempt_idx,
        eph_pub.as_bytes(),
    );

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &raw,
                aad: &aad,
            },
        )
        .map_err(|e| OxError::Crypto(format!("0-RTT seal failed: {e}")))?;

    Ok(ZeroRttEnvelope {
        version: ZERO_RTT_ENVELOPE_VERSION,
        handshake_id: plaintext.handshake_id,
        attempt_idx: plaintext.attempt_idx,
        ephemeral_x25519_pub: *eph_pub.as_bytes(),
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Unseal and authenticate a 0-RTT envelope using the server's static X25519 secret key.
pub fn open_zero_rtt(
    envelope: &ZeroRttEnvelope,
    server_x25519_secret: &[u8; 32],
) -> Result<ZeroRttPlaintext> {
    if envelope.version != ZERO_RTT_ENVELOPE_VERSION {
        return Err(OxError::Protocol(format!(
            "unsupported 0-RTT envelope version {}",
            envelope.version
        )));
    }
    // The only expansion over the sealed plaintext is the Poly1305 tag.
    if envelope.ciphertext.len() > MAX_ZERO_RTT_TOKEN_BYTES + 16 {
        return Err(OxError::FrameTooLarge {
            actual: envelope.ciphertext.len(),
            max: MAX_ZERO_RTT_TOKEN_BYTES + 16,
        });
    }

    let server_secret = StaticSecret::from(*server_x25519_secret);
    let server_pub = PublicKey::from(&server_secret);
    let eph_pub = PublicKey::from(envelope.ephemeral_x25519_pub);

    let dh = server_secret.diffie_hellman(&eph_pub);
    if !dh.was_contributory() {
        return Err(OxError::Crypto("non-contributory X25519 public key".into()));
    }
    let mut shared = dh.to_bytes();
    let mut key = derive_aead_key(&shared, &envelope.ephemeral_x25519_pub, server_pub.as_bytes());
    shared.zeroize();

    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| OxError::Crypto(format!("chacha init: {e}")))?;
    key.zeroize();

    let aad = build_aad(
        envelope.version,
        envelope.handshake_id,
        envelope.attempt_idx,
        &envelope.ephemeral_x25519_pub,
    );

    let raw = cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| OxError::Crypto("0-RTT authentication failed".into()))?;
    let raw = Zeroizing::new(raw);

    let pt: ZeroRttPlaintext = decode_payload(&raw)?;
    if pt.handshake_id != envelope.handshake_id || pt.attempt_idx != envelope.attempt_idx {
        return Err(OxError::Protocol(
            "0-RTT inner handshake metadata mismatch".into(),
        ));
    }
    Ok(pt)
}
