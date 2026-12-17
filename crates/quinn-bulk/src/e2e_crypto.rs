//! End-to-end Encrypt-then-Code chunk cipher (`E2eChunkCipher`) for Trusted Cooperative ProxyJump.
//!
//! Uses `ChaCha20Poly1305` keyed with 32-byte `K_AC` derived via BLAKE3 KDF from
//! `EXPORTER-oxbulk-e2e-v1`, deterministic per-chunk nonce `(transfer_id || object_id || chunk_id)`,
//! AAD `(transfer_id || object_id || chunk_id || raw_len || flags)`, and strict zeroize on drop.

use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use zeroize::Zeroizing;

use crate::error::{QuinnBulkError, Result};

/// TLS exporter / BLAKE3 KDF domain-separation label for deriving `K_AC`.
pub const EXPORTER_E2E_LABEL: &str = "EXPORTER-oxbulk-e2e-v1";

/// Domain-separation label for the CommitAck MAC subkey derived from `K_AC`.
const COMMIT_MAC_LABEL: &str = "EXPORTER-oxbulk-e2e-v1-commit-mac";

/// Poly1305 authentication tag length appended to every encrypted chunk (16 bytes).
pub const E2E_TAG_LEN: usize = 16;

/// End-to-end chunk AEAD cipher (`ChaCha20Poly1305`, `ZeroizeOnDrop`) for Encrypt-then-Code
/// Trusted Cooperative ProxyJump.
///
/// `ChaCha20Poly1305` itself implements `Drop` via `zeroize`, and the auxiliary commit-MAC
/// subkey is wiped via [`Zeroizing`] on drop.
pub struct E2eChunkCipher {
    transfer_id: u32,
    cipher: ChaCha20Poly1305,
    commit_mac_key: Zeroizing<[u8; 32]>,
    send_started: AtomicBool,
}

impl std::fmt::Debug for E2eChunkCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eChunkCipher")
            .field("transfer_id", &self.transfer_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl E2eChunkCipher {
    /// Derive `K_AC` from `exporter_secret` and `transfer_id` using BLAKE3 KDF
    /// (`EXPORTER-oxbulk-e2e-v1`) and construct the cipher.
    pub fn from_exporter_secret(exporter_secret: &[u8], transfer_id: u32) -> Self {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(EXPORTER_E2E_LABEL));
        hasher.update(&transfer_id.to_be_bytes());
        hasher.update(exporter_secret);
        let derived = Zeroizing::new(hasher.finalize());
        Self::from_raw_key(*derived.as_bytes(), transfer_id)
    }

    /// Construct from a 32-byte key. The caller owns any other copies.
    pub fn from_raw_key(key_bytes: [u8; 32], transfer_id: u32) -> Self {
        let key_bytes = Zeroizing::new(key_bytes);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes[..]));

        let mut mac_hasher = Zeroizing::new(blake3::Hasher::new_derive_key(COMMIT_MAC_LABEL));
        mac_hasher.update(&transfer_id.to_be_bytes());
        mac_hasher.update(&key_bytes[..]);
        let mac_key = Zeroizing::new(mac_hasher.finalize());
        Self {
            transfer_id,
            cipher,
            commit_mac_key: Zeroizing::new(*mac_key.as_bytes()),
            send_started: AtomicBool::new(false),
        }
    }

    // Shared across driver clones. Cancellation and errors must never release the claim.
    pub(crate) fn begin_send(&self) -> Result<()> {
        if self.send_started.swap(true, Ordering::Relaxed) {
            return Err(QuinnBulkError::Crypto(
                "E2E cipher already used for sending".into(),
            ));
        }
        Ok(())
    }

    pub fn transfer_id(&self) -> u32 {
        self.transfer_id
    }

    /// Deterministic 12-byte nonce: `transfer_id || object_id || chunk_id` (big-endian).
    #[inline]
    pub fn chunk_nonce(&self, object_id: u32, chunk_id: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.transfer_id.to_be_bytes());
        n[4..8].copy_from_slice(&object_id.to_be_bytes());
        n[8..12].copy_from_slice(&chunk_id.to_be_bytes());
        n
    }

    /// 17-byte AAD: `transfer_id || object_id || chunk_id || raw_len || flags`.
    #[inline]
    pub fn chunk_aad(&self, object_id: u32, chunk_id: u32, raw_len: u32, flags: u8) -> [u8; 17] {
        let mut aad = [0u8; 17];
        aad[0..4].copy_from_slice(&self.transfer_id.to_be_bytes());
        aad[4..8].copy_from_slice(&object_id.to_be_bytes());
        aad[8..12].copy_from_slice(&chunk_id.to_be_bytes());
        aad[12..16].copy_from_slice(&raw_len.to_be_bytes());
        aad[16] = flags;
        aad
    }

    /// Encrypt a chunk plaintext before Reactive/Proactive MDS coding (Encrypt-then-Code).
    /// Direct callers must never reuse an (object_id, chunk_id) pair under this key and
    /// transfer ID, including across cipher instances. Retransmit cached ciphertext.
    pub fn encrypt_chunk(
        &self,
        object_id: u32,
        chunk_id: u32,
        raw_len: u32,
        flags: u8,
        plaintext: &[u8],
    ) -> Result<Bytes> {
        let nonce_bytes = self.chunk_nonce(object_id, chunk_id);
        let aad = self.chunk_aad(object_id, chunk_id, raw_len, flags);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| QuinnBulkError::Crypto("ChaCha20Poly1305 chunk encrypt failed".into()))?;
        Ok(Bytes::from(ct))
    }

    /// Authenticate and decrypt a chunk ciphertext; returns `Err(QuinnBulkError::Crypto)`
    /// on any single-bit tamper in ciphertext, nonce parameters, or AAD.
    pub fn decrypt_chunk(
        &self,
        object_id: u32,
        chunk_id: u32,
        raw_len: u32,
        flags: u8,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext.len() < E2E_TAG_LEN {
            return Err(QuinnBulkError::Crypto(
                "ciphertext shorter than 16-byte Poly1305 tag".into(),
            ));
        }
        let nonce_bytes = self.chunk_nonce(object_id, chunk_id);
        let aad = self.chunk_aad(object_id, chunk_id, raw_len, flags);
        self.cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                QuinnBulkError::Crypto(format!(
                    "AEAD authentication failed for object {object_id} chunk {chunk_id}"
                ))
            })
    }

    /// Compute keyed BLAKE3 MAC authenticating an end-to-end [`oxbulk_core::CommitAck`].
    pub fn compute_commit_mac(
        &self,
        object_id: u32,
        verified_blake3: &[u8; 32],
        bytes_committed: u64,
    ) -> [u8; 32] {
        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&self.commit_mac_key));
        h.update(&self.transfer_id.to_be_bytes());
        h.update(&object_id.to_be_bytes());
        h.update(&bytes_committed.to_be_bytes());
        h.update(verified_blake3);
        *h.finalize().as_bytes()
    }

    /// Constant-time verification of a [`oxbulk_core::CommitAck`] MAC.
    pub fn verify_commit_mac(
        &self,
        object_id: u32,
        verified_blake3: &[u8; 32],
        bytes_committed: u64,
        mac: &[u8; 32],
    ) -> bool {
        let expected = self.compute_commit_mac(object_id, verified_blake3, bytes_committed);
        blake3::Hash::from(expected) == blake3::Hash::from(*mac)
    }
}
