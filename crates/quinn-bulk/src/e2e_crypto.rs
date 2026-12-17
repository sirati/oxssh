//! End-to-end Encrypt-then-Code chunk cipher (`E2eChunkCipher`) for Trusted Cooperative ProxyJump.
//!
//! Uses `ChaCha20Poly1305` keyed with 32-byte `K_AC` derived via BLAKE3 KDF from
//! `EXPORTER-oxbulk-e2e-v1`, deterministic per-chunk nonce `(transfer_id || object_id || chunk_id)`,
//! AAD `(transfer_id || object_id || chunk_id || raw_len || flags)`, and strict zeroize on drop.

use std::sync::atomic::{AtomicU8, Ordering, compiler_fence};

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};

use crate::error::{QuinnBulkError, Result};

/// TLS exporter / BLAKE3 KDF domain-separation label for deriving `K_AC`.
pub const EXPORTER_E2E_LABEL: &str = "EXPORTER-oxbulk-e2e-v1";

/// Domain-separation label for the CommitAck MAC subkey derived from `K_AC`.
const COMMIT_MAC_LABEL: &str = "EXPORTER-oxbulk-e2e-v1-commit-mac";

/// Poly1305 authentication tag length appended to every encrypted chunk (16 bytes).
pub const E2E_TAG_LEN: usize = 16;

/// Safe (`#![forbid(unsafe_code)]`) zeroizing 32-byte secret key holder wiped with
/// `Ordering::SeqCst` + compiler fence on drop.
struct ZeroizingSecret32([AtomicU8; 32]);

impl ZeroizingSecret32 {
    fn from_bytes(src: &[u8; 32]) -> Self {
        Self(std::array::from_fn(|i| AtomicU8::new(src[i])))
    }

    fn copy_to_array(&self) -> [u8; 32] {
        std::array::from_fn(|i| self.0[i].load(Ordering::Relaxed))
    }
}

impl Drop for ZeroizingSecret32 {
    fn drop(&mut self) {
        for slot in &self.0 {
            slot.store(0, Ordering::SeqCst);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// End-to-end chunk AEAD cipher (`ChaCha20Poly1305`, `ZeroizeOnDrop`) for Encrypt-then-Code
/// Trusted Cooperative ProxyJump.
///
/// `ChaCha20Poly1305` itself implements `Drop` via `zeroize`, and the auxiliary commit-MAC
/// subkey is wiped via [`ZeroizingSecret32`] on drop.
pub struct E2eChunkCipher {
    transfer_id: u32,
    cipher: ChaCha20Poly1305,
    commit_mac_key: ZeroizingSecret32,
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
        let mut hasher = blake3::Hasher::new_derive_key(EXPORTER_E2E_LABEL);
        hasher.update(&transfer_id.to_be_bytes());
        hasher.update(exporter_secret);
        let derived = *hasher.finalize().as_bytes();
        let me = Self::from_raw_key(derived, transfer_id);
        wipe_stack_secret(derived);
        me
    }

    /// Construct directly from a 32-byte key `K_AC`.
    pub fn from_raw_key(key_bytes: [u8; 32], transfer_id: u32) -> Self {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

        let mut mac_hasher = blake3::Hasher::new_derive_key(COMMIT_MAC_LABEL);
        mac_hasher.update(&transfer_id.to_be_bytes());
        mac_hasher.update(&key_bytes);
        let mac_key = *mac_hasher.finalize().as_bytes();
        let commit_mac_key = ZeroizingSecret32::from_bytes(&mac_key);

        wipe_stack_secret(mac_key);
        wipe_stack_secret(key_bytes);

        Self {
            transfer_id,
            cipher,
            commit_mac_key,
        }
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
        let key = self.commit_mac_key.copy_to_array();
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(&self.transfer_id.to_be_bytes());
        h.update(&object_id.to_be_bytes());
        h.update(&bytes_committed.to_be_bytes());
        h.update(verified_blake3);
        let mac = *h.finalize().as_bytes();
        wipe_stack_secret(key);
        mac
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
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(mac.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

#[inline(never)]
fn wipe_stack_secret(bytes: [u8; 32]) {
    let guard = ZeroizingSecret32::from_bytes(&bytes);
    drop(guard);
}
