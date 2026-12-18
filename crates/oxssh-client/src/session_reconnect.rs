//! Pubkey-free, in-memory-only, pre-prepared session-scoped forward-secret 0-RTT reconnect pool.
//!
//! Architectural guarantees:
//! - `#![forbid(unsafe_code)]` (crate-wide).
//! - Zero locks: single-owner value (`&mut self`) with zero `Mutex` / `RwLock`.
//! - ZERO disk persistence: session-reconnect challenges, ephemeral device bindings, and
//!   pre-solved spearhead batches live strictly in process RAM wrapped in `Zeroizing`, optionally
//!   key-sealed via Linux TPM 2.0 using transient `/dev/shm` tmpfs scratch files that are
//!   immediately unlinked on completion (never writing to persistent storage).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use oxssh_core::{OxError, Result, ResumeSecret, SessionId};
use oxssh_crypto::{IssuedChallenge, SealedSpearheadBatch, seal_session_reconnect_spearhead_batch};
use oxssh_proto::{IssuedChallengeWire, decode_payload, encode_payload};
use oxssh_transport::OxQuicClient;
use zeroize::{Zeroize, Zeroizing};

/// Default number of pre-solved 0-RTT reconnect spearhead batches kept ready in RAM per session.
pub const DEFAULT_PREGENERATED_BATCHES: usize = 3;

/// Default number of unlinkable parallel spearhead envelopes pre-encrypted per batch
/// (covers UDP0, UDP1, IPv4/IPv6, TCP QMUX companion, and alt-host targets simultaneously).
pub const DEFAULT_SPEARHEAD_ROUTES: u8 = 8;

const RAM_SEALER_MAGIC: &[u8; 6] = b"OXSR2\0";
const RAM_SEALER_AAD: &[u8] = b"oxssh-session-reconnect-ram-v2";
const AEAD_TAG_BYTES: usize = 16;

#[cfg(target_os = "linux")]
const TPM2_SEALER_MAGIC: &[u8; 6] = b"OXST2\0";
#[cfg(target_os = "linux")]
const TPM2_SEALER_AAD: &[u8] = b"oxssh-session-reconnect-tpm2-v2";

/// Pluggable in-memory-only sealer for pre-prepared session-reconnect 0-RTT batches.
///
/// Implementations MUST NEVER write any file to persistent disk.
pub trait InMemoryBatchSealer: Send + Sync + fmt::Debug {
    /// Seal a serialized [`SealedSpearheadBatch`] for RAM storage.
    fn seal(&self, pt: &[u8]) -> Result<Vec<u8>>;
    /// Unseal a previously sealed batch into a `Zeroizing<Vec<u8>>`.
    fn unseal(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    /// Stable identifier of the active in-memory sealing backend.
    fn backend_name(&self) -> &'static str;
}

/// Ephemeral per-process RAM-only sealer backed by ChaCha20Poly1305 and a `Zeroizing<[u8; 32]>` key.
pub struct ZeroizeMemorySealer {
    key: Zeroizing<[u8; 32]>,
}

#[cfg(target_os = "linux")]
mod tpm2_linux;

#[cfg(target_os = "linux")]
pub use tpm2_linux::Tpm2MemorySealer;

/// Single-owner, zero-lock, RAM-only pool of pre-prepared session-scoped forward-secret 0-RTT
/// reconnect spearhead batches for one active persistent session.
///
/// Each buffered batch contains `route_count` (default 8) pre-solved, pre-encrypted unlinkable
/// `ForwardSecretZeroRttEnvelope` packets ready to transmit immediately on reconnect without
/// invoking SSH keys, `ssh-agent`, 1Password, or touching disk.
pub struct InMemorySessionReconnectPool {
    username: String,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    client_device_binding: Zeroizing<[u8; 32]>,
    target_batches: usize,
    route_count: u8,
    sealer: Arc<dyn InMemoryBatchSealer>,
    batches: VecDeque<Zeroizing<Vec<u8>>>,
}

#[cfg(test)]
mod tests;

mod encrypt_with_key;
pub use encrypt_with_key::*;
mod in_memory_session_reconnect_pool;
