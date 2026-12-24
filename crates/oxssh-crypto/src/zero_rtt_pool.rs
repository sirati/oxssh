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
use oxssh_proto::{IssuedChallengeWire, ZeroRttIntent, decode_payload, encode_payload};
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
    HostKeyPair, create_secret_atomic, ct_eq_sha256, dummy_ed25519_public_key,
    parse_openssh_pubkey, sign_ecdsa_aws_lc, ssh_fingerprint_sha256, validate_private_key,
    validate_public_key, verify_ecdsa_aws_lc, write_file_atomic,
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

mod serde_bytes_48;

mod challenge_state;
use challenge_state::*;

/// Cloneable lock-free handle to a running [`ServerChallengePool`] Tokio actor.
#[derive(Clone, Debug)]
pub struct ServerChallengePoolHandle {
    tx: mpsc::Sender<ServerPoolCmd>,
    host_key_fingerprint: String,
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

/// Cross-platform default [`VaultSealer`] using a `0600` local key-wrapped ChaCha20Poly1305 key.
pub struct LocalFileSealer {
    key: Zeroizing<[u8; 32]>,
    key_path: PathBuf,
}

/// Unimplemented TPM 2.0 disk-vault [`VaultSealer`] stub backed by [`LocalFileSealer`].
///
/// Not hardware-sealed; always reports `"local-file"`. Real Linux TPM 2.0 sealing for RAM-only
/// session reconnect pools lives in `oxssh-client/src/session_reconnect/tpm2_linux.rs`.
pub struct Tpm2Sealer {
    device_path: PathBuf,
    fallback: LocalFileSealer,
    active: bool,
}

/// Unimplemented macOS Keychain disk-vault [`VaultSealer`] stub backed by [`LocalFileSealer`].
///
/// Not Keychain-sealed; always reports `"local-file"`.
pub struct MacOsKeychainSealer {
    fallback: LocalFileSealer,
    active: bool,
}

/// Unimplemented Windows DPAPI disk-vault [`VaultSealer`] stub backed by [`LocalFileSealer`].
///
/// Not DPAPI-sealed; always reports `"local-file"`.
pub struct WindowsDpapiSealer {
    fallback: LocalFileSealer,
    active: bool,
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

#[cfg(test)]
mod tests;

mod compute_blinded_tag;
pub use compute_blinded_tag::*;
mod challenge;
pub use challenge::*;
mod challenge_proof;
pub use challenge_proof::*;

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

mod seal_forward_secret_zero_rtt;
pub use seal_forward_secret_zero_rtt::*;
mod tls_bound;
pub use tls_bound::*;
mod challenge_verify_outcome_types;
pub use challenge_verify_outcome_types::*;
mod server_challenge_pool_enforce_global_cap;
mod server_challenge_pool_handle;
mod server_challenge_pool_run;
mod server_challenge_pool_spawn;
mod server_challenge_pool_sweep_expired_claimed;
mod server_challenge_pool_verify;
pub use server_challenge_pool_sweep_expired_claimed::*;
mod mac_os_keychain_sealer;
mod tpm2_sealer;
mod windows_dpapi_sealer;

mod client_challenge_vault_open_or_create;
pub use client_challenge_vault_open_or_create::*;
mod client_challenge_vault_pop_and_seal_spearheads_with;
use client_challenge_vault_pop_and_seal_spearheads_with::ClientVaultFileLock;
mod client_challenge_vault_pop_bound;
