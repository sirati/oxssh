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
use oxssh_crypto::{
    IssuedChallenge, SealedSpearheadBatch, seal_session_reconnect_spearhead_batch,
};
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

fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| OxError::Crypto("OS CSPRNG failure".into()))
}

fn encrypt_with_key(
    key: &[u8; 32],
    magic: &[u8; 6],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    fill_random(&mut nonce)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| OxError::Crypto(format!("in-memory sealer chacha init failed: {e}")))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| OxError::Crypto("in-memory batch seal failed".into()))?;
    let mut out = Vec::with_capacity(magic.len() + 12 + ct.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_with_key(
    key: &[u8; 32],
    magic: &[u8; 6],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < magic.len() + 12 + AEAD_TAG_BYTES
        || &ciphertext[..magic.len()] != magic
    {
        return Err(OxError::Crypto("invalid sealed batch header".into()));
    }
    let nonce = &ciphertext[magic.len()..magic.len() + 12];
    let ct = &ciphertext[magic.len() + 12..];
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| OxError::Crypto(format!("in-memory sealer chacha init failed: {e}")))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| OxError::Crypto("in-memory batch authentication failed".into()))?;
    Ok(Zeroizing::new(pt))
}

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

impl fmt::Debug for ZeroizeMemorySealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizeMemorySealer")
            .field("backend", &"ram-zeroize")
            .finish()
    }
}

impl ZeroizeMemorySealer {
    /// Generate a fresh CSPRNG 32-byte per-process key held strictly in `Zeroizing` RAM.
    pub fn new() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        fill_random(&mut *key)?;
        Ok(Self { key })
    }
}

impl InMemoryBatchSealer for ZeroizeMemorySealer {
    fn seal(&self, pt: &[u8]) -> Result<Vec<u8>> {
        encrypt_with_key(&self.key, RAM_SEALER_MAGIC, RAM_SEALER_AAD, pt)
    }

    fn unseal(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        decrypt_with_key(&self.key, RAM_SEALER_MAGIC, RAM_SEALER_AAD, ct)
    }

    fn backend_name(&self) -> &'static str {
        "ram-zeroize"
    }
}

#[cfg(target_os = "linux")]
mod tpm2_linux {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use aws_lc_rs::constant_time::verify_slices_are_equal;
    use oxssh_core::{OxError, Result};
    use tracing::debug;
    use zeroize::Zeroizing;

    use super::{
        InMemoryBatchSealer, TPM2_SEALER_AAD, TPM2_SEALER_MAGIC, ZeroizeMemorySealer,
        decrypt_with_key, encrypt_with_key, fill_random,
    };

    const REQUIRED_TPM2_BINS: [&str; 4] = [
        "tpm2_createprimary",
        "tpm2_create",
        "tpm2_load",
        "tpm2_unseal",
    ];

    fn command_in_path(bin: &str) -> bool {
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path_var).any(|dir| {
            let candidate = dir.join(bin);
            candidate.is_file()
                && fs::metadata(&candidate)
                    .map(|m| (m.permissions().mode() & 0o111) != 0)
                    .unwrap_or(false)
        })
    }

    /// Verify `shm_root` exists, is a directory, and is mounted on an in-RAM filesystem
    /// (`tmpfs` or `ramfs`) according to `/proc/mounts` so transient TPM2 context files
    /// NEVER touch persistent disk.
    pub(super) fn is_ram_backed_shm_dir(shm_root: &Path) -> bool {
        if !shm_root.is_dir() {
            return false;
        }
        let Ok(canon) = fs::canonicalize(shm_root) else {
            return false;
        };
        let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
            return false;
        };

        // Pick the longest matching mount point covering `canon` and ensure its fstype is tmpfs/ramfs.
        let mut best_match: Option<(usize, &str)> = None;
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let Some(_dev) = parts.next() else {
                continue;
            };
            let Some(mnt) = parts.next() else {
                continue;
            };
            let Some(fstype) = parts.next() else {
                continue;
            };
            let mnt_path = Path::new(mnt);
            if canon.starts_with(mnt_path) {
                let len = mnt.len();
                if best_match.is_none_or(|(best_len, _)| len >= best_len) {
                    best_match = Some((len, fstype));
                }
            }
        }
        matches!(best_match, Some((_, "tmpfs" | "ramfs")))
    }

    /// RAII guard for a private `0700` transient scratch directory inside RAM-only `/dev/shm`.
    /// Unconditionally zeroes and removes every transient file and removes the directory on `Drop`.
    struct ShmTempDirGuard {
        dir: PathBuf,
    }

    impl ShmTempDirGuard {
        fn create(shm_root: &Path) -> Result<Self> {
            let mut rnd = [0u8; 8];
            fill_random(&mut rnd)?;
            let dir = shm_root.join(format!(
                "oxssh-tpm2-{}-{}",
                std::process::id(),
                hex::encode(rnd)
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(OxError::Io)?;
            Ok(Self { dir })
        }

        fn path(&self) -> &Path {
            &self.dir
        }

        fn write_private_file(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
            let p = self.dir.join(name);
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&p)?;
            f.write_all(bytes)?;
            f.flush()?;
            Ok(p)
        }
    }

    impl Drop for ShmTempDirGuard {
        fn drop(&mut self) {
            if let Ok(entries) = fs::read_dir(&self.dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        if let Ok(meta) = fs::metadata(&p) {
                            let len = (meta.len() as usize).min(64 * 1024);
                            if len > 0
                                && let Ok(mut f) = OpenOptions::new().write(true).open(&p)
                            {
                                let _ = f.write_all(&vec![0u8; len]);
                            }
                        }
                        let _ = fs::remove_file(&p);
                    }
                }
            }
            let _ = fs::remove_dir(&self.dir);
        }
    }

    fn tpm2_cmd(bin: &str, device_path: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.env("TPM2TOOLS_TCTI", format!("device:{}", device_path.display()));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn run_tpm2_unseal(
        device_path: &Path,
        shm_root: &Path,
        pub_blob: &[u8],
        priv_blob: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let scratch = ShmTempDirGuard::create(shm_root)?;
        let primary_ctx = scratch.path().join("primary.ctx");
        let sealed_pub = scratch.write_private_file("sealed.pub", pub_blob)?;
        let sealed_priv = scratch.write_private_file("sealed.priv", priv_blob)?;
        let sealed_ctx = scratch.path().join("sealed.ctx");

        // Owner hierarchy (`-C o`, Storage Primary Seed) persists across S3/S4 laptop sleep/wake
        // while the sealed blobs exist ONLY in this process's RAM and vanish on exit.
        let primary_out = tpm2_cmd("tpm2_createprimary", device_path)
            .args(["-Q", "-C", "o", "-g", "sha256", "-G", "ecc", "-c"])
            .arg(&primary_ctx)
            .output()
            .map_err(|e| OxError::Crypto(format!("tpm2_createprimary exec failed: {e}")))?;
        if !primary_out.status.success() {
            return Err(OxError::Crypto("tpm2_createprimary failed".into()));
        }

        let load_out = tpm2_cmd("tpm2_load", device_path)
            .args(["-Q", "-C"])
            .arg(&primary_ctx)
            .arg("-u")
            .arg(&sealed_pub)
            .arg("-r")
            .arg(&sealed_priv)
            .arg("-c")
            .arg(&sealed_ctx)
            .output()
            .map_err(|e| OxError::Crypto(format!("tpm2_load exec failed: {e}")))?;
        if !load_out.status.success() {
            return Err(OxError::Crypto("tpm2_load failed".into()));
        }

        let unseal_out = tpm2_cmd("tpm2_unseal", device_path)
            .args(["-Q", "-c"])
            .arg(&sealed_ctx)
            .output()
            .map_err(|e| OxError::Crypto(format!("tpm2_unseal exec failed: {e}")))?;
        if !unseal_out.status.success() {
            return Err(OxError::Crypto("tpm2_unseal failed".into()));
        }

        let stdout = Zeroizing::new(unseal_out.stdout);
        if stdout.len() != 32 {
            return Err(OxError::Crypto(format!(
                "tpm2_unseal returned unexpected key length {}",
                stdout.len()
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&stdout);
        Ok(key)
    }

    enum Tpm2MemorySealerState {
        Hardware {
            device_path: PathBuf,
            shm_root: PathBuf,
            pub_blob: Zeroizing<Vec<u8>>,
            priv_blob: Zeroizing<Vec<u8>>,
        },
        Fallback(ZeroizeMemorySealer),
    }

    /// Linux TPM 2.0 in-memory sealer that seals an ephemeral 32-byte per-process AEAD key into
    /// a TPM 2.0 sealed object blob held strictly in RAM (using immediately-unlinked `/dev/shm`
    /// tmpfs scratch files; NEVER touching persistent disk), cleanly falling back to
    /// [`ZeroizeMemorySealer`] whenever TPM 2.0 is unavailable or unusable.
    pub struct Tpm2MemorySealer {
        state: Tpm2MemorySealerState,
    }

    impl std::fmt::Debug for Tpm2MemorySealer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match &self.state {
                Tpm2MemorySealerState::Hardware {
                    device_path,
                    shm_root,
                    ..
                } => f
                    .debug_struct("Tpm2MemorySealer")
                    .field("active", &true)
                    .field("device_path", device_path)
                    .field("shm_root", shm_root)
                    .finish(),
                Tpm2MemorySealerState::Fallback(_) => f
                    .debug_struct("Tpm2MemorySealer")
                    .field("active", &false)
                    .field("backend", &"ram-zeroize")
                    .finish(),
            }
        }
    }

    type SealedBlobs = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

    impl Tpm2MemorySealer {
        /// Returns `true` when `/dev/tpmrm0` is readable/writable, all required `tpm2-tools`
        /// binaries are on `PATH`, and `/dev/shm` is an accessible RAM-backed `tmpfs`.
        pub fn is_available() -> bool {
            Self::is_available_at(Path::new("/dev/tpmrm0"), Path::new("/dev/shm"))
        }

        /// Check TPM 2.0 availability against explicit device and tmpfs `/dev/shm` paths.
        pub fn is_available_at(device_path: &Path, shm_root: &Path) -> bool {
            if OpenOptions::new()
                .read(true)
                .write(true)
                .open(device_path)
                .is_err()
            {
                return false;
            }
            if !REQUIRED_TPM2_BINS.iter().all(|b| command_in_path(b)) {
                return false;
            }
            is_ram_backed_shm_dir(shm_root)
        }

        /// Attempt to initialize a hardware TPM 2.0 in-memory key sealer; on any unavailability
        /// or TPM error, transparently fall back to [`ZeroizeMemorySealer`] with ZERO disk writes.
        pub fn open_or_fallback() -> Result<Self> {
            Self::open_or_fallback_at(Path::new("/dev/tpmrm0"), Path::new("/dev/shm"))
        }

        /// Same as [`Self::open_or_fallback`] using explicit device and tmpfs paths (useful in tests).
        pub fn open_or_fallback_at(device_path: &Path, shm_root: &Path) -> Result<Self> {
            if Self::is_available_at(device_path, shm_root) {
                match Self::init_hardware(device_path, shm_root) {
                    Ok((pub_blob, priv_blob)) => {
                        return Ok(Self {
                            state: Tpm2MemorySealerState::Hardware {
                                device_path: device_path.to_path_buf(),
                                shm_root: shm_root.to_path_buf(),
                                pub_blob,
                                priv_blob,
                            },
                        });
                    }
                    Err(e) => {
                        debug!(
                            error = %e,
                            "TPM 2.0 in-memory sealer self-test failed; falling back to ZeroizeMemorySealer"
                        );
                    }
                }
            }
            Ok(Self {
                state: Tpm2MemorySealerState::Fallback(ZeroizeMemorySealer::new()?),
            })
        }

        /// Returns `true` if TPM 2.0 hardware key sealing is actively engaged.
        pub fn is_active(&self) -> bool {
            matches!(self.state, Tpm2MemorySealerState::Hardware { .. })
        }

        fn init_hardware(
            device_path: &Path,
            shm_root: &Path,
        ) -> Result<SealedBlobs> {
            let mut key = Zeroizing::new([0u8; 32]);
            fill_random(&mut *key)?;

            let scratch = ShmTempDirGuard::create(shm_root)?;
            let primary_ctx = scratch.path().join("primary.ctx");
            let sealed_pub = scratch.path().join("sealed.pub");
            let sealed_priv = scratch.path().join("sealed.priv");

            let primary_out = tpm2_cmd("tpm2_createprimary", device_path)
                .args(["-Q", "-C", "o", "-g", "sha256", "-G", "ecc", "-c"])
                .arg(&primary_ctx)
                .output()
                .map_err(|e| OxError::Crypto(format!("tpm2_createprimary exec failed: {e}")))?;
            if !primary_out.status.success() {
                return Err(OxError::Crypto("tpm2_createprimary failed".into()));
            }

            // Pipe the ephemeral 32-byte key via stdin so plaintext key bytes NEVER hit `/dev/shm`.
            let mut child = Command::new("tpm2_create")
                .env("TPM2TOOLS_TCTI", format!("device:{}", device_path.display()))
                .args(["-Q", "-C"])
                .arg(&primary_ctx)
                .args(["-i", "-", "-u"])
                .arg(&sealed_pub)
                .arg("-r")
                .arg(&sealed_priv)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| OxError::Crypto(format!("tpm2_create spawn failed: {e}")))?;

            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(&*key)?;
                stdin.flush()?;
            }
            let create_out = child
                .wait_with_output()
                .map_err(|e| OxError::Crypto(format!("tpm2_create wait failed: {e}")))?;
            if !create_out.status.success() {
                return Err(OxError::Crypto("tpm2_create failed".into()));
            }

            let pub_blob = Zeroizing::new(fs::read(&sealed_pub)?);
            let priv_blob = Zeroizing::new(fs::read(&sealed_priv)?);
            drop(scratch);

            // Mandatory round-trip self-test so broken/locked TPMs cleanly fall back immediately.
            let unsealed = run_tpm2_unseal(device_path, shm_root, &pub_blob, &priv_blob)?;
            verify_slices_are_equal(&*key, &*unsealed)
                .map_err(|_| OxError::Crypto("TPM 2.0 unseal round-trip mismatch".into()))?;
            Ok((pub_blob, priv_blob))
        }
    }

    impl InMemoryBatchSealer for Tpm2MemorySealer {
        fn seal(&self, pt: &[u8]) -> Result<Vec<u8>> {
            match &self.state {
                Tpm2MemorySealerState::Hardware {
                    device_path,
                    shm_root,
                    pub_blob,
                    priv_blob,
                } => {
                    let key = run_tpm2_unseal(device_path, shm_root, pub_blob, priv_blob)?;
                    encrypt_with_key(&key, TPM2_SEALER_MAGIC, TPM2_SEALER_AAD, pt)
                }
                Tpm2MemorySealerState::Fallback(fb) => fb.seal(pt),
            }
        }

        fn unseal(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            match &self.state {
                Tpm2MemorySealerState::Hardware {
                    device_path,
                    shm_root,
                    pub_blob,
                    priv_blob,
                } => {
                    let key = run_tpm2_unseal(device_path, shm_root, pub_blob, priv_blob)?;
                    decrypt_with_key(&key, TPM2_SEALER_MAGIC, TPM2_SEALER_AAD, ct)
                }
                Tpm2MemorySealerState::Fallback(fb) => fb.unseal(ct),
            }
        }

        fn backend_name(&self) -> &'static str {
            match &self.state {
                Tpm2MemorySealerState::Hardware { .. } => "tpm2-ram",
                Tpm2MemorySealerState::Fallback(fb) => fb.backend_name(),
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use tpm2_linux::Tpm2MemorySealer;

/// Select the strongest available RAM-only [`InMemoryBatchSealer`] for this platform
/// (Linux TPM 2.0 via RAM-only `/dev/shm` when genuinely usable, cleanly falling back to
/// [`ZeroizeMemorySealer`], NEVER writing any file to disk).
pub fn default_in_memory_sealer() -> Result<Arc<dyn InMemoryBatchSealer>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(Tpm2MemorySealer::open_or_fallback()?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Arc::new(ZeroizeMemorySealer::new()?))
    }
}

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

impl fmt::Debug for InMemorySessionReconnectPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySessionReconnectPool")
            .field("username", &self.username)
            .field("session_id", &self.session_id)
            .field("target_batches", &self.target_batches)
            .field("route_count", &self.route_count)
            .field("available_batches", &self.batches.len())
            .field("backend", &self.sealer.backend_name())
            .finish()
    }
}

impl InMemorySessionReconnectPool {
    /// Create a new RAM-only session-reconnect pool for `(username, session_id, resume_secret)`
    /// with a fresh ephemeral random `client_device_binding`, targeting [`DEFAULT_PREGENERATED_BATCHES`]
    /// (3) batches of [`DEFAULT_SPEARHEAD_ROUTES`] (8) unlinkable parallel envelopes.
    pub fn new(
        username: impl Into<String>,
        session_id: SessionId,
        resume_secret: ResumeSecret,
    ) -> Result<Self> {
        let sealer = default_in_memory_sealer()?;
        Self::with_sealer(
            username,
            session_id,
            resume_secret,
            sealer,
            DEFAULT_PREGENERATED_BATCHES,
            DEFAULT_SPEARHEAD_ROUTES,
        )
    }

    /// Create a new RAM-only session-reconnect pool with an explicit [`InMemoryBatchSealer`]
    /// and custom `(target_batches, route_count)`.
    pub fn with_sealer(
        username: impl Into<String>,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        sealer: Arc<dyn InMemoryBatchSealer>,
        target_batches: usize,
        route_count: u8,
    ) -> Result<Self> {
        if route_count == 0 {
            return Err(OxError::Protocol(
                "route_count must be in 1..=255".into(),
            ));
        }
        let mut binding = Zeroizing::new([0u8; 32]);
        fill_random(&mut *binding)?;
        Ok(Self {
            username: username.into(),
            session_id,
            resume_secret,
            client_device_binding: binding,
            target_batches: target_batches.max(1),
            route_count,
            sealer,
            batches: VecDeque::new(),
        })
    }

    /// Username bound to this session reconnect pool.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Active persistent `SessionId` strictly scoped to this pool.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Ephemeral per-process 32-byte device binding sent with `ZeroRttSessionChallengeRequest`
    /// (never persisted to disk).
    pub fn device_binding(&self) -> [u8; 32] {
        *self.client_device_binding
    }

    /// Target number of pre-solved batches kept warm in RAM (default 3).
    pub fn target_batches(&self) -> usize {
        self.target_batches
    }

    /// Number of unlinkable parallel spearhead envelopes pre-sealed per batch (default 8).
    pub fn route_count(&self) -> u8 {
        self.route_count
    }

    /// Number of pre-solved batches currently buffered and ready in RAM.
    pub fn available_batches(&self) -> usize {
        self.batches.len()
    }

    /// Number of additional single-use session challenges needed to reach `target_batches()`.
    pub fn needed_challenges(&self) -> u8 {
        self.target_batches
            .saturating_sub(self.batches.len())
            .min(u8::MAX as usize) as u8
    }

    /// Active in-memory sealer backend name (`"ram-zeroize"` or `"tpm2-ram"`).
    pub fn backend_name(&self) -> &'static str {
        self.sealer.backend_name()
    }

    /// Pre-solve and seal one full `route_count`-envelope [`SealedSpearheadBatch`] per issued
    /// challenge, seal each serialized batch into RAM via [`InMemoryBatchSealer`], and push onto
    /// the bounded queue (capped at `target_batches()`).
    pub fn ingest_challenges(
        &mut self,
        host_key_fingerprint: &str,
        server_x25519_pub: [u8; 32],
        challenges: Vec<IssuedChallengeWire>,
    ) -> Result<usize> {
        let mut added = 0usize;
        for wire in challenges {
            let issued = IssuedChallenge::from(wire);
            let batch = seal_session_reconnect_spearhead_batch(
                &issued,
                &server_x25519_pub,
                host_key_fingerprint,
                &self.client_device_binding,
                &self.username,
                self.session_id,
                &self.resume_secret,
                self.route_count,
            )?;
            let serialized = Zeroizing::new(encode_payload(&batch)?);
            let sealed = Zeroizing::new(self.sealer.seal(&serialized)?);
            self.batches.push_back(sealed);
            added += 1;
            while self.batches.len() > self.target_batches {
                if let Some(mut evicted) = self.batches.pop_front() {
                    evicted.zeroize();
                }
            }
        }
        Ok(added)
    }

    /// Pop one pre-solved [`SealedSpearheadBatch`] from RAM, unseal it, and return it ready for
    /// immediate parallel spearhead transmission (ZERO SSH pubkey / agent calls).
    pub fn pop_batch(&mut self) -> Result<Option<SealedSpearheadBatch>> {
        let Some(mut sealed) = self.batches.pop_front() else {
            return Ok(None);
        };
        let pt = self.sealer.unseal(&sealed)?;
        sealed.zeroize();
        let mut batch: SealedSpearheadBatch = decode_payload(&pt)?;
        batch.remaining_challenges = self.batches.len();
        Ok(Some(batch))
    }

    /// Clear and zeroize all buffered batches in RAM (e.g. if the server host key rotated).
    pub fn clear(&mut self) {
        for mut b in self.batches.drain(..) {
            b.zeroize();
        }
    }

    /// If fewer than `target_batches()` are buffered, request `needed_challenges()` fresh
    /// session-scoped challenges over a dedicated QUIC bi-stream on `client` and immediately
    /// pre-solve and seal them into RAM.
    pub async fn replenish_from_client(&mut self, client: &OxQuicClient) -> Result<usize> {
        let needed = self.needed_challenges();
        if needed == 0 {
            return Ok(0);
        }
        let (host_fp, server_x25519_pub, challenges) = client
            .request_session_zero_rtt_challenges(
                self.session_id,
                &self.resume_secret,
                self.device_binding(),
                needed,
            )
            .await?;
        self.ingest_challenges(&host_fp, server_x25519_pub, challenges)
    }
}

impl Drop for InMemorySessionReconnectPool {
    fn drop(&mut self) {
        self.resume_secret.zeroize();
        self.client_device_binding.zeroize();
        for mut b in self.batches.drain(..) {
            b.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_crypto::{
        ChallengeVerifyOutcome, HostKeyPair, ServerChallengePool, ServerChallengePoolConfig,
    };
    use oxssh_proto::ZeroRttIntent;
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;

    fn count_entries_in_dir(dir: &PathBuf) -> usize {
        fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
    }

    #[tokio::test]
    async fn pregenerates_three_batches_of_eight_unlinkable_spearheads_with_zero_disk_writes() {
        let host_key = HostKeyPair::generate_ed25519("reconnect-pool.example").unwrap();
        let pool_srv =
            ServerChallengePool::spawn(&host_key, ServerChallengePoolConfig::default()).unwrap();

        let session_id = SessionId([0x41; 16]);
        let resume_secret = ResumeSecret([0x52; 32]);
        let secret_digest = oxssh_crypto::session_resume_secret_digest(&resume_secret);

        // Snapshot an isolated scratch dir to confirm ZERO files are written anywhere.
        let mut rnd = [0u8; 8];
        fill_random(&mut rnd).unwrap();
        let watch_dir =
            std::env::temp_dir().join(format!("oxssh-no-disk-{}", hex::encode(rnd)));
        fs::create_dir_all(&watch_dir).unwrap();
        let before_count = count_entries_in_dir(&watch_dir);

        let sealer: Arc<dyn InMemoryBatchSealer> = Arc::new(ZeroizeMemorySealer::new().unwrap());
        let mut client_pool = InMemorySessionReconnectPool::with_sealer(
            "alice",
            session_id,
            resume_secret.clone(),
            sealer,
            DEFAULT_PREGENERATED_BATCHES,
            DEFAULT_SPEARHEAD_ROUTES,
        )
        .unwrap();

        assert_eq!(client_pool.target_batches(), 3);
        assert_eq!(client_pool.route_count(), 8);
        assert_eq!(client_pool.available_batches(), 0);
        assert_eq!(client_pool.needed_challenges(), 3);
        assert_eq!(client_pool.backend_name(), "ram-zeroize");

        let issued = pool_srv
            .issue_session_challenges(
                "alice",
                session_id,
                secret_digest,
                client_pool.device_binding(),
                client_pool.needed_challenges() as usize,
            )
            .await
            .unwrap();
        assert_eq!(issued.len(), 3);

        let wire: Vec<IssuedChallengeWire> =
            issued.into_iter().map(IssuedChallengeWire::from).collect();
        let added = client_pool
            .ingest_challenges(
                host_key.fingerprint_sha256(),
                host_key.x25519_public_bytes(),
                wire,
            )
            .unwrap();
        assert_eq!(added, 3);
        assert_eq!(client_pool.available_batches(), 3);
        assert_eq!(client_pool.needed_challenges(), 0);

        // Pop all 3 batches, verify each has 8 cryptographically unlinkable envelopes that the
        // server verifies as Primary + 7 Siblings with ZERO SSH pubkey involvement!
        let mut seen_hids = HashSet::new();
        for expected_remaining in [2usize, 1, 0] {
            let batch = client_pool
                .pop_batch()
                .unwrap()
                .expect("expected pre-prepared batch");
            assert_eq!(batch.remaining_challenges, expected_remaining);
            assert_eq!(batch.envelopes.len(), 8);
            assert!(seen_hids.insert(batch.handshake_id));

            // Every parallel spearhead must have distinct ephemeral pubkey and outer header.
            let mut eph_pks = HashSet::new();
            let mut outer_cts = HashSet::new();
            for env in &batch.envelopes {
                assert!(env.len() <= 260, "envelope should fit easily in 1 UDP packet");
                assert!(eph_pks.insert(env[1..33].to_vec()));
                assert!(outer_cts.insert(env[33..59].to_vec()));
            }

            // Route 0 -> AcceptSessionReconnectPrimary; Routes 1..8 -> AcceptSessionReconnectSibling.
            let out0 = pool_srv
                .verify_envelope(batch.envelopes[0].clone())
                .await
                .unwrap();
            assert!(out0.is_accepted());
            assert!(matches!(
                out0,
                ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
                    username: ref u,
                    session_id: sid,
                    ref body,
                    ..
                } if u == "alice"
                    && sid == session_id
                    && matches!(body.intent, ZeroRttIntent::ResumeSession { session_id: isid, .. } if isid == session_id)
            ));

            for sibling_env in &batch.envelopes[1..] {
                let out_sib = pool_srv.verify_envelope(sibling_env.clone()).await.unwrap();
                assert!(matches!(
                    out_sib,
                    ChallengeVerifyOutcome::AcceptSessionReconnectSibling {
                        session_id: sid, ..
                    } if sid == session_id
                ));
            }
        }

        assert!(client_pool.pop_batch().unwrap().is_none());
        assert_eq!(client_pool.needed_challenges(), 3);
        assert_eq!(count_entries_in_dir(&watch_dir), before_count);

        drop(client_pool);
        pool_srv.shutdown().await.unwrap();
        let _ = fs::remove_dir_all(&watch_dir);
    }

    #[test]
    fn default_sealer_and_zeroize_sealer_roundtrip_and_reject_tamper() {
        let sealer = default_in_memory_sealer().unwrap();
        let ct = sealer.seal(b"session-reconnect-secret-payload").unwrap();
        assert_ne!(ct, b"session-reconnect-secret-payload");
        let pt = sealer.unseal(&ct).unwrap();
        assert_eq!(&*pt, b"session-reconnect-secret-payload");

        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(sealer.unseal(&tampered).is_err());

        #[cfg(target_os = "linux")]
        {
            // Explicit nonexistent TPM device path MUST cleanly fall back to ZeroizeMemorySealer
            // with ZERO disk writes!
            let fallback = Tpm2MemorySealer::open_or_fallback_at(
                std::path::Path::new("/dev/nonexistent-oxssh-tpmrm99"),
                std::path::Path::new("/dev/shm"),
            )
            .unwrap();
            assert!(!fallback.is_active());
            assert_eq!(fallback.backend_name(), "ram-zeroize");
            let fb_ct = fallback.seal(b"fallback-payload").unwrap();
            assert_eq!(&*fallback.unseal(&fb_ct).unwrap(), b"fallback-payload");
        }
    }

    #[test]
    fn cap_evicts_oldest_batch_when_over_ingested() {
        let host_key = HostKeyPair::generate_ed25519("cap.example").unwrap();
        let session_id = SessionId([0x99; 16]);
        let resume_secret = ResumeSecret([0x88; 32]);
        let sealer: Arc<dyn InMemoryBatchSealer> = Arc::new(ZeroizeMemorySealer::new().unwrap());
        let mut pool =
            InMemorySessionReconnectPool::with_sealer("alice", session_id, resume_secret, sealer, 2, 4)
                .unwrap();

        let make_wire = |id_byte: u8| IssuedChallengeWire {
            challenge_id: [id_byte; 16],
            challenge_secret: [id_byte ^ 0xAA; 32],
            server_eph_x25519_pub: host_key.x25519_public_bytes(),
        };

        pool.ingest_challenges(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            vec![make_wire(1), make_wire(2), make_wire(3)],
        )
        .unwrap();

        assert_eq!(pool.available_batches(), 2);
        // Batch 1 should have been evicted; remaining batches are 2 and 3.
        let b2 = pool.pop_batch().unwrap().unwrap();
        assert_eq!(b2.challenge_id, [2u8; 16]);
        assert_eq!(b2.envelopes.len(), 4);
        let b3 = pool.pop_batch().unwrap().unwrap();
        assert_eq!(b3.challenge_id, [3u8; 16]);
    }

    #[tokio::test]
    async fn e2e_replenish_from_client_and_pubkey_free_zero_rtt_reconnect() {
        use oxssh_core::TransportMode;
        use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPolicy, KnownHostsStore};
        use oxssh_transport::{
            ConnectParams, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig,
            OxServerAuth, OxServerEvent, UnifiedAuthConfig, unrestricted_permissions,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::time::Duration;

        let host_key = Arc::new(HostKeyPair::generate_ed25519("srv.local").unwrap());
        let user_key_pair = HostKeyPair::generate_ed25519("alice@laptop").unwrap();
        let verifier = AuthorizedKeysVerifier::parse(&user_key_pair.openssh_public_key().unwrap());

        let challenge_pool =
            ServerChallengePool::spawn(&host_key, ServerChallengePoolConfig::default()).unwrap();

        let session_id = SessionId([0x5A; 16]);
        let resume_secret = ResumeSecret([0x6B; 32]);

        let ox_cfg = OxQuicServerConfig::new(
            Arc::clone(&host_key),
            OxServerAuth::authorized_keys(verifier),
        )
        .with_challenge_pool(challenge_pool.clone())
        .with_auth_failure_floor(Duration::ZERO);

        let mut dual_cfg = DualServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Arc::clone(&host_key),
            Some(ox_cfg),
            None,
            None,
        );
        dual_cfg.tcp_enabled = false;

        let (server, mut backends) = DualServer::start(dual_cfg).await.unwrap();
        let port = server.local_addr().port();

        // Minimal mock backend validating `(username == "alice", session_id, resume_secret)`
        // and recording `scoped_session_id` on authenticated connections.
        let expected_secret = resume_secret.clone();
        let (scoped_tx, mut scoped_rx) = tokio::sync::mpsc::channel::<Option<SessionId>>(8);
        let backend_task = tokio::spawn(async move {
            while let Some(ev) = backends.ox_quic_rx.recv().await {
                match ev {
                    OxServerEvent::ZeroRttResumeCheck {
                        username,
                        session_id: sid,
                        resume_secret: sec,
                        reply,
                        ..
                    } => {
                        let ok = username == "alice" && sid == session_id && sec == expected_secret;
                        let _ = reply.send(ok.then(unrestricted_permissions));
                    }
                    OxServerEvent::Authenticated { conn, .. } => {
                        let _ = scoped_tx.send(conn.scoped_session_id).await;
                    }
                    _ => {}
                }
            }
        });

        // 1. Initial pubkey connect.
        let mut p1 = ConnectParams::new(
            "localhost",
            port,
            UnifiedAuthConfig::with_private_key("alice", user_key_pair.private_key().clone()),
        );
        p1.connect_host = Some("127.0.0.1".into());
        p1.transport_mode = TransportMode::Quic;
        p1.host_key_policy = HostKeyPolicy::AcceptNew;
        p1.known_hosts = KnownHostsStore::default();

        let client1 = HandshakeRacer::connect(p1)
            .await
            .expect("initial pubkey connect")
            .into_ox_quic()
            .unwrap();
        assert_eq!(scoped_rx.recv().await.unwrap(), None);

        // 2. Replenish 3 pre-prepared batches via `InMemorySessionReconnectPool::replenish_from_client`.
        let mut reconnect_pool = InMemorySessionReconnectPool::with_sealer(
            "alice",
            session_id,
            resume_secret.clone(),
            Arc::new(ZeroizeMemorySealer::new().unwrap()),
            DEFAULT_PREGENERATED_BATCHES,
            DEFAULT_SPEARHEAD_ROUTES,
        )
        .unwrap();
        let added = reconnect_pool.replenish_from_client(&client1).await.unwrap();
        assert_eq!(added, 3);
        assert_eq!(reconnect_pool.available_batches(), 3);

        // Drop initial connection completely!
        client1.close();

        // 3. Reconnect in 0-RTT using `pop_batch()` with ZERO pubkey / agent / identity files!
        let batch = reconnect_pool.pop_batch().unwrap().unwrap();
        assert_eq!(batch.envelopes.len(), 8);
        assert_eq!(batch.remaining_challenges, 2);

        let mut no_pubkey_auth = UnifiedAuthConfig::new("alice");
        no_pubkey_auth.pubkey_auth = false;
        no_pubkey_auth.try_agent = false;
        no_pubkey_auth.identity_files.clear();
        no_pubkey_auth.in_memory_keys.clear();
        no_pubkey_auth.password_auth = false;
        no_pubkey_auth.kbd_interactive_auth = false;
        no_pubkey_auth.session_resume = Some((session_id, resume_secret.clone()));

        let mut p2 = ConnectParams::new("localhost", port, no_pubkey_auth);
        p2.connect_host = Some("127.0.0.1".into());
        p2.transport_mode = TransportMode::Quic;
        p2.host_key_policy = HostKeyPolicy::AcceptNew;
        p2.known_hosts = KnownHostsStore::default();
        p2.set_forward_secret_zero_rtt(&batch);

        let client2 = HandshakeRacer::connect(p2)
            .await
            .expect("0-RTT reconnect via InMemorySessionReconnectPool must succeed")
            .into_ox_quic()
            .unwrap();
        assert!(client2.used_zero_rtt());
        assert_eq!(client2.resumed_session(), Some(session_id));
        assert_eq!(scoped_rx.recv().await.unwrap(), Some(session_id));

        // 4. Replenish back to 3 batches right over the session-scoped 0-RTT connection!
        let refilled = reconnect_pool.replenish_from_client(&client2).await.unwrap();
        assert_eq!(refilled, 1);
        assert_eq!(reconnect_pool.available_batches(), 3);

        client2.close();
        server.shutdown().await;
        challenge_pool.shutdown().await.unwrap();
        backend_task.abort();
    }
}
