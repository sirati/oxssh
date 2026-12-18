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
    InMemoryBatchSealer, TPM2_SEALER_AAD, TPM2_SEALER_MAGIC, ZeroizeMemorySealer, decrypt_with_key,
    encrypt_with_key, fill_random,
};

const REQUIRED_TPM2_BINS: [&str; 4] = [
    "tpm2_createprimary",
    "tpm2_create",
    "tpm2_load",
    "tpm2_unseal",
];

/// RAII guard for a private `0700` transient scratch directory inside RAM-only `/dev/shm`.
/// Unconditionally zeroes and removes every transient file and removes the directory on `Drop`.
struct ShmTempDirGuard {
    dir: PathBuf,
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

type SealedBlobs = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

mod tpm2_unseal;
pub(super) use tpm2_unseal::*;
mod tpm2_memory_sealer;
