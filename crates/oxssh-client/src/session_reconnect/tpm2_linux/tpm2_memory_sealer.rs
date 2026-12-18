use super::*;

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

    pub(super) fn init_hardware(device_path: &Path, shm_root: &Path) -> Result<SealedBlobs> {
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
            .env(
                "TPM2TOOLS_TCTI",
                format!("device:{}", device_path.display()),
            )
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
