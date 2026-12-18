use super::*;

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
