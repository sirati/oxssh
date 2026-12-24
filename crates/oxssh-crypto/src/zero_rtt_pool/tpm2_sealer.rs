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
    /// Always returns `false`: `Tpm2Sealer` is an unimplemented disk-vault stub backed by
    /// [`LocalFileSealer`] and does not perform TPM 2.0 hardware sealing. Real Linux TPM 2.0
    /// sealing for RAM-only session reconnect pools lives in
    /// `oxssh-client/src/session_reconnect/tpm2_linux.rs`.
    pub fn is_available() -> bool {
        false
    }

    /// Always returns `false`: `Tpm2Sealer` does not perform TPM 2.0 hardware sealing.
    pub fn is_available_at(_device_path: &Path) -> bool {
        false
    }

    /// Construct a `Tpm2Sealer` stub backed by [`LocalFileSealer`] under `config_dir`.
    /// Hardware TPM2 sealing is not implemented here, so `is_active()` is always `false`
    /// and `backend_name()` always reports `"local-file"`.
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let device_path = PathBuf::from("/dev/tpmrm0");
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self {
            device_path,
            fallback,
            active: false,
        })
    }

    /// Always returns `false`: this disk-vault stub is backed by [`LocalFileSealer`], not TPM2.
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
        "local-file"
    }
}
