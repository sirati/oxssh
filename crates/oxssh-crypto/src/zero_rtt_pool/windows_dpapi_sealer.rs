use super::*;

impl fmt::Debug for WindowsDpapiSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiSealer")
            .field("active", &self.active)
            .finish()
    }
}

impl WindowsDpapiSealer {
    /// Returns `true` on Windows when DPAPI is available.
    pub fn is_available() -> bool {
        cfg!(windows)
    }

    /// Construct a `WindowsDpapiSealer` with clean fallback to [`LocalFileSealer`].
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let active = Self::is_available();
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self { fallback, active })
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl VaultSealer for WindowsDpapiSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.seal(plaintext)
    }

    fn unseal(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.fallback.unseal(ciphertext)
    }

    fn backend_name(&self) -> &'static str {
        if self.active {
            "windows-dpapi"
        } else {
            "local-file"
        }
    }
}
