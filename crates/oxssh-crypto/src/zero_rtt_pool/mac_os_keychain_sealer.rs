use super::*;

impl fmt::Debug for MacOsKeychainSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsKeychainSealer")
            .field("active", &self.active)
            .finish()
    }
}

impl MacOsKeychainSealer {
    /// Always returns `false`: `MacOsKeychainSealer` is an unimplemented disk-vault stub
    /// backed by [`LocalFileSealer`] and does not perform macOS Keychain sealing.
    pub fn is_available() -> bool {
        false
    }

    /// Construct a `MacOsKeychainSealer` stub backed by [`LocalFileSealer`].
    /// Keychain sealing is not implemented here, so `is_active()` is always `false` and
    /// `backend_name()` always reports `"local-file"`.
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self {
            fallback,
            active: false,
        })
    }

    /// Always returns `false`: this disk-vault stub is backed by [`LocalFileSealer`].
    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl VaultSealer for MacOsKeychainSealer {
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
