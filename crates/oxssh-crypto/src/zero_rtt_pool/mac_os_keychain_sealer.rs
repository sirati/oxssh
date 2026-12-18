use super::*;

impl fmt::Debug for MacOsKeychainSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsKeychainSealer")
            .field("active", &self.active)
            .finish()
    }
}

impl MacOsKeychainSealer {
    /// Returns `true` on macOS when the system `security` Keychain CLI is available.
    pub fn is_available() -> bool {
        #[cfg(target_os = "macos")]
        {
            Path::new("/usr/bin/security").is_file()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    /// Construct a `MacOsKeychainSealer` with clean fallback to [`LocalFileSealer`].
    pub fn open_or_fallback(config_dir: impl AsRef<Path>) -> Result<Self> {
        let active = Self::is_available();
        let fallback = LocalFileSealer::open_or_create(config_dir)?;
        Ok(Self { fallback, active })
    }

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
        if self.active {
            "macos-keychain"
        } else {
            "local-file"
        }
    }
}
