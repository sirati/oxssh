use super::*;

pub(super) fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| OxError::Crypto("OS CSPRNG failure".into()))
}

pub(super) fn encrypt_with_key(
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

pub(super) fn decrypt_with_key(
    key: &[u8; 32],
    magic: &[u8; 6],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < magic.len() + 12 + AEAD_TAG_BYTES || &ciphertext[..magic.len()] != magic {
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
