use super::*;

impl RevokedKeys {
    /// Create an empty revocation list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a revoked OpenSSH public key (stores its canonical SHA-256 fingerprint).
    pub fn revoke_public_key(&mut self, pubkey: &PublicKey) {
        self.fingerprints_sha256
            .insert(ssh_fingerprint_sha256(pubkey));
    }

    /// Add a revoked raw `KeyData`.
    pub fn revoke_key_data(&mut self, key_data: &KeyData) {
        self.fingerprints_sha256
            .insert(key_data_fingerprint_sha256(key_data));
    }

    /// Add a revoked OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fn revoke_fingerprint(&mut self, fingerprint: impl Into<String>) {
        self.fingerprints_sha256.insert(fingerprint.into());
    }

    /// Revoke a specific certificate serial number issued by `ca_fingerprint` (or `""` for all CAs).
    pub fn revoke_cert_serial(&mut self, ca_fingerprint: impl Into<String>, serial: u64) {
        self.revoke_cert_serial_range(ca_fingerprint, serial, serial);
    }

    /// Revoke an inclusive certificate serial range `[min, max]` issued by `ca_fingerprint`.
    pub fn revoke_cert_serial_range(
        &mut self,
        ca_fingerprint: impl Into<String>,
        min: u64,
        max: u64,
    ) {
        self.cert_serial_ranges
            .entry(ca_fingerprint.into())
            .or_default()
            .push((min, max));
    }

    /// Revoke a certificate key ID issued by `ca_fingerprint` (or `""` for all CAs).
    pub fn revoke_cert_key_id(
        &mut self,
        ca_fingerprint: impl Into<String>,
        key_id: impl Into<String>,
    ) {
        self.cert_key_ids
            .entry(ca_fingerprint.into())
            .or_default()
            .insert(key_id.into());
    }

    /// Load a `RevokedKeys` file (automatically detects binary OpenSSH `SSHKRL` vs plain text).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let data = fs::read(path.as_ref())?;
        Self::parse_bytes(&data)
    }

    /// Parse either binary OpenSSH `SSHKRL` format or plain-text `RevokedKeys` format.
    pub fn parse_bytes(data: &[u8]) -> Result<Self> {
        if data.starts_with(KRL_MAGIC) {
            Self::parse_binary_krl(data)
        } else {
            let text = std::str::from_utf8(data)
                .map_err(|e| OxError::Config(format!("invalid UTF-8 in RevokedKeys: {e}")))?;
            Self::parse_text(text)
        }
    }

    /// Parse plain-text `RevokedKeys` content:
    /// - `#` comments and empty lines ignored
    /// - `SHA256:<base64>` fingerprint lines
    /// - `serial: <ca-sha256-fp> <serial>[-<end>]` lines
    /// - `id: <ca-sha256-fp> <key-id>` lines
    /// - Standard OpenSSH public key lines (optionally prefixed with `key:`)
    pub fn parse_text(content: &str) -> Result<Self> {
        let mut list = Self::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("SHA256:") {
                let fp = line.split_whitespace().next().unwrap_or(line);
                list.revoke_fingerprint(fp.to_owned());
            } else if let Some(rest) = line.strip_prefix("sha256:") {
                let fp = rest.split_whitespace().next().unwrap_or(rest);
                list.revoke_fingerprint(format!("SHA256:{fp}"));
            } else if let Some(rest) = line.strip_prefix("serial:") {
                let mut parts = rest.split_whitespace();
                let ca_fp = parts.next().ok_or_else(|| {
                    OxError::Config("missing CA fingerprint in serial revocation".into())
                })?;
                let range_str = parts
                    .next()
                    .ok_or_else(|| OxError::Config("missing serial in serial revocation".into()))?;
                if let Some((lo, hi)) = range_str.split_once('-') {
                    let min: u64 = lo
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid serial start: {lo}")))?;
                    let max: u64 = hi
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid serial end: {hi}")))?;
                    list.revoke_cert_serial_range(ca_fp.to_owned(), min, max);
                } else {
                    let s: u64 = range_str
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid serial: {range_str}")))?;
                    list.revoke_cert_serial(ca_fp.to_owned(), s);
                }
            } else if let Some(rest) = line.strip_prefix("id:") {
                let rest = rest.trim();
                let (ca_fp, key_id) = rest
                    .split_once(char::is_whitespace)
                    .ok_or_else(|| OxError::Config("invalid id revocation line".into()))?;
                list.revoke_cert_key_id(ca_fp.trim().to_owned(), key_id.trim().to_owned());
            } else {
                let key_line = line.strip_prefix("key:").map(str::trim).unwrap_or(line);
                // Parse with ssh_key::PublicKey::from_openssh directly so even legacy weak keys can be revoked.
                if key_line
                    .split_whitespace()
                    .next()
                    .is_some_and(|kind| Algorithm::new_certificate(kind).is_ok())
                {
                    let cert = Certificate::from_openssh(key_line).map_err(|e| {
                        OxError::Config(format!("invalid revoked certificate: {e}"))
                    })?;
                    let wire = cert.to_bytes().map_err(|e| {
                        OxError::Config(format!("invalid revoked certificate: {e}"))
                    })?;
                    list.revoke_fingerprint(format!(
                        "SHA256:{}",
                        BASE64_NO_PAD.encode(sha256_digest(&SHA256, &wire))
                    ));
                    continue;
                }
                let pk = PublicKey::from_openssh(key_line).map_err(|e| {
                    OxError::Config(format!("invalid public key in RevokedKeys: {e}"))
                })?;
                list.revoke_public_key(&pk);
            }
        }
        Ok(list)
    }
}
