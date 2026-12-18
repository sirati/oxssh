use super::*;

impl KnownHostsStore {
    /// Create an empty `known_hosts` store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach only SSH2 algorithm lists, excluding unrelated options and secrets.
    pub fn set_ssh2_algorithms(&mut self, options: &std::collections::BTreeMap<String, String>) {
        self.ssh2_algorithms = [
            "macs",
            "ciphers",
            "kexalgorithms",
            "hostkeyalgorithms",
            "preferredauthentications",
            "kbdinteractivedevices",
            "pubkeyacceptedalgorithms",
        ]
        .into_iter()
        .filter_map(|k| options.get(k).map(|v| (k.to_owned(), v.clone())))
        .collect();
    }

    pub fn ssh2_algorithms(&self) -> &std::collections::BTreeMap<String, String> {
        &self.ssh2_algorithms
    }

    /// Parse entries from OpenSSH `known_hosts` text content.
    ///
    /// Malformed lines or lines with unknown markers / disallowed algorithms are safely skipped
    /// with a warning rather than failing the entire file.
    pub fn parse(content: &str) -> Self {
        let mut store = Self::new();
        store.extend_from_str(content);
        store
    }

    /// Append parsed entries from `known_hosts` text into this store.
    pub fn extend_from_str(&mut self, content: &str) {
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_known_hosts_line(line) {
                Ok(entry) => self.entries.push(entry),
                Err(err) => {
                    tracing::debug!(line = idx + 1, error = %err, "skipping known_hosts line");
                }
            }
        }
    }

    /// Load entries from a single `known_hosts` file. Missing files are treated as empty.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let mut store = Self::new();
        store.load_file(path)?;
        Ok(store)
    }

    /// Load entries from multiple `known_hosts` files in order. Missing files are skipped.
    pub fn from_files<P: AsRef<Path>>(paths: &[P]) -> Result<Self> {
        let mut store = Self::new();
        for path in paths {
            store.load_file(path)?;
        }
        Ok(store)
    }

    /// Load entries from the standard OxSSH and OpenSSH user `known_hosts` files:
    /// `~/.config/oxssh/known_hosts` and `~/.ssh/known_hosts`.
    pub fn load_default_files() -> Result<Self> {
        let paths = [
            oxssh_core::paths::oxssh_known_hosts(),
            oxssh_core::paths::openssh_known_hosts(),
        ];
        Self::from_files(&paths)
    }

    /// Load and append entries from `path`. Missing files (`NotFound`) are ignored.
    pub fn load_file(&mut self, path: impl AsRef<Path>) -> Result<()> {
        match fs::read_to_string(path.as_ref()) {
            Ok(content) => {
                self.extend_from_str(&content);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Directly push a parsed entry into this store.
    pub fn push(&mut self, entry: KnownHostEntry) {
        self.entries.push(entry);
    }

    /// All parsed entries in this store.
    pub fn entries(&self) -> &[KnownHostEntry] {
        &self.entries
    }

    /// Verify a presented server SSH host key (or host certificate) against this store at current time.
    pub fn verify(&self, host: &str, port: u16, presented_key: &PublicKey) -> HostVerifyResult {
        verify_host_key(self, host, port, presented_key)
    }

    /// Verify a presented server SSH host key (or host certificate) against this store at `now_unix`.
    pub fn verify_at(
        &self,
        host: &str,
        port: u16,
        presented_key: &PublicKey,
        now_unix: u64,
    ) -> HostVerifyResult {
        verify_host_key_at(self, host, port, presented_key, now_unix)
    }
}

/// Format `(host, port)` into canonical OpenSSH `known_hosts` host syntax:
/// - `host` when `port == 22`
/// - `[host]:port` when `port != 22`
pub fn format_known_host_pattern(host: &str, port: u16) -> String {
    let clean = strip_brackets(host).to_ascii_lowercase();
    if port == DEFAULT_OXSSH_PORT {
        clean
    } else {
        format!("[{clean}]:{port}")
    }
}

/// Compute an OpenSSH HMAC-SHA1 hashed hostname token (`|1|<b64-salt>|<b64-hash>`)
/// for `(host, port)`.
pub fn hash_known_host_pattern(host: &str, port: u16) -> String {
    let mut salt = [0u8; 20];
    rand::rng().fill_bytes(&mut salt);
    hash_known_host_with_salt(&format_known_host_pattern(host, port), &salt)
}

pub(super) fn hash_known_host_with_salt(pattern: &str, salt: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let tag = hmac::sign(&key, pattern.as_bytes());
    format!(
        "|1|{}|{}",
        BASE64_STANDARD.encode(salt),
        BASE64_STANDARD.encode(tag.as_ref())
    )
}

/// Parse a single non-empty, non-comment `known_hosts` line.
pub fn parse_known_hosts_line(line: &str) -> Result<KnownHostEntry> {
    let mut rest = line.trim();
    if rest.is_empty() || rest.starts_with('#') {
        return Err(OxError::Config("empty or comment known_hosts line".into()));
    }

    let marker = if rest.starts_with('@') {
        let (tok, after) = split_first_ws(rest)
            .ok_or_else(|| OxError::Config("incomplete marker line in known_hosts".into()))?;
        rest = after;
        match tok {
            "@cert-authority" => KnownHostMarker::CertAuthority,
            "@revoked" => KnownHostMarker::Revoked,
            other => {
                return Err(OxError::Config(format!(
                    "unrecognized known_hosts marker: {other}"
                )));
            }
        }
    } else {
        KnownHostMarker::None
    };

    let (host_field, key_field) = split_first_ws(rest)
        .ok_or_else(|| OxError::Config("missing key field in known_hosts line".into()))?;

    let host_spec = parse_host_pattern_spec(host_field)?;

    // For `@revoked`, parse even legacy weak keys so revocation matching works unconditionally;
    // for trusted / CA entries, enforce OxSSH's algorithm strength policy.
    let public_key = if marker == KnownHostMarker::Revoked {
        PublicKey::from_openssh(key_field.trim())
            .map_err(|e| OxError::Crypto(format!("invalid revoked key in known_hosts: {e}")))?
    } else {
        parse_openssh_pubkey(key_field)?
    };

    if public_key.key_data().is_certificate() {
        return Err(OxError::Config(
            "known_hosts entries must contain raw public keys, not certificates".into(),
        ));
    }

    Ok(KnownHostEntry {
        marker,
        host_spec,
        public_key,
    })
}

/// Verify a server's presented SSH host key (or OpenSSH host certificate) against `store`
/// using the current system clock.
pub fn verify_host_key(
    store: &KnownHostsStore,
    host: &str,
    port: u16,
    presented_key: &PublicKey,
) -> HostVerifyResult {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_host_key_at(store, host, port, presented_key, now_unix)
}
