//! OpenSSH `known_hosts` parser, verifier, and writer supporting:
//! - Plain hostnames and comma-separated host lists (`example.com,192.0.2.1`)
//! - Non-standard port syntax (`[host]:port`, `[::1]:2222`)
//! - Glob wildcards (`*`, `?`) and negated patterns (`!pattern`)
//! - HMAC-SHA1 hashed hostnames (`|1|<salt>|<hash>`)
//! - `@cert-authority` host CA verification for OpenSSH host certificates
//! - `@revoked` key rejection (highest precedence)
//! - Loading across multiple files (e.g. `~/.ssh/known_hosts` and `~/.config/oxssh/known_hosts`)

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use oxssh_core::{DEFAULT_OXSSH_PORT, OxError, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use ssh_key::certificate::CertType;
use ssh_key::public::KeyData;
use ssh_key::{Certificate, HashAlg, PublicKey};

use crate::keys::{
    format_openssh_pubkey, key_data_fingerprint_sha256, parse_openssh_pubkey,
    ssh_fingerprint_sha256, validate_public_key, verify_certificate_signature_and_validity,
};

/// OpenSSH `StrictHostKeyChecking`-compatible host key verification policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostKeyPolicy {
    /// Prompt the user on unknown hosts; reject mismatches and revoked keys.
    #[default]
    Ask,
    /// Strict: only accept keys already trusted in `known_hosts` (or valid host CA).
    Yes,
    /// Trust-On-First-Use (TOFU): automatically accept and persist unknown hosts,
    /// but strictly reject any key mismatch or revoked key.
    AcceptNew,
    /// Accept unknown and mismatched keys (with warning), while still rejecting `@revoked` keys.
    No,
}

/// Outcome of verifying a server's presented SSH host key against `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostVerifyResult {
    /// Host key matches a trusted entry or a valid host certificate from a trusted `@cert-authority`.
    Trusted,
    /// No matching `known_hosts` entry (and no matching `@cert-authority`) exists for this host.
    Unknown,
    /// One or more entries exist for this host, but the presented key does not match any of them.
    Mismatch {
        /// Expected SHA-256 fingerprint(s) recorded for this host.
        expected: String,
        /// Actual SHA-256 fingerprint presented by the server.
        actual: String,
    },
    /// The presented host key (or its signing CA) is explicitly marked `@revoked`.
    Revoked,
}

/// Policy decision derived from combining a [`HostKeyPolicy`] with a [`HostVerifyResult`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPolicyDecision {
    /// Proceed with the connection.
    Allow,
    /// Proceed with the connection and persist the newly learned key to `known_hosts`.
    AllowAndPersist,
    /// Prompt the user interactively before deciding whether to proceed and persist.
    PromptUser,
    /// Abort the connection immediately with the given reason.
    Reject(String),
}

impl HostKeyPolicy {
    /// Evaluate this policy against a [`HostVerifyResult`].
    pub fn evaluate(&self, result: &HostVerifyResult) -> HostPolicyDecision {
        match result {
            HostVerifyResult::Trusted => HostPolicyDecision::Allow,
            HostVerifyResult::Revoked => {
                HostPolicyDecision::Reject("server host key is explicitly revoked".into())
            }
            HostVerifyResult::Mismatch { expected, actual } => match self {
                Self::No => {
                    tracing::warn!(
                        expected = %expected,
                        actual = %actual,
                        "host key mismatch ignored due to HostKeyPolicy::No"
                    );
                    HostPolicyDecision::Allow
                }
                Self::Ask | Self::Yes | Self::AcceptNew => HostPolicyDecision::Reject(format!(
                    "REMOTE HOST IDENTIFICATION HAS CHANGED! expected={expected}, actual={actual}"
                )),
            },
            HostVerifyResult::Unknown => match self {
                Self::Yes => HostPolicyDecision::Reject(
                    "unknown host key rejected by strict host key policy".into(),
                ),
                Self::Ask => HostPolicyDecision::PromptUser,
                Self::AcceptNew | Self::No => HostPolicyDecision::AllowAndPersist,
            },
        }
    }
}

/// Optional `@marker` prefix on a `known_hosts` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownHostMarker {
    /// Standard host key entry.
    None,
    /// `@cert-authority` host CA key.
    CertAuthority,
    /// `@revoked` revoked host or CA key.
    Revoked,
}

/// Host matching specification on a `known_hosts` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPatternSpec {
    /// OpenSSH HMAC-SHA1 hashed host (`|1|<salt>|<hash>`).
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
    /// Comma-separated list of plaintext/wildcard/negated host patterns.
    Patterns(Vec<String>),
}

/// Single parsed entry from a `known_hosts` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub marker: KnownHostMarker,
    pub host_spec: HostPatternSpec,
    pub public_key: PublicKey,
}

/// In-memory collection of parsed `known_hosts` entries (loaded from one or more files).
#[derive(Debug, Clone, Default)]
pub struct KnownHostsStore {
    entries: Vec<KnownHostEntry>,
    // Connection-local SSH negotiation constraints travel with the trust
    // policy through cloned dial attempts. Never written to known_hosts.
    ssh2_algorithms: std::collections::BTreeMap<String, String>,
}

impl KnownHostsStore {
    /// Create an empty `known_hosts` store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach only SSH2 algorithm lists, excluding unrelated options and secrets.
    pub fn set_ssh2_algorithms(&mut self, options: &std::collections::BTreeMap<String,String>) {
        self.ssh2_algorithms = ["macs", "ciphers", "kexalgorithms", "hostkeyalgorithms"]
            .into_iter().filter_map(|k| options.get(k).map(|v| (k.to_owned(), v.clone()))).collect();
    }

    pub fn ssh2_algorithms(&self) -> &std::collections::BTreeMap<String,String> {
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

fn hash_known_host_with_salt(pattern: &str, salt: &[u8]) -> String {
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

/// Verify a server's presented SSH host key (or OpenSSH host certificate) against `store`
/// at an explicit Unix timestamp (`now_unix`).
pub fn verify_host_key_at(
    store: &KnownHostsStore,
    host: &str,
    port: u16,
    presented_key: &PublicKey,
    now_unix: u64,
) -> HostVerifyResult {
    let actual_fp = ssh_fingerprint_sha256(presented_key);

    let subject_key_data: &KeyData = match presented_key.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => presented_key.key_data(),
    };
    let cert_opt: Option<&Certificate> = presented_key.key_data().certificate();

    // 1. Check `@revoked` entries first (highest precedence, including wildcard `*`).
    for entry in store
        .entries
        .iter()
        .filter(|e| e.marker == KnownHostMarker::Revoked)
    {
        if !entry.host_spec.matches_any_port_if_unbracketed(host, port) {
            continue;
        }
        if entry.public_key.key_data() == subject_key_data {
            return HostVerifyResult::Revoked;
        }
        if let Some(cert) = cert_opt
            && entry.public_key.key_data() == cert.signature_key()
        {
            return HostVerifyResult::Revoked;
        }
    }

    // Reject weak presented keys (DSA / RSA < 2048) before trusting.
    if validate_public_key(presented_key).is_err() {
        return HostVerifyResult::Mismatch {
            expected: "valid non-DSA key (>=2048-bit RSA or modern curve/PQ)".into(),
            actual: actual_fp,
        };
    }

    // 2. If server presented an OpenSSH host certificate, validate against matching `@cert-authority`.
    if let Some(cert) = cert_opt {
        let matching_cas: Vec<&KeyData> = store
            .entries
            .iter()
            .filter(|e| {
                e.marker == KnownHostMarker::CertAuthority
                    && e.host_spec.matches_any_port_if_unbracketed(host, port)
            })
            .map(|e| e.public_key.key_data())
            .collect();

        if !matching_cas.is_empty() {
            if validate_host_certificate(cert, host, &matching_cas, now_unix).is_ok() {
                return HostVerifyResult::Trusted;
            }
            // A trusted CA was configured for this host, but the certificate failed validation.
            let expected_cas = matching_cas
                .iter()
                .map(|k| key_data_fingerprint_sha256(k))
                .collect::<Vec<_>>()
                .join(", ");
            return HostVerifyResult::Mismatch {
                expected: format!("valid host cert signed by CA [{expected_cas}]"),
                actual: actual_fp,
            };
        }
    }

    // 3. Check standard (non-marker) `known_hosts` entries matching `(host, port)`.
    let mut expected_fps: Vec<String> = Vec::new();
    for entry in store
        .entries
        .iter()
        .filter(|e| e.marker == KnownHostMarker::None)
    {
        if !entry.host_spec.matches(host, port) {
            continue;
        }
        if entry.public_key.key_data() == subject_key_data {
            return HostVerifyResult::Trusted;
        }
        let fp = ssh_fingerprint_sha256(&entry.public_key);
        if !expected_fps.contains(&fp) {
            expected_fps.push(fp);
        }
    }

    // An explicit plain pin is still valid, but CA-covered hosts are already known.
    if expected_fps.is_empty() && store.entries.iter().any(|entry| {
        entry.marker == KnownHostMarker::CertAuthority
            && entry.host_spec.matches_any_port_if_unbracketed(host, port)
    }) {
        HostVerifyResult::Mismatch {
            expected: "host certificate signed by a configured CA".into(),
            actual: actual_fp,
        }
    } else if expected_fps.is_empty() {
        HostVerifyResult::Unknown
    } else {
        HostVerifyResult::Mismatch {
            expected: expected_fps.join(", "),
            actual: actual_fp,
        }
    }
}

/// Validate an OpenSSH host certificate against matching trusted CA keys.
fn validate_host_certificate(
    cert: &Certificate,
    host: &str,
    trusted_ca_keys: &[&KeyData],
    now_unix: u64,
) -> Result<()> {
    if cert.cert_type() != CertType::Host {
        return Err(OxError::HostKeyMismatch(
            "expected host certificate, got user certificate".into(),
        ));
    }

    // Host certificates have no defined standard critical options — reject any unknown critical option.
    if !cert.critical_options().is_empty() {
        let unknown = cert
            .critical_options()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(OxError::HostKeyMismatch(format!(
            "unrecognized critical option(s) in host certificate: {unknown}"
        )));
    }

    // Check host principal match (empty valid_principals = wildcard per OpenSSH spec).
    let target_host = strip_brackets(host).to_ascii_lowercase();
    if !cert.valid_principals().is_empty()
        && !cert
            .valid_principals()
            .iter()
            .any(|p| strip_brackets(p).eq_ignore_ascii_case(&target_host))
    {
        return Err(OxError::HostKeyMismatch(format!(
            "host certificate principals {:?} do not include {target_host}",
            cert.valid_principals()
        )));
    }

    let ca_fps: Vec<ssh_key::Fingerprint> = trusted_ca_keys
        .iter()
        .map(|k| k.fingerprint(HashAlg::Sha256))
        .collect();

    verify_certificate_signature_and_validity(cert, now_unix, &ca_fps)
        .map_err(|e| OxError::HostKeyMismatch(e.to_string()))
}

/// Append a trusted host key entry to `path`, creating parent directories and the file
/// (with `0600` permissions on Unix) if needed.
///
/// When `hash_hostname` is `true`, writes an OpenSSH `|1|salt|hmac-sha1` hashed hostname entry.
pub fn append_known_host(
    path: impl AsRef<Path>,
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    hash_hostname: bool,
) -> Result<()> {
    validate_public_key(pubkey)?;

    let clean_host = strip_brackets(host);
    if clean_host.is_empty()
        || clean_host.starts_with(['!', '@', '#'])
        || clean_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | '|' | '*' | '?' | '[' | ']'))
    {
        return Err(OxError::Config(format!(
            "invalid hostname for known_hosts entry: {host:?}"
        )));
    }

    // Extract underlying raw public key if caller passed a certificate-wrapped key.
    let key_str = if let Some(cert) = pubkey.key_data().certificate() {
        let raw = PublicKey::from(cert.public_key().clone());
        format_openssh_pubkey(&raw)?
    } else {
        // Strip comment newlines if any by encoding algorithm + base64 only.
        let mut raw = PublicKey::from(pubkey.key_data().clone());
        raw.set_comment("");
        format_openssh_pubkey(&raw)?
    };
    let key_str = key_str.trim();
    if key_str.contains('\n') || key_str.contains('\r') {
        return Err(OxError::Crypto("public key contains newline".into()));
    }

    let host_token = if hash_hostname {
        hash_known_host_pattern(clean_host, port)
    } else {
        format_known_host_pattern(clean_host, port)
    };

    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    let len = file.seek(SeekFrom::End(0))?;
    let mut needs_leading_newline = false;
    if len > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            needs_leading_newline = true;
        }
    }

    let prefix = if needs_leading_newline { "\n" } else { "" };
    file.write_all(format!("{prefix}{host_token} {key_str}\n").as_bytes())?;
    file.sync_all()?;
    Ok(())
}

// ============================================================================
// Pattern matching helpers
// ============================================================================

impl HostPatternSpec {
    /// Returns `true` if this entry's host specification matches `(host, port)` strictly
    /// (unbracketed patterns match only port 22, unless the pattern is bare `*`).
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_inner(host, port, false)
    }

    /// Like [`Self::matches`], except unbracketed patterns (such as `@cert-authority *.internal`
    /// or `@revoked host.example`) also match non-22 ports while explicit `[host]:port` patterns
    /// remain port-scoped.
    pub fn matches_any_port_if_unbracketed(&self, host: &str, port: u16) -> bool {
        self.matches_inner(host, port, true)
    }

    fn matches_inner(&self, host: &str, port: u16, unbracketed_any_port: bool) -> bool {
        let clean = strip_brackets(host).to_ascii_lowercase();
        let bracketed = format!("[{clean}]:{port}");

        match self {
            Self::Hashed { salt, hash } => {
                let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
                if port == DEFAULT_OXSSH_PORT || unbracketed_any_port {
                    hmac::verify(&key, clean.as_bytes(), hash).is_ok()
                        || hmac::verify(&key, bracketed.as_bytes(), hash).is_ok()
                } else {
                    hmac::verify(&key, bracketed.as_bytes(), hash).is_ok()
                }
            }
            Self::Patterns(patterns) => {
                let mut matched_positive = false;
                for pat in patterns {
                    let (negated, body) = match pat.strip_prefix('!') {
                        Some(b) => (true, b),
                        None => (false, pat.as_str()),
                    };
                    let hit = match_host_pattern_candidate(
                        body,
                        &clean,
                        &bracketed,
                        port,
                        unbracketed_any_port,
                    );
                    if hit {
                        if negated {
                            return false;
                        }
                        matched_positive = true;
                    }
                }
                matched_positive
            }
        }
    }
}

fn match_host_pattern_candidate(
    pattern: &str,
    clean_host: &str,
    bracketed: &str,
    port: u16,
    unbracketed_any_port: bool,
) -> bool {
    let pat_lower = pattern.to_ascii_lowercase();
    if pat_lower.starts_with('[') {
        wildcard_match(&pat_lower, bracketed)
    } else if port == DEFAULT_OXSSH_PORT || unbracketed_any_port {
        wildcard_match(&pat_lower, clean_host)
    } else {
        // A bare `*` matches any host/port (essential for `@revoked *` and `@cert-authority *`).
        pat_lower == "*"
    }
}

fn parse_host_pattern_spec(field: &str) -> Result<HostPatternSpec> {
    if let Some(rest) = field.strip_prefix("|1|") {
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(OxError::Config("malformed hashed known_hosts entry".into()));
        }
        let salt = BASE64_STANDARD
            .decode(parts[0])
            .map_err(|e| OxError::Config(format!("invalid hashed known_hosts salt: {e}")))?;
        let hash = BASE64_STANDARD
            .decode(parts[1])
            .map_err(|e| OxError::Config(format!("invalid hashed known_hosts hmac: {e}")))?;
        if hash.len() != 20 {
            return Err(OxError::Config(
                "invalid HMAC-SHA1 hash length in known_hosts".into(),
            ));
        }
        return Ok(HostPatternSpec::Hashed { salt, hash });
    }
    if field.starts_with('|') {
        return Err(OxError::Config(format!(
            "unsupported known_hosts hash format: {field}"
        )));
    }

    let patterns: Vec<String> = field
        .split(',')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if patterns.is_empty() {
        return Err(OxError::Config("empty host pattern in known_hosts".into()));
    }
    Ok(HostPatternSpec::Patterns(patterns))
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(char::is_whitespace)?;
    let first = &s[..idx];
    let rest = s[idx..].trim_start();
    if rest.is_empty() {
        None
    } else {
        Some((first, rest))
    }
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Linear-time wildcard glob matcher supporting `*` (0+ chars) and `?` (1 char).
/// No recursion or regex backtracking.
pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::certificate::Builder as CertBuilder;
    use ssh_key::getrandom::SysRng;
    use ssh_key::rand_core::UnwrapErr;
    use ssh_key::{Algorithm, PrivateKey};

    fn gen_key() -> PrivateKey {
        let mut rng = UnwrapErr(SysRng);
        PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
    }

    #[test]
    fn plain_bracketed_port_wildcard_and_negation() {
        let k1 = gen_key();
        let k2 = gen_key();
        let k1_str = k1.public_key().to_openssh().unwrap();
        let k2_str = k2.public_key().to_openssh().unwrap();

        let content = format!(
            "# comment\n\
             example.com,192.0.2.10 {k1_str}\n\
             [custom.example]:2222 {k1_str}\n\
             *.prod.local,!bad.prod.local {k2_str}\n"
        );
        let store = KnownHostsStore::parse(&content);

        assert_eq!(verify_host_key(&store, "example.com", 22, k1.public_key()), HostVerifyResult::Trusted);
        assert_eq!(verify_host_key(&store, "EXAMPLE.COM", 22, k1.public_key()), HostVerifyResult::Trusted);
        assert_eq!(verify_host_key(&store, "192.0.2.10", 22, k1.public_key()), HostVerifyResult::Trusted);
        assert_eq!(verify_host_key(&store, "custom.example", 2222, k1.public_key()), HostVerifyResult::Trusted);
        assert_eq!(verify_host_key(&store, "custom.example", 22, k1.public_key()), HostVerifyResult::Unknown);
        assert_eq!(verify_host_key(&store, "web1.prod.local", 22, k2.public_key()), HostVerifyResult::Trusted);
        assert_eq!(verify_host_key(&store, "bad.prod.local", 22, k2.public_key()), HostVerifyResult::Unknown);

        // Mismatch when wrong key presented for known host.
        assert!(matches!(
            verify_host_key(&store, "example.com", 22, k2.public_key()),
            HostVerifyResult::Mismatch { .. }
        ));
    }

    #[test]
    fn hashed_known_hosts_and_append_roundtrip() {
        let mut r = [0u8; 8];
        rand::rng().fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!("oxssh-kh-{}", hex::encode(r)));
        let path = dir.join("known_hosts");

        let k1 = gen_key();
        let k2 = gen_key();

        for host in ["*", "*.example", "host?", "!host", "#host", "@revoked", "host,other"] {
            assert!(append_known_host(&path, host, 22, k1.public_key(), false).is_err());
        }
        assert!(!path.exists());

        append_known_host(&path, "hashed.example.org", 22, k1.public_key(), true).unwrap();
        append_known_host(&path, "alt.example.org", 2222, k2.public_key(), true).unwrap();

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("|1|"));
        assert!(!text.contains("hashed.example.org"));
        assert!(!text.contains("alt.example.org"));

        let store = KnownHostsStore::from_file(&path).unwrap();
        assert_eq!(
            verify_host_key(&store, "hashed.example.org", 22, k1.public_key()),
            HostVerifyResult::Trusted
        );
        assert_eq!(
            verify_host_key(&store, "alt.example.org", 2222, k2.public_key()),
            HostVerifyResult::Trusted
        );
        assert_eq!(
            verify_host_key(&store, "alt.example.org", 22, k2.public_key()),
            HostVerifyResult::Unknown
        );
        assert!(matches!(
            verify_host_key(&store, "hashed.example.org", 22, k2.public_key()),
            HostVerifyResult::Mismatch { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocation_takes_priority_over_algorithm_rejection() {
        let key = PublicKey::from(ssh_key::public::Ed25519PublicKey([0; 32]));
        let store = KnownHostsStore::parse(&format!("@revoked * {}", key.to_openssh().unwrap()));
        assert_eq!(store.verify("host", 22, &key), HostVerifyResult::Revoked);
    }

    #[test]
    fn cert_authority_and_revoked_host_keys() {
        let mut rng = UnwrapErr(SysRng);
        let ca_key = gen_key();
        let host_key = gen_key();
        let other_ca = gen_key();

        let mut builder = CertBuilder::new_with_random_nonce(
            &mut rng,
            host_key.public_key().key_data().clone(),
            1_000,
            2_000,
        )
        .unwrap();
        builder
            .cert_type(CertType::Host)
            .unwrap()
            .key_id("srv1-host-cert")
            .unwrap()
            .valid_principal("srv1.internal")
            .unwrap();
        let host_cert = builder.sign(&ca_key).unwrap();
        let cert_pubkey = PublicKey::new(KeyData::Certificate(Box::new(host_cert)), "host-cert");

        let ca_pub_str = ca_key.public_key().to_openssh().unwrap();
        let kh = format!("@cert-authority *.internal {ca_pub_str}\n");
        let store = KnownHostsStore::parse(&kh);

        let raw = verify_host_key_at(&store, "srv1.internal", 2222, host_key.public_key(), 1_500);
        assert!(matches!(HostKeyPolicy::AcceptNew.evaluate(&raw), HostPolicyDecision::Reject(_)));
        let pinned = KnownHostsStore::parse(&format!(
            "{kh}[srv1.internal]:2222 {}\n", host_key.public_key().to_openssh().unwrap()
        ));
        assert_eq!(
            verify_host_key_at(&pinned, "srv1.internal", 2222, host_key.public_key(), 1_500),
            HostVerifyResult::Trusted
        );

        // Valid within validity window and matching principal (both port 22 and custom port 2222).
        assert_eq!(
            verify_host_key_at(&store, "srv1.internal", 22, &cert_pubkey, 1_500),
            HostVerifyResult::Trusted
        );
        assert_eq!(
            verify_host_key_at(&store, "srv1.internal", 2222, &cert_pubkey, 1_500),
            HostVerifyResult::Trusted
        );
        // Expired cert fails.
        assert!(matches!(
            verify_host_key_at(&store, "srv1.internal", 22, &cert_pubkey, 2_500),
            HostVerifyResult::Mismatch { .. }
        ));
        // Wrong hostname fails principal check.
        assert!(matches!(
            verify_host_key_at(&store, "srv2.internal", 22, &cert_pubkey, 1_500),
            HostVerifyResult::Mismatch { .. }
        ));

        // Revoking the host key overrides `@cert-authority` trust!
        let host_pub_str = host_key.public_key().to_openssh().unwrap();
        let kh_revoked = format!(
            "@cert-authority *.internal {ca_pub_str}\n\
             @revoked * {host_pub_str}\n"
        );
        let revoked_store = KnownHostsStore::parse(&kh_revoked);
        assert_eq!(
            verify_host_key_at(&revoked_store, "srv1.internal", 22, &cert_pubkey, 1_500),
            HostVerifyResult::Revoked
        );
        assert_eq!(
            verify_host_key_at(&revoked_store, "srv1.internal", 22, host_key.public_key(), 1_500),
            HostVerifyResult::Revoked
        );

        // Revoking the CA key also revokes certificates issued by that CA!
        let kh_ca_revoked = format!(
            "@cert-authority *.internal {ca_pub_str}\n\
             @revoked * {ca_pub_str}\n"
        );
        let ca_revoked_store = KnownHostsStore::parse(&kh_ca_revoked);
        assert_eq!(
            verify_host_key_at(&ca_revoked_store, "srv1.internal", 22, &cert_pubkey, 1_500),
            HostVerifyResult::Revoked
        );

        // Policy checks: Revoked is ALWAYS rejected, even under HostKeyPolicy::No!
        assert!(matches!(
            HostKeyPolicy::No.evaluate(&HostVerifyResult::Revoked),
            HostPolicyDecision::Reject(_)
        ));
        assert_eq!(
            HostKeyPolicy::AcceptNew.evaluate(&HostVerifyResult::Unknown),
            HostPolicyDecision::AllowAndPersist
        );
        assert_eq!(
            HostKeyPolicy::Ask.evaluate(&HostVerifyResult::Unknown),
            HostPolicyDecision::PromptUser
        );
        assert!(matches!(
            HostKeyPolicy::Yes.evaluate(&HostVerifyResult::Unknown),
            HostPolicyDecision::Reject(_)
        ));
        let _ = other_ca;
    }
}
