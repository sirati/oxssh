//! OpenSSH `authorized_keys`, OpenSSH user certificate validation, and KRL / `RevokedKeys`
//! enforcement.
//!
//! Security model:
//! - **Fail-closed**: Any unrecognized or malformed option on an `authorized_keys` line rejects
//!   that line completely rather than granting unrestricted access.
//! - **Fail-closed certificates**: Any unrecognized critical option on an OpenSSH user certificate
//!   rejects the certificate immediately.
//! - **Revocation first**: `RevokedKeys` / binary OpenSSH KRL checks run before any key or
//!   certificate is trusted, checking subject key, CA key, certificate `(CA, serial)`, and key ID.
//! - **Intersection of restrictions**: When a certificate authenticates via a `cert-authority`
//!   entry in `authorized_keys`, the effective [`AuthorizedPermissions`] are the strict
//!   intersection of the `authorized_keys` line options and the certificate's options/extensions.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest as sha256_digest};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as BASE64_NO_PAD;
use oxssh_core::{OxError, Result};
use ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::certificate::CertType;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, Certificate, HashAlg, PublicKey};

use crate::keys::{
    key_data_fingerprint_sha256, parse_openssh_pubkey, ssh_fingerprint_sha256,
    validate_certificate_keys, validate_public_key, verify_certificate_signature_and_validity,
};
use crate::known_hosts::wildcard_match;

const KRL_MAGIC: &[u8; 8] = b"SSHKRL\n\0";
const KRL_FORMAT_VERSION: u32 = 1;
const KRL_SECTION_CERTIFICATES: u8 = 1;
const KRL_SECTION_EXPLICIT_KEY: u8 = 2;
const KRL_SECTION_FINGERPRINT_SHA1: u8 = 3;
const KRL_SECTION_FINGERPRINT_SHA256: u8 = 5;
const KRL_SECTION_CERT_SERIAL_LIST: u8 = 0x20;
const KRL_SECTION_CERT_SERIAL_RANGE: u8 = 0x21;
const KRL_SECTION_CERT_SERIAL_BITMAP: u8 = 0x22;
const KRL_SECTION_CERT_KEY_ID: u8 = 0x23;

/// Permitted forwarding target parsed from `permitopen="..."` or `permitlisten="..."`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermitTarget {
    /// Target host or `None` for wildcard (`*`).
    pub host: Option<String>,
    /// Target port or `None` for wildcard (`*`).
    pub port: Option<u16>,
}

impl PermitTarget {
    /// Check whether `(host, port)` is matched by this allowlist target.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        let host_ok = match &self.host {
            None => true,
            Some(allowed) => {
                let norm_allowed = strip_brackets(allowed).to_ascii_lowercase();
                let norm_host = strip_brackets(host).to_ascii_lowercase();
                wildcard_match(&norm_allowed, &norm_host)
            }
        };
        let port_ok = match self.port {
            None => true,
            Some(allowed_port) => allowed_port == port,
        };
        host_ok && port_ok
    }
}

/// Source address pattern parsed from `from="..."` or certificate `source-address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourcePattern {
    CidrV4 {
        network: u32,
        mask: u32,
    },
    CidrV6 {
        network: u128,
        mask: u128,
    },
    Wildcard(String),
}

/// Single positive or negated (`!`) item in a `from="..."` / `source-address` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromRule {
    pub negated: bool,
    pub pattern: SourcePattern,
}

/// A parsed `from="..."` / `source-address` access control list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceAddressList {
    pub rules: Vec<FromRule>,
}

impl SourceAddressList {
    /// Parse a comma-separated OpenSSH `from=` or certificate `source-address` specification.
    ///
    /// Rejects invalid CIDR blocks or empty specs (fail-closed).
    pub fn parse(spec: &str, allow_wildcards_and_negation: bool) -> Result<Self> {
        let mut rules = Vec::new();
        for raw_item in spec.split(',') {
            let item = raw_item.trim();
            if item.is_empty() {
                return Err(OxError::Config(format!(
                    "empty entry in source address list: {spec:?}"
                )));
            }
            let (negated, body) = match item.strip_prefix('!') {
                Some(b) => {
                    if !allow_wildcards_and_negation {
                        return Err(OxError::Config(format!(
                            "negation not permitted in certificate source-address: {item:?}"
                        )));
                    }
                    (true, b.trim())
                }
                None => (false, item),
            };
            if body.is_empty() {
                return Err(OxError::Config(format!(
                    "empty negated pattern in source address list: {spec:?}"
                )));
            }

            let pattern = parse_source_pattern(body, allow_wildcards_and_negation)?;
            rules.push(FromRule { negated, pattern });
        }

        if rules.is_empty() {
            return Err(OxError::Config("empty source address list".into()));
        }
        Ok(Self { rules })
    }

    /// Evaluate whether `peer_ip` is permitted by this list.
    ///
    /// Rules:
    /// - Any matching negated rule immediately denies.
    /// - Otherwise, at least one positive rule must match.
    pub fn matches(&self, peer_ip: IpAddr) -> bool {
        let normalized = normalize_ip(peer_ip);
        let ip_text = normalized.to_string();
        let mut matched_positive = false;

        for rule in &self.rules {
            let hit = match &rule.pattern {
                SourcePattern::CidrV4 { network, mask } => match normalized {
                    IpAddr::V4(v4) => (u32::from(v4) & *mask) == *network,
                    IpAddr::V6(_) => false,
                },
                SourcePattern::CidrV6 { network, mask } => match normalized {
                    IpAddr::V6(v6) => (u128::from(v6) & *mask) == *network,
                    IpAddr::V4(_) => false,
                },
                SourcePattern::Wildcard(pat) => {
                    wildcard_match(&pat.to_ascii_lowercase(), &ip_text.to_ascii_lowercase())
                }
            };
            if hit {
                if rule.negated {
                    return false;
                }
                matched_positive = true;
            }
        }

        matched_positive
    }
}

/// Parsed options from a single `authorized_keys` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyOptions {
    pub command: Option<String>,
    pub from: Vec<SourceAddressList>,
    pub restrict: bool,
    pub allow_pty: bool,
    pub allow_port_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub allow_x11_forwarding: bool,
    pub allow_user_rc: bool,
    pub permit_open: Option<Vec<PermitTarget>>,
    pub permit_listen: Option<Vec<PermitTarget>>,
    pub environment: Vec<(String, String)>,
    pub expiry_time: Option<u64>,
    pub cert_authority: bool,
    pub principals: Option<Vec<String>>,
    pub no_touch_required: bool,
    pub verify_required: bool,
}

impl Default for AuthorizedKeyOptions {
    fn default() -> Self {
        Self {
            command: None,
            from: Vec::new(),
            restrict: false,
            allow_pty: true,
            allow_port_forwarding: true,
            allow_agent_forwarding: true,
            allow_x11_forwarding: true,
            allow_user_rc: true,
            permit_open: None,
            permit_listen: None,
            environment: Vec::new(),
            expiry_time: None,
            cert_authority: false,
            principals: None,
            no_touch_required: false,
            verify_required: false,
        }
    }
}

/// Single parsed entry from an OpenSSH `authorized_keys` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyEntry {
    pub options: AuthorizedKeyOptions,
    pub public_key: PublicKey,
    /// Precomputed SHA-256 digest of the wire-encoded `public_key.key_data()` for constant-time scans.
    pub key_digest: [u8; 32],
}

fn compute_key_data_digest(key_data: &KeyData) -> [u8; 32] {
    let encoded = key_data.encode_vec().unwrap_or_default();
    let d = sha256_digest(&SHA256, &encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Effective permissions granted to an authenticated SSH session after verifying either
/// an `authorized_keys` public key or an OpenSSH user certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedPermissions {
    pub force_command: Option<String>,
    pub allow_pty: bool,
    pub allow_port_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub allow_x11_forwarding: bool,
    pub allow_user_rc: bool,
    pub permit_open: Option<Vec<PermitTarget>>,
    pub permit_listen: Option<Vec<PermitTarget>>,
    pub environment: Vec<(String, String)>,
    pub no_touch_required: bool,
    pub verify_required: bool,
    pub cert_key_id: Option<String>,
    pub cert_serial: Option<u64>,
}

impl AuthorizedPermissions {
    /// Returns `true` if direct TCP forwarding (`-L` / `DirectTcpOpen`) to `(host, port)` is allowed.
    pub fn is_open_permitted(&self, host: &str, port: u16) -> bool {
        if !self.allow_port_forwarding {
            return false;
        }
        match &self.permit_open {
            None => true,
            Some(targets) => targets.iter().any(|t| t.matches(host, port)),
        }
    }

    /// Returns `true` if reverse TCP listen (`-R` / `ReverseTcpListen`) on `(host, port)` is allowed.
    pub fn is_listen_permitted(&self, host: &str, port: u16) -> bool {
        if !self.allow_port_forwarding {
            return false;
        }
        match &self.permit_listen {
            None => true,
            Some(targets) => targets.iter().any(|t| t.matches(host, port)),
        }
    }
}

/// Revocation list (OpenSSH `RevokedKeys` plain-text or binary `SSHKRL`) checked before
/// granting authentication to any public key or certificate.
#[derive(Debug, Clone, Default)]
pub struct RevokedKeys {
    /// Revoked key SHA-256 fingerprints (`SHA256:...`).
    fingerprints_sha256: BTreeSet<String>,
    /// Revoked certificate serial ranges keyed by CA SHA-256 fingerprint (or `""` for any CA).
    cert_serial_ranges: HashMap<String, Vec<(u64, u64)>>,
    /// Revoked certificate key IDs keyed by CA SHA-256 fingerprint (or `""` for any CA).
    cert_key_ids: HashMap<String, BTreeSet<String>>,
}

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
                let ca_fp = parts
                    .next()
                    .ok_or_else(|| OxError::Config("missing CA fingerprint in serial revocation".into()))?;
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
                let pk = PublicKey::from_openssh(key_line).map_err(|e| {
                    OxError::Config(format!("invalid public key in RevokedKeys: {e}"))
                })?;
                list.revoke_public_key(&pk);
            }
        }
        Ok(list)
    }

    /// Parse binary OpenSSH KRL (`PROTOCOL.krl`) format.
    pub fn parse_binary_krl(data: &[u8]) -> Result<Self> {
        if data.len() < KRL_MAGIC.len() || &data[..8] != KRL_MAGIC {
            return Err(OxError::Config("invalid KRL magic header".into()));
        }
        let mut decoder = Decoder::new(&data[8..])
            .map_err(|e| OxError::Config(format!("KRL decoder init failed: {e}")))?;

        let format_version = u32::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL version decode failed: {e}")))?;
        if format_version != KRL_FORMAT_VERSION {
            return Err(OxError::Config(format!(
                "unsupported KRL format version {format_version}"
            )));
        }
        let _krl_version = u64::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL krl_version decode failed: {e}")))?;
        let _generated_date = u64::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL generated_date decode failed: {e}")))?;
        let _flags = u64::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL flags decode failed: {e}")))?;
        let _reserved = Vec::<u8>::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL reserved decode failed: {e}")))?;
        let _comment = String::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL comment decode failed: {e}")))?;

        let mut list = Self::new();

        while !decoder.is_finished() {
            let section_type = u8::decode(&mut decoder)
                .map_err(|e| OxError::Config(format!("KRL section type decode failed: {e}")))?;
            let section_data = Vec::<u8>::decode(&mut decoder)
                .map_err(|e| OxError::Config(format!("KRL section data decode failed: {e}")))?;

            let mut sec = Decoder::new(section_data.as_slice())
                .map_err(|e| OxError::Config(format!("KRL section init failed: {e}")))?;

            match section_type {
                KRL_SECTION_EXPLICIT_KEY => {
                    while !sec.is_finished() {
                        let key_blob = Vec::<u8>::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL explicit key decode failed: {e}"))
                        })?;
                        let pk = PublicKey::from_bytes(&key_blob).map_err(|e| {
                            OxError::Config(format!("KRL explicit public key invalid: {e}"))
                        })?;
                        list.revoke_public_key(&pk);
                    }
                }
                KRL_SECTION_FINGERPRINT_SHA256 => {
                    while !sec.is_finished() {
                        let digest = Vec::<u8>::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL SHA-256 fingerprint decode failed: {e}"))
                        })?;
                        if digest.len() != 32 {
                            return Err(OxError::Config(
                                "invalid SHA-256 digest length in KRL".into(),
                            ));
                        }
                        list.revoke_fingerprint(format!("SHA256:{}", BASE64_NO_PAD.encode(&digest)));
                    }
                }
                KRL_SECTION_FINGERPRINT_SHA1 => {
                    // Skip legacy SHA-1 fingerprint entries safely; SHA-256 and explicit keys are supported.
                }
                KRL_SECTION_CERTIFICATES => {
                    let ca_blob = Vec::<u8>::decode(&mut sec)
                        .map_err(|e| OxError::Config(format!("KRL CA blob decode failed: {e}")))?;
                    let ca_fp = if ca_blob.is_empty() {
                        String::new()
                    } else {
                        let ca_pk = PublicKey::from_bytes(&ca_blob).map_err(|e| {
                            OxError::Config(format!("KRL CA public key invalid: {e}"))
                        })?;
                        ssh_fingerprint_sha256(&ca_pk)
                    };
                    let _sec_reserved = Vec::<u8>::decode(&mut sec).map_err(|e| {
                        OxError::Config(format!("KRL cert section reserved decode failed: {e}"))
                    })?;

                    while !sec.is_finished() {
                        let sub_type = u8::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL cert subsection type failed: {e}"))
                        })?;
                        let sub_data = Vec::<u8>::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL cert subsection data failed: {e}"))
                        })?;
                        let mut sub = Decoder::new(sub_data.as_slice()).map_err(|e| {
                            OxError::Config(format!("KRL cert subsection init failed: {e}"))
                        })?;

                        match sub_type {
                            KRL_SECTION_CERT_SERIAL_LIST => {
                                while !sub.is_finished() {
                                    let serial = u64::decode(&mut sub).map_err(|e| {
                                        OxError::Config(format!("KRL serial list decode: {e}"))
                                    })?;
                                    list.revoke_cert_serial(ca_fp.clone(), serial);
                                }
                            }
                            KRL_SECTION_CERT_SERIAL_RANGE => {
                                let min = u64::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL serial range min decode: {e}"))
                                })?;
                                let max = u64::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL serial range max decode: {e}"))
                                })?;
                                list.revoke_cert_serial_range(ca_fp.clone(), min, max);
                            }
                            KRL_SECTION_CERT_SERIAL_BITMAP => {
                                let offset = u64::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL bitmap offset decode: {e}"))
                                })?;
                                let bitmap = ssh_encoding::Mpint::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL bitmap mpint decode: {e}"))
                                })?;
                                // Bits are numbered from LSB (bit 0 = offset).
                                let bytes = bitmap.as_bytes();
                                for (rev_idx, &byte) in bytes.iter().rev().enumerate() {
                                    if byte == 0 {
                                        continue;
                                    }
                                    for bit in 0..8usize {
                                        if (byte & (1 << bit)) != 0
                                            && let Some(serial) =
                                                offset.checked_add((rev_idx * 8 + bit) as u64)
                                        {
                                            list.revoke_cert_serial(ca_fp.clone(), serial);
                                        }
                                    }
                                }
                            }
                            KRL_SECTION_CERT_KEY_ID => {
                                while !sub.is_finished() {
                                    let key_id = String::decode(&mut sub).map_err(|e| {
                                        OxError::Config(format!("KRL key_id decode: {e}"))
                                    })?;
                                    list.revoke_cert_key_id(ca_fp.clone(), key_id);
                                }
                            }
                            other => {
                                return Err(OxError::Config(format!(
                                    "unsupported KRL certificate subsection type 0x{other:02x}"
                                )));
                            }
                        }
                    }
                }
                other => {
                    return Err(OxError::Config(format!(
                        "unsupported KRL section type {other}"
                    )));
                }
            }
        }

        Ok(list)
    }

    /// Returns `true` if the given SHA-256 fingerprint is revoked.
    pub fn is_fingerprint_revoked(&self, fp: &str) -> bool {
        self.fingerprints_sha256.contains(fp)
    }

    /// Returns `true` if `key_data` (or its subject/CA key if certificate) is revoked.
    pub fn is_key_data_revoked(&self, key_data: &KeyData) -> bool {
        if let Some(cert) = key_data.certificate() {
            return self.is_certificate_revoked(cert);
        }
        let fp = key_data_fingerprint_sha256(key_data);
        self.is_fingerprint_revoked(&fp)
    }

    /// Returns `true` if `pubkey` (plain key or certificate) is revoked.
    pub fn is_key_revoked(&self, pubkey: &PublicKey) -> bool {
        self.is_key_data_revoked(pubkey.key_data())
    }

    /// Returns `true` if `cert` is revoked by subject key, CA key, serial number, or key ID.
    pub fn is_certificate_revoked(&self, cert: &Certificate) -> bool {
        let subject_fp = key_data_fingerprint_sha256(cert.public_key());
        if self.is_fingerprint_revoked(&subject_fp) {
            return true;
        }
        let ca_fp = key_data_fingerprint_sha256(cert.signature_key());
        if self.is_fingerprint_revoked(&ca_fp) {
            return true;
        }
        // Check CA-specific and wildcard ("") serial revocations.
        for scope in [ca_fp.as_str(), ""] {
            if let Some(ranges) = self.cert_serial_ranges.get(scope)
                && ranges
                    .iter()
                    .any(|&(lo, hi)| cert.serial() >= lo && cert.serial() <= hi)
            {
                return true;
            }
            if !cert.key_id().is_empty()
                && let Some(ids) = self.cert_key_ids.get(scope)
                && ids.contains(cert.key_id())
            {
                return true;
            }
        }
        false
    }
}

/// Collection of parsed `authorized_keys` entries along with optional trusted user CA keys
/// (e.g. from `TrustedUserCAKeys`) and a [`RevokedKeys`] list.
#[derive(Debug, Clone, Default)]
pub struct AuthorizedKeysVerifier {
    entries: Vec<AuthorizedKeyEntry>,
    trusted_user_cas: Vec<PublicKey>,
    revoked_keys: RevokedKeys,
}

impl AuthorizedKeysVerifier {
    /// Create an empty verifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse an `authorized_keys` text file.
    ///
    /// Fail-closed behavior: any line with an unrecognized or malformed option (or disallowed key
    /// algorithm) is **rejected and excluded** from the verifier, never granting unrestricted access.
    pub fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_authorized_keys_line(line) {
                Ok(entry) => entries.push(entry),
                Err(err) => {
                    tracing::warn!(
                        line = idx + 1,
                        error = %err,
                        "rejecting authorized_keys line (fail-closed)"
                    );
                }
            }
        }
        Self {
            entries,
            trusted_user_cas: Vec::new(),
            revoked_keys: RevokedKeys::new(),
        }
    }

    /// Load an `authorized_keys` file from disk. Missing file yields an empty verifier.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        match fs::read_to_string(path.as_ref()) {
            Ok(content) => Ok(Self::parse(&content)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(e.into()),
        }
    }

    /// Add trusted user CA public keys (equivalent to `TrustedUserCAKeys`).
    pub fn with_trusted_user_cas(mut self, cas: Vec<PublicKey>) -> Result<Self> {
        for ca in &cas {
            validate_public_key(ca)?;
            if ca.key_data().is_certificate() {
                return Err(OxError::Config(
                    "TrustedUserCAKeys must contain raw public keys, not certificates".into(),
                ));
            }
        }
        self.trusted_user_cas = cas;
        Ok(self)
    }

    /// Attach a [`RevokedKeys`] / KRL list.
    pub fn with_revoked_keys(mut self, revoked: RevokedKeys) -> Self {
        self.revoked_keys = revoked;
        self
    }

    /// All accepted (valid) `authorized_keys` entries.
    pub fn entries(&self) -> &[AuthorizedKeyEntry] {
        &self.entries
    }

    /// Authorize a presented public key (or certificate-wrapped `PublicKey`) for `username`
    /// connecting from `peer_ip` at the current system time.
    pub fn authorize(
        &self,
        username: &str,
        presented_key: &PublicKey,
        peer_ip: IpAddr,
    ) -> Result<AuthorizedPermissions> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.authorize_at(username, presented_key, peer_ip, now_unix)
    }

    /// Authorize a presented public key or OpenSSH user certificate for `username`
    /// connecting from `peer_ip` at explicit Unix timestamp `now_unix`.
    pub fn authorize_at(
        &self,
        username: &str,
        presented_key: &PublicKey,
        peer_ip: IpAddr,
        now_unix: u64,
    ) -> Result<AuthorizedPermissions> {
        validate_public_key(presented_key)?;

        // Revocation always takes precedence.
        if self.revoked_keys.is_key_revoked(presented_key) {
            return Err(OxError::AuthFailed(
                "presented key or certificate is revoked".into(),
            ));
        }

        if let Some(cert) = presented_key.key_data().certificate() {
            return self.authorize_certificate_at(username, cert, peer_ip, now_unix);
        }

        // Plain public key authorization against non-CA `authorized_keys` entries.
        // Scan all entries without early `return` using constant-time 32-byte digest comparison.
        let presented_digest = compute_key_data_digest(presented_key.key_data());
        let mut matched_perms: Option<AuthorizedPermissions> = None;
        let mut last_err: Option<OxError> = None;
        for entry in &self.entries {
            let is_non_ca = !entry.options.cert_authority;
            let digest_eq = verify_slices_are_equal(&entry.key_digest, &presented_digest).is_ok();
            if is_non_ca && digest_eq {
                match check_entry_constraints(&entry.options, peer_ip, now_unix) {
                    Ok(()) => {
                        if matched_perms.is_none() {
                            matched_perms = Some(permissions_from_options(&entry.options));
                        }
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }

        if let Some(perms) = matched_perms {
            return Ok(perms);
        }

        Err(last_err.unwrap_or_else(|| {
            OxError::AuthFailed("public key is not present in authorized_keys".into())
        }))
    }

    /// Explicitly authorize an OpenSSH user [`Certificate`] at `now_unix`.
    pub fn authorize_certificate_at(
        &self,
        username: &str,
        cert: &Certificate,
        peer_ip: IpAddr,
        now_unix: u64,
    ) -> Result<AuthorizedPermissions> {
        validate_certificate_keys(cert)?;

        if self.revoked_keys.is_certificate_revoked(cert) {
            return Err(OxError::AuthFailed("user certificate is revoked".into()));
        }

        // 1. Check `cert-authority` lines in `authorized_keys` without early return.
        let ca_digest = compute_key_data_digest(cert.signature_key());
        let mut matched_perms: Option<AuthorizedPermissions> = None;
        let mut last_err: Option<OxError> = None;
        for entry in &self.entries {
            let is_ca = entry.options.cert_authority;
            let digest_eq = verify_slices_are_equal(&entry.key_digest, &ca_digest).is_ok();
            if is_ca && digest_eq {
                if let Err(e) = check_entry_constraints(&entry.options, peer_ip, now_unix) {
                    last_err = Some(e);
                } else {
                    match validate_user_certificate(
                        cert,
                        username,
                        peer_ip,
                        now_unix,
                        std::slice::from_ref(&entry.public_key),
                        entry.options.principals.as_deref(),
                        Some(&entry.options),
                    ) {
                        Ok(perms) => {
                            if matched_perms.is_none() {
                                matched_perms = Some(perms);
                            }
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
        }
        if let Some(perms) = matched_perms {
            return Ok(perms);
        }

        // 2. Check global `TrustedUserCAKeys`.
        if !self.trusted_user_cas.is_empty() {
            match validate_user_certificate(
                cert,
                username,
                peer_ip,
                now_unix,
                &self.trusted_user_cas,
                None,
                None,
            ) {
                Ok(perms) => return Ok(perms),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            OxError::AuthFailed("user certificate CA is not trusted".into())
        }))
    }
}

/// Validate an OpenSSH user certificate against trusted CA public keys, checking:
/// - `CertType::User`
/// - Subject and CA algorithm strength (rejecting DSA / RSA < 2048)
/// - CA signature & validity window (`valid_after <= now_unix < valid_before`)
/// - Principal match (against `allowed_principals` if provided, else `username`).
///   Only a per-account CA entry without a principal restriction accepts an empty list.
/// - Critical options (`force-command`, `source-address`, `verify-required`), **rejecting any
///   unrecognized critical option fail-closed**
/// - Extensions (`permit-pty`, `permit-port-forwarding`, `permit-agent-forwarding`,
///   `permit-X11-forwarding`, `permit-user-rc`, `no-touch-required`)
/// - Intersection with optional `authorized_keys` `cert-authority` line options.
pub fn validate_user_certificate(
    cert: &Certificate,
    username: &str,
    peer_ip: IpAddr,
    now_unix: u64,
    trusted_cas: &[PublicKey],
    allowed_principals: Option<&[String]>,
    ak_options: Option<&AuthorizedKeyOptions>,
) -> Result<AuthorizedPermissions> {
    if cert.cert_type() != CertType::User {
        return Err(OxError::AuthFailed(
            "expected OpenSSH user certificate, got host certificate".into(),
        ));
    }

    let ca_fps: Vec<ssh_key::Fingerprint> = trusted_cas
        .iter()
        .map(|k| k.key_data().fingerprint(HashAlg::Sha256))
        .collect();

    verify_certificate_signature_and_validity(cert, now_unix, &ca_fps)?;

    // Only an unrestricted per-account CA entry can authorize a wildcard certificate.
    if cert.valid_principals().is_empty() && (allowed_principals.is_some() || ak_options.is_none()) {
        return Err(OxError::AuthFailed("user certificate requires explicit principals".into()));
    }
    if !cert.valid_principals().is_empty() {
        let matched = match allowed_principals {
            Some(list) => cert
                .valid_principals()
                .iter()
                .any(|p| list.iter().any(|allowed| allowed == p)),
            None => cert.valid_principals().iter().any(|p| p == username),
        };
        if !matched {
            return Err(OxError::AuthFailed(format!(
                "user certificate principals {:?} do not authorize user {username:?}",
                cert.valid_principals()
            )));
        }
    }

    // Critical options (fail-closed: ANY unknown critical option rejects the certificate!).
    let mut cert_force_command: Option<String> = None;
    let mut cert_verify_required = false;

    for (name, value) in cert.critical_options().iter() {
        match name.as_str() {
            "force-command" => {
                if value.is_empty() {
                    return Err(OxError::AuthFailed(
                        "empty force-command critical option in certificate".into(),
                    ));
                }
                cert_force_command = Some(value.clone());
            }
            "source-address" => {
                let list = SourceAddressList::parse(value, false).map_err(|e| {
                    OxError::AuthFailed(format!(
                        "invalid source-address critical option in certificate: {e}"
                    ))
                })?;
                if !list.matches(peer_ip) {
                    return Err(OxError::AuthFailed(format!(
                        "peer IP {peer_ip} denied by certificate source-address={value:?}"
                    )));
                }
            }
            "verify-required" => {
                cert_verify_required = true;
            }
            unknown => {
                return Err(OxError::AuthFailed(format!(
                    "unrecognized critical option in user certificate: {unknown:?}"
                )));
            }
        }
    }

    // Extensions: opt-in per OpenSSH PROTOCOL.certkeys (unknown extensions are ignored).
    let exts = cert.extensions();
    let cert_pty = exts.contains_key("permit-pty");
    let cert_port_fwd = exts.contains_key("permit-port-forwarding");
    let cert_agent_fwd = exts.contains_key("permit-agent-forwarding");
    let cert_x11_fwd = exts.contains_key("permit-X11-forwarding");
    let cert_user_rc = exts.contains_key("permit-user-rc");
    let cert_no_touch = exts.contains_key("no-touch-required");

    // Combine with `authorized_keys` options by strict intersection (fail-closed on conflicting commands).
    let (
        force_command,
        allow_pty,
        allow_port_forwarding,
        allow_agent_forwarding,
        allow_x11_forwarding,
        allow_user_rc,
        permit_open,
        permit_listen,
        environment,
        no_touch_required,
        verify_required,
    ) = match ak_options {
        Some(opts) => {
            let cmd = match (&opts.command, &cert_force_command) {
                (Some(a), Some(b)) if a != b => {
                    return Err(OxError::AuthFailed(
                        "conflicting force-command between authorized_keys and certificate".into(),
                    ));
                }
                (Some(a), _) => Some(a.clone()),
                (None, Some(b)) => Some(b.clone()),
                (None, None) => None,
            };
            (
                cmd,
                opts.allow_pty && cert_pty,
                opts.allow_port_forwarding && cert_port_fwd,
                opts.allow_agent_forwarding && cert_agent_fwd,
                opts.allow_x11_forwarding && cert_x11_fwd,
                opts.allow_user_rc && cert_user_rc,
                opts.permit_open.clone(),
                opts.permit_listen.clone(),
                opts.environment.clone(),
                opts.no_touch_required || cert_no_touch,
                opts.verify_required || cert_verify_required,
            )
        }
        None => (
            cert_force_command,
            cert_pty,
            cert_port_fwd,
            cert_agent_fwd,
            cert_x11_fwd,
            cert_user_rc,
            None,
            None,
            Vec::new(),
            cert_no_touch,
            cert_verify_required,
        ),
    };

    Ok(AuthorizedPermissions {
        force_command,
        allow_pty,
        allow_port_forwarding,
        allow_agent_forwarding,
        allow_x11_forwarding,
        allow_user_rc,
        permit_open,
        permit_listen,
        environment,
        no_touch_required,
        verify_required,
        cert_key_id: Some(cert.key_id().to_owned()),
        cert_serial: Some(cert.serial()),
    })
}

fn check_entry_constraints(
    options: &AuthorizedKeyOptions,
    peer_ip: IpAddr,
    now_unix: u64,
) -> Result<()> {
    if let Some(expiry) = options.expiry_time
        && now_unix >= expiry
    {
        return Err(OxError::AuthFailed(format!(
            "authorized_keys entry expired at unix={expiry} (now={now_unix})"
        )));
    }
    for from_list in &options.from {
        if !from_list.matches(peer_ip) {
            return Err(OxError::AuthFailed(format!(
                "peer IP {peer_ip} denied by authorized_keys from= restriction"
            )));
        }
    }
    Ok(())
}

fn permissions_from_options(opts: &AuthorizedKeyOptions) -> AuthorizedPermissions {
    AuthorizedPermissions {
        force_command: opts.command.clone(),
        allow_pty: opts.allow_pty,
        allow_port_forwarding: opts.allow_port_forwarding,
        allow_agent_forwarding: opts.allow_agent_forwarding,
        allow_x11_forwarding: opts.allow_x11_forwarding,
        allow_user_rc: opts.allow_user_rc,
        permit_open: opts.permit_open.clone(),
        permit_listen: opts.permit_listen.clone(),
        environment: opts.environment.clone(),
        no_touch_required: opts.no_touch_required,
        verify_required: opts.verify_required,
        cert_key_id: None,
        cert_serial: None,
    }
}

// ============================================================================
// Quote-aware fail-closed `authorized_keys` line parser
// ============================================================================

/// Parse a single non-empty, non-comment OpenSSH `authorized_keys` line.
///
/// Enforces fail-closed semantics: any unrecognized option, malformed quoting, invalid CIDR/date,
/// or disallowed key algorithm (DSA, RSA < 2048, raw certificate) returns an `Err`.
pub fn parse_authorized_keys_line(line: &str) -> Result<AuthorizedKeyEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(OxError::Config(
            "empty or comment authorized_keys line".into(),
        ));
    }

    // Check if the line starts directly with an SSH key algorithm identifier (no options).
    let first_ws_token = trimmed.split_whitespace().next().unwrap_or("");
    let (options, key_part) = if is_known_ssh_key_type(first_ws_token) {
        (AuthorizedKeyOptions::default(), trimmed)
    } else {
        let (opts_str, rest) = split_options_and_key(trimmed)?;
        let opts = parse_options_list(opts_str)?;
        (opts, rest)
    };

    let public_key = parse_openssh_pubkey(key_part)?;
    if public_key.key_data().is_certificate() {
        return Err(OxError::Config(
            "raw certificates are not valid authorized_keys entries; use cert-authority with CA key"
                .into(),
        ));
    }

    let key_digest = compute_key_data_digest(public_key.key_data());
    Ok(AuthorizedKeyEntry {
        options,
        public_key,
        key_digest,
    })
}

fn is_known_ssh_key_type(token: &str) -> bool {
    matches!(
        token,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "ssh-mldsa44-ed25519"
            | "ssh-mldsa87-p384"
    ) || Algorithm::new_certificate(token).is_ok()
}

/// Split the quote-aware options prefix from the remaining `<alg> <base64> [comment]` key string.
fn split_options_and_key(line: &str) -> Result<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut split_idx: Option<usize> = None;

    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                c if c.is_whitespace() => {
                    split_idx = Some(idx);
                    break;
                }
                _ => {}
            }
        }
    }

    if in_quotes {
        return Err(OxError::Config(
            "unterminated quoted option in authorized_keys".into(),
        ));
    }

    let idx = split_idx.ok_or_else(|| {
        OxError::Config("missing public key after options in authorized_keys".into())
    })?;
    let opts_str = &line[..idx];
    let rest = line[idx..].trim_start();
    if rest.is_empty() {
        return Err(OxError::Config(
            "missing public key after options in authorized_keys".into(),
        ));
    }
    Ok((opts_str, rest))
}

/// Parse comma-separated options strictly (fail-closed on any unknown or malformed option).
fn parse_options_list(opts_str: &str) -> Result<AuthorizedKeyOptions> {
    let raw_items = split_comma_options(opts_str)?;
    if raw_items.is_empty() {
        return Err(OxError::Config("empty options field".into()));
    }

    let mut command: Option<String> = None;
    let mut from: Vec<SourceAddressList> = Vec::new();
    let mut restrict = false;

    // Explicit allow/deny flags so `restrict,pty` enables PTY while `no-pty` always denies.
    let mut allow_pty_explicit = false;
    let mut deny_pty = false;
    let mut allow_port_explicit = false;
    let mut deny_port = false;
    let mut allow_agent_explicit = false;
    let mut deny_agent = false;
    let mut allow_x11_explicit = false;
    let mut deny_x11 = false;
    let mut allow_rc_explicit = false;
    let mut deny_rc = false;

    let mut permit_open: Option<Vec<PermitTarget>> = None;
    let mut permit_listen: Option<Vec<PermitTarget>> = None;
    let mut environment: Vec<(String, String)> = Vec::new();
    let mut expiry_time: Option<u64> = None;
    let mut cert_authority = false;
    let mut principals: Option<Vec<String>> = None;
    let mut no_touch_required = false;
    let mut verify_required = false;

    for (name_raw, value_opt) in raw_items {
        let name = name_raw.to_ascii_lowercase();
        match name.as_str() {
            "command" => {
                let val = require_value(&name_raw, value_opt)?;
                if command.is_some() {
                    return Err(OxError::Config("duplicate command= option".into()));
                }
                command = Some(val);
            }
            "from" => {
                let val = require_value(&name_raw, value_opt)?;
                from.push(SourceAddressList::parse(&val, true)?);
            }
            "restrict" => {
                require_no_value(&name_raw, value_opt)?;
                restrict = true;
            }
            "pty" => {
                require_no_value(&name_raw, value_opt)?;
                allow_pty_explicit = true;
            }
            "no-pty" => {
                require_no_value(&name_raw, value_opt)?;
                deny_pty = true;
            }
            "port-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                allow_port_explicit = true;
            }
            "no-port-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                deny_port = true;
            }
            "agent-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                allow_agent_explicit = true;
            }
            "no-agent-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                deny_agent = true;
            }
            "x11-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                allow_x11_explicit = true;
            }
            "no-x11-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                deny_x11 = true;
            }
            "user-rc" => {
                require_no_value(&name_raw, value_opt)?;
                allow_rc_explicit = true;
            }
            "no-user-rc" => {
                require_no_value(&name_raw, value_opt)?;
                deny_rc = true;
            }
            "permitopen" => {
                let val = require_value(&name_raw, value_opt)?;
                let target = parse_permit_open(&val)?;
                permit_open.get_or_insert_with(Vec::new).push(target);
            }
            "permitlisten" => {
                let val = require_value(&name_raw, value_opt)?;
                let target = parse_permit_listen(&val)?;
                permit_listen.get_or_insert_with(Vec::new).push(target);
            }
            "environment" => {
                let val = require_value(&name_raw, value_opt)?;
                let (k, v) = val.split_once('=').ok_or_else(|| {
                    OxError::Config(format!("invalid environment= option (missing '='): {val:?}"))
                })?;
                if k.is_empty() {
                    return Err(OxError::Config("empty variable name in environment=".into()));
                }
                environment.push((k.to_owned(), v.to_owned()));
            }
            "expiry-time" => {
                let val = require_value(&name_raw, value_opt)?;
                if expiry_time.is_some() {
                    return Err(OxError::Config("duplicate expiry-time= option".into()));
                }
                expiry_time = Some(parse_expiry_time(&val)?);
            }
            "cert-authority" => {
                require_no_value(&name_raw, value_opt)?;
                cert_authority = true;
            }
            "principals" => {
                let val = require_value(&name_raw, value_opt)?;
                let list: Vec<String> = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if list.is_empty() {
                    return Err(OxError::Config("empty principals= option".into()));
                }
                principals.get_or_insert_with(Vec::new).extend(list);
            }
            "no-touch-required" => {
                require_no_value(&name_raw, value_opt)?;
                no_touch_required = true;
            }
            "verify-required" => {
                require_no_value(&name_raw, value_opt)?;
                verify_required = true;
            }
            unknown => {
                return Err(OxError::Config(format!(
                    "unrecognized authorized_keys option (fail-closed): {unknown:?}"
                )));
            }
        }
    }

    Ok(AuthorizedKeyOptions {
        command,
        from,
        restrict,
        allow_pty: (!restrict || allow_pty_explicit) && !deny_pty,
        allow_port_forwarding: (!restrict || allow_port_explicit) && !deny_port,
        allow_agent_forwarding: (!restrict || allow_agent_explicit) && !deny_agent,
        allow_x11_forwarding: (!restrict || allow_x11_explicit) && !deny_x11,
        allow_user_rc: (!restrict || allow_rc_explicit) && !deny_rc,
        permit_open,
        permit_listen,
        environment,
        expiry_time,
        cert_authority,
        principals,
        no_touch_required,
        verify_required,
    })
}

fn require_value(name: &str, value: Option<String>) -> Result<String> {
    value.ok_or_else(|| {
        OxError::Config(format!(
            "authorized_keys option {name:?} requires a quoted value"
        ))
    })
}

fn require_no_value(name: &str, value: Option<String>) -> Result<()> {
    if value.is_some() {
        return Err(OxError::Config(format!(
            "authorized_keys flag option {name:?} does not accept a value"
        )));
    }
    Ok(())
}

/// Tokenize comma-separated `name` / `name="value"` options respecting backslash escapes.
fn split_comma_options(s: &str) -> Result<Vec<(String, Option<String>)>> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();

    while chars.peek().is_some() {
        let mut name = String::new();
        while let Some(&c) = chars.peek() {
            if c == ',' || c == '=' {
                break;
            }
            if c == '"' {
                return Err(OxError::Config(
                    "unexpected quote in authorized_keys option name".into(),
                ));
            }
            name.push(c);
            chars.next();
        }
        if name.is_empty() {
            return Err(OxError::Config(
                "empty option name in authorized_keys".into(),
            ));
        }

        let value = match chars.peek() {
            Some('=') => {
                chars.next(); // consume '='
                if chars.next() != Some('"') {
                    return Err(OxError::Config(format!(
                        "option {name:?} value must be double-quoted"
                    )));
                }
                let mut val = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            let next = chars.next().ok_or_else(|| {
                                OxError::Config(format!(
                                    "trailing backslash in option {name:?}"
                                ))
                            })?;
                            val.push(next);
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        other => val.push(other),
                    }
                }
                if !closed {
                    return Err(OxError::Config(format!(
                        "unterminated quote in option {name:?}"
                    )));
                }
                Some(val)
            }
            Some(',') | None => None,
            _ => unreachable!(),
        };

        out.push((name, value));

        match chars.peek() {
            Some(',') => {
                chars.next();
                if chars.peek().is_none() {
                    return Err(OxError::Config(
                        "trailing comma in authorized_keys options".into(),
                    ));
                }
            }
            None => break,
            Some(unexpected) => {
                return Err(OxError::Config(format!(
                    "unexpected character {unexpected:?} after option value"
                )));
            }
        }
    }

    Ok(out)
}

// ============================================================================
// CIDR, PermitTarget, and expiry-time helpers
// ============================================================================

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn parse_source_pattern(body: &str, allow_wildcards: bool) -> Result<SourcePattern> {
    if let Some((addr_str, prefix_str)) = body.split_once('/') {
        let ip: IpAddr = addr_str.parse().map_err(|_| {
            OxError::Config(format!("invalid IP in CIDR specification: {body:?}"))
        })?;
        let prefix: u32 = prefix_str.parse().map_err(|_| {
            OxError::Config(format!("invalid prefix length in CIDR: {body:?}"))
        })?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(OxError::Config(format!(
                        "IPv4 CIDR prefix {prefix} > 32 in {body:?}"
                    )));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(SourcePattern::CidrV4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(OxError::Config(format!(
                        "IPv6 CIDR prefix {prefix} > 128 in {body:?}"
                    )));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(SourcePattern::CidrV6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    } else if let Ok(v4) = body.parse::<Ipv4Addr>() {
        Ok(SourcePattern::CidrV4 {
            network: u32::from(v4),
            mask: !0u32,
        })
    } else if let Ok(v6) = body.parse::<Ipv6Addr>() {
        match v6.to_ipv4_mapped() {
            Some(v4) => Ok(SourcePattern::CidrV4 {
                network: u32::from(v4),
                mask: !0u32,
            }),
            None => Ok(SourcePattern::CidrV6 {
                network: u128::from(v6),
                mask: !0u128,
            }),
        }
    } else if allow_wildcards {
        Ok(SourcePattern::Wildcard(body.to_owned()))
    } else {
        Err(OxError::Config(format!(
            "invalid CIDR/IP address in source-address: {body:?}"
        )))
    }
}

fn parse_permit_open(spec: &str) -> Result<PermitTarget> {
    let (host_str, port_str) = split_host_port(spec).ok_or_else(|| {
        OxError::Config(format!("invalid permitopen= target (expected host:port): {spec:?}"))
    })?;
    let host = if host_str == "*" {
        None
    } else if host_str.is_empty() {
        return Err(OxError::Config(format!("empty host in permitopen={spec:?}")));
    } else {
        Some(host_str.to_owned())
    };
    let port = parse_port_or_wildcard(port_str)?;
    Ok(PermitTarget { host, port })
}

fn parse_permit_listen(spec: &str) -> Result<PermitTarget> {
    if let Some((host_str, port_str)) = split_host_port(spec) {
        let host = if host_str == "*" || host_str.is_empty() {
            None
        } else {
            Some(host_str.to_owned())
        };
        let port = parse_port_or_wildcard(port_str)?;
        Ok(PermitTarget { host, port })
    } else {
        // Bare port or `*` (matches any bind address on that port).
        let port = parse_port_or_wildcard(spec)?;
        Ok(PermitTarget { host: None, port })
    }
}

fn split_host_port(spec: &str) -> Option<(&str, &str)> {
    if let Some(rest) = spec.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = rest[close + 1..].strip_prefix(':')?;
        Some((host, after))
    } else {
        // Must have a single ':' (reject bare IPv6 without brackets).
        let (host, port) = spec.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

fn parse_port_or_wildcard(s: &str) -> Result<Option<u16>> {
    if s == "*" {
        return Ok(None);
    }
    let port: u16 = s
        .parse()
        .map_err(|_| OxError::Config(format!("invalid port in permit option: {s:?}")))?;
    Ok(Some(port))
}

fn strip_brackets(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s)
}

/// Parse OpenSSH `expiry-time` timestamp (`YYYYMMDD[HHMM[SS]][Z]`) into UTC Unix seconds.
pub fn parse_expiry_time(raw: &str) -> Result<u64> {
    let s = raw
        .trim()
        .strip_suffix('Z')
        .or_else(|| raw.trim().strip_suffix('z'))
        .unwrap_or(raw.trim());

    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OxError::Config(format!(
            "invalid expiry-time format: {raw:?}"
        )));
    }

    let (year, month, day, hour, minute, second) = match s.len() {
        8 => (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<u32>(),
            s[6..8].parse::<u32>(),
            Ok(0u32),
            Ok(0u32),
            Ok(0u32),
        ),
        12 => (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<u32>(),
            s[6..8].parse::<u32>(),
            s[8..10].parse::<u32>(),
            s[10..12].parse::<u32>(),
            Ok(0u32),
        ),
        14 => (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<u32>(),
            s[6..8].parse::<u32>(),
            s[8..10].parse::<u32>(),
            s[10..12].parse::<u32>(),
            s[12..14].parse::<u32>(),
        ),
        _ => {
            return Err(OxError::Config(format!(
                "invalid expiry-time length (expected YYYYMMDD[HHMM[SS]]): {raw:?}"
            )));
        }
    };

    let year = year.map_err(|_| OxError::Config("invalid year in expiry-time".into()))?;
    let month = month.map_err(|_| OxError::Config("invalid month in expiry-time".into()))?;
    let day = day.map_err(|_| OxError::Config("invalid day in expiry-time".into()))?;
    let hour = hour.map_err(|_| OxError::Config("invalid hour in expiry-time".into()))?;
    let minute = minute.map_err(|_| OxError::Config("invalid minute in expiry-time".into()))?;
    let second = second.map_err(|_| OxError::Config("invalid second in expiry-time".into()))?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(OxError::Config(format!(
            "out-of-range calendar date in expiry-time: {raw:?}"
        )));
    }

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(OxError::Config(format!(
            "expiry-time before Unix epoch: {raw:?}"
        )));
    }

    let secs = (days as u64)
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second)))
        .ok_or_else(|| OxError::Config("expiry-time timestamp overflow".into()))?;

    Ok(secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact days-since-1970-01-01 algorithm for proleptic Gregorian dates.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_encoding::Encode;
    use ssh_key::certificate::Builder as CertBuilder;
    use ssh_key::getrandom::SysRng;
    use ssh_key::rand_core::UnwrapErr;
    use ssh_key::PrivateKey;

    fn gen_key() -> PrivateKey {
        let mut rng = UnwrapErr(SysRng);
        PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
    }

    #[test]
    fn wildcard_user_certificate_requires_unrestricted_per_account_ca() {
        let ca = gen_key();
        let mut builder = CertBuilder::new_with_random_nonce(
            &mut UnwrapErr(SysRng),
            gen_key().public_key().key_data().clone(),
            100,
            200,
        )
        .unwrap();
        builder
            .cert_type(CertType::User)
            .unwrap()
            .all_principals_valid()
            .unwrap();
        let cert = builder.sign(&ca).unwrap();
        let key = ca.public_key().to_openssh().unwrap();
        let global = AuthorizedKeysVerifier::new()
            .with_trusted_user_cas(vec![ca.public_key().clone()])
            .unwrap();
        let restricted = AuthorizedKeysVerifier::parse(&format!(
            "cert-authority,principals=\"deploy\" {key}"
        ));
        assert_eq!(restricted.entries().len(), 1);
        let local = AuthorizedKeysVerifier::parse(&format!("cert-authority {key}"));
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for verifier in [global, restricted] {
            assert!(verifier.authorize_certificate_at("alice", &cert, peer, 150).is_err());
        }
        local.authorize_certificate_at("alice", &cert, peer, 150).unwrap();
    }

    #[test]
    fn fail_closed_on_unknown_option() {
        let k = gen_key();
        let ks = k.public_key().to_openssh().unwrap();

        // Unknown flag option MUST fail.
        assert!(parse_authorized_keys_line(&format!("unknown-magic-opt {ks}")).is_err());
        // Unknown key=value option MUST fail.
        assert!(parse_authorized_keys_line(&format!("foo=\"bar\",no-pty {ks}")).is_err());
        // Unterminated quote MUST fail.
        assert!(parse_authorized_keys_line(&format!("command=\"unterminated {ks}")).is_err());

        // When parsed as a file, the bad line is rejected and does NOT grant access!
        let verifier = AuthorizedKeysVerifier::parse(&format!("unknown-opt {ks}\n"));
        assert!(verifier.entries().is_empty());
        assert!(
            verifier
                .authorize("alice", k.public_key(), IpAddr::V4(Ipv4Addr::LOCALHOST))
                .is_err()
        );
    }

    #[test]
    fn enforces_options_restrict_cidr_from_permitopen_and_expiry() {
        let k = gen_key();
        let ks = k.public_key().to_openssh().unwrap();

        // Expiry time: 2030-01-01 00:00:00 UTC = 1893456000
        assert_eq!(parse_expiry_time("20300101").unwrap(), 1_893_456_000);
        assert_eq!(parse_expiry_time("20300101123045Z").unwrap(), 1_893_501_045);

        let line = format!(
            r#"restrict,pty,port-forwarding,command="/usr/bin/rrsync -ro /srv",from="10.0.0.0/8,!10.0.0.5,2001:db8::/32",permitopen="127.0.0.1:8080",permitopen="[::1]:5432",permitlisten="9000",expiry-time="20300101",no-touch-required,verify-required {ks}"#
        );
        let verifier = AuthorizedKeysVerifier::parse(&line);
        assert_eq!(verifier.entries().len(), 1);

        // Allowed IPv4 before expiry.
        let perms = verifier
            .authorize_at(
                "alice",
                k.public_key(),
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                1_800_000_000,
            )
            .unwrap();
        assert_eq!(perms.force_command.as_deref(), Some("/usr/bin/rrsync -ro /srv"));
        assert!(perms.allow_pty);
        assert!(perms.allow_port_forwarding);
        assert!(!perms.allow_agent_forwarding);
        assert!(!perms.allow_x11_forwarding);
        assert!(perms.no_touch_required);
        assert!(perms.verify_required);
        assert!(perms.is_open_permitted("127.0.0.1", 8080));
        assert!(perms.is_open_permitted("::1", 5432));
        assert!(!perms.is_open_permitted("127.0.0.1", 9999));
        assert!(perms.is_listen_permitted("0.0.0.0", 9000));
        assert!(!perms.is_listen_permitted("0.0.0.0", 9001));

        // Negated IPv4 10.0.0.5 MUST be denied!
        assert!(
            verifier
                .authorize_at(
                    "alice",
                    k.public_key(),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                    1_800_000_000,
                )
                .is_err()
        );

        // IPv6 inside 2001:db8::/32 allowed; outside denied.
        assert!(
            verifier
                .authorize_at(
                    "alice",
                    k.public_key(),
                    "2001:db8::42".parse().unwrap(),
                    1_800_000_000,
                )
                .is_ok()
        );
        assert!(
            verifier
                .authorize_at(
                    "alice",
                    k.public_key(),
                    "2001:db9::1".parse().unwrap(),
                    1_800_000_000,
                )
                .is_err()
        );

        // Expired after 2030-01-01 MUST be denied!
        assert!(
            verifier
                .authorize_at(
                    "alice",
                    k.public_key(),
                    IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                    1_893_456_000,
                )
                .is_err()
        );
    }

    #[test]
    fn user_certificate_validation_critical_options_extensions_and_krl() {
        let mut rng = UnwrapErr(SysRng);
        let ca_key = gen_key();
        let user_key = gen_key();
        let ca_pub_str = ca_key.public_key().to_openssh().unwrap();

        // Build valid user cert with force-command, source-address, and permit-pty + permit-port-forwarding.
        let mut b = CertBuilder::new_with_random_nonce(
            &mut rng,
            user_key.public_key().key_data().clone(),
            1_000,
            2_000,
        )
        .unwrap();
        b.cert_type(CertType::User)
            .unwrap()
            .serial(42)
            .unwrap()
            .key_id("alice-laptop-42")
            .unwrap()
            .valid_principal("deploy")
            .unwrap()
            .critical_option("force-command", "/bin/deploy")
            .unwrap()
            .critical_option("source-address", "192.0.2.0/24")
            .unwrap()
            .extension("permit-pty", "")
            .unwrap()
            .extension("permit-port-forwarding", "")
            .unwrap();
        let cert = b.sign(&ca_key).unwrap();
        let cert_pk = PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), "cert");

        let ak_text = format!(
            "cert-authority,principals=\"deploy,ops\",no-port-forwarding {ca_pub_str}\n"
        );
        let verifier = AuthorizedKeysVerifier::parse(&ak_text);

        // Allowed IP, matching principal, within window -> intersection denies port-forwarding!
        let perms = verifier
            .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
            .unwrap();
        assert_eq!(perms.force_command.as_deref(), Some("/bin/deploy"));
        assert!(perms.allow_pty);
        assert!(!perms.allow_port_forwarding); // denied by authorized_keys intersection
        assert!(!perms.allow_agent_forwarding); // absent from cert extensions
        assert!(!perms.allow_x11_forwarding);
        assert_eq!(perms.cert_serial, Some(42));

        // Disallowed IP fails `source-address`.
        assert!(
            verifier
                .authorize_at("alice", &cert_pk, "198.51.100.1".parse().unwrap(), 1_500)
                .is_err()
        );

        // Expired timestamp fails.
        assert!(
            verifier
                .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 2_001)
                .is_err()
        );

        // Unknown critical option MUST reject fail-closed!
        let mut b_bad = CertBuilder::new_with_random_nonce(
            &mut rng,
            user_key.public_key().key_data().clone(),
            1_000,
            2_000,
        )
        .unwrap();
        b_bad
            .cert_type(CertType::User)
            .unwrap()
            .valid_principal("deploy")
            .unwrap()
            .critical_option("unknown-critical-feature", "1")
            .unwrap();
        let bad_cert = b_bad.sign(&ca_key).unwrap();
        let bad_cert_pk = PublicKey::new(KeyData::Certificate(Box::new(bad_cert)), "bad");
        assert!(
            verifier
                .authorize_at("alice", &bad_cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
                .is_err()
        );

        // Revocation via RevokedKeys (fingerprint + serial + binary KRL)!
        let mut revoked_text = RevokedKeys::new();
        revoked_text.revoke_cert_serial(ssh_fingerprint_sha256(ca_key.public_key()), 42);
        let v_revoked = verifier.clone().with_revoked_keys(revoked_text);
        assert!(
            v_revoked
                .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
                .is_err()
        );

        // Construct a synthetic binary SSHKRL revoking `user_key` explicitly.
        let mut krl_bytes = Vec::new();
        krl_bytes.extend_from_slice(KRL_MAGIC);
        1u32.encode(&mut krl_bytes).unwrap(); // format version
        1u64.encode(&mut krl_bytes).unwrap(); // krl version
        1_500u64.encode(&mut krl_bytes).unwrap(); // generated_date
        0u64.encode(&mut krl_bytes).unwrap(); // flags
        Vec::<u8>::new().encode(&mut krl_bytes).unwrap(); // reserved
        "test-krl".encode(&mut krl_bytes).unwrap(); // comment
        // Explicit key section
        KRL_SECTION_EXPLICIT_KEY.encode(&mut krl_bytes).unwrap();
        let mut sec = Vec::new();
        user_key.public_key().to_bytes().unwrap().encode(&mut sec).unwrap();
        sec.encode(&mut krl_bytes).unwrap();

        let parsed_krl = RevokedKeys::parse_bytes(&krl_bytes).unwrap();
        assert!(parsed_krl.is_key_revoked(user_key.public_key()));
        assert!(parsed_krl.is_certificate_revoked(&cert));
        let v_krl = verifier.with_revoked_keys(parsed_krl);
        assert!(
            v_krl
                .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
                .is_err()
        );
    }

    #[test]
    fn escaped_quotes_ipv4_mapped_v6_and_conflicting_force_command_and_text_krl() {
        let mut rng = UnwrapErr(SysRng);
        let k = gen_key();
        let ks = k.public_key().to_openssh().unwrap();

        // Escaped quotes, commas, and spaces inside command= plus no-pty / no-X11-forwarding / no-agent-forwarding.
        let line = format!(
            r#"command="echo \"hi, there\"",from="10.0.0.0/8,!10.0.0.5",no-pty,no-agent-forwarding,no-X11-forwarding {ks}"#
        );
        let v = AuthorizedKeysVerifier::parse(&line);

        // IPv4-mapped IPv6 `::ffff:10.0.0.1` allowed; `::ffff:10.0.0.5` negated & denied!
        let perms = v
            .authorize_at("alice", k.public_key(), "::ffff:10.0.0.1".parse().unwrap(), 100)
            .unwrap();
        assert_eq!(perms.force_command.as_deref(), Some(r#"echo "hi, there""#));
        assert!(!perms.allow_pty);
        assert!(!perms.allow_agent_forwarding);
        assert!(!perms.allow_x11_forwarding);
        assert!(perms.allow_port_forwarding);

        assert!(
            v.authorize_at("alice", k.public_key(), "::ffff:10.0.0.5".parse().unwrap(), 100)
                .is_err()
        );

        // Conflicting force-command between authorized_keys and cert MUST fail closed!
        let ca = gen_key();
        let ca_str = ca.public_key().to_openssh().unwrap();
        let mut cb = CertBuilder::new_with_random_nonce(
            &mut rng,
            k.public_key().key_data().clone(),
            100,
            200,
        )
        .unwrap();
        cb.cert_type(CertType::User)
            .unwrap()
            .serial(7)
            .unwrap()
            .key_id("user-7")
            .unwrap()
            .valid_principal("alice")
            .unwrap()
            .critical_option("force-command", "/bin/other")
            .unwrap();
        let cert = cb.sign(&ca).unwrap();
        let cert_pk = PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), "cert");

        let v_conflict = AuthorizedKeysVerifier::parse(&format!(
            "cert-authority,command=\"/bin/expected\" {ca_str}\n"
        ));
        assert!(
            v_conflict
                .authorize_at("alice", &cert_pk, "127.0.0.1".parse().unwrap(), 150)
                .is_err()
        );

        // Host certificate MUST be rejected for user auth!
        let mut hb = CertBuilder::new_with_random_nonce(
            &mut rng,
            k.public_key().key_data().clone(),
            100,
            200,
        )
        .unwrap();
        hb.cert_type(CertType::Host)
            .unwrap()
            .valid_principal("alice")
            .unwrap();
        let host_cert = hb.sign(&ca).unwrap();
        let host_cert_pk = PublicKey::new(KeyData::Certificate(Box::new(host_cert)), "host");
        let v_ca = AuthorizedKeysVerifier::parse(&format!("cert-authority {ca_str}\n"));
        assert!(
            v_ca.authorize_at("alice", &host_cert_pk, "127.0.0.1".parse().unwrap(), 150)
                .is_err()
        );

        // Text RevokedKeys parsing (fingerprint, serial range, key_id).
        let ca_fp = ssh_fingerprint_sha256(ca.public_key());
        let text_krl = format!("# revoked\nserial: {ca_fp} 5-10\nid: {ca_fp} other-id\n");
        let rk = RevokedKeys::parse_text(&text_krl).unwrap();
        assert!(rk.is_certificate_revoked(&cert));
        assert!(!rk.is_key_revoked(k.public_key()));

        // Binary KRL with SHA-256 fingerprint section + cert serial bitmap section.
        let mut krl = Vec::new();
        krl.extend_from_slice(KRL_MAGIC);
        1u32.encode(&mut krl).unwrap();
        2u64.encode(&mut krl).unwrap();
        150u64.encode(&mut krl).unwrap();
        0u64.encode(&mut krl).unwrap();
        Vec::<u8>::new().encode(&mut krl).unwrap();
        "bitmap-test".encode(&mut krl).unwrap();

        // Cert section with bitmap revoking serial 7 (offset=5, bit 2 => 0b0000_0100 = 4)
        KRL_SECTION_CERTIFICATES.encode(&mut krl).unwrap();
        let mut csec = Vec::new();
        ca.public_key().to_bytes().unwrap().encode(&mut csec).unwrap();
        Vec::<u8>::new().encode(&mut csec).unwrap();
        KRL_SECTION_CERT_SERIAL_BITMAP.encode(&mut csec).unwrap();
        let mut sub = Vec::new();
        5u64.encode(&mut sub).unwrap();
        ssh_encoding::Mpint::from_bytes(&[0b0000_0100])
            .unwrap()
            .encode(&mut sub)
            .unwrap();
        sub.encode(&mut csec).unwrap();
        csec.encode(&mut krl).unwrap();

        let parsed_bm = RevokedKeys::parse_bytes(&krl).unwrap();
        assert!(parsed_bm.is_certificate_revoked(&cert));
    }
}
