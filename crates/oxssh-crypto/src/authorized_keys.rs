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

/// Source address pattern parsed from `from="..."` or certificate `source-address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourcePattern {
    CidrV4 { network: u32, mask: u32 },
    CidrV6 { network: u128, mask: u128 },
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

/// Single parsed entry from an OpenSSH `authorized_keys` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyEntry {
    pub options: AuthorizedKeyOptions,
    pub public_key: PublicKey,
    /// Precomputed SHA-256 digest of the wire-encoded `public_key.key_data()` for constant-time scans.
    pub key_digest: [u8; 32],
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

/// Source-IP, expiration, and key/certificate identity constraints captured alongside
/// [`AuthorizedPermissions`] so long-lived grants (`ForwardGrant`) cannot bypass
/// `authorized_keys` `from="..."`, `expiry-time="..."`, certificate `source-address` /
/// `valid_before`, or `RevokedKeys`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorizedGrantConstraints {
    /// Every `from="..."` and certificate `source-address` list that must match `peer_ip`.
    pub source_addresses: Vec<SourceAddressList>,
    /// Earliest Unix expiration timestamp (seconds) from `expiry-time` and/or cert `valid_before`.
    pub expires_at: Option<u64>,
    /// SHA-256 fingerprint (`SHA256:...`) of the authenticating public key (or cert subject key).
    pub key_fingerprint: Option<String>,
    /// SHA-256 fingerprint of the signing CA key when authenticated via an OpenSSH certificate.
    pub cert_ca_fingerprint: Option<String>,
    /// Certificate serial number when authenticated via an OpenSSH certificate.
    pub cert_serial: Option<u64>,
    /// Certificate key ID when authenticated via an OpenSSH certificate.
    pub cert_key_id: Option<String>,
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

/// Collection of parsed `authorized_keys` entries along with optional trusted user CA keys
/// (e.g. from `TrustedUserCAKeys`) and a [`RevokedKeys`] list.
#[derive(Debug, Clone, Default)]
pub struct AuthorizedKeysVerifier {
    entries: Vec<AuthorizedKeyEntry>,
    trusted_user_cas: Vec<PublicKey>,
    revoked_keys: RevokedKeys,
    policy: Option<std::sync::Arc<dyn UserKeyPolicy>>,
}

#[cfg(test)]
mod tests;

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

mod authorized_permissions;
mod source_address_list;
pub use authorized_permissions::validate_user_certificate;
use authorized_permissions::*;
mod authorized_keys_verifier;
mod user_key_policy;
pub use user_key_policy::*;
mod revoked_keys_new;
mod revoked_keys_parse_binary_krl;
mod validate_user_certificate;
pub use validate_user_certificate::*;
mod parse_options_list;
use parse_options_list::*;
mod split_comma_options;
use split_comma_options::*;
mod parse_expiry_time;
pub use parse_expiry_time::*;

mod security_key_proof;
