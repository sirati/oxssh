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
    trust: trust::HostTrust,
}

#[cfg(test)]
mod tests;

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

mod command;
mod known_hosts_store;
mod trust;
pub use known_hosts_store::*;
mod host;
pub use host::*;
mod host_pattern_spec;
pub(crate) use host_pattern_spec::*;
