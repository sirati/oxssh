//! Post-quantum TLS 1.3 configuration (`aws_lc_rs` + `X25519MLKEM768`), host-key-bound
//! self-signed X.509 certificates, custom `ServerCertVerifier` enforcing OpenSSH `known_hosts`
//! before client identity disclosure, and persistent QUIC stateless reset keys.
//!
//! # Host-Key-Bound TLS Certificate Design
//!
//! Rather than trusting an unverified X.509 self-signed certificate (or merely copying an SSH
//! fingerprint into a CN without proof of possession), OxSSH cryptographically binds the
//! ephemeral TLS X.509 certificate to the server's long-term SSH host key:
//!
//! 1. The server generates an ephemeral Ed25519 TLS keypair and computes `SHA-256(TLS_SPKI_DER)`.
//! 2. The server signs `SHA-256(TLS_SPKI_DER)` with its SSH host private key under domain
//!    `"oxssh-v1-tls-cert-binding"` (producing an OpenSSH `SSHSIG`).
//! 3. The server embeds `(host_key_openssh, host_key_fingerprint, sshsig_binding)` in a custom
//!    X.509v3 extension (`OID 1.3.6.1.4.1.61982.1.1`).
//! 4. During the TLS 1.3 handshake — **before** the client ever reveals its username or SSH key —
//!    [`OxsshServerCertVerifier`] extracts `SubjectPublicKeyInfo` and the custom extension from
//!    the server's X.509 DER certificate, verifies the `SSHSIG` binding against `SHA-256(SPKI)`,
//!    and verifies the SSH host key (or OpenSSH host certificate) against `known_hosts` +
//!    [`HostKeyPolicy`].
//! 5. `rustls` then verifies the TLS 1.3 `CertificateVerify` signature against that exact SPKI.
//!
//! Together, steps 4 & 5 provide an unforgeable cryptographic proof of possession of the server's
//! SSH host private key for every supported SSH key type (Ed25519, ECDSA, RSA >= 2048, ML-DSA,
//! and OpenSSH host certificates).

use std::fmt;
#[cfg(test)]
use std::fs;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use oxssh_core::{ALPN_HTTP3, ALPN_OXSSH_V1, OxError, Result};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs as rustls_aws_lc, verify_tls12_signature,
    verify_tls13_signature,
};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, OtherError, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use ssh_key::PublicKey;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::keys::{
    HostKeyPair, TLS_CERT_BINDING_DOMAIN, create_secret_atomic, parse_openssh_pubkey,
    sign_domain_message, ssh_fingerprint_sha256, verify_domain_message,
};
use crate::known_hosts::{
    HostKeyPolicy, HostPolicyDecision, HostVerifyResult, KnownHostsStore, verify_host_key_at,
};

/// RFC 8446 / RFC 5705 TLS 1.3 exporter label for OxSSH public key authentication binding.
pub const OXSSH_TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-oxssh-v1-auth-binding";

/// Private enterprise X.509 extension OID carrying the OxSSH host-key binding proof.
pub const OXSSH_HOST_KEY_EXT_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 61982, 1, 1];

/// Filename used to persist the 64-byte QUIC stateless reset key.
pub const STATELESS_RESET_KEY_FILENAME: &str = "quic_stateless_reset.key";

const HOST_BINDING_MAGIC: &[u8; 6] = b"OXSSH1";
const MAX_HOST_BINDING_BYTES: usize = 32 * 1024;

/// Extracted and cryptographically verified SSH host key binding from a server's TLS certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedHostKeyBinding {
    /// Server's presented SSH host public key (or certificate-wrapped `PublicKey`).
    pub presented_key: PublicKey,
    /// OpenSSH SHA-256 fingerprint (`SHA256:...`) of the host key.
    pub fingerprint_sha256: String,
    /// OpenSSH single-line string representation of the presented host key or certificate.
    pub host_key_openssh: String,
}

/// Metadata delivered to the client after the TLS verifier accepts the server's SSH host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServerHost {
    pub host: String,
    pub port: u16,
    pub presented_key: PublicKey,
    pub fingerprint_sha256: String,
    pub verify_result: HostVerifyResult,
    /// `true` when the host was previously unknown and accepted under `AcceptNew`, `No`, or an
    /// affirmative `Ask` callback — signaling the caller to persist it via `append_known_host`.
    pub should_persist: bool,
}

/// Information passed to an interactive `HostKeyPolicy::Ask` callback during TLS verification.
#[derive(Debug, Clone)]
pub struct HostKeyPromptInfo {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub presented_key: PublicKey,
}

/// Callback invoked for `HostKeyPolicy::Ask` when an unknown host key is encountered.
/// Must return `true` to trust and proceed, or `false` to abort the TLS handshake.
pub type HostKeyPromptCallback = Arc<dyn Fn(&HostKeyPromptInfo) -> bool + Send + Sync>;

/// Options for constructing a server [`rustls::ServerConfig`].
#[derive(Debug, Clone)]
pub struct ServerTlsOptions {
    /// Advertised ALPN protocols (defaults to `["oxssh/1", "h3"]`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Subject Alternative Names placed in the self-signed TLS certificate (defaults to `["localhost"]`).
    pub server_names: Vec<String>,
    /// Enable TLS 1.3 / QUIC 0-RTT early data (`max_early_data_size = u32::MAX`).
    pub enable_zero_rtt: bool,
}

/// Options for constructing a client [`rustls::ClientConfig`].
pub struct ClientTlsOptions {
    /// Target SSH hostname (used for `known_hosts` lookup and host certificate principal matching).
    pub target_host: String,
    /// Target SSH port (used for `known_hosts` `[host]:port` matching).
    pub target_port: u16,
    /// Loaded `known_hosts` entries (`~/.ssh/known_hosts` + `~/.config/oxssh/known_hosts`).
    pub known_hosts: KnownHostsStore,
    /// Host key verification policy (`Ask`, `Yes`, `AcceptNew`, `No`).
    pub policy: HostKeyPolicy,
    /// Optional synchronous prompt callback invoked only when `policy == HostKeyPolicy::Ask`
    /// and the host key is `Unknown`.
    pub prompt_callback: Option<HostKeyPromptCallback>,
    /// Offered ALPN protocols (defaults to `["oxssh/1", "h3"]`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Enable TLS 1.3 / QUIC 0-RTT early data.
    pub enable_zero_rtt: bool,
}

/// Constant-time SHA-256 leaf-certificate pinner used for direct `--session-holder` survival
/// endpoints whose certificate hash was delivered over an authenticated `oxssh/1` session.
pub struct PinnedCertSha256Verifier {
    expected_sha256: [u8; 32],
    supported_algs: WebPkiSupportedAlgorithms,
}

/// Custom `rustls::client::danger::ServerCertVerifier` that cryptographically verifies the
/// server's SSH host key embedded in the TLS certificate against `known_hosts` BEFORE the TLS
/// handshake completes (so the client never reveals its username or SSH key to an untrusted host).
pub struct OxsshServerCertVerifier {
    target_host: String,
    target_port: u16,
    known_hosts: KnownHostsStore,
    policy: HostKeyPolicy,
    prompt_callback: Option<HostKeyPromptCallback>,
    verified_tx: mpsc::UnboundedSender<VerifiedServerHost>,
    supported_algs: WebPkiSupportedAlgorithms,
}

#[derive(Debug)]
struct HostKeyCertError(String);

impl std::error::Error for HostKeyCertError {}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

#[cfg(test)]
mod tests;

mod pq_crypto_provider;
pub use pq_crypto_provider::*;
mod options;
pub use options::*;
mod pinned_cert_sha256_verifier;
pub use pinned_cert_sha256_verifier::*;

impl fmt::Debug for OxsshServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxsshServerCertVerifier")
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("policy", &self.policy)
            .finish()
    }
}

impl fmt::Display for HostKeyCertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

mod oxssh_server_cert_verifier_methods;
pub use oxssh_server_cert_verifier_methods::*;
mod parse_x509_spki_and_extension;
use parse_x509_spki_and_extension::*;
