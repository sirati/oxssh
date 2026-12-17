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

/// Default OxSSH ALPN list: native `oxssh/1` preferred, followed by HTTP/3 (`h3`).
pub fn default_alpn_protocols() -> Vec<Vec<u8>> {
    vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()]
}

/// Build the `aws-lc-rs`-backed `rustls::CryptoProvider` with ONLY post-quantum hybrid
/// key-exchange groups (`X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`) and
/// TLS 1.3 cipher suites (no classical-only fallback).
pub fn pq_only_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls_aws_lc::default_provider();
    provider.kx_groups = vec![
        rustls_aws_lc::kx_group::X25519MLKEM768,
        rustls_aws_lc::kx_group::SECP256R1MLKEM768,
        rustls_aws_lc::kx_group::SECP384R1MLKEM1024,
    ];
    provider.cipher_suites = vec![
        rustls_aws_lc::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls_aws_lc::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls_aws_lc::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

/// Build the `aws-lc-rs`-backed `rustls::CryptoProvider` with post-quantum hybrid
/// `X25519MLKEM768` preferred first, followed by PQ/classical fallbacks and TLS 1.3 cipher suites.
pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls_aws_lc::default_provider();
    provider.kx_groups = vec![
        rustls_aws_lc::kx_group::X25519MLKEM768,
        rustls_aws_lc::kx_group::SECP256R1MLKEM768,
        rustls_aws_lc::kx_group::SECP384R1MLKEM1024,
        rustls_aws_lc::kx_group::X25519,
        rustls_aws_lc::kx_group::SECP384R1,
        rustls_aws_lc::kx_group::SECP256R1,
    ];
    provider.cipher_suites = vec![
        rustls_aws_lc::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls_aws_lc::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls_aws_lc::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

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

impl Default for ServerTlsOptions {
    fn default() -> Self {
        Self {
            alpn_protocols: default_alpn_protocols(),
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: true,
        }
    }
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

impl fmt::Debug for ClientTlsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsOptions")
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("policy", &self.policy)
            .field("has_prompt_callback", &self.prompt_callback.is_some())
            .field("alpn_protocols", &self.alpn_protocols)
            .field("enable_zero_rtt", &self.enable_zero_rtt)
            .finish()
    }
}

/// Generate a self-signed ephemeral Ed25519 X.509 TLS certificate cryptographically bound
/// to `host_key` via an embedded `SSHSIG` over `SHA-256(TLS_SPKI_DER)`.
pub fn generate_host_bound_tls_cert(
    host_key: &HostKeyPair,
    server_names: &[String],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let tls_key = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| OxError::Crypto(format!("failed to generate TLS Ed25519 keypair: {e}")))?;

    let spki_der = tls_key.subject_public_key_info();
    let spki_hash = Sha256::digest(&spki_der);

    let host_key_openssh = host_key.openssh_public_key()?;
    let host_key_fp = host_key.fingerprint_sha256();
    let binding_sig = sign_domain_message(
        host_key.private_key(),
        TLS_CERT_BINDING_DOMAIN,
        &spki_hash,
    )?;

    let binding_payload = encode_host_binding_payload(&host_key_openssh, host_key_fp, &binding_sig)?;
    let der_octet_string = encode_der_octet_string(&binding_payload);

    let sans: Vec<String> = if server_names.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        server_names.to_vec()
    };

    let mut params = CertificateParams::new(sans)
        .map_err(|e| OxError::Crypto(format!("invalid TLS certificate SANs: {e}")))?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("oxssh:{host_key_fp}"));
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.custom_extensions = vec![CustomExtension::from_oid_content(
        OXSSH_HOST_KEY_EXT_OID,
        der_octet_string,
    )];

    let cert = params
        .self_signed(&tls_key)
        .map_err(|e| OxError::Crypto(format!("failed to self-sign TLS certificate: {e}")))?;

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_key.serialize_der()));
    Ok((cert.der().clone(), key_der))
}

/// Extract and cryptographically verify the embedded SSH host key binding from an X.509 DER
/// server certificate.
///
/// Rejects certificates missing the OxSSH extension, with malformed DER, with mismatched
/// fingerprints, with weak SSH keys, or with an invalid signature over `SHA-256(TLS_SPKI_DER)`.
pub fn extract_and_verify_host_key_binding(cert_der: &[u8]) -> Result<EmbeddedHostKeyBinding> {
    let target_oid_der = encode_oid_der(OXSSH_HOST_KEY_EXT_OID)?;
    let (spki_der, ext_octets) = parse_x509_spki_and_extension(cert_der, &target_oid_der)?;

    // Unwrap the inner DER OCTET STRING inside extnValue.
    let (tag, payload, _, rest) = read_der_tlv(&ext_octets)?;
    if tag != 0x04 || !rest.is_empty() {
        return Err(OxError::HostKeyMismatch(
            "malformed DER OCTET STRING in OxSSH host key extension".into(),
        ));
    }

    let (host_key_openssh, claimed_fp, binding_sig) = decode_host_binding_payload(payload)?;
    let presented_key = parse_openssh_pubkey(&host_key_openssh)
        .map_err(|e| OxError::HostKeyMismatch(format!("invalid embedded SSH host key: {e}")))?;

    let computed_fp = ssh_fingerprint_sha256(&presented_key);
    if computed_fp != claimed_fp {
        return Err(OxError::HostKeyMismatch(format!(
            "embedded host key fingerprint mismatch: claimed={claimed_fp}, actual={computed_fp}"
        )));
    }

    let spki_hash = Sha256::digest(&spki_der);
    verify_domain_message(
        &presented_key,
        TLS_CERT_BINDING_DOMAIN,
        &spki_hash,
        &binding_sig,
    )
    .map_err(|e| {
        OxError::HostKeyMismatch(format!(
            "TLS certificate SPKI is not validly signed by embedded SSH host key: {e}"
        ))
    })?;

    Ok(EmbeddedHostKeyBinding {
        presented_key,
        fingerprint_sha256: computed_fp,
        host_key_openssh,
    })
}

/// Build a post-quantum TLS 1.3-only [`rustls::ServerConfig`] backed by `aws-lc-rs`
/// (`X25519MLKEM768` preferred) using a host-key-bound self-signed X.509 certificate.
pub fn build_server_tls_config(
    host_key: &HostKeyPair,
    options: &ServerTlsOptions,
) -> Result<ServerConfig> {
    build_server_tls_config_with_pq(host_key, options, false)
}

/// Like [`build_server_tls_config`], enforcing post-quantum-only hybrid key-exchange groups
/// when `require_post_quantum` is `true`.
pub fn build_server_tls_config_with_pq(
    host_key: &HostKeyPair,
    options: &ServerTlsOptions,
    require_post_quantum: bool,
) -> Result<ServerConfig> {
    let (cert_der, key_der) = generate_host_bound_tls_cert(host_key, &options.server_names)?;
    let provider = if require_post_quantum {
        pq_only_crypto_provider()
    } else {
        pq_crypto_provider()
    };

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OxError::Crypto(format!("failed to configure TLS 1.3 server: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| OxError::Crypto(format!("failed to install server TLS cert: {e}")))?;

    config.alpn_protocols = options.alpn_protocols.clone();
    config.max_early_data_size = if options.enable_zero_rtt {
        u32::MAX
    } else {
        0
    };

    Ok(config)
}

/// Build a post-quantum TLS 1.3-only [`rustls::ClientConfig`] backed by `aws-lc-rs`
/// (`X25519MLKEM768` preferred) with [`OxsshServerCertVerifier`] enforcing `known_hosts`
/// before any client identity is disclosed.
///
/// Returns both the `ClientConfig` and an unbounded lock-free receiver that receives the
/// [`VerifiedServerHost`] metadata once the TLS certificate verification succeeds.
pub fn build_client_tls_config(
    options: ClientTlsOptions,
) -> Result<(ClientConfig, mpsc::UnboundedReceiver<VerifiedServerHost>)> {
    build_client_tls_config_with_pq(options, false)
}

/// Like [`build_client_tls_config`], enforcing post-quantum-only hybrid key-exchange groups
/// when `require_post_quantum` is `true`.
pub fn build_client_tls_config_with_pq(
    options: ClientTlsOptions,
    require_post_quantum: bool,
) -> Result<(ClientConfig, mpsc::UnboundedReceiver<VerifiedServerHost>)> {
    let provider = if require_post_quantum {
        pq_only_crypto_provider()
    } else {
        pq_crypto_provider()
    };
    let (tx, rx) = mpsc::unbounded_channel();

    let verifier = Arc::new(OxsshServerCertVerifier {
        target_host: options.target_host,
        target_port: options.target_port,
        known_hosts: options.known_hosts,
        policy: options.policy,
        prompt_callback: options.prompt_callback,
        verified_tx: tx,
        supported_algs: provider.signature_verification_algorithms,
    });

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OxError::Crypto(format!("failed to configure TLS 1.3 client: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    config.alpn_protocols = options.alpn_protocols;
    config.enable_early_data = options.enable_zero_rtt;

    Ok((config, rx))
}

/// Generate a fresh ephemeral Ed25519 self-signed X.509 certificate for a detached
/// `--session-holder` direct survival listener (zero SSH host private key access)
/// and return `(cert_der, key_der, sha256(cert_der))`.
pub fn generate_pinned_ephemeral_tls_cert(
    server_names: &[String],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32])> {
    let tls_key = KeyPair::generate_for(&PKCS_ED25519).map_err(|e| {
        OxError::Crypto(format!(
            "failed to generate session-holder ephemeral Ed25519 keypair: {e}"
        ))
    })?;

    let sans: Vec<String> = if server_names.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        server_names.to_vec()
    };

    let mut params = CertificateParams::new(sans)
        .map_err(|e| OxError::Crypto(format!("invalid session-holder TLS SANs: {e}")))?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "oxssh-session-holder");
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let cert = params
        .self_signed(&tls_key)
        .map_err(|e| OxError::Crypto(format!("failed to self-sign session-holder cert: {e}")))?;
    let cert_der = cert.der().clone();
    let cert_sha256: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_key.serialize_der()));
    Ok((cert_der, key_der, cert_sha256))
}

/// Build a TLS 1.3-only [`rustls::ServerConfig`] for a detached `--session-holder` direct
/// survival endpoint using a fresh self-signed ephemeral Ed25519 certificate, returning
/// `(server_config, cert_sha256)`.
pub fn build_pinned_server_tls_config_with_pq(
    alpn_protocols: Vec<Vec<u8>>,
    server_names: &[String],
    require_post_quantum: bool,
) -> Result<(ServerConfig, [u8; 32])> {
    let (cert_der, key_der, cert_sha256) = generate_pinned_ephemeral_tls_cert(server_names)?;
    let provider = if require_post_quantum {
        pq_only_crypto_provider()
    } else {
        pq_crypto_provider()
    };

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OxError::Crypto(format!("failed to configure pinned TLS 1.3 server: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| OxError::Crypto(format!("failed to install pinned server TLS cert: {e}")))?;

    config.alpn_protocols = alpn_protocols;
    config.max_early_data_size = 0;
    Ok((config, cert_sha256))
}

/// Build a TLS 1.3-only [`rustls::ClientConfig`] that pins the server's leaf X.509 DER
/// certificate strictly to `expected_cert_sha256` (verified in constant time) before
/// revealing any `resume_secret`.
pub fn build_pinned_client_tls_config_with_pq(
    expected_cert_sha256: [u8; 32],
    alpn_protocols: Vec<Vec<u8>>,
    require_post_quantum: bool,
) -> Result<ClientConfig> {
    let provider = if require_post_quantum {
        pq_only_crypto_provider()
    } else {
        pq_crypto_provider()
    };

    let verifier = Arc::new(PinnedCertSha256Verifier {
        expected_sha256: expected_cert_sha256,
        supported_algs: provider.signature_verification_algorithms,
    });

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OxError::Crypto(format!("failed to configure pinned TLS 1.3 client: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    config.alpn_protocols = alpn_protocols;
    config.enable_early_data = false;
    Ok(config)
}

/// Constant-time SHA-256 leaf-certificate pinner used for direct `--session-holder` survival
/// endpoints whose certificate hash was delivered over an authenticated `oxssh/1` session.
pub struct PinnedCertSha256Verifier {
    expected_sha256: [u8; 32],
    supported_algs: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PinnedCertSha256Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCertSha256Verifier")
            .field("expected_sha256", &hex::encode(self.expected_sha256))
            .finish()
    }
}

fn ct_eq_bytes_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

impl ServerCertVerifier for PinnedCertSha256Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if ct_eq_bytes_32(&actual, &self.expected_sha256) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(HostKeyCertError(format!(
                    "session-holder certificate SHA-256 mismatch: expected {}, got {}",
                    hex::encode(self.expected_sha256),
                    hex::encode(actual)
                )))),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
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

impl fmt::Debug for OxsshServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxsshServerCertVerifier")
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("policy", &self.policy)
            .finish()
    }
}

#[derive(Debug)]
struct HostKeyCertError(String);

impl fmt::Display for HostKeyCertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostKeyCertError {}

impl ServerCertVerifier for OxsshServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let binding = extract_and_verify_host_key_binding(end_entity.as_ref()).map_err(|e| {
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                HostKeyCertError(e.to_string()),
            ))))
        })?;

        let verify_result = verify_host_key_at(
            &self.known_hosts,
            &self.target_host,
            self.target_port,
            &binding.presented_key,
            now.as_secs(),
        );

        let should_persist = match self.policy.evaluate(&verify_result) {
            HostPolicyDecision::Allow => false,
            HostPolicyDecision::AllowAndPersist => true,
            HostPolicyDecision::PromptUser => {
                let Some(cb) = &self.prompt_callback else {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                        OtherError(Arc::new(HostKeyCertError(format!(
                            "unknown host key {} for {}:{} and no interactive prompt callback configured",
                            binding.fingerprint_sha256, self.target_host, self.target_port
                        )))),
                    )));
                };
                let info = HostKeyPromptInfo {
                    host: self.target_host.clone(),
                    port: self.target_port,
                    key_type: binding.presented_key.algorithm().to_string(),
                    fingerprint_sha256: binding.fingerprint_sha256.clone(),
                    presented_key: binding.presented_key.clone(),
                };
                if cb(&info) {
                    true
                } else {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                        OtherError(Arc::new(HostKeyCertError(
                            "user rejected unknown host key".into(),
                        ))),
                    )));
                }
            }
            HostPolicyDecision::Reject(reason) => {
                if matches!(verify_result, HostVerifyResult::Revoked) {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
                }
                return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(HostKeyCertError(reason))),
                )));
            }
        };

        let _ = self.verified_tx.send(VerifiedServerHost {
            host: self.target_host.clone(),
            port: self.target_port,
            presented_key: binding.presented_key,
            fingerprint_sha256: binding.fingerprint_sha256,
            verify_result,
            should_persist,
        });

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Load a persistent 64-byte QUIC stateless reset key from `dir/quic_stateless_reset.key`,
/// or atomically generate and persist a fresh one with `0600` permissions on Unix.
pub fn load_or_create_stateless_reset_key(dir: impl AsRef<Path>) -> Result<[u8; 64]> {
    let dir = dir.as_ref();
    let path = dir.join(STATELESS_RESET_KEY_FILENAME);

    if !path.try_exists()? {
        let mut key = Zeroizing::new([0u8; 64]);
        SystemRandom::new()
            .fill(&mut *key)
            .map_err(|_| OxError::Crypto("OS CSPRNG failed generating stateless reset key".into()))?;
        if create_secret_atomic(&path, &*key)? {
            return Ok(*key);
        }
    }

    let bytes = crate::keys::read_key_material(&path, 64, true, true)?;
    bytes.as_slice().try_into().map_err(|_| {
        OxError::Crypto(format!(
            "invalid stateless reset key length at {} (expected 64 bytes, got {})",
            path.display(),
            bytes.len()
        ))
    })
}

// ============================================================================
// Host binding payload encoding & minimal strict ASN.1 DER X.509 parser
// ============================================================================

fn encode_host_binding_payload(
    host_key_openssh: &str,
    host_key_fp: &str,
    binding_sig: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(
        HOST_BINDING_MAGIC.len() + 12 + host_key_openssh.len() + host_key_fp.len() + binding_sig.len(),
    );
    buf.extend_from_slice(HOST_BINDING_MAGIC);
    push_field(&mut buf, host_key_openssh.as_bytes())?;
    push_field(&mut buf, host_key_fp.as_bytes())?;
    push_field(&mut buf, binding_sig)?;
    if buf.len() > MAX_HOST_BINDING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: buf.len(),
            max: MAX_HOST_BINDING_BYTES,
        });
    }
    Ok(buf)
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| OxError::Crypto("host binding field exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn decode_host_binding_payload(data: &[u8]) -> Result<(String, String, Vec<u8>)> {
    if data.len() > MAX_HOST_BINDING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: MAX_HOST_BINDING_BYTES,
        });
    }
    let Some(mut rest) = data.strip_prefix(HOST_BINDING_MAGIC) else {
        return Err(OxError::HostKeyMismatch(
            "invalid OxSSH host binding extension magic".into(),
        ));
    };
    let (key_bytes, r) = take_field(rest)?;
    rest = r;
    let (fp_bytes, r) = take_field(rest)?;
    rest = r;
    let (sig_bytes, r) = take_field(rest)?;
    if !r.is_empty() {
        return Err(OxError::HostKeyMismatch(
            "trailing bytes in OxSSH host binding extension".into(),
        ));
    }
    let host_key_openssh = std::str::from_utf8(key_bytes)
        .map_err(|_| OxError::HostKeyMismatch("non-UTF8 host key in TLS extension".into()))?
        .to_owned();
    let fp = std::str::from_utf8(fp_bytes)
        .map_err(|_| OxError::HostKeyMismatch("non-UTF8 fingerprint in TLS extension".into()))?
        .to_owned();
    Ok((host_key_openssh, fp, sig_bytes.to_vec()))
}

fn take_field(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 4 {
        return Err(OxError::HostKeyMismatch(
            "truncated field length in OxSSH host binding extension".into(),
        ));
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if rest.len() < len {
        return Err(OxError::HostKeyMismatch(
            "truncated field payload in OxSSH host binding extension".into(),
        ));
    }
    Ok((&rest[..len], &rest[len..]))
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let slice = &be[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

fn encode_der_octet_string(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(0x04);
    encode_der_len(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn encode_oid_der(arcs: &[u64]) -> Result<Vec<u8>> {
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(OxError::Crypto("invalid ASN.1 OID".into()));
    }
    let mut out = Vec::new();
    let first = arcs[0]
        .checked_mul(40)
        .and_then(|v| v.checked_add(arcs[1]))
        .ok_or_else(|| OxError::Crypto("OID first arc overflow".into()))?;
    encode_base128(&mut out, first);
    for &arc in &arcs[2..] {
        encode_base128(&mut out, arc);
    }
    Ok(out)
}

fn encode_base128(out: &mut Vec<u8>, mut val: u64) {
    let mut buf = [0u8; 10];
    let mut idx = buf.len();
    idx -= 1;
    buf[idx] = (val & 0x7f) as u8;
    val >>= 7;
    while val > 0 {
        idx -= 1;
        buf[idx] = ((val & 0x7f) as u8) | 0x80;
        val >>= 7;
    }
    out.extend_from_slice(&buf[idx..]);
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Strictly parse one DER TLV: returns `(tag, value, full_tlv, remaining)`.
fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>> {
    if input.len() < 2 {
        return Err(OxError::HostKeyMismatch("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(OxError::HostKeyMismatch("invalid DER length encoding".into()));
        }
        // Canonical DER forbids leading zero length octets.
        if input[2] == 0 {
            return Err(OxError::HostKeyMismatch("non-canonical DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err(OxError::HostKeyMismatch("non-minimal DER length".into()));
        }
        (len, 2 + num_octets)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| OxError::HostKeyMismatch("DER length overflow".into()))?;
    if end > input.len() {
        return Err(OxError::HostKeyMismatch("DER element exceeds buffer".into()));
    }
    Ok((tag, &input[header_len..end], &input[..end], &input[end..]))
}

/// Parse an X.509v3 DER certificate and extract `(subjectPublicKeyInfo_der, extension_value_bytes)`
/// for `target_oid_der`.
fn parse_x509_spki_and_extension(
    cert_der: &[u8],
    target_oid_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_val, _, trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return Err(OxError::HostKeyMismatch(
            "invalid outer X.509 Certificate SEQUENCE".into(),
        ));
    }

    // tbsCertificate ::= SEQUENCE { ... }
    let (tbs_tag, mut tbs, _, _) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid TBSCertificate SEQUENCE".into()));
    }

    // Optional version [0] EXPLICIT
    if tbs.first() == Some(&0xa0) {
        let (_, _, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }

    // serialNumber (INTEGER)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x02 {
        return Err(OxError::HostKeyMismatch("invalid X.509 serialNumber".into()));
    }
    tbs = next;

    // signature (AlgorithmIdentifier SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 signature alg".into()));
    }
    tbs = next;

    // issuer (Name SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 issuer".into()));
    }
    tbs = next;

    // validity (Validity SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 validity".into()));
    }
    tbs = next;

    // subject (Name SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 subject".into()));
    }
    tbs = next;

    // subjectPublicKeyInfo (SEQUENCE) — retain full DER TLV!
    let (t, _, spki_tlv, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch(
            "invalid X.509 subjectPublicKeyInfo".into(),
        ));
    }
    let spki_der = spki_tlv.to_vec();
    tbs = next;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3] EXPLICIT
    let mut binding = None;
    while !tbs.is_empty() {
        let (tag, val, _, next) = read_der_tlv(tbs)?;
        tbs = next;
        if tag == 0xa3 {
            if !tbs.is_empty() {
                return Err(OxError::HostKeyMismatch("trailing fields after X.509 extensions".into()));
            }
            // Extensions ::= SEQUENCE OF Extension
            let (exts_tag, mut exts_body, _, exts_trail) = read_der_tlv(val)?;
            if exts_tag != 0x30 || !exts_trail.is_empty() {
                return Err(OxError::HostKeyMismatch(
                    "invalid X.509 Extensions SEQUENCE".into(),
                ));
            }
            while !exts_body.is_empty() {
                let (ext_tag, ext_body, _, next_ext) = read_der_tlv(exts_body)?;
                exts_body = next_ext;
                if ext_tag != 0x30 {
                    return Err(OxError::HostKeyMismatch("invalid X.509 Extension".into()));
                }
                let (oid_tag, oid_val, _, after_oid) = read_der_tlv(ext_body)?;
                if oid_tag != 0x06 {
                    return Err(OxError::HostKeyMismatch("invalid X.509 Extension OID".into()));
                }
                let after_crit = if after_oid.first() == Some(&0x01) {
                    let (_, _, _, rest) = read_der_tlv(after_oid)?;
                    rest
                } else {
                    after_oid
                };
                let (val_tag, ext_val, _, ext_trail) = read_der_tlv(after_crit)?;
                if val_tag != 0x04 || !ext_trail.is_empty() {
                    return Err(OxError::HostKeyMismatch(
                        "invalid X.509 Extension extnValue".into(),
                    ));
                }
                if oid_val == target_oid_der && binding.replace(ext_val).is_some() {
                    return Err(OxError::HostKeyMismatch(
                        "duplicate OxSSH host key binding extension".into(),
                    ));
                }
            }
        }
    }

    let binding = binding.ok_or_else(|| OxError::HostKeyMismatch(
        "TLS certificate is missing required OxSSH host key binding extension".into(),
    ))?;
    Ok((spki_der, binding.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{sign_tls_binding, verify_tls_binding};
    use rand::RngCore;
    use rustls::{ClientConnection, ProtocolVersion, ServerConnection};
    use ssh_key::certificate::{Builder as CertBuilder, CertType};
    use ssh_key::getrandom::SysRng;
    use ssh_key::rand_core::UnwrapErr;
    use ssh_key::{Algorithm, PrivateKey};

    fn drive_tls_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> std::result::Result<(), rustls::Error> {
        let mut c_to_s = Vec::new();
        let mut s_to_c = Vec::new();
        for _ in 0..64 {
            c_to_s.clear();
            while client.wants_write() {
                let _ = client.write_tls(&mut c_to_s);
            }
            if !c_to_s.is_empty() {
                let mut slice = c_to_s.as_slice();
                while !slice.is_empty() {
                    let n = server.read_tls(&mut slice).unwrap();
                    if n == 0 {
                        break;
                    }
                    server.process_new_packets()?;
                }
            }

            s_to_c.clear();
            while server.wants_write() {
                let _ = server.write_tls(&mut s_to_c);
            }
            if !s_to_c.is_empty() {
                let mut slice = s_to_c.as_slice();
                while !slice.is_empty() {
                    let n = client.read_tls(&mut slice).unwrap();
                    if n == 0 {
                        break;
                    }
                    client.process_new_packets()?;
                }
            }

            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("TLS handshake did not converge");
    }

    #[test]
    fn rejects_duplicate_host_binding_extensions() {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        for value in [b"first".as_slice(), b"second".as_slice()] {
            params.custom_extensions.push(CustomExtension::from_oid_content(
                OXSSH_HOST_KEY_EXT_OID,
                encode_der_octet_string(value),
            ));
        }
        let cert = params.self_signed(&key).unwrap();
        let oid = encode_oid_der(OXSSH_HOST_KEY_EXT_OID).unwrap();
        let error = parse_x509_spki_and_extension(cert.der(), &oid).unwrap_err();
        assert!(error.to_string().contains("duplicate OxSSH"));
    }

    #[test]
    fn pq_tls13_handshake_verifies_host_key_and_exporter_binding() {
        let host_key = HostKeyPair::generate_ed25519("srv.example").unwrap();
        let server_cfg = Arc::new(
            build_server_tls_config(&host_key, &ServerTlsOptions::default()).unwrap(),
        );

        let kh_text = format!(
            "srv.example {}\n",
            host_key.public_key().to_openssh().unwrap()
        );
        let (client_cfg, mut verified_rx) = build_client_tls_config(ClientTlsOptions {
            target_host: "srv.example".into(),
            target_port: 22,
            known_hosts: KnownHostsStore::parse(&kh_text),
            policy: HostKeyPolicy::Yes,
            prompt_callback: None,
            alpn_protocols: default_alpn_protocols(),
            enable_zero_rtt: true,
        })
        .unwrap();

        let server_name = ServerName::try_from("srv.example".to_owned()).unwrap();
        let mut client = ClientConnection::new(Arc::new(client_cfg), server_name).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();

        drive_tls_handshake(&mut client, &mut server).unwrap();

        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client.alpn_protocol(), Some(ALPN_OXSSH_V1));
        let kx = client.negotiated_key_exchange_group().unwrap();
        assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);

        // Verified host metadata delivered via lock-free channel.
        let verified = verified_rx.try_recv().unwrap();
        assert_eq!(verified.fingerprint_sha256, host_key.fingerprint_sha256());
        assert_eq!(verified.verify_result, HostVerifyResult::Trusted);
        assert!(!verified.should_persist);

        // Export TLS 1.3 keying material on both sides and test SSH auth binding.
        let mut client_exp = [0u8; 32];
        let mut server_exp = [0u8; 32];
        client
            .export_keying_material(&mut client_exp, OXSSH_TLS_EXPORTER_LABEL, None)
            .unwrap();
        server
            .export_keying_material(&mut server_exp, OXSSH_TLS_EXPORTER_LABEL, None)
            .unwrap();
        assert_eq!(client_exp, server_exp);

        let mut rng = UnwrapErr(SysRng);
        let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let sig = sign_tls_binding(&user_key, &client_exp, &verified.fingerprint_sha256, "alice")
            .unwrap();
        verify_tls_binding(
            user_key.public_key(),
            &server_exp,
            host_key.fingerprint_sha256(),
            "alice",
            &sig,
        )
        .unwrap();
    }

    #[test]
    fn tls_handshake_rejects_mismatched_and_forged_and_revoked_host_keys() {
        let real_host = HostKeyPair::generate_ed25519("real").unwrap();
        let mitm_host = HostKeyPair::generate_ed25519("mitm").unwrap();

        let kh_text = format!(
            "srv.example {}\n",
            real_host.public_key().to_openssh().unwrap()
        );

        // 1. MITM with different SSH host key MUST fail during TLS handshake.
        let mitm_server_cfg = Arc::new(
            build_server_tls_config(&mitm_host, &ServerTlsOptions::default()).unwrap(),
        );
        let (client_cfg, _) = build_client_tls_config(ClientTlsOptions {
            target_host: "srv.example".into(),
            target_port: 22,
            known_hosts: KnownHostsStore::parse(&kh_text),
            policy: HostKeyPolicy::Yes,
            prompt_callback: None,
            alpn_protocols: default_alpn_protocols(),
            enable_zero_rtt: false,
        })
        .unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("srv.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(mitm_server_cfg).unwrap();
        assert!(drive_tls_handshake(&mut client, &mut server).is_err());

        // 2. MITM copies real_host's public key & fingerprint into a self-signed cert signed
        //    with mitm_host's private key (forged binding) -> MUST fail cryptographic check!
        let attacker_tls_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let spki_hash = Sha256::digest(attacker_tls_key.subject_public_key_info());
        let bogus_sig =
            sign_domain_message(mitm_host.private_key(), TLS_CERT_BINDING_DOMAIN, &spki_hash)
                .unwrap();
        let payload = encode_host_binding_payload(
            &real_host.openssh_public_key().unwrap(),
            real_host.fingerprint_sha256(),
            &bogus_sig,
        )
        .unwrap();
        let mut forged_params = CertificateParams::new(vec!["srv.example".to_owned()]).unwrap();
        forged_params.custom_extensions = vec![CustomExtension::from_oid_content(
            OXSSH_HOST_KEY_EXT_OID,
            encode_der_octet_string(&payload),
        )];
        let forged_cert = forged_params.self_signed(&attacker_tls_key).unwrap();
        assert!(extract_and_verify_host_key_binding(forged_cert.der().as_ref()).is_err());

        // 3. Revoked host key MUST fail TLS handshake even under HostKeyPolicy::No!
        let revoked_kh = format!(
            "@revoked * {}\n",
            real_host.public_key().to_openssh().unwrap()
        );
        let real_server_cfg = Arc::new(
            build_server_tls_config(&real_host, &ServerTlsOptions::default()).unwrap(),
        );
        let (client_cfg, _) = build_client_tls_config(ClientTlsOptions {
            target_host: "srv.example".into(),
            target_port: 22,
            known_hosts: KnownHostsStore::parse(&revoked_kh),
            policy: HostKeyPolicy::No,
            prompt_callback: None,
            alpn_protocols: default_alpn_protocols(),
            enable_zero_rtt: false,
        })
        .unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("srv.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(real_server_cfg).unwrap();
        assert!(drive_tls_handshake(&mut client, &mut server).is_err());
    }

    #[test]
    fn tls_handshake_accepts_host_certificate_via_cert_authority() {
        let mut rng = UnwrapErr(SysRng);
        let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let host_key = HostKeyPair::generate_ed25519("ca-host").unwrap();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut builder = CertBuilder::new_with_random_nonce(
            &mut rng,
            host_key.public_key().key_data().clone(),
            now.saturating_sub(60),
            now + 3600,
        )
        .unwrap();
        builder
            .cert_type(CertType::Host)
            .unwrap()
            .valid_principal("ca-srv.internal")
            .unwrap();
        let host_cert = builder.sign(&ca_key).unwrap();
        let host_with_cert = host_key.with_host_certificate(host_cert).unwrap();

        let server_cfg = Arc::new(
            build_server_tls_config(&host_with_cert, &ServerTlsOptions::default()).unwrap(),
        );
        let kh = format!(
            "@cert-authority *.internal {}\n",
            ca_key.public_key().to_openssh().unwrap()
        );
        let (client_cfg, mut verified_rx) = build_client_tls_config(ClientTlsOptions {
            target_host: "ca-srv.internal".into(),
            target_port: 22,
            known_hosts: KnownHostsStore::parse(&kh),
            policy: HostKeyPolicy::Yes,
            prompt_callback: None,
            alpn_protocols: default_alpn_protocols(),
            enable_zero_rtt: false,
        })
        .unwrap();

        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("ca-srv.internal".to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        drive_tls_handshake(&mut client, &mut server).unwrap();

        let verified = verified_rx.try_recv().unwrap();
        assert_eq!(verified.verify_result, HostVerifyResult::Trusted);
    }

    #[test]
    fn stateless_reset_key_is_created_0600_and_persisted() {
        let mut r = [0u8; 8];
        rand::rng().fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!("oxssh-srk-{}", hex::encode(r)));

        let k1 = load_or_create_stateless_reset_key(&dir).unwrap();
        let k2 = load_or_create_stateless_reset_key(&dir).unwrap();
        assert_eq!(k1, k2);
        assert_ne!(k1, [0u8; 64]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(STATELESS_RESET_KEY_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_handshake_ask_accept_new_custom_alpn_and_mldsa_host_key() {
        let mut rng = UnwrapErr(SysRng);
        let pq_priv = PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap();
        let pq_host = HostKeyPair::from_private_key(pq_priv).unwrap();

        // Server offering only HTTP/3 ("h3") ALPN with PQ ML-DSA44-Ed25519 host key.
        let server_opts = ServerTlsOptions {
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            server_names: vec!["pq.example".into()],
            enable_zero_rtt: true,
        };
        let server_cfg = Arc::new(build_server_tls_config(&pq_host, &server_opts).unwrap());

        // 1. Unknown host with HostKeyPolicy::Ask and callback returning false -> rejected!
        let (cfg_deny, _) = build_client_tls_config(ClientTlsOptions {
            target_host: "pq.example".into(),
            target_port: 443,
            known_hosts: KnownHostsStore::new(),
            policy: HostKeyPolicy::Ask,
            prompt_callback: Some(Arc::new(|_| false)),
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            enable_zero_rtt: true,
        })
        .unwrap();
        let mut c = ClientConnection::new(
            Arc::new(cfg_deny),
            ServerName::try_from("pq.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(server_cfg.clone()).unwrap();
        assert!(drive_tls_handshake(&mut c, &mut s).is_err());

        // 2. Unknown host with HostKeyPolicy::AcceptNew -> accepted with should_persist == true and h3 ALPN!
        let (cfg_tofu, mut rx_tofu) = build_client_tls_config(ClientTlsOptions {
            target_host: "pq.example".into(),
            target_port: 443,
            known_hosts: KnownHostsStore::new(),
            policy: HostKeyPolicy::AcceptNew,
            prompt_callback: None,
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            enable_zero_rtt: true,
        })
        .unwrap();
        let mut c = ClientConnection::new(
            Arc::new(cfg_tofu),
            ServerName::try_from("pq.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(server_cfg).unwrap();
        drive_tls_handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.alpn_protocol(), Some(ALPN_HTTP3));

        let verified = rx_tofu.try_recv().unwrap();
        assert_eq!(verified.fingerprint_sha256, pq_host.fingerprint_sha256());
        assert_eq!(verified.verify_result, HostVerifyResult::Unknown);
        assert!(verified.should_persist);
    }

    #[test]
    fn require_post_quantum_enforces_pq_only_tls_and_rejects_classical_only_client() {
        let host = HostKeyPair::generate_ed25519("pq-strict.example").unwrap();
        let server_opts = ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["pq-strict.example".into()],
            enable_zero_rtt: false,
        };
        let pq_only_server =
            Arc::new(build_server_tls_config_with_pq(&host, &server_opts, true).unwrap());

        // 1. Classical-only TLS 1.3 client (X25519/P-256/P-384 only, no ML-KEM) MUST fail!
        let mut classical_provider = rustls_aws_lc::default_provider();
        classical_provider.kx_groups = vec![
            rustls_aws_lc::kx_group::X25519,
            rustls_aws_lc::kx_group::SECP256R1,
            rustls_aws_lc::kx_group::SECP384R1,
        ];
        let classical_provider = Arc::new(classical_provider);
        let (tx, _rx) = mpsc::unbounded_channel();
        let classical_verifier = Arc::new(OxsshServerCertVerifier {
            target_host: "pq-strict.example".into(),
            target_port: 22,
            known_hosts: KnownHostsStore::new(),
            policy: HostKeyPolicy::AcceptNew,
            prompt_callback: None,
            verified_tx: tx,
            supported_algs: classical_provider.signature_verification_algorithms,
        });
        let mut classical_client_cfg = ClientConfig::builder_with_provider(classical_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(classical_verifier)
            .with_no_client_auth();
        classical_client_cfg.alpn_protocols = vec![ALPN_OXSSH_V1.to_vec()];

        let mut c_classic = ClientConnection::new(
            Arc::new(classical_client_cfg),
            ServerName::try_from("pq-strict.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s_classic = ServerConnection::new(pq_only_server.clone()).unwrap();
        assert!(
            drive_tls_handshake(&mut c_classic, &mut s_classic).is_err(),
            "PQ-only TLS 1.3 server must reject classical-only client"
        );

        // 2. PQ-only client (`require_post_quantum = true`) MUST succeed and negotiate PQ hybrid KEX!
        let (pq_client_cfg, mut rx_pq) = build_client_tls_config_with_pq(
            ClientTlsOptions {
                target_host: "pq-strict.example".into(),
                target_port: 22,
                known_hosts: KnownHostsStore::new(),
                policy: HostKeyPolicy::AcceptNew,
                prompt_callback: None,
                alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
                enable_zero_rtt: false,
            },
            true,
        )
        .unwrap();
        let mut c_pq = ClientConnection::new(
            Arc::new(pq_client_cfg),
            ServerName::try_from("pq-strict.example".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s_pq = ServerConnection::new(pq_only_server).unwrap();
        drive_tls_handshake(&mut c_pq, &mut s_pq).unwrap();
        let kx = c_pq.negotiated_key_exchange_group().expect("kx group");
        assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);
        let verified = rx_pq.try_recv().unwrap();
        assert_eq!(verified.fingerprint_sha256, host.fingerprint_sha256());
    }

    #[test]
    fn pinned_holder_cert_sha256_accepts_exact_and_rejects_one_bit_flip() {
        let (server_cfg, pin) = build_pinned_server_tls_config_with_pq(
            vec![ALPN_OXSSH_V1.to_vec()],
            &["localhost".to_owned()],
            false,
        )
        .expect("build pinned server tls");
        let server_cfg = Arc::new(server_cfg);

        // 1. Exact SHA-256 pin succeeds with ALPN `oxssh/1`.
        let client_ok = build_pinned_client_tls_config_with_pq(
            pin,
            vec![ALPN_OXSSH_V1.to_vec()],
            false,
        )
        .expect("build pinned client tls");
        let mut c = ClientConnection::new(
            Arc::new(client_ok),
            ServerName::try_from("localhost".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(server_cfg.clone()).unwrap();
        drive_tls_handshake(&mut c, &mut s).expect("exact pin handshake must succeed");
        assert_eq!(c.alpn_protocol(), Some(ALPN_OXSSH_V1));

        // 2. Flipping a single bit in expected SHA-256 strictly rejects handshake!
        let mut wrong_pin = pin;
        wrong_pin[17] ^= 0x01;
        let client_bad = build_pinned_client_tls_config_with_pq(
            wrong_pin,
            vec![ALPN_OXSSH_V1.to_vec()],
            false,
        )
        .expect("build wrong pinned client tls");
        let mut c = ClientConnection::new(
            Arc::new(client_bad),
            ServerName::try_from("localhost".to_owned()).unwrap(),
        )
        .unwrap();
        let mut s = ServerConnection::new(server_cfg).unwrap();
        assert!(
            drive_tls_handshake(&mut c, &mut s).is_err(),
            "1-bit flipped SHA-256 pin must be rejected"
        );
    }
}
