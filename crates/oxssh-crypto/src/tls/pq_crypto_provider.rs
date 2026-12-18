use super::*;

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

impl Default for ServerTlsOptions {
    fn default() -> Self {
        Self {
            alpn_protocols: default_alpn_protocols(),
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: true,
        }
    }
}
