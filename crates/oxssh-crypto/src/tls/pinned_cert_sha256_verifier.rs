use super::*;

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

impl fmt::Debug for PinnedCertSha256Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCertSha256Verifier")
            .field("expected_sha256", &hex::encode(self.expected_sha256))
            .finish()
    }
}

pub(super) fn ct_eq_bytes_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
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
