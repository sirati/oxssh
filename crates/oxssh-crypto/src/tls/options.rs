use super::*;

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
    let binding_sig =
        sign_domain_message(host_key.private_key(), TLS_CERT_BINDING_DOMAIN, &spki_hash)?;

    let binding_payload =
        encode_host_binding_payload(&host_key_openssh, host_key_fp, &binding_sig)?;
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
    config.max_early_data_size = if options.enable_zero_rtt { u32::MAX } else { 0 };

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
