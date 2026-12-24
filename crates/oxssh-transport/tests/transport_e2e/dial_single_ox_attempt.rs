use super::*;

/// Helper dialing a single QUIC connection with an explicit `(handshake_id, attempt_idx)`.
pub(super) async fn dial_single_ox_attempt(
    addr: SocketAddr,
    _host_key: &HostKeyPair,
    username: &str,
    user_key: &PrivateKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    prebuilt_env: Option<oxssh_proto::ZeroRttEnvelope>,
) -> oxssh_core::Result<oxssh_transport::OxQuicClient> {
    use oxssh_crypto::{ClientTlsOptions, build_client_tls_config};
    use oxssh_transport::{OxAuthConfig, OxHandshakeOptions, OxQuicClient};
    use quinn_flaky::{
        AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
        flaky_transport_config,
    };

    let sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::client(),
    )?;
    let (client_tls, _rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".to_owned(),
        target_port: addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![oxssh_core::ALPN_OXSSH_V1.to_vec()],
        enable_zero_rtt: true,
    })?;
    let qcfg = build_client_config(client_tls, Arc::new(flaky_transport_config(true, 30, 5)))?;
    let mut ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )?;
    ep.set_default_client_config(qcfg);
    let conn = ep
        .connect(addr, "localhost")
        .unwrap()
        .await
        .map_err(|e| OxError::Transport(format!("direct QUIC connect failed: {e}")))?;

    let opts = OxHandshakeOptions {
        handshake_id,
        attempt_idx,
        capabilities: Capabilities::all(),
        multipath_policy: SplitPolicy::Auto,
        auth: OxAuthConfig::with_private_key(username, user_key.clone()),
        zero_rtt: None,
        prebuilt_zero_rtt_envelope: prebuilt_env,
        forward_secret_zero_rtt_envelopes: None,
        forward_secret_zero_rtt_builder: None,
        timeout: Duration::from_secs(5),
    };
    OxQuicClient::handshake_and_auth(conn, Some(ep), Some(sock), opts).await
}
