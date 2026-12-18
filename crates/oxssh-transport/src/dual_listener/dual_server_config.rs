use super::*;

impl std::fmt::Debug for DualServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualServerConfig")
            .field("listen_addr", &self.listen_addr)
            .field("udp_enabled", &self.udp_enabled)
            .field("tcp_enabled", &self.tcp_enabled)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("has_ox_quic", &self.ox_quic.is_some())
            .field("has_ssh3", &self.ssh3.is_some())
            .field("has_ssh2", &self.ssh2.is_some())
            .field("tcp_peek_timeout", &self.tcp_peek_timeout)
            .finish()
    }
}

impl DualServerConfig {
    /// Construct a default dual-stack (UDP + TCP) configuration serving `oxssh/1`, `h3`, and `SSH-2.0`.
    pub fn new(
        listen_addr: SocketAddr,
        host_key: Arc<HostKeyPair>,
        ox_quic: Option<OxQuicServerConfig>,
        ssh3: Option<Ssh3ServerConfig>,
        ssh2: Option<Ssh2ServerConfig>,
    ) -> Self {
        let mut alpns = Vec::new();
        if ox_quic.is_some() {
            alpns.push(ALPN_OXSSH_V1.to_vec());
            alpns.push(ALPN_OXSSH_BULK_V1.to_vec());
        }
        if ssh3.is_some() {
            alpns.push(ALPN_HTTP3.to_vec());
        }

        Self {
            listen_addr,
            udp_enabled: true,
            tcp_enabled: true,
            host_key,
            stateless_reset_key_dir: None,
            alpn_protocols: alpns,
            tls_server_names: vec!["localhost".to_owned()],
            ddos: DdosConfig::default(),
            ox_quic,
            ssh3,
            ssh2,
            tcp_peek_timeout: DEFAULT_TCP_PEEK_TIMEOUT,
            quic_handshake_timeout: Duration::from_secs(30),
            enable_bbr: true,
            quic_idle_timeout_secs: 120,
            quic_keepalive_secs: 15,
            event_queue_depth: 512,
            require_post_quantum: false,
        }
    }
}
