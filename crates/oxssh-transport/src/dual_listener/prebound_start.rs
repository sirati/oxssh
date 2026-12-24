use super::*;

impl DualServer {
    /// Start a [`DualServer`] by adopting pre-bound OS listener sockets (never calling
    /// `bind(2)`) and return its handle plus [`DualServerBackends`] receivers.
    pub async fn start_with_prebound_sockets(
        config: DualServerConfig,
        prebound: PreboundDualSockets,
    ) -> Result<(Self, DualServerBackends)> {
        let depth = config.event_queue_depth.max(32);
        let (ox_quic_tx, ox_quic_rx) = mpsc::channel(depth);
        let (ssh3_tx, ssh3_rx) = mpsc::channel(depth);
        let (ssh2_tx, ssh2_rx) = mpsc::channel(depth);

        let server = Self::start_with_senders_and_prebound(
            config,
            DualServerSenders {
                ox_quic_tx,
                ssh3_tx,
                ssh2_tx,
            },
            prebound,
        )
        .await?;

        Ok((
            server,
            DualServerBackends {
                ox_quic_rx,
                ssh3_rx,
                ssh2_rx,
            },
        ))
    }

    /// Start a [`DualServer`] by adopting pre-bound OS listener sockets (never calling
    /// `bind(2)`) and delivering protocol events into caller-provided `mpsc::Sender`s.
    pub async fn start_with_senders_and_prebound(
        config: DualServerConfig,
        senders: DualServerSenders,
        prebound: PreboundDualSockets,
    ) -> Result<Self> {
        if !config.udp_enabled && !config.tcp_enabled {
            return Err(OxError::Config(
                "DualServer requires at least one of udp_enabled or tcp_enabled".into(),
            ));
        }

        let tcp_listener = match (config.tcp_enabled, prebound.tcp_listener) {
            (true, Some(std_tcp)) => Some(adopt_server_tcp(std_tcp)?),
            (true, None) => {
                return Err(OxError::Config(
                    "DualServer prebound startup requires a pre-bound TCP listener when tcp_enabled is true"
                        .into(),
                ));
            }
            (false, Some(_)) => {
                return Err(OxError::Config(
                    "DualServer prebound startup received unexpected TCP listener when tcp_enabled is false"
                        .into(),
                ));
            }
            (false, None) => None,
        };

        let udp_socket = match (config.udp_enabled, prebound.udp_socket) {
            (true, Some(std_udp)) => Some(adopt_server_udp(std_udp)?),
            (true, None) => {
                return Err(OxError::Config(
                    "DualServer prebound startup requires a pre-bound UDP socket when udp_enabled is true"
                        .into(),
                ));
            }
            (false, Some(_)) => {
                return Err(OxError::Config(
                    "DualServer prebound startup received unexpected UDP socket when udp_enabled is false"
                        .into(),
                ));
            }
            (false, None) => None,
        };

        let local_addr = tcp_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .or_else(|| udp_socket.as_ref().and_then(|u| u.local_addr().ok()))
            .unwrap_or(config.listen_addr);

        Self::start_with_adopted_sockets(config, senders, tcp_listener, udp_socket, local_addr)
            .await
    }
}
