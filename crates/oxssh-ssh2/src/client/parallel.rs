use super::*;

/// Optional 24-byte `"QMUX"` stream handshake written onto each parallel SSH2
/// `direct-tcpip` channel so `oxssh-udpmux` servers can group all `N` links into
/// a single virtual UDP session.
#[derive(Debug, Clone, Copy)]
pub struct QmuxHelloConfig {
    pub session_token: [u8; SESSION_TOKEN_LEN],
    pub total_slots: u16,
}

/// Lifetime guard attached to both `(BoxRead, BoxWrite)` halves of a parallel slot.
/// When both halves drop, the dedicated TCP SSHv2 connection for that slot is
/// gracefully disconnected.
#[derive(Clone)]
struct ParallelSlotGuard {
    _client: Arc<ParallelSlotDrop>,
}

struct ParallelSlotDrop {
    client: Ssh2Client,
}

impl Drop for ParallelSlotDrop {
    fn drop(&mut self) {
        self.client.try_disconnect();
    }
}

/// Parallel SSHv2 tunnel factory for `oxssh-udpmux`.
///
/// Each call to [`LinkConnector::connect_slot`] establishes an **independent TCP
/// connection** and full SSHv2 handshake to the bastion (NOT multiplexed channels
/// over one TCP socket, eliminating single-TCP head-of-line collapse), authenticates,
/// opens a `direct-tcpip` channel to `(target_host, target_port)`, optionally writes
/// the `"QMUX"` [`Hello`] handshake, and returns lock-free `(BoxRead, BoxWrite)` halves.
#[derive(Clone)]
pub struct Ssh2ParallelTcpConnector {
    bastion_addr: String,
    client_config: Ssh2ClientConfig,
    auth_config: Ssh2AuthConfig,
    target_host: String,
    target_port: u16,
    origin_host: String,
    origin_port: u16,
    qmux_hello: Option<QmuxHelloConfig>,
}

impl fmt::Debug for Ssh2ParallelTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2ParallelTcpConnector")
            .field("bastion_addr", &self.bastion_addr)
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("qmux_hello", &self.qmux_hello.is_some())
            .finish()
    }
}

impl Ssh2ParallelTcpConnector {
    /// Construct a parallel SSH2 connector dialing `bastion_addr` (`"host:port"`)
    /// and opening a `direct-tcpip` tunnel to `(target_host, target_port)` on each
    /// independent TCP connection.
    pub fn new(
        bastion_addr: impl Into<String>,
        mut client_config: Ssh2ClientConfig,
        auth_config: Ssh2AuthConfig,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Self {
        // Low-latency framing requires TCP_NODELAY on every parallel link.
        client_config.nodelay = true;
        Self {
            bastion_addr: bastion_addr.into(),
            client_config,
            auth_config,
            target_host: target_host.into(),
            target_port,
            origin_host: "127.0.0.1".into(),
            origin_port: 0,
            qmux_hello: None,
        }
    }

    /// Enable writing the 24-byte `"QMUX"` [`Hello`] header on each newly opened
    /// `direct-tcpip` channel (ready for `oxssh_udpmux::MuxServerBridge`).
    pub fn with_qmux_hello(
        mut self,
        session_token: [u8; SESSION_TOKEN_LEN],
        total_slots: u16,
    ) -> Self {
        self.qmux_hello = Some(QmuxHelloConfig {
            session_token,
            total_slots,
        });
        self
    }

    /// Customize the `originator_address` and `originator_port` sent in `direct-tcpip`.
    pub fn with_origin(mut self, origin_host: impl Into<String>, origin_port: u16) -> Self {
        self.origin_host = origin_host.into();
        self.origin_port = origin_port;
        self
    }

    /// Open `count` independent TCP SSHv2 `direct-tcpip` links concurrently.
    pub async fn connect_parallel(&self, count: usize) -> Result<Vec<(BoxRead, BoxWrite)>> {
        let futs = (0..count).map(|slot_idx| self.connect_slot(slot_idx));
        try_join_all(futs).await
    }
}

impl LinkConnector for Ssh2ParallelTcpConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let (client, _summary) = Ssh2Client::connect_tcp_and_authenticate(
            &self.bastion_addr,
            self.client_config.clone(),
            &self.auth_config,
        )
        .await?;

        let channel = client
            .open_direct_tcpip_channel(
                &self.target_host,
                self.target_port,
                &self.origin_host,
                self.origin_port,
            )
            .await?;

        let guard = ParallelSlotGuard {
            _client: Arc::new(ParallelSlotDrop { client }),
        };
        let (rd, mut wr) = split_channel_boxed(channel, guard);

        if let Some(hello_cfg) = self.qmux_hello {
            let slot_u16 = u16::try_from(slot_idx)
                .map_err(|_| OxError::Protocol(format!("slot_idx {slot_idx} exceeds u16::MAX")))?;
            let hello = Hello::new(hello_cfg.session_token, slot_u16, hello_cfg.total_slots)?;
            write_hello(&mut wr, &hello).await?;
        }

        Ok((rd, wr))
    }
}
