use super::*;

impl OxQuicClient {
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub fn transport_kind(&self) -> OxTransportKind {
        self.transport_kind
    }

    pub fn is_tcp_qmux(&self) -> bool {
        self.transport_kind == OxTransportKind::TcpQmux
    }

    pub fn with_transport_kind(mut self, kind: OxTransportKind) -> Self {
        self.transport_kind = kind;
        self
    }

    pub fn used_zero_rtt(&self) -> bool {
        self.used_zero_rtt
    }

    pub fn auth_method(&self) -> &str {
        &self.auth_method
    }

    pub fn auth_key_fingerprint(&self) -> Option<&str> {
        self.auth_key_fingerprint.as_deref()
    }

    pub fn qmux_links(&self) -> Option<usize> {
        self.qmux_links
    }

    pub fn with_qmux_links(mut self, links: usize) -> Self {
        self.qmux_links = Some(links);
        self
    }

    pub fn host_key_status(&self) -> Option<&str> {
        self.host_key_status.as_deref()
    }

    pub fn with_host_key_status(mut self, status: impl Into<String>) -> Self {
        self.host_key_status = Some(status.into());
        self
    }

    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    pub fn server_x25519_pub(&self) -> Option<[u8; 32]> {
        self.server_x25519_pub
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn handshake_id(&self) -> HandshakeId {
        self.handshake_id
    }

    pub fn winning_attempt_idx(&self) -> u8 {
        self.attempt_idx
    }

    pub fn server_banner(&self) -> Option<&str> {
        self.server_banner.as_deref()
    }

    pub fn resumed_session(&self) -> Option<SessionId> {
        self.resumed_session
    }

    pub fn adaptive_socket(&self) -> Option<Arc<AdaptiveRedundancySocket>> {
        self.socket_rx.borrow().clone()
    }

    /// Subscribe to live network flakiness and adaptive redundancy telemetry.
    pub fn flaky_metrics(&self) -> watch::Receiver<FlakyMetrics> {
        self.metrics_rx.clone()
    }

    /// Subscribe to server `GracefulRestartNotice` notifications (`Some(retry_after_ms)`).
    pub fn graceful_restart_rx(&self) -> watch::Receiver<Option<u32>> {
        self.restart_rx.clone()
    }

    /// Subscribe to server-broadcast `OxMessage::SystemNotice` events arriving on the control stream.
    pub fn system_notice_rx(&self) -> broadcast::Receiver<SystemNoticeEvent> {
        self.system_notice_tx.subscribe()
    }

    /// Latest `SessionHandoffInfo` advertised by `oxsshd` for `session_id`, if any.
    pub fn session_handoff(&self, session_id: SessionId) -> Option<SessionHandoffInfo> {
        self.handoffs_rx.borrow().get(&session_id).copied()
    }

    /// Most recently advertised `SessionHandoffInfo` across any session on this connection.
    pub fn latest_session_handoff(&self) -> Option<SessionHandoffInfo> {
        *self.handoff_rx.borrow()
    }

    /// Watch receiver notified whenever `oxsshd` advertises a `SessionHandoff` survival endpoint.
    pub fn session_handoff_rx(&self) -> watch::Receiver<Option<SessionHandoffInfo>> {
        self.handoff_rx.clone()
    }

    /// `true` when a warm companion TCP `QMUX` path is currently bonded into this connection.
    pub fn has_tcp_companion(&self) -> bool {
        *self.tcp_companion_rx.borrow()
    }

    /// Lock-free watch receiver notified when the warm companion TCP `QMUX` path connects or drops.
    pub fn tcp_companion_rx(&self) -> watch::Receiver<bool> {
        self.tcp_companion_rx.clone()
    }

    /// Allocate a unique non-colliding sibling [`PathId`] for multipath / TCP companion bonding.
    pub fn allocate_sibling_path_id(&self) -> PathId {
        PathId(self.next_sibling_path_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Update the reported live `QMUX` TCP link count for an attached companion sibling path.
    pub(crate) async fn update_sibling_qmux_links(&self, path_id: PathId, links: usize) {
        let _ = self
            .ctrl_tx
            .send(ClientControlCmd::UpdateSiblingQmuxLinks { path_id, links })
            .await;
    }

    /// Subscribe to this client's shutdown notification (`true` once closed).
    pub fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    // ---- Multipath Group Bonding & Adaptive Split-Tunneling ----

    /// Number of currently active physical paths bonded into this connection (`1` = primary only).
    pub fn bonded_path_count(&self) -> usize {
        *self.bonded_paths_rx.borrow()
    }

    /// Watch receiver notified whenever the bonded path count changes (lock-free).
    pub fn bonded_path_count_rx(&self) -> watch::Receiver<usize> {
        self.bonded_paths_rx.clone()
    }

    /// Snapshot of every currently bonded sibling path (multipath UDP or warm TCP `QMUX`
    /// companion) with freshly sampled RTT and packet-loss counters (lock-free).
    pub fn bonded_sibling_paths(&self) -> Vec<BondedPathInfo> {
        self.bonded_sibling_paths_rx
            .borrow()
            .iter()
            .map(|snap| {
                let stats = snap.conn.stats();
                let mut info = snap.info.clone();
                info.rtt_ms = stats.path.rtt.as_millis() as u64;
                info.lost_packets = stats.path.lost_packets;
                info.tx_datagrams = stats.udp_tx.datagrams;
                info.rx_datagrams = stats.udp_rx.datagrams;
                info
            })
            .collect()
    }

    /// Current multipath split-tunneling policy (`Auto`, `FastestOnly`, `EqualSplit`, `Weighted`).
    pub fn multipath_policy(&self) -> SplitPolicy {
        self.multipath_policy_rx.borrow().clone()
    }

    /// Update the active multipath split-tunneling policy dynamically at runtime.
    pub async fn set_multipath_policy(&self, policy: SplitPolicy) -> Result<()> {
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::SetMultipathPolicy { policy, reply }
        })
        .await?
    }

    /// Negotiated multipath group ID once [`request_multipath_group`](Self::request_multipath_group)
    /// has succeeded.
    pub fn multipath_group_id(&self) -> Option<MultipathGroupId> {
        *self.multipath_group_rx.borrow()
    }

    /// Request (or retrieve the already-granted) server-authenticated multipath group for this
    /// connection's `handshake_id`.
    ///
    /// Returns `(group_id, group_secret, primary_path_id)` so sibling QUIC connections can sign
    /// [`MultipathJoinPacket`] tokens and bond without repeating SSH authentication prompts.
    pub async fn request_multipath_group(&self) -> Result<(MultipathGroupId, [u8; 32], PathId)> {
        if !self.capabilities.multipath {
            return Err(OxError::Unsupported(
                "multipath capability was not negotiated with server".into(),
            ));
        }
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::RequestMultipathGroup { reply }
        })
        .await?
    }

    /// Authenticate and bond an already-established sibling QUIC connection onto this client's
    /// multipath group using a signed `OxMessage::MultipathJoin` packet.
    ///
    /// Returns the server-reported active path count on acceptance.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_sibling_path(
        &self,
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        path_id: PathId,
        group_id: MultipathGroupId,
        group_secret: [u8; 32],
        attempt_idx: u8,
    ) -> Result<u16> {
        self.attach_sibling_path_with_guard(
            conn,
            endpoint,
            adaptive_socket,
            path_id,
            group_id,
            group_secret,
            attempt_idx,
            None,
            false,
        )
        .await
    }

    /// Authenticate and bond an already-established sibling QUIC connection (UDP or TCP `QMUX`)
    /// onto this client's multipath group, keeping `extra_guard` alive until the sibling closes.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_sibling_path_with_guard(
        &self,
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        path_id: PathId,
        group_id: MultipathGroupId,
        group_secret: [u8; 32],
        attempt_idx: u8,
        extra_guard: Option<Arc<dyn Any + Send + Sync>>,
        is_tcp_companion: bool,
    ) -> Result<u16> {
        self.attach_sibling_path_with_meta(
            conn,
            endpoint,
            adaptive_socket,
            path_id,
            group_id,
            group_secret,
            attempt_idx,
            extra_guard,
            is_tcp_companion,
            None,
        )
        .await
    }
}
