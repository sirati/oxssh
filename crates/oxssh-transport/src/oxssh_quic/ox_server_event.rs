use super::*;

/// Pluggable lock-free events emitted by [`OxQuicServer`] to its backend actor.
pub enum OxServerEvent {
    /// Pre-auth verification hook for `ZeroRttIntent::ResumeSession` / `AuthMethodPayload::SessionResume`
    /// when no synchronous/callback `OxResumeVerifier` is configured on [`OxServerAuth`].
    ///
    /// Always verifies the 256-bit `resume_secret` non-destructively (read-only) without attaching
    /// or disturbing any live client stream; the actual attachment is created exclusively when the
    /// authenticated client opens its `OxMessage::SessionResume` stream.
    ZeroRttResumeCheck {
        username: String,
        peer_addr: SocketAddr,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: Option<u64>,
        reply: oneshot::Sender<Option<AuthorizedPermissions>>,
    },
    /// Client authenticated (via 0-RTT or 1-RTT auth loop).
    Authenticated {
        conn: OxServerConnectionHandle,
        zero_rtt_fresh: Option<ZeroRttFreshInfo>,
        resumed_session: Option<SessionId>,
    },
    /// Client opened a new session stream. Backend should reply with `SessionOpened` on `send`.
    SessionOpen {
        conn: OxServerConnectionHandle,
        name: Option<String>,
        persist: bool,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Client resumed an existing session stream. Backend should reply with `SessionResumed` on `send`.
    SessionResume {
        conn: OxServerConnectionHandle,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Client requested a listing of its persistent sessions.
    SessionList {
        conn: OxServerConnectionHandle,
        reply: oneshot::Sender<Vec<SessionSummary>>,
    },
    /// Client requested ending a persistent session.
    SessionEnd {
        conn: OxServerConnectionHandle,
        session_id: SessionId,
    },
    /// Client requested direct TCP forwarding (`-L` / `-D` / ProxyJump TCP).
    DirectTcpOpen {
        conn: OxServerConnectionHandle,
        target_host: String,
        target_port: u16,
        origin_host: String,
        origin_port: u16,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested stdio forwarding (`-W`).
    StdioForwardOpen {
        conn: OxServerConnectionHandle,
        target_host: String,
        target_port: u16,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested remote TCP port forwarding (`-R`).
    ReverseTcpListen {
        conn: OxServerConnectionHandle,
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client cancelled remote TCP port forwarding.
    ReverseTcpCancel {
        conn: OxServerConnectionHandle,
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested direct UDP forwarding (`-L udp:...`).
    DirectUdpOpen {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        target_host: String,
        target_port: u16,
        responder: OxUdpChannelResponder,
    },
    /// Client requested remote UDP port forwarding (`-R udp:...`).
    ReverseUdpListen {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        bind_host: String,
        bind_port: u16,
        responder: OxUdpChannelResponder,
    },
    /// Client cancelled remote UDP port forwarding.
    ReverseUdpCancel {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested direct Unix domain socket forwarding.
    StreamLocalOpen {
        conn: OxServerConnectionHandle,
        socket_path: String,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested remote Unix domain socket forwarding.
    StreamLocalListen {
        conn: OxServerConnectionHandle,
        socket_path: String,
        bind_mask: u32,
        unlink: bool,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client cancelled remote Unix domain socket forwarding.
    StreamLocalCancel {
        conn: OxServerConnectionHandle,
        socket_path: String,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested SSH agent forwarding.
    AgentForwardRequest {
        conn: OxServerConnectionHandle,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested X11 forwarding.
    X11ForwardRequest {
        conn: OxServerConnectionHandle,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested TUN/TAP forwarding (`-w`).
    TunnelOpen {
        conn: OxServerConnectionHandle,
        mode: TunnelMode,
        unit: Option<u32>,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested QUIC-over-QUIC ProxyJump UDP relay (`-J`).
    ProxyJumpUdpOpen {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        target_host: String,
        target_port: u16,
        responder: OxUdpChannelResponder,
    },
    /// Authenticated client negotiated optional post-auth extensions (`"bulk-transport/1"`,
    /// `"app-transport/1"`, `"trusted-proxy/1"`).
    ExtensionNegotiate {
        conn: OxServerConnectionHandle,
        extensions: Vec<String>,
        reply: oneshot::Sender<ExtensionNegotiateAnswer>,
    },
    /// Authenticated `oxssh-bulk/1` sidecar QUIC connection cryptographically bound to
    /// primary connection `conn_id` via `HMAC(exporter_main, exporter_sidecar)`.
    BulkSidecarAttached {
        conn_id: OxConnectionId,
        username: String,
        group_id: [u8; 16],
        sidecar: crate::BulkSidecarServerHandle,
        max_rx_ram_bytes: u64,
    },
    /// Client opened an `OxAppTransport v1` rich transport stream (`mode = 1` SPLICE, `2` Deliver).
    RichTransportOpen {
        conn: OxServerConnectionHandle,
        mode: u8,
        max_rx_ram: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Client opened an opt-in `TrustedProxyJump` custody relay stream (`PermitBulkRelay` gated).
    TrustedRelayOpen {
        conn: OxServerConnectionHandle,
        transfer_id: u32,
        target_host: String,
        target_port: u16,
        ticket: Vec<u8>,
        custody_ram_bytes: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Authenticated client disconnected.
    Disconnected {
        conn_id: OxConnectionId,
        username: String,
        peer_addr: SocketAddr,
    },
}

/// Dedicated stream for forwarding opens, separate from the existing event API.
pub struct LeaseOpen {
    pub connection: OxConnectionId,
    pub transport_id: usize,
    pub request: oxssh_proto::ForwardLease,
    pub stream: OxByteStream,
}

impl OxServerConnectionHandle {
    /// Enable delivery only after the backend has accepted this account (or forward grant).
    pub fn enable_forward_leases(&self, tx: mpsc::Sender<LeaseOpen>) {
        if self.scoped_session_id.is_none() {
            self.lease_handler
                .send_replace(LeaseHandlerState::Enabled(tx));
        }
    }

    pub(super) async fn dispatch_lease(
        &self,
        request: oxssh_proto::ForwardLease,
        mut stream: OxByteStream,
    ) {
        // Authentication is delivered asynchronously and can race the first open.
        let mut rx = self.lease_handler.subscribe();
        let ready = tokio::time::timeout(
            Duration::from_secs(5),
            rx.wait_for(|state| !matches!(state, LeaseHandlerState::Pending)),
        )
        .await;
        let tx = match ready.ok().and_then(|r| r.ok()).map(|v| v.clone()) {
            Some(LeaseHandlerState::Enabled(tx)) => Some(tx),
            _ => None,
        };
        if let Some(tx) = tx {
            let _ = tx
                .send(LeaseOpen {
                    connection: self.conn_id,
                    transport_id: self.connection().stable_id(),
                    request,
                    stream,
                })
                .await;
            return;
        }
        let _ = write_message(
            &mut stream,
            &OxMessage::ChannelResponse {
                ok: false,
                bound_port: None,
                message: "forward unavailable".into(),
            },
        )
        .await;
    }
}
