//! Probe creation and outcome reporting for the automatic transport race.
use super::*;

pub(super) fn describe_routes(
    tcp_addr: SocketAddr,
    quic_addr: SocketAddr,
    params: &ConnectParams,
    run_second_udp: bool,
    allow_qmux: bool,
) {
    let qmux_desc = match (allow_qmux, params.tcp_companion) {
        (true, TcpCompanionMode::Yes) => {
            format!("{tcp_addr}, standby=1/max={}", params.tcp_companion_links.max(1))
        }
        (true, TcpCompanionMode::Auto) => {
            format!("{tcp_addr}, on-demand(0-idle)")
        }
        _ => "disabled".into(),
    };
    debug!(
        target: "oxssh_diag::d2",
        "Racing transports (Auto): UDP/QUIC ({}x -> {}), TCP QMUX ({}), TCP SSHv2 ({}).",
        if run_second_udp { 2 } else { 1 },
        quic_addr,
        qmux_desc,
        tcp_addr
    );
}

pub(in crate::racer) fn silent_udp_qmux_delay(connect_timeout: Duration) -> Duration {
    FAILOVER_STALL.min(connect_timeout / 2).max(Duration::from_millis(100))
}

pub(in crate::racer) fn initial_auto_tcp_fallback_delay(connect_timeout: Duration) -> Duration {
    connect_timeout.min(
        INITIAL_AUTO_TCP_FALLBACK_DELAY
            .min(connect_timeout / 3)
            .max(Duration::from_millis(50)),
    )
}

pub(in crate::racer) async fn await_opt_sleep(
    sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) {
    match sleep.as_mut() {
        Some(s) => s.await,
        None => std::future::pending::<()>().await,
    }
}

pub(in crate::racer) async fn await_opt_qmux(
    task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
) -> std::result::Result<Result<RawMuxQuicHandshake>, tokio::task::JoinError> {
    match task.as_mut() {
        Some(h) => h.await,
        None => std::future::pending().await,
    }
}

pub(in crate::racer) async fn await_opt_tcp<T>(
    task: &mut Option<tokio::task::JoinHandle<Result<T>>>,
) -> std::result::Result<Result<T>, tokio::task::JoinError> {
    match task.as_mut() {
        Some(h) => h.await,
        None => std::future::pending().await,
    }
}

pub(super) fn udp_tls(
    addr: SocketAddr,
    params: ConnectParams,
) -> impl Future<Output = Result<RawQuicHandshake>> {
    let alpns = vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()];
    dial_quic_tls_only(addr, params, alpns, false)
}

pub(in crate::racer) fn start_auto_qmux(
    addr: SocketAddr,
    params: &ConnectParams,
) -> tokio::task::JoinHandle<Result<RawMuxQuicHandshake>> {
    let params = params.clone();
    let links = params.tcp_companion_links.max(1);
    let alpns = vec![ALPN_OXSSH_V1.to_vec()];
    tokio::spawn(async move { dial_quic_over_mux_tls_only(addr, params, alpns, links).await })
}

pub(in crate::racer) fn start_raw_tcp_connect(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> tokio::task::JoinHandle<Result<TcpStream>> {
    tokio::spawn(async move {
        match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(e)) => Err(OxError::Io(e)),
            Err(_) => Err(OxError::Timeout(format!(
                "TCP connect to {addr} timed out"
            ))),
        }
    })
}

pub(in crate::racer) fn cancel_pending_tcp<T>(
    tcp_task: &mut Option<tokio::task::JoinHandle<Result<T>>>,
    tcp_raw_winner: &mut Option<T>,
    tcp_started: &mut bool,
    tcp_done: &mut bool,
) {
    let had_live_tcp = tcp_task.is_some() || tcp_raw_winner.is_some();
    if let Some(h) = tcp_task.take() {
        h.abort();
    }
    drop(tcp_raw_winner.take());
    if had_live_tcp {
        *tcp_started = false;
        *tcp_done = false;
    }
}

pub(in crate::racer) async fn complete_ssh2_primary(
    stream: TcpStream,
    params: &ConnectParams,
) -> Result<Ssh2Client> {
    let peer_addr = stream.peer_addr().ok();
    let _ = stream.set_nodelay(true);
    let (mut client, _summary) = Ssh2Client::connect_stream_and_authenticate(
        stream,
        params.build_ssh2_client_config(),
        &params.auth.to_ssh2_auth_config(),
    )
    .await?;
    if let Some(peer) = peer_addr {
        client = client.with_peer_addr(peer);
    }
    Ok(client)
}

pub(super) fn abort_qmux_state(
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
) {
    if let Some(raw) = qmux_raw_winner.take() {
        raw.conn.close(0u32.into(), b"handshake aborted");
    }
    if let Some(h) = qmux_task.take() {
        h.abort();
    }
}

pub(super) fn log_udp_tls_outcome(
    result: Result<RawQuicHandshake>,
    attempt: u8,
    addr: SocketAddr,
    started: tokio::time::Instant,
    best_err: &mut Option<OxError>,
) -> Result<Option<RawQuicHandshake>> {
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    match result {
        Ok(raw) => {
            debug!(
                target: "oxssh_diag::d2",
                "Race UDP/QUIC #{attempt} ({addr}) TLS ready in {elapsed_ms:.1}ms; authenticating primary."
            );
            Ok(Some(raw))
        }
        Err(e) => {
            debug!(
                target: "oxssh_diag::d2",
                "Race attempt UDP/QUIC #{attempt} ({addr}) TLS failed in {elapsed_ms:.1}ms: {e}"
            );
            let fatal = matches!(e, OxError::HostKeyMismatch(_));
            *best_err = merge_race_error(best_err.take(), e);
            if fatal {
                Err(best_err.take().unwrap())
            } else {
                Ok(None)
            }
        }
    }
}

pub(super) async fn promote_qmux_primary(
    raw_mux: RawMuxQuicHandshake,
    params: &mut ConnectParams,
    handshake_id: HandshakeId,
    best_err: &mut Option<OxError>,
) -> Option<Result<RacedConnection>> {
    match complete_mux_quic_primary(raw_mux, params, handshake_id).await {
        Ok(conn) => {
            debug!(target: "oxssh_diag::d2", "Race winner: TCP QMUX succeeded.");
            Some(Ok(conn))
        }
        Err(e) => {
            let fatal = matches!(e, OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_));
            *best_err = merge_race_error(best_err.take(), e);
            fatal.then(|| Err(best_err.take().unwrap()))
        }
    }
}

pub(super) async fn promote_ssh2_primary(
    stream: TcpStream,
    params: &ConnectParams,
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
    best_err: &mut Option<OxError>,
) -> Option<Result<RacedConnection>> {
    match complete_ssh2_primary(stream, params).await {
        Ok(ssh2) => {
            debug!(target: "oxssh_diag::d2", "Race winner: TCP SSHv2 succeeded.");
            abort_qmux_state(qmux_raw_winner, qmux_task);
            Some(Ok(RacedConnection::Ssh2(ssh2)))
        }
        Err(e) => {
            let fatal = matches!(e, OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_));
            *best_err = merge_race_error(best_err.take(), e);
            if fatal {
                abort_qmux_state(qmux_raw_winner, qmux_task);
                Some(Err(best_err.take().unwrap()))
            } else {
                None
            }
        }
    }
}
