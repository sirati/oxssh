//! Probe creation and outcome reporting for the automatic transport race.
use super::*;

pub(super) fn describe_routes(
    tcp_addr: SocketAddr,
    quic_addr: SocketAddr,
    params: &ConnectParams,
    run_second_udp: bool,
    enable_qmux: bool,
) {
    debug!(
        target: "oxssh_diag::d2",
        "Racing transports (Auto): UDP/QUIC ({}x -> {}), TCP QMUX ({}), TCP SSHv2 ({}).",
        if run_second_udp { 2 } else { 1 },
        quic_addr,
        if enable_qmux {
            format!("{tcp_addr}, links={}", params.tcp_companion_links.max(1))
        } else {
            "disabled".into()
        },
        tcp_addr
    );
}

pub(super) fn udp(
    addr: SocketAddr,
    params: ConnectParams,
    handshake_id: HandshakeId,
    attempt: u8,
) -> impl Future<Output = Result<RacedConnection>> {
    let alpns = vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()];
    dial_quic_attempt(addr, params, handshake_id, attempt, alpns, false)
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

pub(super) fn udp_outcome(
    result: Result<RacedConnection>,
    attempt: u8,
    addr: SocketAddr,
    started: tokio::time::Instant,
    best_err: &mut Option<OxError>,
) -> Option<RacedConnection> {
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    match result {
        Ok(conn) => {
            debug!(
                target: "oxssh_diag::d2",
                "Race winner: UDP/QUIC #{attempt} ({addr}) succeeded in {elapsed_ms:.1}ms."
            );
            Some(conn)
        }
        Err(e) => {
            debug!(
                target: "oxssh_diag::d2",
                "Race attempt UDP/QUIC #{attempt} ({addr}) failed in {elapsed_ms:.1}ms: {e}"
            );
            *best_err = merge_race_error(best_err.take(), e);
            None
        }
    }
}
