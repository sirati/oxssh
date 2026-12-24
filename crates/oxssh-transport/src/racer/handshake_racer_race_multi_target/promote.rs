//! Single-winner authentication promotions for multi-target transport races.
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn record_err(
    err: OxError,
    replay_is_fatal: bool,
    best_err: &mut Option<OxError>,
    cancel_tls_tx: &watch::Sender<bool>,
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
    tcp_task: &mut Option<tokio::task::JoinHandle<Result<(SocketAddr, TcpStream)>>>,
    tcp_raw_winner: &mut Option<(SocketAddr, TcpStream)>,
) -> Option<OxError> {
    let fatal = matches!(err, OxError::HostKeyMismatch(_))
        || (replay_is_fatal && matches!(err, OxError::ReplayRejected(_)));
    *best_err = merge_race_error(best_err.take(), err);
    if fatal {
        candidates::cleanup_losers(
            cancel_tls_tx,
            qmux_raw_winner,
            qmux_task,
            tcp_task,
            tcp_raw_winner,
        );
        best_err.take()
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn promote_qmux_primary(
    raw_mux: RawMuxQuicHandshake,
    params: &mut ConnectParams,
    handshake_id: HandshakeId,
    cancel_tls_tx: &watch::Sender<bool>,
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
    tcp_task: &mut Option<tokio::task::JoinHandle<Result<(SocketAddr, TcpStream)>>>,
    tcp_raw_winner: &mut Option<(SocketAddr, TcpStream)>,
    best_err: &mut Option<OxError>,
) -> Option<Result<RacedConnection>> {
    match complete_mux_quic_primary(raw_mux, params, handshake_id).await {
        Ok(conn) => {
            candidates::cleanup_losers(
                cancel_tls_tx,
                qmux_raw_winner,
                qmux_task,
                tcp_task,
                tcp_raw_winner,
            );
            Some(Ok(conn))
        }
        Err(e) => {
            let fatal = matches!(e, OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_));
            *best_err = merge_race_error(best_err.take(), e);
            if fatal {
                candidates::cleanup_losers(
                    cancel_tls_tx,
                    qmux_raw_winner,
                    qmux_task,
                    tcp_task,
                    tcp_raw_winner,
                );
                Some(Err(best_err.take().unwrap()))
            } else {
                None
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn promote_ssh2_primary(
    dialed_addr: SocketAddr,
    stream: TcpStream,
    params: &ConnectParams,
    cancel_tls_tx: &watch::Sender<bool>,
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
    tcp_task: &mut Option<tokio::task::JoinHandle<Result<(SocketAddr, TcpStream)>>>,
    tcp_raw_winner: &mut Option<(SocketAddr, TcpStream)>,
    remaining_tcp_addrs: &mut Vec<SocketAddr>,
    tcp_started: &mut bool,
    tcp_done: &mut bool,
    best_err: &mut Option<OxError>,
) -> Option<Result<RacedConnection>> {
    match complete_ssh2_primary(stream, params).await {
        Ok(ssh2) => {
            candidates::cleanup_losers(
                cancel_tls_tx,
                qmux_raw_winner,
                qmux_task,
                tcp_task,
                tcp_raw_winner,
            );
            Some(Ok(RacedConnection::Ssh2(ssh2)))
        }
        Err(e) => {
            let fatal = matches!(e, OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_));
            *best_err = merge_race_error(best_err.take(), e);
            if fatal {
                candidates::cleanup_losers(
                    cancel_tls_tx,
                    qmux_raw_winner,
                    qmux_task,
                    tcp_task,
                    tcp_raw_winner,
                );
                return Some(Err(best_err.take().unwrap()));
            }
            remaining_tcp_addrs.retain(|a| *a != dialed_addr);
            if !remaining_tcp_addrs.is_empty() {
                *tcp_started = false;
                *tcp_done = false;
            } else {
                *tcp_done = true;
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn promote_ssh2_primary_removes_dialed_addr_on_peer_mismatch_and_rst() {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let bound_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            drop(stream);
        });

        let stream = TcpStream::connect(bound_addr).await.unwrap();
        accept_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Dialed 0.0.0.0:<port> differs from stream.peer_addr() (127.0.0.1:<port>) and peer sent RST.
        let dialed_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, bound_addr.port()));
        let fallback_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, bound_addr.port().wrapping_add(1).max(1)));
        let mut remaining = vec![dialed_addr, fallback_addr];
        let mut params = ConnectParams::new("localhost", bound_addr.port(), UnifiedAuthConfig::new("alice"));
        params.connect_timeout = Duration::from_secs(2);
        let (cancel_tls_tx, _cancel_tls_rx) = watch::channel(false);
        let mut qmux_raw = None;
        let mut qmux_task = None;
        let mut tcp_task = None;
        let mut tcp_raw = None;
        let mut tcp_started = true;
        let mut tcp_done = true;
        let mut best_err = None;

        let res = promote_ssh2_primary(
            dialed_addr,
            stream,
            &params,
            &cancel_tls_tx,
            &mut qmux_raw,
            &mut qmux_task,
            &mut tcp_task,
            &mut tcp_raw,
            &mut remaining,
            &mut tcp_started,
            &mut tcp_done,
            &mut best_err,
        )
        .await;

        assert!(res.is_none());
        assert_eq!(remaining, vec![fallback_addr]);
        assert!(!tcp_started);
        assert!(!tcp_done);
        assert!(best_err.is_some());
    }
}
