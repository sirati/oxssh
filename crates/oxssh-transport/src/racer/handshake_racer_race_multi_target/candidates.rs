//! Multi-target QUIC candidates before and after primary authentication.
use super::*;

type Candidate = (SocketAddr, Result<RawQuicHandshake>);

pub(super) fn start_tls(
    quic_addrs: Vec<SocketAddr>,
    params: &ConnectParams,
    alpn_protocols: &[Vec<u8>],
    enable_early_redundancy: bool,
    quic_tx: &mpsc::Sender<Candidate>,
    cancel_tls_rx: &watch::Receiver<bool>,
) {
    // Phase 1: Dial QUIC TLS handshakes concurrently across ALL resolved IPv4/IPv6/alt targets.
    // No ClientHello or SSH auth runs here -> ZERO duplicate 1Password / FIDO2 prompts!
    for addr in quic_addrs {
        let tx = quic_tx.clone();
        let p = params.clone();
        let alpns = alpn_protocols.to_vec();
        let mut cancel_rx = cancel_tls_rx.clone();
        tokio::spawn(async move {
            let res = tokio::select! {
                biased;
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        return;
                    }
                    Err(OxError::Transport("QUIC TLS dial cancelled".into()))
                }
                r = dial_quic_tls_only(addr, p, alpns, enable_early_redundancy) => r,
            };
            let _ = tx.send((addr, res)).await;
        });
    }
}

/// The authenticated primary either hands the remaining TLS attempts to the
/// bonding task or cancels them. The race loop no longer consumes this queue.
pub(super) async fn bond_siblings(
    client: &OxQuicClient,
    primary_addr: SocketAddr,
    total_quic: usize,
    params: &ConnectParams,
    quic_rx: mpsc::Receiver<Candidate>,
    cancel_tls_tx: watch::Sender<bool>,
) {
    // If multipath is enabled and negotiated, request a group on
    // the authenticated primary and bond any sibling QUIC endpoints
    // in a non-blocking background task!
    if total_quic >= 2
        && params.multipath_mode != MultipathMode::Off
        && client.capabilities().multipath
    {
        match client.request_multipath_group().await {
            Ok((group_id, group_secret, primary_path_id)) => {
                spawn_sibling_bonding_task(
                    client.clone(),
                    primary_addr,
                    group_id,
                    group_secret,
                    primary_path_id,
                    params.redundancy_mode,
                    params.connect_timeout.min(DEFAULT_SIBLING_BOND_WINDOW),
                    quic_rx,
                    cancel_tls_tx,
                );
            }
            Err(e) => {
                debug!(
                    error = %e,
                    "multipath group grant skipped; continuing single-path"
                );
                let _ = cancel_tls_tx.send(true);
            }
        }
    } else {
        let _ = cancel_tls_tx.send(true);
    }
}
