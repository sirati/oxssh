use std::net::SocketAddr;
use std::sync::Arc;

use oxssh_config::ServerConfig;
use oxssh_core::{OxError, Result};
use tracing::info;

use super::order_listen_addrs;
use crate::privsep_ipc::PreboundListeners;

/// Open QUIC UDP endpoints for `--privsep-net-child`.
///
/// When `prebound` is `Some`, adopts the root-parent pre-bound UDP sockets without ever
/// calling `bind(2)` in the unprivileged child (critical for ports `< 1024` on macOS and
/// non-Linux Unix systems without `CAP_NET_BIND_SERVICE`).
pub(super) fn open_privsep_udp_endpoints(
    config: &ServerConfig,
    prebound: Option<PreboundListeners>,
    ep_cfg: &quinn::EndpointConfig,
    quic_srv_cfg: &quinn::ServerConfig,
) -> Result<(Vec<SocketAddr>, Vec<quinn::Endpoint>)> {
    let mut bound_addrs = Vec::new();
    let mut endpoints = Vec::new();

    if let Some(prebound) = prebound {
        for (_configured, expected_bound, std_udp) in prebound.into_udp_sockets() {
            let udp_sock = oxssh_transport::dual_listener::adopt_server_udp(std_udp)?;
            let local = udp_sock.local_addr().unwrap_or(expected_bound);
            let ep = quinn::Endpoint::new_with_abstract_socket(
                ep_cfg.clone(),
                Some(quic_srv_cfg.clone()),
                Arc::clone(&udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
                Arc::new(quinn::TokioRuntime),
            )?;
            bound_addrs.push(local);
            endpoints.push(ep);
        }
        if endpoints.is_empty() {
            return Err(OxError::Transport(
                "privsep net child received no pre-bound UDP sockets".into(),
            ));
        }
        info!(addrs = ?bound_addrs, "privsep net child adopted pre-bound UDP sockets");
        return Ok((bound_addrs, endpoints));
    }

    let mut last_err: Option<std::io::Error> = None;
    for addr in order_listen_addrs(&config.listen_addrs) {
        match oxssh_transport::dual_listener::bind_server_udp(addr, config.ipv6_only) {
            Ok(udp_sock) => {
                let local = udp_sock.local_addr().unwrap_or(addr);
                let ep = quinn::Endpoint::new_with_abstract_socket(
                    ep_cfg.clone(),
                    Some(quic_srv_cfg.clone()),
                    Arc::clone(&udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
                    Arc::new(quinn::TokioRuntime),
                )?;
                bound_addrs.push(local);
                endpoints.push(ep);
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }
    if endpoints.is_empty() {
        return Err(match last_err {
            Some(err) => OxError::Io(err),
            None => OxError::Transport("privsep net child failed to bind any UDP address".into()),
        });
    }
    info!(addrs = ?bound_addrs, "privsep net child bound UDP sockets");
    Ok((bound_addrs, endpoints))
}
