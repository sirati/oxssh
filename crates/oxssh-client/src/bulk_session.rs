//! Negotiate before opening the session. Once the remote command starts, never
//! retry it on another transport as it may already have produced side effects.
use oxssh_core::{EXT_APP_TRANSPORT_V1, EXT_BULK_TRANSPORT_V1, EXT_SFTP_BULK_V1};
use oxssh_transport::{OxQuicClient, OxTransportKind};
use quinn_bulk::{BulkConfig, BulkSidecarDriver, DelayTargetMode, MemoryBudget, PathKind};

pub(crate) async fn prepare(
    client: &OxQuicClient,
    rich: bool,
    auto_sftp: bool,
    ram_mb: u32,
    require_pq: bool,
    interactive: bool,
) -> Option<(String, BulkSidecarDriver)> {
    let purpose = if rich {
        EXT_APP_TRANSPORT_V1
    } else if auto_sftp {
        if ram_mb < 2 || client.connection().rtt() < std::time::Duration::from_millis(100) {
            return None;
        }
        oxssh_core::EXT_SFTP_PIPELINE_V3
    } else {
        EXT_SFTP_BULK_V1
    };
    let extensions = client
        .negotiate_extensions(&[EXT_BULK_TRANSPORT_V1, purpose])
        .await
        .ok()?;
    if !extensions.supports(purpose) || !extensions.supports_bulk() {
        return None;
    }
    let grant = extensions.bulk_grant?;
    let bytes = (u64::from(ram_mb) << 20).min(grant.max_rx_ram_bytes);
    if bytes < 1 << 20 {
        return None;
    }
    let sidecar = client
        .open_bulk_sidecar_with_companion(&grant, bytes, interactive, require_pq, rich || !auto_sftp)
        .await
        .map_err(
            |error| tracing::debug!(%error, "using ordered session after sidecar setup failure"),
        )
        .ok()?;
    let config = BulkConfig {
        budget: MemoryBudget::new(bytes as usize, bytes as usize),
        rtt_hint: client.connection().rtt(),
        path_kind: match client.transport_kind() {
            OxTransportKind::TcpQmux => PathKind::ReliableUnderlayMux,
            OxTransportKind::DirectUdp => PathKind::DirectUdp,
        },
        delay_target_mode: if interactive {
            DelayTargetMode::InteractiveCoexistence
        } else {
            DelayTargetMode::Throughput
        },
        ..Default::default()
    };
    let name = oxssh_core::bulk_session_name(rich, &grant.grant_token[..16]);
    Some((name, sidecar.driver(config)))
}
