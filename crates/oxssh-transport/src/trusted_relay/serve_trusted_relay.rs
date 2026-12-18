use super::*;

/// Only invoke after applying login, PermitBulkRelay and target forwarding policy.
/// A zero budget rejects the request without initiating DNS or network access.
pub async fn serve_trusted_relay(event: OxServerEvent, limit: u64) -> Result<()> {
    let OxServerEvent::TrustedRelayOpen {
        conn,
        target_host,
        target_port,
        ticket,
        custody_ram_bytes,
        mut send,
        ..
    } = event
    else {
        return Err(OxError::Protocol("expected relay open".into()));
    };
    let grant = limit.min(custody_ram_bytes);
    let reservation = Reservation::take(&conn.relay_bytes, grant, limit);
    let allowed = reservation.is_some()
        && conn.scoped_session_id.is_none()
        && ticket.len() == 98
        && ticket[0] <= 20
        && ticket[1] <= 1;
    let setup = async {
        if !allowed {
            return Err(OxError::PermissionDenied("relay denied".into()));
        }
        let leg = conn
            .relay_registry
            .register(ticket[66..].try_into().unwrap())
            .await?;
        let downstream = downstream(&target_host, target_port, &ticket).await?;
        Ok((leg, downstream))
    };
    let result = tokio::time::timeout(DIAL, setup)
        .await
        .unwrap_or_else(|_| Err(OxError::Timeout("relay downstream".into())));
    write_message(
        &mut send,
        &OxMessage::TrustedRelayAck {
            accepted: result.is_ok(),
            custody_ram_bytes: if result.is_ok() { grant } else { 0 },
            message: if result.is_ok() {
                "ready"
            } else {
                "relay unavailable"
            }
            .into(),
        },
    )
    .await?;
    let _ = send.finish();
    let (mut leg, (down, group)) = result?;
    tokio::time::timeout(DIAL, leg.changed())
        .await
        .map_err(|_| OxError::Timeout("relay upstream".into()))?
        .map_err(|_| OxError::Transport("relay closed".into()))?;
    let up = leg
        .borrow()
        .clone()
        .ok_or_else(|| OxError::Transport("relay unavailable".into()))?;
    tokio::select! {
        _=conn.connection().closed()=>Ok(()),
        result=crate::bulk_sidecar::bridge(up,down,grant as usize,group.as_ref().map(|(_,pool)|pool.clone()),None)=>result.map(|_|()),
    }
}
