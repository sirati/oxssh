use super::*;

/// Open the outbound HTTP/3 control stream (sending `SETTINGS` and keeping the stream open)
/// and spawn the inbound unidirectional stream acceptor that parses the peer's `SETTINGS`.
pub async fn start_h3_control(
    conn: &quinn::Connection,
    local_settings: LocalH3Settings,
) -> Result<H3ControlHandle> {
    let init_bytes = encode_control_stream_init(&local_settings)?;
    let mut ctrl_send = conn
        .open_uni()
        .await
        .map_err(|e| OxError::Transport(format!("failed to open HTTP/3 control stream: {e}")))?;
    ctrl_send
        .write_all(&init_bytes)
        .await
        .map_err(|e| OxError::Transport(format!("failed to send HTTP/3 SETTINGS: {e}")))?;

    let (shutdown_tx, mut shutdown_rx_out) = watch::channel(false);
    let mut shutdown_rx_in = shutdown_tx.subscribe();
    let (settings_tx, peer_settings_rx) = watch::channel(None);

    // Keep the outbound HTTP/3 control stream open for the lifetime of the connection
    // (RFC 9114 Section 6.2.1: closing it triggers H3_CLOSED_CRITICAL_STREAM).
    let conn_out = conn.clone();
    tokio::spawn(async move {
        let _keep_open = ctrl_send;
        tokio::select! {
            _ = conn_out.closed() => {}
            _ = shutdown_rx_out.changed() => {}
        }
    });

    // Accept inbound unidirectional HTTP/3 streams (control, QPACK encoder/decoder, GREASE).
    let conn_in = conn.clone();
    tokio::spawn(async move {
        let mut saw_control = false;
        loop {
            let mut recv = tokio::select! {
                _ = shutdown_rx_in.changed() => break,
                res = conn_in.accept_uni() => match res {
                    Ok(s) => s,
                    Err(_) => break,
                },
            };

            let Ok(Some(stream_type)) = read_varint_async(&mut recv).await else {
                continue;
            };

            match stream_type {
                H3_STREAM_TYPE_CONTROL => {
                    if saw_control {
                        conn_in.close(
                            quinn::VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                            b"duplicate control stream",
                        );
                        break;
                    }
                    saw_control = true;
                    let tx = settings_tx.clone();
                    let conn_ctrl = conn_in.clone();
                    let mut stop_ctrl = shutdown_rx_in.clone();
                    tokio::spawn(async move {
                        if let Err(err) =
                            drive_inbound_control_stream(&mut recv, &tx, &mut stop_ctrl).await
                        {
                            tracing::debug!(error = %err, "HTTP/3 inbound control stream ended");
                            conn_ctrl.close(
                                quinn::VarInt::from_u32(H3_SETTINGS_ERROR),
                                b"invalid control stream",
                            );
                        }
                    });
                }
                H3_STREAM_TYPE_QPACK_ENCODER | H3_STREAM_TYPE_QPACK_DECODER => {
                    // RFC 9204 Section 4.2: keep QPACK streams open; drain any harmless traffic.
                    let mut stop_qpack = shutdown_rx_in.clone();
                    tokio::spawn(async move {
                        let mut scratch = [0u8; 256];
                        loop {
                            tokio::select! {
                                _ = stop_qpack.changed() => break,
                                res = recv.read(&mut scratch) => match res {
                                    Ok(Some(0)) | Ok(None) | Err(_) => break,
                                    Ok(Some(_)) => {}
                                }
                            }
                        }
                    });
                }
                _ => {
                    // Ignore unknown/GREASE unidirectional streams (RFC 9114 Section 6.2).
                    let _ = recv.stop(quinn::VarInt::from_u32(H3_NO_ERROR));
                }
            }
        }
    });

    Ok(H3ControlHandle {
        peer_settings_rx,
        shutdown_tx,
    })
}

pub(super) async fn drive_inbound_control_stream(
    recv: &mut quinn::RecvStream,
    settings_tx: &watch::Sender<Option<PeerH3Settings>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let first_type = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(()),
        r = read_varint_required(recv) => r?,
    };
    if first_type != H3_FRAME_SETTINGS {
        return Err(OxError::Protocol(format!(
            "expected HTTP/3 SETTINGS frame (0x04) first on control stream, got 0x{first_type:x}"
        )));
    }
    let raw_len = read_varint_required(recv).await?;
    let len = check_wire_len(raw_len, MAX_SKIP_FRAME_BYTES)?;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 SETTINGS payload: {e}")))?;

    let settings = decode_settings_payload(&payload)?;
    let _ = settings_tx.send(Some(settings));

    // Keep reading subsequent frames on the control stream until EOF or shutdown.
    loop {
        let frame_type = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            r = read_varint_async(recv) => match r? {
                Some(ft) => ft,
                None => return Ok(()),
            },
        };
        let frame_len = read_varint_required(recv).await?;
        let skip_len = check_wire_len(frame_len, MAX_SKIP_FRAME_BYTES)?;
        let mut buf = vec![0u8; skip_len];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 control frame: {e}")))?;

        if frame_type == H3_FRAME_GOAWAY {
            tracing::debug!("received HTTP/3 GOAWAY on control stream");
        }
    }
}

// ============================================================================
// HTTP/3 Request / Response Frame Helpers (HEADERS & DATA)
// ============================================================================

/// Parsed HTTP/3 Extended CONNECT request.
#[derive(Clone)]
pub struct ExtendedConnectRequest {
    pub method: String,
    pub protocol: Option<String>,
    pub scheme: Option<String>,
    pub authority: String,
    pub path: String,
    pub headers: HeaderMap,
}

impl std::fmt::Debug for ExtendedConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtendedConnectRequest")
            .field("method", &self.method)
            .field("protocol", &self.protocol)
            .field("path", &"[REDACTED]")
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}
