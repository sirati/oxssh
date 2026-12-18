use super::*;

pub(super) fn set_stream_priority(send: &quinn::SendStream, priority: StreamPriority) {
    let _ = send.set_priority(priority.as_i32());
}

pub(super) fn map_write_err(e: quinn::WriteError) -> OxError {
    OxError::Transport(format!("QUIC stream write failed: {e}"))
}

/// A peer predating the append-only extension tags resets only this bi-stream.
pub(super) async fn probe_extensions(
    send: &mut (impl AsyncWrite + Unpin),
    recv: &mut (impl AsyncRead + Unpin),
    requested: &[&str],
) -> NegotiatedExtensions {
    use tokio::io::AsyncWriteExt;
    let req = OxMessage::ExtensionNegotiate {
        extensions: requested.iter().map(|s| (*s).to_owned()).collect(),
    };
    if write_message(send, &req).await.is_err() || send.shutdown().await.is_err() {
        return NegotiatedExtensions::default();
    }
    let Ok(OxMessage::ExtensionNegotiateReply {
        mut supported,
        bulk_grant,
    }) = read_message(recv).await
    else {
        return NegotiatedExtensions::default();
    };
    supported.retain(|ext| requested.contains(&ext.as_str()));
    let bulk_grant = bulk_grant.filter(|_| supported.iter().any(|e| e == EXT_BULK_TRANSPORT_V1));
    NegotiatedExtensions {
        supported,
        bulk_grant,
    }
}
