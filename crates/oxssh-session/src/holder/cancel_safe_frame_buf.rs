use super::*;

impl Drop for SessionAttachment {
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                let _ = tx.try_send(HolderCmd::Detach {
                    client_id: *client_id,
                    reply: None,
                });
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                let _ = cmd_tx.try_send(IpcAttachmentCmd::DropDetach);
            }
        }
    }
}

pub(super) fn ox_error_to_ipc(err: OxError) -> (IpcErrorKind, String) {
    let msg = err.to_string();
    let kind = match err {
        OxError::AuthFailed(_) => IpcErrorKind::AuthFailed,
        OxError::SessionNotFound(_) => IpcErrorKind::SessionNotFound,
        OxError::PermissionDenied(_) => IpcErrorKind::PermissionDenied,
        OxError::Unsupported(_) => IpcErrorKind::Unsupported,
        OxError::Io(_) => IpcErrorKind::Io,
        _ => IpcErrorKind::Protocol,
    };
    (kind, msg)
}

pub(super) fn ipc_to_ox_error(kind: IpcErrorKind, message: String) -> OxError {
    match kind {
        IpcErrorKind::AuthFailed => OxError::AuthFailed(message),
        IpcErrorKind::SessionNotFound => OxError::SessionNotFound(message),
        IpcErrorKind::PermissionDenied => OxError::PermissionDenied(message),
        IpcErrorKind::Unsupported => OxError::Unsupported(message),
        IpcErrorKind::Io => OxError::Io(std::io::Error::other(message)),
        IpcErrorKind::Protocol => OxError::Protocol(message),
    }
}

impl CancelSafeFrameBuf {
    pub(super) fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    pub(super) fn try_decode<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: len,
                max: MAX_FRAME_BYTES,
            });
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let _hdr = self.buf.split_to(4);
        let payload = self.buf.split_to(len);
        let msg = decode_payload(&payload)?;
        Ok(Some(msg))
    }

    pub(super) async fn read_next<T: DeserializeOwned>(
        &mut self,
        stream: &mut LocalIpcStream,
    ) -> Result<Option<T>> {
        loop {
            if let Some(msg) = self.try_decode::<T>()? {
                return Ok(Some(msg));
            }
            let n = stream.read_buf(&mut self.buf).await?;
            if n == 0 {
                return Ok(None);
            }
        }
    }
}

pub(super) async fn write_ipc_msg<T: Serialize>(
    stream: &mut LocalIpcStream,
    msg: &T,
) -> Result<()> {
    let payload = encode_payload(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

pub(super) async fn run_ipc_server(
    mut listener: LocalIpcListener,
    handle: SessionHolderHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        let h = handle.clone();
                        let s_rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_ipc_connection(stream, h, s_rx).await {
                                tracing::debug!(error = %err, "session IPC connection ended");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "session IPC accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
}
