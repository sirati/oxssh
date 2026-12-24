use super::*;

// Authenticate each connection before sending secrets or commands. The
// listener at a discovered path may have changed since the summary probe.
pub(super) async fn connect_holder(sock_path: &Path) -> Result<LocalIpcStream> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(sock_path)?;
        if !meta.file_type().is_socket() || meta.uid() != oxssh_platform::current_euid() {
            return Err(OxError::PermissionDenied("untrusted session socket".into()));
        }
    }
    let stream = LocalIpcStream::connect(sock_path).await?;
    #[cfg(unix)]
    stream.verify_peer_uid(oxssh_platform::current_euid())?;
    Ok(stream)
}

pub(super) async fn query_ipc_summary(sock_path: &Path) -> Result<SessionInfo> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::QuerySummary).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::Summary(info)) => Ok(info),
        Some(IpcServerMsg::OwnedSummary(mut info, owner)) => {
            info.owner = Some(owner);
            Ok(info)
        }
        Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to QuerySummary".to_owned(),
        )),
    }
}

pub(super) async fn verify_secret_via_ipc(
    sock_path: &Path,
    resume_secret: ResumeSecret,
) -> Result<bool> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::VerifySecret { resume_secret }).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::SecretVerified(valid)) => Ok(valid),
        Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to VerifySecret".to_owned(),
        )),
    }
}

pub(super) async fn query_ipc_snapshot(sock_path: &Path) -> Result<Option<ScreenSnapshot>> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::QuerySnapshot).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::Snapshot(snap)) => Ok(snap),
        Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to QuerySnapshot".to_owned(),
        )),
    }
}

pub(super) async fn terminate_via_ipc(sock_path: &Path) -> Result<()> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::Terminate { request_id: 1 }).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::Reply {
            result: IpcReplyPayload::Ok,
            ..
        })
        | None => Ok(()),
        Some(IpcServerMsg::Reply {
            result: IpcReplyPayload::Err { kind, message },
            ..
        })
        | Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to Terminate".to_owned(),
        )),
    }
}

pub(super) async fn attach_via_ipc(
    sock_path: &Path,
    auth: AttachAuth,
    last_acked_offset: u64,
) -> Result<SessionAttachment> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(
        &mut stream,
        &IpcClientMsg::Attach {
            auth,
            last_acked_offset,
        },
    )
    .await?;

    let mut reader = CancelSafeFrameBuf::new();
    let (
        session_id,
        replay_from_offset,
        truncated,
        last_input_seq,
        replay_count,
        already_exited,
        nested_sock_bound,
    ) = match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::AttachedHeader {
            session_id,
            replay_from_offset,
            truncated,
            last_input_seq,
            replay_chunk_count,
            already_exited,
            nested_sock_bound,
        }) => (
            session_id,
            replay_from_offset,
            truncated,
            last_input_seq,
            replay_chunk_count as usize,
            already_exited,
            nested_sock_bound,
        ),
            Some(IpcServerMsg::Error { kind, message }) => {
                return Err(ipc_to_ox_error(kind, message));
            }
            _ => {
                return Err(OxError::Protocol(
                    "unexpected IPC response to Attach".to_owned(),
                ));
            }
        };

    let mut replay_chunks = VecDeque::with_capacity(replay_count.min(1024));
    for _ in 0..replay_count {
        match reader.read_next::<IpcServerMsg>(&mut stream).await? {
            Some(IpcServerMsg::ReplayChunk(chunk)) => replay_chunks.push_back(chunk),
            Some(IpcServerMsg::Error { kind, message }) => {
                return Err(ipc_to_ox_error(kind, message));
            }
            _ => {
                return Err(OxError::Protocol(
                    "unexpected IPC frame during replay".to_owned(),
                ));
            }
        }
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<IpcAttachmentCmd>(128);
    let (events_tx, events_rx) = mpsc::channel::<SessionEvent>(512);

    tokio::spawn(run_ipc_client_bridge(stream, reader, cmd_rx, events_tx));

    Ok(SessionAttachment {
        session_id,
        replay_from_offset,
        truncated,
        last_input_seq,
        replay_queue: replay_chunks,
        pending_already_exited: already_exited,
        already_exited,
        events_rx,
        backend: AttachmentBackend::Ipc { cmd_tx },
        detached: false,
        nested_sock_bound,
    })
}
