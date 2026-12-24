use super::*;

pub(super) async fn handle_ipc_nested_cmd(
    msg: IpcClientMsg,
    attachment: &SessionAttachment,
    stream: &mut LocalIpcStream,
) -> Result<bool> {
    match msg {
        IpcClientMsg::GetNestedState { request_id } => {
            let result = match attachment.get_nested_state().await {
                Ok(hops) => IpcReplyPayload::NestedState(hops),
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    IpcReplyPayload::Err { kind, message }
                }
            };
            write_ipc_msg(stream, &IpcServerMsg::Reply { request_id, result }).await?;
            Ok(true)
        }
        IpcClientMsg::SetNestedState { request_id, hops } => {
            let result = match attachment.set_nested_state(hops).await {
                Ok(()) => IpcReplyPayload::Ok,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    IpcReplyPayload::Err { kind, message }
                }
            };
            write_ipc_msg(stream, &IpcServerMsg::Reply { request_id, result }).await?;
            Ok(true)
        }
        IpcClientMsg::SendNestedReply {
            request_id,
            conn_id,
            payload,
        } => {
            let result = match attachment.send_nested_reply(conn_id, payload).await {
                Ok(()) => IpcReplyPayload::Ok,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    IpcReplyPayload::Err { kind, message }
                }
            };
            write_ipc_msg(stream, &IpcServerMsg::Reply { request_id, result }).await?;
            Ok(true)
        }
        IpcClientMsg::ReplayUnackedNestedBeacons { request_id } => {
            let result = match attachment.replay_unacked_nested_beacons().await {
                Ok(()) => IpcReplyPayload::Ok,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    IpcReplyPayload::Err { kind, message }
                }
            };
            write_ipc_msg(stream, &IpcServerMsg::Reply { request_id, result }).await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(super) async fn send_ipc_nested_cmd(
    cmd: IpcAttachmentCmd,
    next_req_id: &mut u64,
    pending: &mut HashMap<u64, PendingIpcReply>,
    stream: &mut LocalIpcStream,
) -> bool {
    let id = *next_req_id;
    *next_req_id = next_req_id.wrapping_add(1);
    let msg = match cmd {
        IpcAttachmentCmd::GetNestedState { reply } => {
            pending.insert(id, PendingIpcReply::NestedState(reply));
            IpcClientMsg::GetNestedState { request_id: id }
        }
        IpcAttachmentCmd::SetNestedState { hops, reply } => {
            pending.insert(id, PendingIpcReply::Unit(reply));
            IpcClientMsg::SetNestedState {
                request_id: id,
                hops,
            }
        }
        IpcAttachmentCmd::SendNestedReply {
            conn_id,
            payload,
            reply,
        } => {
            pending.insert(id, PendingIpcReply::Unit(reply));
            IpcClientMsg::SendNestedReply {
                request_id: id,
                conn_id,
                payload,
            }
        }
        IpcAttachmentCmd::ReplayUnackedNestedBeacons { reply } => {
            pending.insert(id, PendingIpcReply::Unit(reply));
            IpcClientMsg::ReplayUnackedNestedBeacons { request_id: id }
        }
        _ => return true,
    };
    write_ipc_msg(stream, &msg).await.is_ok()
}

pub(super) fn complete_pending_ipc_reply(waiter: PendingIpcReply, result: IpcReplyPayload) {
    match (waiter, result) {
        (PendingIpcReply::Unit(tx), IpcReplyPayload::Ok) => {
            let _ = tx.send(Ok(()));
        }
        (PendingIpcReply::Bool(tx), IpcReplyPayload::InputAccepted(acc)) => {
            let _ = tx.send(Ok(acc));
        }
        (PendingIpcReply::Snapshot(tx), IpcReplyPayload::Snapshot(snap)) => {
            let _ = tx.send(Ok(snap));
        }
        (
            PendingIpcReply::ForegroundProcess(tx),
            IpcReplyPayload::ForegroundProcess(info),
        ) => {
            let _ = tx.send(Ok(info));
        }
        (PendingIpcReply::NestedState(tx), IpcReplyPayload::NestedState(hops)) => {
            let _ = tx.send(Ok(hops));
        }
        (waiter, IpcReplyPayload::Err { kind, message }) => {
            fail_pending_ipc_reply(waiter, ipc_to_ox_error(kind, message));
        }
        (waiter, _) => {
            fail_pending_ipc_reply(waiter, OxError::Protocol("mismatched IPC reply type".to_owned()));
        }
    }
}

pub(super) fn fail_pending_ipc_reply(waiter: PendingIpcReply, err: OxError) {
    match waiter {
        PendingIpcReply::Unit(tx) => {
            let _ = tx.send(Err(err));
        }
        PendingIpcReply::Bool(tx) => {
            let _ = tx.send(Err(err));
        }
        PendingIpcReply::Snapshot(tx) => {
            let _ = tx.send(Err(err));
        }
        PendingIpcReply::ForegroundProcess(tx) => {
            let _ = tx.send(Err(err));
        }
        PendingIpcReply::NestedState(tx) => {
            let _ = tx.send(Err(err));
        }
    }
}
