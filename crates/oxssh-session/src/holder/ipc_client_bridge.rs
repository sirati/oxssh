use super::*;

pub(super) async fn run_ipc_client_bridge(
    mut stream: LocalIpcStream,
    mut reader: CancelSafeFrameBuf,
    mut cmd_rx: mpsc::Receiver<IpcAttachmentCmd>,
    events_tx: mpsc::Sender<SessionEvent>,
) {
    let mut next_req_id: u64 = 1;
    let mut pending: HashMap<u64, PendingIpcReply> = HashMap::new();

    loop {
        let mut decode_err = false;
        while let Ok(Some(msg)) = reader.try_decode::<IpcServerMsg>() {
            match msg {
                IpcServerMsg::Event(ev) => {
                    if events_tx.send(ev).await.is_err() {
                        return;
                    }
                }
                IpcServerMsg::Reply { request_id, result } => {
                    if let Some(waiter) = pending.remove(&request_id) {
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
                            (PendingIpcReply::Unit(tx), IpcReplyPayload::Err { kind, message }) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (PendingIpcReply::Bool(tx), IpcReplyPayload::Err { kind, message }) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (
                                PendingIpcReply::Snapshot(tx),
                                IpcReplyPayload::Err { kind, message },
                            ) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (
                                PendingIpcReply::ForegroundProcess(tx),
                                IpcReplyPayload::Err { kind, message },
                            ) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (PendingIpcReply::Unit(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                            (PendingIpcReply::Bool(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                            (PendingIpcReply::Snapshot(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                            (PendingIpcReply::ForegroundProcess(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                        }
                    }
                }
                IpcServerMsg::Error { .. }
                | IpcServerMsg::Summary(_)
                | IpcServerMsg::OwnedSummary(..)
                | IpcServerMsg::Snapshot(_)
                | IpcServerMsg::SecretVerified(_)
                | IpcServerMsg::AttachedHeader { .. }
                | IpcServerMsg::ReplayChunk(_) => {
                    decode_err = true;
                    break;
                }
            }
        }
        if decode_err {
            break;
        }

        tokio::select! {
            read_res = stream.read_buf(&mut reader.buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                match cmd {
                    IpcAttachmentCmd::DropDetach => {
                        let _ = write_ipc_msg(&mut stream, &IpcClientMsg::Detach { request_id: 0 }).await;
                        break;
                    }
                    IpcAttachmentCmd::Input { seq, payload, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Bool(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Input { request_id: id, seq, payload }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::RawInput { payload, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::RawInput { request_id: id, payload }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::SetScreenDiff {
                        enabled,
                        request_full_resync,
                        reply,
                    } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(
                            &mut stream,
                            &IpcClientMsg::SetScreenDiff {
                                request_id: id,
                                enabled,
                                request_full_resync,
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    IpcAttachmentCmd::SetProbeSuppression { active, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(
                            &mut stream,
                            &IpcClientMsg::SetProbeSuppression {
                                request_id: id,
                                active,
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    IpcAttachmentCmd::ForegroundProcessInfo { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::ForegroundProcess(reply));
                        if write_ipc_msg(
                            &mut stream,
                            &IpcClientMsg::ForegroundProcessInfo { request_id: id },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    IpcAttachmentCmd::SnapshotTerminal { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Snapshot(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::SnapshotTerminal { request_id: id }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Ack { acked_offset, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Ack { request_id: id, acked_offset }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Resize { size, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Resize { request_id: id, size }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Signal { signal, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Signal { request_id: id, signal }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Detach { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        let _ = write_ipc_msg(&mut stream, &IpcClientMsg::Detach { request_id: id }).await;
                    }
                    IpcAttachmentCmd::Terminate { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        let _ = write_ipc_msg(&mut stream, &IpcClientMsg::Terminate { request_id: id }).await;
                    }
                }
            }
        }
    }

    // Complete any in-flight callers cleanly if the IPC link closed.
    for (_, waiter) in pending {
        let err = OxError::ActorClosed("session IPC connection closed".to_owned());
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
        }
    }
}
