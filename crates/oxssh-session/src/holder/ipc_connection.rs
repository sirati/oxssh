use super::*;

pub(super) async fn handle_ipc_connection(
    mut stream: LocalIpcStream,
    handle: SessionHolderHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut reader = CancelSafeFrameBuf::new();

    // Unattached phase: serve QuerySummary / Terminate or transition into Attach.
    let mut attachment = loop {
        let Some(msg) = reader.read_next::<IpcClientMsg>(&mut stream).await? else {
            return Ok(());
        };
        match msg {
            IpcClientMsg::QuerySummary => match handle.info().await {
                Ok(mut info) => {
                    let summary = match info.owner.take() {
                        Some(owner) => IpcServerMsg::OwnedSummary(info, owner),
                        None => IpcServerMsg::Summary(info),
                    };
                    write_ipc_msg(&mut stream, &summary).await?;
                }
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                    return Ok(());
                }
            },
            IpcClientMsg::QuerySnapshot => match handle.snapshot_terminal().await {
                Ok(snap) => write_ipc_msg(&mut stream, &IpcServerMsg::Snapshot(snap)).await?,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                    return Ok(());
                }
            },
            IpcClientMsg::VerifySecret { resume_secret } => {
                match handle.verify_resume_secret(resume_secret).await {
                    Ok(valid) => {
                        write_ipc_msg(&mut stream, &IpcServerMsg::SecretVerified(valid)).await?;
                    }
                    Err(err) => {
                        let (kind, message) = ox_error_to_ipc(err);
                        write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                        return Ok(());
                    }
                }
            }
            IpcClientMsg::Terminate { request_id } => {
                let result = match handle.terminate().await {
                    Ok(()) => IpcReplyPayload::Ok,
                    Err(err) => {
                        let (kind, message) = ox_error_to_ipc(err);
                        IpcReplyPayload::Err { kind, message }
                    }
                };
                let _ =
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await;
                return Ok(());
            }
            IpcClientMsg::Attach {
                auth,
                last_acked_offset,
            } => match handle.attach(auth, last_acked_offset).await {
                Ok(att) => break att,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                    return Ok(());
                }
            },
            _ => {
                write_ipc_msg(
                    &mut stream,
                    &IpcServerMsg::Error {
                        kind: IpcErrorKind::Protocol,
                        message: "unexpected IPC command before Attach".to_owned(),
                    },
                )
                .await?;
                return Ok(());
            }
        }
    };

    send_replay(&mut stream, &mut attachment).await?;

    // Attached phase: bidirectional cancel-safe pump (zero locks, zero stream split).
    loop {
        while let Some(msg) = reader.try_decode::<IpcClientMsg>()? {
            match msg {
                IpcClientMsg::Input {
                    request_id,
                    seq,
                    payload,
                } => {
                    let result = match attachment.send_input(seq, payload).await {
                        Ok(accepted) => IpcReplyPayload::InputAccepted(accepted),
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::RawInput {
                    request_id,
                    payload,
                } => {
                    let result = match attachment.send_raw_pty_input(payload).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::SetScreenDiff {
                    request_id,
                    enabled,
                    request_full_resync,
                } => {
                    let result = match attachment
                        .set_screen_diff(enabled, request_full_resync)
                        .await
                    {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::SetProbeSuppression { request_id, active } => {
                    let result = match attachment.set_probe_suppression(active).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::ForegroundProcessInfo { request_id } => {
                    let result = match attachment.foreground_process_info().await {
                        Ok(info) => IpcReplyPayload::ForegroundProcess(info),
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::SnapshotTerminal { request_id } => {
                    let result = match attachment.snapshot_terminal().await {
                        Ok(snap) => IpcReplyPayload::Snapshot(snap),
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Ack {
                    request_id,
                    acked_offset,
                } => {
                    let result = match attachment.send_ack(acked_offset).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Resize { request_id, size } => {
                    let result = match attachment.resize(size).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Signal { request_id, signal } => {
                    let result = match attachment.send_signal(&signal).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Detach { request_id } => {
                    let _ = attachment.detach().await;
                    let _ = write_ipc_msg(
                        &mut stream,
                        &IpcServerMsg::Reply {
                            request_id,
                            result: IpcReplyPayload::Ok,
                        },
                    )
                    .await;
                    return Ok(());
                }
                IpcClientMsg::Terminate { request_id } => {
                    let result = match attachment.terminate().await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    let _ = write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result })
                        .await;
                    return Ok(());
                }
                IpcClientMsg::QuerySummary => {
                    if let Ok(info) = handle.info().await {
                        write_ipc_msg(&mut stream, &IpcServerMsg::Summary(info)).await?;
                    }
                }
                IpcClientMsg::QuerySnapshot => {
                    if let Ok(snap) = handle.snapshot_terminal().await {
                        write_ipc_msg(&mut stream, &IpcServerMsg::Snapshot(snap)).await?;
                    }
                }
                IpcClientMsg::VerifySecret { resume_secret } => {
                    if let Ok(valid) = handle.verify_resume_secret(resume_secret).await {
                        write_ipc_msg(&mut stream, &IpcServerMsg::SecretVerified(valid)).await?;
                    }
                }
                IpcClientMsg::Attach { .. } => {
                    write_ipc_msg(
                        &mut stream,
                        &IpcServerMsg::Error {
                            kind: IpcErrorKind::Protocol,
                            message: "already attached on this IPC connection".to_owned(),
                        },
                    )
                    .await?;
                }
                other => {
                    let _ = handle_ipc_nested_cmd(other, &attachment, &mut stream).await?;
                }
            }
        }

        tokio::select! {
            read_res = stream.read_buf(&mut reader.buf) => {
                let n = read_res?;
                if n == 0 {
                    // Client disconnected; dropping `attachment` detaches cleanly.
                    break;
                }
            }
            ev = attachment.recv_live_event() => {
                match ev {
                    Some(event) => {
                        write_ipc_msg(&mut stream, &IpcServerMsg::Event(event)).await?;
                    }
                    None => {
                        break;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    Ok(())
}
