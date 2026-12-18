use super::*;

pub(super) async fn handle_open_session<B: MuxBackend>(
    mut stream: IpcServerStream,
    actor_tx: mpsc::Sender<MasterCmd>,
    backend: B,
    mut params: SessionOpenParams,
) {
    let (session_id, mut force_exit_rx) =
        match ask(&actor_tx, |reply| MasterCmd::RegisterSession { reply }).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) | Err(err) => {
                let _ = write_response(
                    &mut stream,
                    &MuxResponse::Error {
                        message: err.to_string(),
                    },
                )
                .await;
                return;
            }
        };

    params.session_id = session_id;
    let guard = SessionGuard::new(session_id, actor_tx);

    let session_io = tokio::select! {
        biased;
        () = wait_watch_true(&mut force_exit_rx) => {
            let _ = write_response(
                &mut stream,
                &MuxResponse::Error {
                    message: "control master exiting".into(),
                },
            )
            .await;
            guard.finish().await;
            return;
        }
        res = backend.open_session(params) => match res {
            Ok(io) => io,
            Err(err) => {
                let _ = write_response(
                    &mut stream,
                    &MuxResponse::Error {
                        message: err.to_string(),
                    },
                )
                .await;
                guard.finish().await;
                return;
            }
        }
    };

    if *force_exit_rx.borrow() {
        let _ = session_io.input_tx.try_send(SessionInputEvent::Close);
        let _ = write_response(
            &mut stream,
            &MuxResponse::Error {
                message: "control master exiting".into(),
            },
        )
        .await;
        guard.finish().await;
        return;
    }

    if write_response(
        &mut stream,
        &MuxResponse::SessionOpened {
            session_id,
            rich_accepted: session_io.rich_accepted,
        },
    )
    .await
    .is_err()
    {
        let _ = session_io.input_tx.try_send(SessionInputEvent::Close);
        guard.finish().await;
        return;
    }

    let (mut ipc_read, mut ipc_write) = ipc::split_server_stream(stream);
    let BackendSessionIo {
        input_tx,
        mut output_rx,
        rich_accepted: _,
    } = session_io;

    let (client_gone_tx, mut client_gone_rx) = watch::channel(false);
    let (backend_done_tx, mut backend_done_rx) = watch::channel(false);

    let mut force_exit_c2b = force_exit_rx.clone();
    let mut force_exit_b2c = force_exit_rx;
    let input_tx_for_b2c = input_tx.clone();

    let client_to_backend = async move {
        loop {
            tokio::select! {
                biased;
                () = wait_watch_true(&mut force_exit_c2b) => {
                    let _ = input_tx.try_send(SessionInputEvent::Close);
                    break;
                }
                () = wait_watch_true(&mut backend_done_rx) => {
                    break;
                }
                res = read_client_frame_opt(&mut ipc_read) => {
                    match res {
                        Ok(Some(MuxClientFrame::Stdin(data))) => {
                            if input_tx.send(SessionInputEvent::Stdin(data)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::StdinEof)) => {
                            if input_tx.send(SessionInputEvent::StdinEof).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::Resize(size))) => {
                            if input_tx.send(SessionInputEvent::Resize(size)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::Signal(sig))) => {
                            if input_tx.send(SessionInputEvent::Signal(sig)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::Close)) | Ok(None) | Err(_) => {
                            let _ = input_tx.send(SessionInputEvent::Close).await;
                            let _ = client_gone_tx.send(true);
                            break;
                        }
                    }
                }
            }
        }
    };

    let backend_to_client = async move {
        loop {
            tokio::select! {
                biased;
                () = wait_watch_true(&mut force_exit_b2c) => {
                    let _ = write_server_frame(
                        &mut ipc_write,
                        &MuxServerFrame::Error {
                            message: "control master exiting".into(),
                        },
                    )
                    .await;
                    break;
                }
                () = wait_watch_true(&mut client_gone_rx) => {
                    break;
                }
                ev = output_rx.recv() => {
                    let (frame, terminal) = match ev {
                        Some(SessionOutputEvent::Stdout(data)) => (MuxServerFrame::Stdout(data), false),
                        Some(SessionOutputEvent::Stderr(data)) => (MuxServerFrame::Stderr(data), false),
                        Some(SessionOutputEvent::ExitStatus(code)) => {
                            (MuxServerFrame::ExitStatus { code }, false)
                        }
                        Some(SessionOutputEvent::ExitSignal {
                            signal,
                            core_dumped,
                            message,
                        }) => (
                            MuxServerFrame::ExitSignal {
                                signal,
                                core_dumped,
                                message,
                            },
                            false,
                        ),
                        Some(SessionOutputEvent::Eof) | None => (MuxServerFrame::Eof, true),
                        Some(SessionOutputEvent::Error(message)) => {
                            (MuxServerFrame::Error { message }, true)
                        }
                    };

                    if write_server_frame(&mut ipc_write, &frame).await.is_err() {
                        let _ = input_tx_for_b2c.try_send(SessionInputEvent::Close);
                        break;
                    }
                    if terminal {
                        break;
                    }
                }
            }
        }

        let _ = backend_done_tx.send(true);
        let _ = ipc_write.shutdown().await;
    };

    tokio::join!(client_to_backend, backend_to_client);
    guard.finish().await;
}
