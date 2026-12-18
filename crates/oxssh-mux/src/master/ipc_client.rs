use super::*;

pub(super) async fn accept_if_open(listener: &mut Option<IpcListener>) -> Result<IpcServerStream> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

impl SessionGuard {
    pub(super) fn new(session_id: u64, actor_tx: mpsc::Sender<MasterCmd>) -> Self {
        Self {
            session_id,
            actor_tx,
            disarmed: false,
        }
    }

    pub(super) async fn finish(mut self) {
        self.disarmed = true;
        let _ = self
            .actor_tx
            .send(MasterCmd::SessionClosed {
                session_id: self.session_id,
            })
            .await;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let tx = self.actor_tx.clone();
            let id = self.session_id;
            if tx
                .try_send(MasterCmd::SessionClosed { session_id: id })
                .is_err()
            {
                tokio::spawn(async move {
                    let _ = tx.send(MasterCmd::SessionClosed { session_id: id }).await;
                });
            }
        }
    }
}

pub(super) async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

pub(super) async fn handle_ipc_client<B: MuxBackend>(
    mut stream: IpcServerStream,
    actor_tx: mpsc::Sender<MasterCmd>,
    backend: B,
    mut force_exit_rx: watch::Receiver<bool>,
) {
    let req = tokio::select! {
        biased;
        () = wait_watch_true(&mut force_exit_rx) => return,
        res = tokio::time::timeout(INITIAL_REQUEST_TIMEOUT, read_request_opt(&mut stream)) => {
            match res {
                Ok(Ok(Some(req))) => req,
                Ok(Ok(None)) => return, // clean probe/disconnect
                Ok(Err(err)) => {
                    let _ = write_response(&mut stream, &MuxResponse::Error {
                        message: err.to_string(),
                    }).await;
                    return;
                }
                Err(_) => return,
            }
        }
    };

    match req {
        MuxRequest::Check => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::Status { reply }).await {
                Ok(status) => MuxResponse::Alive {
                    master_pid: status.master_pid,
                    active_sessions: status.active_sessions,
                    forwards: status.active_forwards,
                    supports_subsystems: true,
                },
                Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::Exit => {
            let (ack_tx, ack_rx) = oneshot::channel();
            let resp = match ask(&actor_tx, |reply| MasterCmd::Exit {
                ack_rx: Some(ack_rx),
                reply,
            })
            .await
            {
                Ok(Ok(())) => MuxResponse::Ack,
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
            let _ = ack_tx.send(());
        }
        MuxRequest::Stop => {
            let (ack_tx, ack_rx) = oneshot::channel();
            let resp = match ask(&actor_tx, |reply| MasterCmd::Stop {
                ack_rx: Some(ack_rx),
                reply,
            })
            .await
            {
                Ok(Ok(())) => MuxResponse::Ack,
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
            let _ = ack_tx.send(());
        }
        MuxRequest::AddForward(spec) => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::AddForward { spec, reply }).await {
                Ok(Ok(info)) => MuxResponse::ForwardAdded {
                    id: info.id,
                    bound_addr: info.bound_addr,
                },
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::CancelForward(spec) => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::CancelForward { spec, reply }).await
            {
                Ok(Ok(())) => MuxResponse::ForwardCancelled,
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::ListForwards => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::ListForwards { reply }).await {
                Ok(list) => MuxResponse::ForwardsList(list),
                Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::OpenSession {
            command,
            pty,
            env,
            forward_agent,
            subsystem,
            app_transport_sock,
            sftp_bulk,
            sftp_bulk_auto,
        } => {
            handle_open_session(
                stream,
                actor_tx,
                backend,
                SessionOpenParams {
                    session_id: 0, // assigned by actor upon registration
                    command,
                    pty,
                    env,
                    forward_agent,
                    subsystem,
                    app_transport_sock,
                    sftp_bulk,
                    sftp_bulk_auto,
                },
            )
            .await;
        }
    }
}
