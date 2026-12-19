use super::*;

impl ClientActor {
    pub(super) async fn run(mut self, mut rx: mpsc::Receiver<ClientCmd>) {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                ClientCmd::AuthenticateNone { user, reply } => {
                    let res = self.do_auth_none(&user).await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticatePassword {
                    user,
                    password,
                    reply,
                } => {
                    let res = self.do_auth_password(&user, &password).await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticatePrivateKey {
                    user,
                    credentials,
                    mut reply,
                } => {
                    let (private_key, certificate) = *credentials;
                    let res = tokio::select! {
                        biased;
                        _ = reply.closed() => break,
                        result = self.do_auth_private_key(&user, private_key, certificate, None) => result,
                    };
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticateAgent {
                    user,
                    spec,
                    filter_keys,
                    mut reply,
                } => {
                    let res = tokio::select! {
                        biased;
                        _ = reply.closed() => break,
                        result = self.do_auth_agent(&user, &spec, filter_keys.as_deref()) => result,
                    };
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticateKbdInteractive {
                    user,
                    submethods,
                    callback,
                    mut reply,
                } => {
                    let res = tokio::select! {
                        biased;
                        _ = reply.closed() => break,
                        result = self.do_auth_kbd_interactive(&user, submethods, &callback) => result,
                    };
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticateSequence { config, mut reply } => {
                    // A losing transport race must release the signer and
                    // terminal immediately. A half-signed request cannot be
                    // reused, so retire the actor on caller cancellation.
                    let res = tokio::select! {
                        biased;
                        _ = reply.closed() => break,
                        result = self.do_auth_sequence(&config) => result,
                    };
                    if let Ok(ref summary) = res {
                        self.auth_summary_tx.send_replace(Some(summary.clone()));
                    }
                    let _ = reply.send(res);
                }
                ClientCmd::OpenSession { reply } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h.channel_open_session().await.map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::OpenDirectTcpip {
                    target_host,
                    target_port,
                    origin_host,
                    origin_port,
                    reply,
                } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h
                                .channel_open_direct_tcpip(
                                    target_host,
                                    u32::from(target_port),
                                    origin_host,
                                    u32::from(origin_port),
                                )
                                .await
                                .map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::OpenDirectStreamLocal { socket_path, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h
                                    .channel_open_direct_streamlocal(socket_path)
                                    .await
                                    .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::TcpipForward {
                    bind_host,
                    bind_port,
                    reply,
                } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h
                                .tcpip_forward(bind_host, u32::from(bind_port))
                                .await
                                .map_err(map_russh_error)
                                .and_then(|allocated| {
                                    let effective = if bind_port == 0 {
                                        allocated
                                    } else if allocated == 0 {
                                        u32::from(bind_port)
                                    } else {
                                        allocated
                                    };
                                    u16::try_from(effective).map_err(|_| {
                                        OxError::Protocol(format!(
                                            "server allocated out-of-range port {effective}"
                                        ))
                                    })
                                });
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::CancelTcpipForward {
                    bind_host,
                    bind_port,
                    reply,
                } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h
                                .cancel_tcpip_forward(bind_host, u32::from(bind_port))
                                .await
                                .map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::StreamLocalForward { socket_path, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h
                                    .streamlocal_forward(socket_path)
                                    .await
                                    .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::CancelStreamLocalForward { socket_path, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h
                                    .cancel_streamlocal_forward(socket_path)
                                    .await
                                    .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::SendKeepalive { want_reply, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                // russh send_keepalive(false) still reserves a reply slot.
                                // Use its generic request path for one-way cover traffic.
                                let res = if want_reply {
                                    h.send_keepalive(true).await
                                } else {
                                    h.send_global_request("keepalive@openssh.com", &[], false)
                                        .await
                                        .map(|_| ())
                                }
                                .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::SendPing { reply } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h.send_ping().await.map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::RekeySoon { reply } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h.rekey_soon().await.map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::Disconnect {
                    reason,
                    description,
                    reply,
                } => {
                    let res = match std::mem::replace(&mut self.handle, HandleOwner::Closed) {
                        HandleOwner::Unauthenticated(h) => h
                            .disconnect(reason, &description, "en")
                            .await
                            .map_err(map_russh_error),
                        HandleOwner::Authenticated(h) => h
                            .disconnect(reason, &description, "en")
                            .await
                            .map_err(map_russh_error),
                        HandleOwner::Closed => Ok(()),
                    };
                    if let Some(tx) = reply {
                        let _ = tx.send(res);
                    }
                    break;
                }
            }
        }
    }
}
