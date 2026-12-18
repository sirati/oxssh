//! Direct and reverse forwarding handlers for the in-process SSH2 test server.
use super::*;

pub(super) async fn handle(
    ev: Ssh2ServerEvent,
    remote_listeners: &mut HashMap<(ConnectionId, String, u16), watch::Sender<bool>>,
    record: &impl Fn(String),
) {
    match ev {
        Ssh2ServerEvent::DirectTcpipOpen {
            conn_id,
            host_to_connect,
            port_to_connect,
            channel,
            acceptor,
            ..
        } => {
            record(format!(
                "direct_tcpip:{conn_id}:{host_to_connect}:{port_to_connect}"
            ));
            tokio::spawn(async move {
                match TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await {
                    Ok(mut target) => {
                        let _ = target.set_nodelay(true);
                        acceptor.accept().await;
                        let mut ssh_stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut target).await;
                    }
                    Err(_) => {
                        acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                    }
                }
            });
        }
        Ssh2ServerEvent::TcpipForward {
            conn_id,
            address,
            port,
            session_handle,
            reply,
        } => {
            let bind_ip = if address.is_empty() || address == "localhost" {
                "127.0.0.1"
            } else {
                address.as_str()
            };
            match TcpListener::bind((bind_ip, port)).await {
                Ok(listener) => {
                    let local = listener.local_addr().unwrap();
                    let bound_port = local.port();
                    let (stop_tx, mut stop_rx) = watch::channel(false);
                    remote_listeners.insert((conn_id, address.clone(), bound_port), stop_tx);
                    let _ = reply.send(TcpipForwardReply::Accepted { bound_port });

                    let advertised_addr = address.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                changed = stop_rx.changed() => {
                                    if changed.is_err() || *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                accepted = listener.accept() => {
                                    let Ok((mut tcp, peer)) = accepted else { break };
                                    let sh = session_handle.clone();
                                    let caddr = advertised_addr.clone();
                                    tokio::spawn(async move {
                                        if let Ok(ch) = sh
                                            .channel_open_forwarded_tcpip(
                                                caddr,
                                                u32::from(bound_port),
                                                peer.ip().to_string(),
                                                u32::from(peer.port()),
                                            )
                                            .await
                                        {
                                            let mut ssh_stream = ch.into_stream();
                                            let _ = tokio::io::copy_bidirectional(
                                                &mut tcp,
                                                &mut ssh_stream,
                                            )
                                            .await;
                                        }
                                    });
                                }
                            }
                        }
                    });
                }
                Err(_) => {
                    let _ = reply.send(TcpipForwardReply::Rejected);
                }
            }
        }
        Ssh2ServerEvent::CancelTcpipForward {
            conn_id,
            address,
            port,
            reply,
        } => {
            let removed = remote_listeners
                .remove(&(conn_id, address, port))
                .map(|tx| {
                    let _ = tx.send(true);
                })
                .is_some();
            let _ = reply.send(removed);
        }
        #[cfg(unix)]
        Ssh2ServerEvent::DirectStreamLocalOpen {
            socket_path,
            channel,
            acceptor,
            ..
        } => {
            tokio::spawn(async move {
                match tokio::net::UnixStream::connect(&socket_path).await {
                    Ok(mut uds) => {
                        acceptor.accept().await;
                        let mut ssh_stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut uds).await;
                    }
                    Err(_) => {
                        acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                    }
                }
            });
        }
        #[cfg(unix)]
        Ssh2ServerEvent::StreamLocalForward {
            conn_id,
            socket_path,
            session_handle,
            reply,
        } => {
            let _ = std::fs::remove_file(&socket_path);
            match tokio::net::UnixListener::bind(&socket_path) {
                Ok(listener) => {
                    let (stop_tx, mut stop_rx) = watch::channel(false);
                    remote_listeners.insert((conn_id, socket_path.clone(), 0), stop_tx);
                    let _ = reply.send(true);
                    let path_clone = socket_path.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                changed = stop_rx.changed() => {
                                    if changed.is_err() || *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                accepted = listener.accept() => {
                                    let Ok((mut uds, _)) = accepted else { break };
                                    let sh = session_handle.clone();
                                    let sp = path_clone.clone();
                                    tokio::spawn(async move {
                                        if let Ok(ch) =
                                            sh.channel_open_forwarded_streamlocal(sp).await
                                        {
                                            let mut ssh_stream = ch.into_stream();
                                            let _ = tokio::io::copy_bidirectional(
                                                &mut uds,
                                                &mut ssh_stream,
                                            )
                                            .await;
                                        }
                                    });
                                }
                            }
                        }
                        let _ = std::fs::remove_file(&path_clone);
                    });
                }
                Err(_) => {
                    let _ = reply.send(false);
                }
            }
        }
        #[cfg(unix)]
        Ssh2ServerEvent::CancelStreamLocalForward {
            conn_id,
            socket_path,
            reply,
        } => {
            let removed = remote_listeners
                .remove(&(conn_id, socket_path, 0))
                .map(|tx| {
                    let _ = tx.send(true);
                })
                .is_some();
            let _ = reply.send(removed);
        }
        Ssh2ServerEvent::Disconnected { conn_id, .. } => {
            remote_listeners.retain(|(cid, _, _), tx| {
                if *cid == conn_id {
                    let _ = tx.send(true);
                    false
                } else {
                    true
                }
            });
        }
        _ => {}
    }
}
