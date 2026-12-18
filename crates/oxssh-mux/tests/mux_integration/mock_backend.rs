use super::*;

/// Spawns a pure lock-free mock transport actor implementing `BackendCmd`.
pub(super) fn spawn_mock_backend() -> (ChannelMuxBackend, watch::Receiver<MockBackendStats>) {
    let (backend, mut rx) = ChannelMuxBackend::channel(64);
    let (stats_tx, stats_rx) = watch::channel(MockBackendStats::default());

    tokio::spawn(async move {
        let mut stats = MockBackendStats::default();
        let mut next_ephemeral_port: u16 = 42_000;

        while let Some(cmd) = rx.recv().await {
            match cmd {
                BackendCmd::OpenSession { params, reply } => {
                    stats.sessions_opened += 1;
                    let _ = stats_tx.send(stats.clone());

                    let (input_tx, mut input_rx) = mpsc::channel::<SessionInputEvent>(32);
                    let (output_tx, output_rx) = mpsc::channel::<SessionOutputEvent>(32);

                    let cmd_str = params.command.clone().unwrap_or_default();
                    let session_id = params.session_id;
                    let env = params.env.clone();
                    let pty = params.pty.clone();
                    let forward_agent = params.forward_agent;
                    let subsystem = params.subsystem.clone();
                    let app_transport_sock = params.app_transport_sock.clone();
                    let rich_accepted = app_transport_sock.is_some();

                    tokio::spawn(async move {
                        if let Some(sub) = subsystem {
                            let summary = format!(
                                "subsystem={sub} rich_sock={}",
                                app_transport_sock.as_deref().unwrap_or("none")
                            );
                            let _ = output_tx
                                .send(SessionOutputEvent::Stdout(summary.into_bytes()))
                                .await;
                            let _ = output_tx.send(SessionOutputEvent::ExitStatus(0)).await;
                            let _ = output_tx.send(SessionOutputEvent::Eof).await;
                            return;
                        }

                        if let Some(rest) = cmd_str.strip_prefix("exec:") {
                            let _ = output_tx
                                .send(SessionOutputEvent::Stdout(rest.as_bytes().to_vec()))
                                .await;
                            let meta = format!(
                                "pty={} agent={} env={}",
                                pty.as_ref().map(|p| p.term.as_str()).unwrap_or("none"),
                                forward_agent,
                                env.len()
                            );
                            let _ = output_tx
                                .send(SessionOutputEvent::Stderr(meta.into_bytes()))
                                .await;
                            let _ = output_tx.send(SessionOutputEvent::ExitStatus(42)).await;
                            let _ = output_tx.send(SessionOutputEvent::Eof).await;
                            return;
                        }

                        if cmd_str == "block-forever" {
                            while let Some(ev) = input_rx.recv().await {
                                if matches!(ev, SessionInputEvent::Close) {
                                    break;
                                }
                            }
                            return;
                        }

                        // Interactive echo session tagged with command/session_id.
                        let tag = if cmd_str.is_empty() {
                            format!("s{session_id}")
                        } else {
                            cmd_str
                        };

                        while let Some(ev) = input_rx.recv().await {
                            match ev {
                                SessionInputEvent::Stdin(data) => {
                                    let mut line = format!("[{tag}] ").into_bytes();
                                    line.extend_from_slice(&data);
                                    if output_tx
                                        .send(SessionOutputEvent::Stdout(line))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputEvent::Resize(size) => {
                                    let msg = format!("resize:{}x{}", size.cols, size.rows);
                                    if output_tx
                                        .send(SessionOutputEvent::Stderr(msg.into_bytes()))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputEvent::Signal(sig) => {
                                    let msg = format!("signal:{sig}");
                                    if output_tx
                                        .send(SessionOutputEvent::Stderr(msg.into_bytes()))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputEvent::StdinEof => {
                                    let _ = output_tx.send(SessionOutputEvent::ExitStatus(0)).await;
                                    let _ = output_tx.send(SessionOutputEvent::Eof).await;
                                    break;
                                }
                                SessionInputEvent::Close => break,
                            }
                        }
                    });

                    let _ = reply.send(Ok(BackendSessionIo {
                        input_tx,
                        output_rx,
                        rich_accepted,
                    }));
                }
                BackendCmd::AddForward { spec, reply, .. } => {
                    stats.forwards_added += 1;
                    let _ = stats_tx.send(stats.clone());

                    let bound = match spec {
                        ForwardSpec::Local { bind, .. } | ForwardSpec::Remote { bind, .. } => {
                            match bind {
                                ForwardEndpoint::Tcp { host, port }
                                | ForwardEndpoint::Udp { host, port } => {
                                    let actual = if port == 0 {
                                        let p = next_ephemeral_port;
                                        next_ephemeral_port += 1;
                                        p
                                    } else {
                                        port
                                    };
                                    format!("{host}:{actual}")
                                }
                                ForwardEndpoint::Unix(p) => p.display().to_string(),
                            }
                        }
                        ForwardSpec::DynamicSocks {
                            bind_host,
                            bind_port,
                        }
                        | ForwardSpec::ReverseDynamicSocks {
                            bind_host,
                            bind_port,
                        } => format!("{bind_host}:{bind_port}"),
                        ForwardSpec::Stdio {
                            target_host,
                            target_port,
                        } => format!("{target_host}:{target_port}"),
                    };

                    let _ = reply.send(Ok(bound));
                }
                BackendCmd::CancelForward { reply, .. } => {
                    stats.forwards_cancelled += 1;
                    let _ = stats_tx.send(stats.clone());
                    let _ = reply.send(Ok(()));
                }
                BackendCmd::Shutdown => {
                    stats.shutdown_called = true;
                    let _ = stats_tx.send(stats.clone());
                    break;
                }
            }
        }
    });

    (backend, stats_rx)
}
