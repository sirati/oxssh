use super::*;

// ============================================================================
// Agent, X11, and TUN/TAP Forwarding Helpers
// ============================================================================

/// Start SSH agent forwarding (`-A`), bridging server-opened agent channels to the local agent
/// (`SSH_AUTH_SOCK` on Unix or Windows named pipe via [`connect_local_agent`]).
pub async fn start_agent_forwarding(
    transport: &ClientTransport,
    override_path: Option<PathBuf>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    match transport {
        ClientTransport::OxQuic(client) => {
            let mut rx = client.request_agent_forwarding().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(remote) = maybe_ch else { break; };
                            let path = override_path.clone();
                            tokio::spawn(async move {
                                match connect_local_agent(path.as_deref()).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::OxQuic(remote)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "agent forwarding connect_local_agent failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh2(client) => {
            let mut rx = client.register_agent_receiver().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(inbound) = maybe_ch else { break; };
                            let path = override_path.clone();
                            tokio::spawn(async move {
                                match connect_local_agent(path.as_deref()).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::Ssh2(inbound.stream)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "SSH2 agent forwarding connect_local_agent failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh3(client) => {
            let mut rx = client.request_agent_forwarding().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(remote) = maybe_ch else { break; };
                            let path = override_path.clone();
                            tokio::spawn(async move {
                                match connect_local_agent(path.as_deref()).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::Ssh3(remote)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "SSH3 agent forwarding connect_local_agent failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
    }
}

impl X11ForwardConfig {
    /// Prepare X11 forwarding from the `DISPLAY` environment variable and a fresh random cookie.
    pub fn from_env(single_connection: bool) -> Result<Self> {
        let display = parse_env_display()?;
        let auth_cookie = generate_mit_magic_cookie()?;
        let screen_number = u32::from(display.screen_number);
        Ok(Self {
            display,
            auth_protocol: X11_AUTH_PROTOCOL.to_owned(),
            auth_cookie,
            screen_number,
            single_connection,
        })
    }
}
