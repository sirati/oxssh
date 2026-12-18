use super::*;

impl InboundRouterActor {
    pub(super) async fn handle_inbound(&mut self, ev: InboundChannelEvent) {
        match ev {
            InboundChannelEvent::ForwardedTcpip {
                connected_address,
                connected_port,
                originator_address,
                originator_port,
                channel,
                reply,
            } => {
                if let Some(tx) = self.find_tcpip_sender(&connected_address, connected_port) {
                    reply.accept().await;
                    let inbound = InboundForwardedTcpip {
                        connected_address,
                        connected_port,
                        originator_address,
                        originator_port,
                        stream: channel.into_stream(),
                    };
                    if tx.try_send(inbound).is_err() {
                        warn!(
                            port = connected_port,
                            "dropped forwarded-tcpip channel: receiver full or closed"
                        );
                    }
                } else if self.pending_ephemeral_count > 0
                    && self.pending_ephemeral_channels.len() < 32
                {
                    reply.accept().await;
                    self.pending_ephemeral_channels.push(PendingEphemeralTcpip {
                        connected_address,
                        connected_port,
                        originator_address,
                        originator_port,
                        stream: channel.into_stream(),
                    });
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
            InboundChannelEvent::ForwardedStreamLocal {
                socket_path,
                channel,
                reply,
            } => {
                if let Some(tx) = self.streamlocal_routes.get(&socket_path).cloned() {
                    reply.accept().await;
                    let inbound = InboundForwardedStreamLocal {
                        socket_path,
                        stream: channel.into_stream(),
                    };
                    if tx.try_send(inbound).is_err() {
                        warn!("dropped forwarded-streamlocal channel: receiver full or closed");
                    }
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
            InboundChannelEvent::AgentForward { channel, reply } => {
                if let Some(ref tx) = self.custom_agent_tx {
                    reply.accept().await;
                    let inbound = InboundAgentChannel {
                        stream: channel.into_stream(),
                        session_binding: self.agent_session_binding.clone(),
                    };
                    let _ = tx.try_send(inbound);
                } else if let Some(ref spec) = self.forward_agent {
                    reply.accept().await;
                    let spec = spec.clone();
                    let binding = self.agent_session_binding.clone();
                    let require_bind = self.require_agent_session_bind;
                    tokio::spawn(async move {
                        if let Err(e) = relay_forwarded_agent(
                            channel.into_stream(),
                            &spec,
                            binding.as_ref(),
                            require_bind,
                        )
                        .await
                        {
                            debug!(error = %e, "agent forwarding relay ended");
                        }
                    });
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
            InboundChannelEvent::X11 {
                originator_address,
                originator_port,
                channel,
                reply,
            } => {
                if let Some(ref tx) = self.x11_tx {
                    reply.accept().await;
                    let _ = tx.try_send(InboundX11Channel {
                        originator_address,
                        originator_port,
                        stream: channel.into_stream(),
                    });
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
        }
    }
}
async fn relay_forwarded_agent(
    mut ssh_stream: ChannelStream<client::Msg>,
    spec: &AgentConnectSpec,
    session_binding: Option<&AgentSessionBinding>,
    require_bind: bool,
) -> Result<()> {
    let mut agent = connect_agent_client(spec).await?;
    if let Some(binding) = session_binding {
        match agent.bind_session(binding, true).await {
            Ok(()) => {
                debug!("bound forwarded ssh-agent session via session-bind@openssh.com");
            }
            Err(e) => {
                if require_bind {
                    return Err(OxError::AuthFailed(format!(
                        "ssh-agent refused required session-bind@openssh.com: {e}"
                    )));
                }
                debug!(
                    error = %e,
                    "ssh-agent did not support session-bind@openssh.com for forwarding; continuing"
                );
            }
        }
    }
    let mut agent_stream = agent.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut agent_stream).await;
    Ok(())
}
