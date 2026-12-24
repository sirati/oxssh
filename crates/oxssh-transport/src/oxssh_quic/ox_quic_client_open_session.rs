use super::*;

impl OxQuicClient {
    // ---- Persistent Sessions ----

    /// Open a new (optionally persistent) remote session stream (`StreamPriority::Shell`).
    pub async fn open_session(
        &self,
        name: Option<String>,
        persist: bool,
    ) -> Result<(SessionId, ResumeSecret, OxSessionStream)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open session stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Shell);

        write_message(&mut send, &OxMessage::SessionOpen { name, persist }).await?;
        match read_message(&mut recv).await? {
            OxMessage::SessionOpened {
                session_id,
                resume_secret,
            } => Ok((session_id, resume_secret, OxSessionStream::new(send, recv))),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            }
            | OxMessage::ErrorNotice { message, .. } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected SessionOpened, got {other:?}"
            ))),
        }
    }

    /// Resume a detached persistent session from `last_acked_offset` (`StreamPriority::Shell`).
    pub async fn resume_session(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    ) -> Result<(SessionResumedInfo, OxSessionStream)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open resume stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Shell);

        write_message(
            &mut send,
            &OxMessage::SessionResume {
                session_id,
                resume_secret,
                last_acked_offset,
            },
        )
        .await?;
        match read_message(&mut recv).await? {
            OxMessage::SessionResumed {
                session_id,
                replay_from_offset,
                truncated,
                last_input_seq,
            } => Ok((
                SessionResumedInfo {
                    session_id,
                    replay_from_offset,
                    truncated,
                    last_input_seq,
                },
                OxSessionStream::new(send, recv),
            )),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            }
            | OxMessage::ErrorNotice { message, .. } => Err(OxError::SessionNotFound(message)),
            other => Err(OxError::Protocol(format!(
                "expected SessionResumed, got {other:?}"
            ))),
        }
    }

    /// Query all live/detached sessions owned by this user on the server.
    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::ListSessions {
            reply,
        })
        .await?
    }

    /// Terminate a persistent session on the server.
    pub async fn end_session(&self, session_id: SessionId) -> Result<()> {
        if self.auth_method == "forward-resume" {
            return Err(OxError::PermissionDenied(
                "forward-grant connection cannot end sessions".into(),
            ));
        }
        ask(&self.ctrl_tx, |reply| ClientControlCmd::EndSession {
            session_id,
            reply,
        })
        .await?
    }

    // ---- TCP / Stdio / Unix / UDP / Agent / X11 / TUN / ProxyJump Forwarding ----

    pub(super) async fn open_stream_with_response(
        &self,
        priority: StreamPriority,
        open_msg: OxMessage,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, Option<u16>)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open QUIC stream: {e}")))?;
        set_stream_priority(&send, priority);
        write_message(&mut send, &open_msg).await?;

        match read_message(&mut recv).await? {
            OxMessage::ChannelResponse {
                ok: true,
                bound_port,
                ..
            } => Ok((send, recv, bound_port)),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected ChannelResponse, got {other:?}"
            ))),
        }
    }

    /// Open a direct TCP forwarding stream (`-L` / `-D` / ProxyJump TCP, `StreamPriority::Forward`).
    pub async fn open_direct_tcp(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<OxByteStream> {
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::DirectTcpOpen {
                    target_host: target_host.to_owned(),
                    target_port,
                    origin_host: origin_host.to_owned(),
                    origin_port,
                },
            )
            .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a stdio forward stream (`-W target_host:target_port`, `StreamPriority::Forward`).
    pub async fn open_stdio(&self, target_host: &str, target_port: u16) -> Result<OxByteStream> {
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::StdioForwardOpen {
                    target_host: target_host.to_owned(),
                    target_port,
                },
            )
            .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Request remote TCP port forwarding (`-R bind_host:bind_port`).
    pub async fn listen_reverse_tcp(
        &self,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<OxReverseTcpListener> {
        let (tx, rx) = mpsc::channel(128);
        if bind_port != 0 {
            let (ack, ack_rx) = oneshot::channel();
            self.inbound_tx
                .send(ClientInboundCmd::RegisterReverseTcp {
                    bind_host: bind_host.to_owned(),
                    port: bind_port,
                    tx: tx.clone(),
                    ack,
                })
                .await
                .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
            let _ = ack_rx.await;
        }

        let (ok, bound_port_opt, message) =
            ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
                msg: OxMessage::ReverseTcpListen {
                    bind_host: bind_host.to_owned(),
                    bind_port,
                },
                reply,
            })
            .await??;

        if !ok {
            if bind_port != 0 {
                let _ = self
                    .inbound_tx
                    .send(ClientInboundCmd::UnregisterReverseTcp {
                        bind_host: bind_host.to_owned(),
                        port: bind_port,
                    })
                    .await;
            }
            return Err(OxError::PermissionDenied(message));
        }

        let effective_port = bound_port_opt.unwrap_or(bind_port);
        if bind_port == 0 {
            let (ack, ack_rx) = oneshot::channel();
            self.inbound_tx
                .send(ClientInboundCmd::RegisterReverseTcp {
                    bind_host: bind_host.to_owned(),
                    port: effective_port,
                    tx,
                    ack,
                })
                .await
                .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
            let _ = ack_rx.await;
        }

        Ok(OxReverseTcpListener {
            client: self.clone(),
            bind_host: bind_host.to_owned(),
            bound_port: effective_port,
            rx,
        })
    }

    /// Cancel a previously registered remote TCP listener (`-R`).
    pub async fn cancel_reverse_tcp(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        let _ = self
            .inbound_tx
            .send(ClientInboundCmd::UnregisterReverseTcp {
                bind_host: bind_host.to_owned(),
                port: bind_port,
            })
            .await;
        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::ReverseTcpCancel {
                bind_host: bind_host.to_owned(),
                bind_port,
            },
            reply,
        })
        .await??;
        if ok {
            Ok(())
        } else {
            Err(OxError::Protocol(message))
        }
    }
}
