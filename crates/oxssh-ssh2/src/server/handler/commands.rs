use super::*;

impl Ssh2ServerHandler {
    pub(super) async fn handle_shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let taken_channel = self.pending_session_channels.remove(&channel);
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::ShellRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            session_handle: session.handle(),
            channel: taken_channel,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match rx.await {
            Ok(SessionRequestReply::AcceptStream) => {
                self.stream_owned_channels.insert(channel);
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::AcceptEvents) => {
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::Reject) | Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let taken_channel = self.pending_session_channels.remove(&channel);
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::ExecRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            command: Bytes::copy_from_slice(data),
            session_handle: session.handle(),
            channel: taken_channel,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match rx.await {
            Ok(SessionRequestReply::AcceptStream) => {
                self.stream_owned_channels.insert(channel);
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::AcceptEvents) => {
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::Reject) | Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let taken_channel = self.pending_session_channels.remove(&channel);
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::SubsystemRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            name: name.to_owned(),
            session_handle: session.handle(),
            channel: taken_channel,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match rx.await {
            Ok(SessionRequestReply::AcceptStream) => {
                self.stream_owned_channels.insert(channel);
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::AcceptEvents) => {
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::Reject) | Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
    ) -> Result<(), russh::Error> {
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::Signal {
                conn_id: self.conn_id,
                channel_id: channel,
                signal,
            })
            .await;
        Ok(())
    }

    pub(super) async fn handle_data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
    ) -> Result<(), russh::Error> {
        if self.stream_owned_channels.contains(&channel) {
            return Ok(());
        }
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::ChannelData {
                conn_id: self.conn_id,
                channel_id: channel,
                data: Bytes::copy_from_slice(data),
            })
            .await;
        Ok(())
    }

    pub(super) async fn handle_extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
    ) -> Result<(), russh::Error> {
        if self.stream_owned_channels.contains(&channel) {
            return Ok(());
        }
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::ChannelExtendedData {
                conn_id: self.conn_id,
                channel_id: channel,
                ext: code,
                data: Bytes::copy_from_slice(data),
            })
            .await;
        Ok(())
    }

    pub(super) async fn handle_channel_eof(
        &mut self,
        channel: ChannelId,
    ) -> Result<(), russh::Error> {
        if self.stream_owned_channels.contains(&channel) {
            return Ok(());
        }
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::ChannelEof {
                conn_id: self.conn_id,
                channel_id: channel,
            })
            .await;
        Ok(())
    }

    pub(super) async fn handle_channel_close(
        &mut self,
        channel: ChannelId,
    ) -> Result<(), russh::Error> {
        self.pending_session_channels.remove(&channel);
        let was_stream_owned = self.stream_owned_channels.remove(&channel);
        if !was_stream_owned {
            let _ = self
                .event_tx
                .send(Ssh2ServerEvent::ChannelClose {
                    conn_id: self.conn_id,
                    channel_id: channel,
                })
                .await;
        }
        Ok(())
    }
}
