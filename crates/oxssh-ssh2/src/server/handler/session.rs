use super::*;

pub(super) const fn window_size(
    cols: u32,
    rows: u32,
    pixel_width: u32,
    pixel_height: u32,
) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width,
        pixel_height,
    }
}

impl Ssh2ServerHandler {
    pub(super) async fn handle_channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: ChannelOpenHandle,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let channel_id = channel.id();
        self.pending_session_channels.insert(channel_id, channel);

        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::SessionOpened {
            conn_id: self.conn_id,
            channel_id,
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            self.pending_session_channels.remove(&channel_id);
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        match rx.await {
            Ok(Ok(())) => reply.accept().await,
            Ok(Err(reason)) => {
                self.pending_session_channels.remove(&channel_id);
                reply.reject(reason).await;
            }
            Err(_) => {
                self.pending_session_channels.remove(&channel_id);
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        window: WindowSize,
        modes: &[(Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        if !self.allows_pty() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::PtyRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            term: term.to_owned(),
            window,
            modes: modes.to_vec(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    pub(super) async fn handle_window_change_request(
        &mut self,
        channel: ChannelId,
        window: WindowSize,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::WindowChangeRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            window,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    pub(super) async fn handle_env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        if let Some(ref eff) = self.effective_policy
            && !eff.is_env_accepted(variable_name)
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::EnvRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            name: variable_name.to_owned(),
            value: variable_value.to_owned(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    pub(super) async fn handle_agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<bool, russh::Error> {
        if !self.allows_agent_forwarding() {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::AgentRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }

    pub(super) async fn handle_x11_request(
        &mut self,
        channel: ChannelId,
        single_connection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        if !self.allows_x11_forwarding() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::X11Request {
            conn_id: self.conn_id,
            channel_id: channel,
            single_connection,
            auth_protocol: x11_auth_protocol.to_owned(),
            auth_cookie: x11_auth_cookie.to_owned(),
            screen_number: x11_screen_number,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }
}
