use super::*;

impl OxServerRuntime {
    pub(super) fn ssh2_pty_request(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        term: String,
        window: WindowSize,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
            && entry.effective.permit_tty
            && entry.permissions.allow_pty
            && let Some(ch) = entry.channels.get_mut(&channel_id)
        {
            ch.pty = Some(SpawnPtySpec { term, size: window });
            true
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) fn ssh2_env_request(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        name: String,
        value: String,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
            && entry.effective.is_env_accepted(&name)
            && let Some(ch) = entry.channels.get_mut(&channel_id)
        {
            ch.env.push((name, value));
            true
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) fn ssh2_window_change_request(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        window: WindowSize,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get(&conn_id)
            && let Some(ch) = entry.channels.get(&channel_id)
            && let Some(ref ctrl) = ch.ctrl_tx
        {
            ctrl.try_send(Ssh2ChannelCtrl::Resize(window)).is_ok()
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) fn ssh2_signal(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        signal: oxssh_ssh2::Sig,
    ) {
        if let Some(entry) = self.ssh2_conns.get(&conn_id)
            && let Some(ch) = entry.channels.get(&channel_id)
            && let Some(ref ctrl) = ch.ctrl_tx
        {
            let _ = ctrl.try_send(Ssh2ChannelCtrl::Signal(format!("{signal:?}")));
        }
    }

    pub(super) async fn ssh2_channel_data(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        data: Bytes,
    ) {
        if let Some(entry) = self.ssh2_conns.get(&conn_id)
            && let Some(ch) = entry.channels.get(&channel_id)
            && let Some(ref stdin_tx) = ch.stdin_tx
        {
            let _ = stdin_tx.send(data.to_vec()).await;
        }
    }

    pub(super) fn ssh2_channel_eof(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
    ) {
        if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
            && let Some(ch) = entry.channels.get_mut(&channel_id)
        {
            ch.stdin_tx = None;
            if let Some(ref ctrl) = ch.ctrl_tx {
                let _ = ctrl.try_send(Ssh2ChannelCtrl::Eof);
            }
        }
    }

    pub(super) fn ssh2_channel_close(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
    ) {
        if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
            && let Some(ch) = entry.channels.remove(&channel_id)
            && let Some(ctrl) = ch.ctrl_tx
        {
            let _ = ctrl.try_send(Ssh2ChannelCtrl::Close);
        }
    }
}
