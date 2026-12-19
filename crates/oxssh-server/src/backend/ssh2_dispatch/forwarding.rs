use super::*;

impl OxServerRuntime {
    pub(super) fn ssh2_agent_request(
        &mut self,
        conn_id: ConnectionId,
        session_handle: oxssh_ssh2::russh::server::Handle,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
            let uid = entry.account.uid;
            handle_ssh2_agent_forward(pol, &mut entry.forwards, session_handle, uid)
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) async fn ssh2_x11_request(
        &mut self,
        conn_id: ConnectionId,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
            let sh = entry.session_handle.clone();
            handle_ssh2_x11_forward(
                pol,
                &mut entry.forwards,
                sh,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            )
            .await
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) fn ssh2_direct_tcpip_open(
        &mut self,
        conn_id: ConnectionId,
        host_to_connect: String,
        port_to_connect: u16,
        channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
        acceptor: oxssh_ssh2::ChannelOpenAcceptor,
    ) {
        if let Some(entry) = self.ssh2_conns.get(&conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
            spawn_ssh2_direct_tcp_owned(
                Some(entry.account.uid),
                pol,
                host_to_connect,
                port_to_connect,
                channel,
                acceptor,
            );
        } else {
            tokio::spawn(async move {
                acceptor
                    .reject(oxssh_ssh2::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            });
        }
    }

    pub(super) fn ssh2_direct_streamlocal_open(
        &mut self,
        conn_id: ConnectionId,
        socket_path: String,
        channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
        acceptor: oxssh_ssh2::ChannelOpenAcceptor,
    ) {
        if let Some(entry) = self.ssh2_conns.get(&conn_id)
            && can_serve_user_streamlocal(entry.account.uid)
        {
            let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
            spawn_ssh2_direct_streamlocal(
                pol,
                socket_path,
                entry.account.uid,
                entry.account.gid,
                channel,
                acceptor,
            );
        } else {
            tokio::spawn(async move {
                acceptor
                    .reject(oxssh_ssh2::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            });
        }
    }

    pub(super) async fn ssh2_tcpip_forward(
        &mut self,
        conn_id: ConnectionId,
        address: String,
        port: u16,
        session_handle: oxssh_ssh2::russh::server::Handle,
        reply: oneshot::Sender<oxssh_ssh2::TcpipForwardReply>,
    ) {
        let res = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
            handle_ssh2_reverse_tcp_listen_owned(
                Some(entry.account.uid),
                pol,
                &mut entry.forwards,
                address,
                port,
                session_handle,
            )
            .await
        } else {
            oxssh_ssh2::TcpipForwardReply::Rejected
        };
        let _ = reply.send(res);
    }

    pub(super) fn ssh2_cancel_tcpip_forward(
        &mut self,
        conn_id: ConnectionId,
        address: String,
        port: u16,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
            handle_ssh2_reverse_tcp_cancel(&mut entry.forwards, &address, port)
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) fn ssh2_streamlocal_forward(
        &mut self,
        conn_id: ConnectionId,
        socket_path: String,
        session_handle: oxssh_ssh2::russh::server::Handle,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
            && can_serve_user_streamlocal(entry.account.uid)
        {
            let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
            let (uid, gid) = (entry.account.uid, entry.account.gid);
            handle_ssh2_streamlocal_listen(
                pol,
                &mut entry.forwards,
                socket_path,
                uid,
                gid,
                session_handle,
            )
        } else {
            false
        };
        let _ = reply.send(ok);
    }

    pub(super) fn ssh2_cancel_streamlocal_forward(
        &mut self,
        conn_id: ConnectionId,
        socket_path: String,
        reply: oneshot::Sender<bool>,
    ) {
        let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
            handle_ssh2_streamlocal_cancel(&mut entry.forwards, &socket_path)
        } else {
            false
        };
        let _ = reply.send(ok);
    }
}
