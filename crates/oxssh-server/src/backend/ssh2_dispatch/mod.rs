use super::*;

mod channel;
mod command;
mod connection;
mod forwarding;
mod subsystem;

impl OxServerRuntime {
    pub(super) async fn handle_ssh2_event(&mut self, event: Ssh2ServerEvent) {
        match event {
            Ssh2ServerEvent::Authenticated {
                conn_id,
                user,
                peer_addr,
                permissions,
                effective_policy,
                auth_key_algorithm,
                session_handle,
                ..
            } => {
                self.ssh2_authenticated(
                    conn_id,
                    user,
                    peer_addr,
                    permissions,
                    effective_policy,
                    auth_key_algorithm,
                    session_handle,
                )
                .await
            }
            Ssh2ServerEvent::SessionOpened {
                conn_id,
                channel_id,
                reply,
                ..
            } => self.ssh2_session_opened(conn_id, channel_id, reply),
            Ssh2ServerEvent::PtyRequest {
                conn_id,
                channel_id,
                term,
                window,
                reply,
                ..
            } => self.ssh2_pty_request(conn_id, channel_id, term, window, reply),
            Ssh2ServerEvent::EnvRequest {
                conn_id,
                channel_id,
                name,
                value,
                reply,
            } => self.ssh2_env_request(conn_id, channel_id, name, value, reply),
            Ssh2ServerEvent::WindowChangeRequest {
                conn_id,
                channel_id,
                window,
                reply,
            } => self.ssh2_window_change_request(conn_id, channel_id, window, reply),
            Ssh2ServerEvent::Signal {
                conn_id,
                channel_id,
                signal,
            } => self.ssh2_signal(conn_id, channel_id, signal),
            Ssh2ServerEvent::AgentRequest {
                conn_id,
                session_handle,
                reply,
                ..
            } => self.ssh2_agent_request(conn_id, session_handle, reply),
            Ssh2ServerEvent::X11Request {
                conn_id,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
                reply,
                ..
            } => {
                self.ssh2_x11_request(
                    conn_id,
                    single_connection,
                    auth_protocol,
                    auth_cookie,
                    screen_number,
                    reply,
                )
                .await
            }
            Ssh2ServerEvent::SubsystemRequest {
                conn_id,
                channel_id,
                name,
                channel,
                reply,
                ..
            } => self.ssh2_subsystem_request(conn_id, channel_id, name, channel, reply),
            Ssh2ServerEvent::ShellRequest {
                conn_id,
                channel_id,
                session_handle,
                channel,
                reply,
            } => {
                self.start_ssh2_command(conn_id, channel_id, None, session_handle, channel, reply)
                    .await;
            }
            Ssh2ServerEvent::ExecRequest {
                conn_id,
                channel_id,
                command,
                session_handle,
                channel,
                reply,
            } => {
                let cmd_str = String::from_utf8_lossy(&command).into_owned();
                self.start_ssh2_command(
                    conn_id,
                    channel_id,
                    Some(cmd_str),
                    session_handle,
                    channel,
                    reply,
                )
                .await;
            }
            Ssh2ServerEvent::ChannelData {
                conn_id,
                channel_id,
                data,
            } => self.ssh2_channel_data(conn_id, channel_id, data).await,
            Ssh2ServerEvent::ChannelEof {
                conn_id,
                channel_id,
            } => self.ssh2_channel_eof(conn_id, channel_id),
            Ssh2ServerEvent::ChannelClose {
                conn_id,
                channel_id,
            } => self.ssh2_channel_close(conn_id, channel_id),
            Ssh2ServerEvent::DirectTcpipOpen {
                conn_id,
                host_to_connect,
                port_to_connect,
                channel,
                acceptor,
                ..
            } => self.ssh2_direct_tcpip_open(
                conn_id,
                host_to_connect,
                port_to_connect,
                channel,
                acceptor,
            ),
            Ssh2ServerEvent::DirectStreamLocalOpen {
                conn_id,
                socket_path,
                channel,
                acceptor,
                ..
            } => self.ssh2_direct_streamlocal_open(conn_id, socket_path, channel, acceptor),
            Ssh2ServerEvent::TcpipForward {
                conn_id,
                address,
                port,
                session_handle,
                reply,
            } => {
                self.ssh2_tcpip_forward(conn_id, address, port, session_handle, reply)
                    .await
            }
            Ssh2ServerEvent::CancelTcpipForward {
                conn_id,
                address,
                port,
                reply,
            } => self.ssh2_cancel_tcpip_forward(conn_id, address, port, reply),
            Ssh2ServerEvent::StreamLocalForward {
                conn_id,
                socket_path,
                session_handle,
                reply,
            } => self.ssh2_streamlocal_forward(conn_id, socket_path, session_handle, reply),
            Ssh2ServerEvent::CancelStreamLocalForward {
                conn_id,
                socket_path,
                reply,
            } => self.ssh2_cancel_streamlocal_forward(conn_id, socket_path, reply),
            Ssh2ServerEvent::Disconnected { conn_id, .. } => {
                self.ssh2_conns.remove(&conn_id);
            }
            Ssh2ServerEvent::ChannelExtendedData { .. } => {}
        }
    }
}
