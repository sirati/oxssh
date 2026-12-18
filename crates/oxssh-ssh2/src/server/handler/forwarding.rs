use super::*;

impl Ssh2ServerHandler {
    pub(super) async fn handle_channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
    ) -> Result<(), russh::Error> {
        let Ok(target_port) = u16::try_from(port_to_connect) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        if !self.allows_direct_tcpip(host_to_connect, target_port) {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        let channel_id = channel.id();
        self.stream_owned_channels.insert(channel_id);
        let ev = Ssh2ServerEvent::DirectTcpipOpen {
            conn_id: self.conn_id,
            channel_id,
            host_to_connect: host_to_connect.to_owned(),
            port_to_connect: target_port,
            originator_address: originator_address.to_owned(),
            originator_port: u16::try_from(originator_port).unwrap_or(0),
            channel,
            acceptor: ChannelOpenAcceptor::new(reply),
        };
        if self.event_tx.send(ev).await.is_err() {
            self.stream_owned_channels.remove(&channel_id);
        }
        Ok(())
    }

    pub(super) async fn handle_channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<server::Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
    ) -> Result<(), russh::Error> {
        if !self.allows_direct_streamlocal() {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        let channel_id = channel.id();
        self.stream_owned_channels.insert(channel_id);
        let ev = Ssh2ServerEvent::DirectStreamLocalOpen {
            conn_id: self.conn_id,
            channel_id,
            socket_path: socket_path.to_owned(),
            channel,
            acceptor: ChannelOpenAcceptor::new(reply),
        };
        if self.event_tx.send(ev).await.is_err() {
            self.stream_owned_channels.remove(&channel_id);
        }
        Ok(())
    }

    pub(super) async fn handle_tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut server::Session,
    ) -> Result<bool, russh::Error> {
        let Ok(req_port) = u16::try_from(*port) else {
            return Ok(false);
        };
        if !self.allows_remote_tcpip(address, req_port) {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::TcpipForward {
            conn_id: self.conn_id,
            address: address.to_owned(),
            port: req_port,
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        match rx.await {
            Ok(TcpipForwardReply::Accepted { bound_port }) => {
                if *port == 0 {
                    *port = u32::from(bound_port);
                }
                Ok(true)
            }
            Ok(TcpipForwardReply::Rejected) | Err(_) => Ok(false),
        }
    }

    pub(super) async fn handle_cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
    ) -> Result<bool, russh::Error> {
        let Ok(req_port) = u16::try_from(port) else {
            return Ok(false);
        };
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::CancelTcpipForward {
            conn_id: self.conn_id,
            address: address.to_owned(),
            port: req_port,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }

    pub(super) async fn handle_streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut server::Session,
    ) -> Result<bool, russh::Error> {
        if !self.allows_remote_streamlocal() {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::StreamLocalForward {
            conn_id: self.conn_id,
            socket_path: socket_path.to_owned(),
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }

    pub(super) async fn handle_cancel_streamlocal_forward(
        &mut self,
        socket_path: &str,
    ) -> Result<bool, russh::Error> {
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::CancelStreamLocalForward {
            conn_id: self.conn_id,
            socket_path: socket_path.to_owned(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }
}
