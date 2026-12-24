//! Preserve the standalone forwarding entry points. Daemon dispatch supplies
//! the authenticated account UID to the corresponding internal functions.
use super::*;

pub(super) fn spawn_forward(
    uid: Option<u32>,
    service: oxssh_platform::inventory::Service,
    detail: String,
    task: impl Future<Output = ()> + Send + 'static,
) {
    spawn_forward_cancellable(uid, service, detail, None, task);
}

pub(super) fn spawn_forward_cancellable(
    uid: Option<u32>,
    service: oxssh_platform::inventory::Service,
    detail: String,
    cancel: Option<watch::Receiver<bool>>,
    task: impl Future<Output = ()> + Send + 'static,
) {
    tokio::spawn(async move {
        let cancel_fut = async {
            match cancel {
                Some(mut rx) => {
                    let _ = rx.wait_for(|v| *v).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        if let Some(uid) = uid {
            let mut handle =
                oxssh_platform::inventory::Registration::track_as(uid, detail, false, service);
            tokio::select! {
                biased;
                _ = handle.cancelled() => {}
                _ = cancel_fut => {}
                _ = task => {}
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel_fut => {}
                _ = task => {}
            }
        }
    });
}

pub fn spawn_ox_direct_tcp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    spawn_ox_direct_tcp_owned(None, policy, target_host, target_port, recv, responder, None)
}

pub fn spawn_ox_direct_udp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    responder: OxUdpChannelResponder,
) {
    spawn_ox_direct_udp_owned(None, policy, target_host, target_port, responder, None)
}

pub async fn handle_ox_reverse_tcp_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    bind_host: String,
    bind_port: u16,
) -> OxControlReply {
    handle_ox_reverse_tcp_listen_owned(None, policy, state, conn, bind_host, bind_port).await
}

pub async fn handle_ox_reverse_udp_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    channel_id: u32,
    bind_host: String,
    bind_port: u16,
    responder: OxUdpChannelResponder,
) {
    handle_ox_reverse_udp_listen_owned(
        None, policy, state, channel_id, bind_host, bind_port, responder,
    )
    .await
}

pub async fn handle_ssh2_reverse_tcp_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    bind_host: String,
    bind_port: u16,
    session_handle: oxssh_ssh2::russh::server::Handle,
) -> TcpipForwardReply {
    handle_ssh2_reverse_tcp_listen_owned(None, policy, state, bind_host, bind_port, session_handle)
        .await
}

pub fn spawn_ssh2_direct_tcp(
    policy: ForwardingPolicy<'_>,
    host_to_connect: String,
    port_to_connect: u16,
    channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
    acceptor: ChannelOpenAcceptor,
) {
    spawn_ssh2_direct_tcp_owned(
        None,
        policy,
        host_to_connect,
        port_to_connect,
        channel,
        acceptor,
    )
}

pub fn spawn_ssh3_direct_tcp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    stream: Ssh3TcpStream,
) {
    spawn_ssh3_direct_tcp_owned(None, policy, target_host, target_port, stream)
}

pub fn spawn_ssh3_direct_udp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    channel: Ssh3UdpChannel,
) {
    spawn_ssh3_direct_udp_owned(None, policy, target_host, target_port, channel)
}

#[cfg(unix)]
pub(super) fn socket_listener(uid: u32, path: &str) -> oxssh_platform::inventory::Registration {
    oxssh_platform::inventory::Registration::track_as(
        uid,
        format!("incoming reverse-listener {path}"),
        false,
        oxssh_platform::inventory::Service::Socket,
    )
}
