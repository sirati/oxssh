use super::*;

impl std::fmt::Debug for ClientTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OxQuic(c) => f.debug_tuple("ClientTransport::OxQuic").field(c).finish(),
            Self::Ssh3(c) => f
                .debug_tuple("ClientTransport::Ssh3")
                .field(&c.connection().remote_address())
                .finish(),
            Self::Ssh2(c) => f.debug_tuple("ClientTransport::Ssh2").field(c).finish(),
        }
    }
}

impl From<RacedConnection> for ClientTransport {
    fn from(conn: RacedConnection) -> Self {
        match conn {
            RacedConnection::OxQuic(c) => Self::OxQuic(c),
            RacedConnection::Ssh3(c) => Self::Ssh3(Arc::new(c)),
            RacedConnection::Ssh2(c) => Self::Ssh2(c),
        }
    }
}

impl ClientTransport {
    /// Human-readable transport name (`oxssh/1`, `ssh3/h3`, or `ssh2/tcp`).
    pub fn protocol_name(&self) -> &'static str {
        match self {
            Self::OxQuic(_) => "oxssh/1",
            Self::Ssh3(_) => "ssh3/h3",
            Self::Ssh2(_) => "ssh2/tcp",
        }
    }

    /// Borrow the underlying [`OxQuicClient`] if this transport is native QUIC.
    pub fn as_ox_quic(&self) -> Option<&OxQuicClient> {
        match self {
            Self::OxQuic(c) => Some(c),
            _ => None,
        }
    }

    /// Borrow the underlying [`Ssh2Client`] if this transport is SSHv2.
    pub fn as_ssh2(&self) -> Option<&Ssh2Client> {
        match self {
            Self::Ssh2(c) => Some(c),
            _ => None,
        }
    }

    /// Borrow the underlying [`Ssh3Client`] if this transport is SSH3.
    pub fn as_ssh3(&self) -> Option<&Arc<Ssh3Client>> {
        match self {
            Self::Ssh3(c) => Some(c),
            _ => None,
        }
    }

    /// Open a direct remote TCP channel (`-L`, `-D`, ProxyJump).
    pub async fn open_direct_tcp(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<ForwardedStream> {
        match self {
            Self::OxQuic(c) => c
                .open_direct_tcp(target_host, target_port, origin_host, origin_port)
                .await
                .map(ForwardedStream::OxQuic),
            Self::Ssh3(c) => c
                .open_direct_tcp(target_host, target_port)
                .await
                .map(ForwardedStream::Ssh3),
            Self::Ssh2(c) => c
                .open_direct_tcpip(target_host, target_port, origin_host, origin_port)
                .await
                .map(ForwardedStream::Ssh2),
        }
    }

    /// Open a remote stdio forwarding channel (`-W host:port`).
    pub async fn open_stdio(&self, target_host: &str, target_port: u16) -> Result<ForwardedStream> {
        match self {
            Self::OxQuic(c) => c
                .open_stdio(target_host, target_port)
                .await
                .map(ForwardedStream::OxQuic),
            Self::Ssh3(c) => c
                .open_direct_tcp(target_host, target_port)
                .await
                .map(ForwardedStream::Ssh3),
            Self::Ssh2(c) => c
                .open_direct_tcpip(target_host, target_port, "stdio", 0)
                .await
                .map(ForwardedStream::Ssh2),
        }
    }

    /// Open a direct remote Unix domain socket channel (`StreamLocal`).
    pub async fn open_streamlocal(&self, socket_path: &str) -> Result<ForwardedStream> {
        match self {
            Self::OxQuic(c) => c
                .open_streamlocal(socket_path)
                .await
                .map(ForwardedStream::OxQuic),
            Self::Ssh2(c) => c
                .open_direct_streamlocal(socket_path)
                .await
                .map(ForwardedStream::Ssh2),
            Self::Ssh3(_) => Err(OxError::Unsupported(
                "SSH3 does not support Unix domain socket (StreamLocal) forwarding".into(),
            )),
        }
    }

    /// Open a direct remote UDP channel over QUIC datagrams (`-L udp:...`).
    pub async fn open_direct_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<RemoteUdpChannel> {
        match self {
            Self::OxQuic(c) => c
                .open_direct_udp(target_host, target_port)
                .await
                .map(RemoteUdpChannel::OxQuic),
            Self::Ssh3(c) => c
                .open_direct_udp(target_host, target_port)
                .await
                .map(RemoteUdpChannel::Ssh3),
            Self::Ssh2(_) => Err(OxError::Unsupported(
                "native UDP forwarding requires an OxSSH QUIC or SSH3 transport".into(),
            )),
        }
    }

    /// Close the underlying transport cleanly.
    pub fn close(&self) {
        match self {
            Self::OxQuic(c) => c.close(),
            Self::Ssh3(c) => c.close(),
            Self::Ssh2(c) => c.try_disconnect(),
        }
    }

    /// Close the underlying transport and briefly flush QUIC `CONNECTION_CLOSE(0)`.
    pub async fn close_graceful(&self) {
        match self {
            Self::OxQuic(c) => c.close_graceful().await,
            Self::Ssh3(c) => {
                c.close();
                tokio::task::yield_now().await;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Self::Ssh2(c) => c.try_disconnect(),
        }
    }
}
