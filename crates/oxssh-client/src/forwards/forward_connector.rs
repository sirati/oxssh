use super::*;

impl From<ClientTransport> for ForwardConnector {
    fn from(t: ClientTransport) -> Self {
        Self::Transport(Box::new(t))
    }
}

impl From<RacedConnection> for ForwardConnector {
    fn from(r: RacedConnection) -> Self {
        Self::Transport(Box::new(ClientTransport::from(r)))
    }
}

impl ForwardConnector {
    pub(super) async fn open_direct_tcp(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<ForwardedStream> {
        match self {
            Self::Transport(t) => {
                t.open_direct_tcp(target_host, target_port, origin_host, origin_port)
                    .await
            }
            Self::DirectLocal => {
                let s = TcpStream::connect((target_host, target_port)).await?;
                let _ = s.set_nodelay(true);
                Ok(ForwardedStream::DirectTcp(s))
            }
        }
    }

    pub(super) async fn open_streamlocal(&self, socket_path: &str) -> Result<ForwardedStream> {
        match self {
            Self::Transport(t) => t.open_streamlocal(socket_path).await,
            Self::DirectLocal => {
                #[cfg(unix)]
                {
                    let s = tokio::net::UnixStream::connect(socket_path).await?;
                    Ok(ForwardedStream::DirectUnix(s))
                }
                #[cfg(not(unix))]
                {
                    let _ = socket_path;
                    Err(OxError::Unsupported(
                        "Unix domain sockets are not supported on this platform".into(),
                    ))
                }
            }
        }
    }

    pub(super) async fn open_direct_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<RemoteUdpChannel> {
        match self {
            Self::Transport(t) => t.open_direct_udp(target_host, target_port).await,
            Self::DirectLocal => {
                let target_addr = tokio::net::lookup_host((target_host, target_port))
                    .await?
                    .next()
                    .ok_or_else(|| {
                        OxError::Transport(format!(
                            "could not resolve UDP target {target_host}:{target_port}"
                        ))
                    })?;
                let bind = if target_addr.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let sock = UdpSocket::bind(bind).await?;
                sock.connect(target_addr).await?;
                Ok(RemoteUdpChannel::DirectLocal(sock))
            }
        }
    }
}

const FORWARD_COPY_BUF_BYTES: usize = 256 * 1024;

/// Pump bytes bidirectionally between any local `AsyncRead + AsyncWrite` stream and a
/// [`ForwardedStream`] without locks.
pub async fn pump_forwarded_stream<S>(mut local: S, remote: ForwardedStream) -> Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match remote {
        ForwardedStream::OxQuic(mut r) => {
            let counts = tokio::io::copy_bidirectional_with_sizes(
                &mut local,
                &mut r,
                FORWARD_COPY_BUF_BYTES,
                FORWARD_COPY_BUF_BYTES,
            )
            .await?;
            Ok(counts)
        }
        ForwardedStream::Ssh2(mut r) => {
            let counts = tokio::io::copy_bidirectional_with_sizes(
                &mut local,
                &mut r,
                FORWARD_COPY_BUF_BYTES,
                FORWARD_COPY_BUF_BYTES,
            )
            .await?;
            Ok(counts)
        }
        ForwardedStream::DirectTcp(mut r) => {
            let counts = tokio::io::copy_bidirectional_with_sizes(
                &mut local,
                &mut r,
                FORWARD_COPY_BUF_BYTES,
                FORWARD_COPY_BUF_BYTES,
            )
            .await?;
            Ok(counts)
        }
        #[cfg(unix)]
        ForwardedStream::DirectUnix(mut r) => {
            let counts = tokio::io::copy_bidirectional_with_sizes(
                &mut local,
                &mut r,
                FORWARD_COPY_BUF_BYTES,
                FORWARD_COPY_BUF_BYTES,
            )
            .await?;
            Ok(counts)
        }
        ForwardedStream::Ssh3(r) => pump_local_and_ssh3(local, r).await,
    }
}

pub(super) async fn pump_local_and_ssh3<S>(local: S, ssh3: Ssh3TcpStream) -> Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut local_r, mut local_w) = tokio::io::split(local);
    let (mut ssh3_w, mut ssh3_r) = ssh3.split();

    let up = async move {
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = local_r.read(&mut buf).await?;
            if n == 0 {
                let _ = ssh3_w.finish();
                break;
            }
            ssh3_w.send(Bytes::copy_from_slice(&buf[..n])).await?;
            total = total.saturating_add(n as u64);
        }
        Ok::<u64, OxError>(total)
    };

    let down = async move {
        let mut total = 0u64;
        while let Some(chunk) = ssh3_r.recv().await? {
            if !chunk.is_empty() {
                local_w.write_all(&chunk).await?;
                total = total.saturating_add(chunk.len() as u64);
            }
        }
        let _ = local_w.shutdown().await;
        Ok::<u64, OxError>(total)
    };

    let (up_res, down_res) = tokio::join!(up, down);
    Ok((up_res?, down_res?))
}

// ============================================================================
// Stdio Forwarding (`-W host:port`)
// ============================================================================

/// Run OpenSSH `-W host:port` stdio forwarding between local `stdin`/`stdout` and a remote TCP stream.
pub async fn run_stdio_forward(
    transport: &ClientTransport,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    let remote = transport.open_stdio(target_host, target_port).await?;
    pump_stdio(tokio::io::stdin(), tokio::io::stdout(), remote).await
}

// Keep replay plumbing private so callers can still exhaustively match
// the published ForwardedStream variants.
pub(super) enum RegistryStream {
    Plain(Box<ForwardedStream>),
    Resumable(tokio::io::DuplexStream),
}

impl From<ForwardedStream> for RegistryStream {
    fn from(stream: ForwardedStream) -> Self {
        Self::Plain(Box::new(stream))
    }
}

pub(super) async fn pump_registry_stream<S>(
    mut local: S,
    remote: impl Into<RegistryStream>,
) -> Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match remote.into() {
        RegistryStream::Plain(stream) => pump_forwarded_stream(local, *stream).await,
        RegistryStream::Resumable(mut stream) => Ok(tokio::io::copy_bidirectional_with_sizes(
            &mut local,
            &mut stream,
            FORWARD_COPY_BUF_BYTES,
            FORWARD_COPY_BUF_BYTES,
        )
        .await?),
    }
}
