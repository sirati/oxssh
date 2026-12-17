//! Lock-free asynchronous forwarding engine for OxSSH client.
//!
//! Supports all forwarding modes across [`RacedConnection`] (`OxQuic`, `Ssh3`, `Ssh2`):
//! - Local TCP (`-L [bind:]port:host:port`) & Local Unix (`-L /local.sock:...`)
//! - Remote TCP (`-R [bind:]port:host:port`) & Remote Unix (`-R /remote.sock:...`)
//! - Dynamic SOCKS4 / SOCKS4a / SOCKS5 (RFC 1928) (`-D [bind:]port`)
//! - Reverse Dynamic SOCKS (`-R [bind:]port`)
//! - Local UDP (`-L udp:...`) & Remote UDP (`-R udp:...`) over QUIC datagrams with
//!   lock-free per-peer NAT table actors and idle timeout GC
//! - Stdio forwarding (`-W host:port`)
//! - SSH Agent forwarding (`-A`) via `oxssh_platform::agent::connect_local_agent`
//! - X11 forwarding (`-X` / `-Y`) via `oxssh_platform::x11`
//! - TUN/TAP Layer 3/2 VPN forwarding (`-w local:remote`) via `oxssh_platform::tunnel::AsyncTunnel`
//! - [`ForwardRegistryActor`] managing live `~C` / `-O forward` / `-O cancel` / `~#` updates
//!   and seamless transport swap on `OxQuic` auto-reconnect.
//!
//! Zero locks (`Mutex` / `RwLock` never used), zero `unsafe` code.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use oxssh_config::format_forward_spec;
use oxssh_core::actor::ask;
use oxssh_core::{ForwardEndpoint, ForwardSpec, OxError, Result, TunnelMode};
use oxssh_mux::ForwardId;
use oxssh_platform::agent::connect_local_agent;
use oxssh_platform::tunnel::open_tunnel;
use oxssh_platform::x11::{
    X11_AUTH_PROTOCOL, X11Display, connect_local_x11, generate_mit_magic_cookie, parse_env_display,
};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::{ChannelStream, Ssh2Client};
use oxssh_ssh3::{Ssh3Client, Ssh3ForwardedChannel, Ssh3TcpStream, Ssh3UdpChannel};
use oxssh_transport::{OxByteStream, OxQuicClient, OxUdpChannel, RacedConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::escape::CancelTarget;

/// Default idle timeout for per-peer UDP NAT table entries.
pub const DEFAULT_UDP_NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default periodic GC sweep interval for UDP NAT table actors.
pub const DEFAULT_UDP_NAT_GC_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum concurrent UDP NAT peers tracked per forwarding listener.
pub const MAX_UDP_NAT_PEERS: usize = 1024;
/// Maximum NUL-terminated string length accepted in SOCKS4/4a requests.
const MAX_SOCKS4_FIELD_LEN: usize = 512;

// ============================================================================
// Lock-Free Cloneable Transport Wrapper
// ============================================================================

/// Cheaply cloneable, lock-free handle to an authenticated [`RacedConnection`].
#[derive(Clone)]
#[allow(clippy::large_enum_variant, reason = "transport handles are passed by value")]
pub enum ClientTransport {
    OxQuic(OxQuicClient),
    Ssh3(Arc<Ssh3Client>),
    Ssh2(Ssh2Client),
}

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
}

/// Connector consumed by [`ForwardRegistryActor`] (real SSH transport or direct local loopback
/// connector for standalone unit/integration testing).
#[derive(Clone, Debug)]
pub enum ForwardConnector {
    /// Authenticated `OxQuic`, `Ssh3`, or `Ssh2` transport.
    Transport(Box<ClientTransport>),
    /// Direct local TCP/UDP/Unix dialer (used for deterministic SOCKS5/registry tests).
    DirectLocal,
}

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
    async fn open_direct_tcp(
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

    async fn open_streamlocal(&self, socket_path: &str) -> Result<ForwardedStream> {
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

    async fn open_direct_udp(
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

/// Unified bidirectional remote stream for TCP, Stdio, Unix, Agent, and X11 forwarding.
pub enum ForwardedStream {
    OxQuic(OxByteStream),
    Ssh3(Ssh3TcpStream),
    Ssh2(ChannelStream<oxssh_ssh2::russh::client::Msg>),
    DirectTcp(TcpStream),
    #[cfg(unix)]
    DirectUnix(tokio::net::UnixStream),
}

/// Unified remote UDP channel for `-L udp:...` per-peer NAT pumping.
pub enum RemoteUdpChannel {
    OxQuic(OxUdpChannel),
    Ssh3(Ssh3UdpChannel),
    DirectLocal(UdpSocket),
}

/// Pump bytes bidirectionally between any local `AsyncRead + AsyncWrite` stream and a
/// [`ForwardedStream`] without locks.
pub async fn pump_forwarded_stream<S>(mut local: S, remote: ForwardedStream) -> Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match remote {
        ForwardedStream::OxQuic(mut r) => {
            let counts = tokio::io::copy_bidirectional(&mut local, &mut r).await?;
            Ok(counts)
        }
        ForwardedStream::Ssh2(mut r) => {
            let counts = tokio::io::copy_bidirectional(&mut local, &mut r).await?;
            Ok(counts)
        }
        ForwardedStream::DirectTcp(mut r) => {
            let counts = tokio::io::copy_bidirectional(&mut local, &mut r).await?;
            Ok(counts)
        }
        #[cfg(unix)]
        ForwardedStream::DirectUnix(mut r) => {
            let counts = tokio::io::copy_bidirectional(&mut local, &mut r).await?;
            Ok(counts)
        }
        ForwardedStream::Ssh3(r) => pump_local_and_ssh3(local, r).await,
    }
}

async fn pump_local_and_ssh3<S>(local: S, ssh3: Ssh3TcpStream) -> Result<(u64, u64)>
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

/// Pump arbitrary `(reader, writer)` stdio handles against a [`ForwardedStream`] until EOF.
pub async fn pump_stdio<R, W>(mut reader: R, mut writer: W, remote: ForwardedStream) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    match remote {
        ForwardedStream::OxQuic(stream) => {
            let (mut send, mut recv) = stream.split();
            let up = async move {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let n = reader.read(&mut buf).await?;
                    if n == 0 {
                        let _ = send.finish();
                        break;
                    }
                    send.write_all(&buf[..n])
                        .await
                        .map_err(oxssh_transport::map_quic_write_error)?;
                }
                Ok::<(), OxError>(())
            };
            let down = async move {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    match recv.read(&mut buf).await {
                        Ok(Some(n)) if n > 0 => {
                            writer.write_all(&buf[..n]).await?;
                            writer.flush().await?;
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(e) => return Err(OxError::Transport(format!("stdio recv failed: {e}"))),
                    }
                }
                let _ = writer.shutdown().await;
                Ok::<(), OxError>(())
            };
            let (u, d) = tokio::join!(up, down);
            u?;
            d?;
            Ok(())
        }
        ForwardedStream::Ssh3(stream) => {
            let (mut ssh3_w, mut ssh3_r) = stream.split();
            let up = async move {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let n = reader.read(&mut buf).await?;
                    if n == 0 {
                        let _ = ssh3_w.finish();
                        break;
                    }
                    ssh3_w.send(Bytes::copy_from_slice(&buf[..n])).await?;
                }
                Ok::<(), OxError>(())
            };
            let down = async move {
                while let Some(chunk) = ssh3_r.recv().await? {
                    if !chunk.is_empty() {
                        writer.write_all(&chunk).await?;
                        writer.flush().await?;
                    }
                }
                let _ = writer.shutdown().await;
                Ok::<(), OxError>(())
            };
            let (u, d) = tokio::join!(up, down);
            u?;
            d?;
            Ok(())
        }
        ForwardedStream::Ssh2(stream) => {
            let (mut r_read, mut r_write) = tokio::io::split(stream);
            let up = async move {
                let _ = tokio::io::copy(&mut reader, &mut r_write).await?;
                let _ = r_write.shutdown().await;
                Ok::<(), OxError>(())
            };
            let down = async move {
                let _ = tokio::io::copy(&mut r_read, &mut writer).await?;
                let _ = writer.flush().await;
                let _ = writer.shutdown().await;
                Ok::<(), OxError>(())
            };
            let (u, d) = tokio::join!(up, down);
            u?;
            d?;
            Ok(())
        }
        ForwardedStream::DirectTcp(stream) => {
            let (mut r_read, mut r_write) = tokio::io::split(stream);
            let up = async move {
                let _ = tokio::io::copy(&mut reader, &mut r_write).await?;
                let _ = r_write.shutdown().await;
                Ok::<(), OxError>(())
            };
            let down = async move {
                let _ = tokio::io::copy(&mut r_read, &mut writer).await?;
                let _ = writer.flush().await;
                Ok::<(), OxError>(())
            };
            let (u, d) = tokio::join!(up, down);
            u?;
            d?;
            Ok(())
        }
        #[cfg(unix)]
        ForwardedStream::DirectUnix(stream) => {
            let (mut r_read, mut r_write) = tokio::io::split(stream);
            let up = async move {
                let _ = tokio::io::copy(&mut reader, &mut r_write).await?;
                let _ = r_write.shutdown().await;
                Ok::<(), OxError>(())
            };
            let down = async move {
                let _ = tokio::io::copy(&mut r_read, &mut writer).await?;
                let _ = writer.flush().await;
                Ok::<(), OxError>(())
            };
            let (u, d) = tokio::join!(up, down);
            u?;
            d?;
            Ok(())
        }
    }
}

// ============================================================================
// SOCKS5 (RFC 1928) + SOCKS4 / SOCKS4a Lock-Free Async Server
// ============================================================================

/// Serve a single SOCKS5 (RFC 1928) or SOCKS4/SOCKS4a client stream over any dialer callback.
///
/// Reused by both `-D` (local SOCKS listener dialing over the SSH transport) and `-R [bind:]port`
/// (reverse dynamic SOCKS listener dialing targets locally).
pub async fn serve_socks_stream<S, F, Fut>(
    mut stream: S,
    peer_addr: SocketAddr,
    dial: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(String, u16, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<ForwardedStream>> + Send + 'static,
{
    let mut ver_buf = [0u8; 1];
    stream.read_exact(&mut ver_buf).await?;
    match ver_buf[0] {
        0x05 => serve_socks5(stream, peer_addr, dial).await,
        0x04 => serve_socks4(stream, peer_addr, dial).await,
        other => Err(OxError::Protocol(format!(
            "unsupported SOCKS protocol version 0x{other:02x}"
        ))),
    }
}

async fn serve_socks5<S, F, Fut>(mut stream: S, peer_addr: SocketAddr, dial: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(String, u16, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<ForwardedStream>> + Send + 'static,
{
    // 1. Greeting: VER(0x05 already read) | NMETHODS | METHODS[NMETHODS]
    let mut nmethods_buf = [0u8; 1];
    stream.read_exact(&mut nmethods_buf).await?;
    let nmethods = nmethods_buf[0] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 {
        stream.read_exact(&mut methods).await?;
    }

    if !methods.contains(&0x00) {
        // No acceptable authentication method.
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        let _ = stream.shutdown().await;
        return Err(OxError::Protocol(
            "SOCKS5 client did not offer NO AUTHENTICATION REQUIRED (0x00)".into(),
        ));
    }
    stream.write_all(&[0x05, 0x00]).await?;
    stream.flush().await?;

    // 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(OxError::Protocol(format!(
            "invalid SOCKS5 request version 0x{:02x}",
            hdr[0]
        )));
    }
    let cmd = hdr[1];
    let atyp = hdr[3];

    let target_host = match atyp {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            Ipv4Addr::from(addr).to_string()
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            if len == 0 {
                send_socks5_reply(&mut stream, 0x01).await;
                return Err(OxError::Protocol("empty SOCKS5 domain name".into()));
            }
            let mut domain = vec![0u8; len];
            stream.read_exact(&mut domain).await?;
            String::from_utf8(domain).map_err(|_| {
                OxError::Protocol("invalid UTF-8 in SOCKS5 domain name".into())
            })?
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        other => {
            send_socks5_reply(&mut stream, 0x08).await; // Address type not supported
            return Err(OxError::Protocol(format!(
                "unsupported SOCKS5 address type 0x{other:02x}"
            )));
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    if cmd != 0x01 {
        // Only CONNECT (0x01) is supported.
        send_socks5_reply(&mut stream, 0x07).await; // Command not supported
        return Err(OxError::Unsupported(format!(
            "unsupported SOCKS5 command 0x{cmd:02x}"
        )));
    }

    match dial(target_host, target_port, peer_addr).await {
        Ok(remote) => {
            // Reply: VER=5, REP=0 (succeeded), RSV=0, ATYP=1 (IPv4), BND=0.0.0.0:0
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            stream.flush().await?;
            let _ = pump_forwarded_stream(stream, remote).await?;
            Ok(())
        }
        Err(err) => {
            let rep = map_error_to_socks5_rep(&err);
            send_socks5_reply(&mut stream, rep).await;
            Err(err)
        }
    }
}

async fn send_socks5_reply<W: AsyncWrite + Unpin>(writer: &mut W, rep: u8) {
    let _ = writer
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

fn map_error_to_socks5_rep(err: &OxError) -> u8 {
    match err {
        OxError::PermissionDenied(_) => 0x02, // Connection not allowed by ruleset
        OxError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::ConnectionRefused => 0x05,
            std::io::ErrorKind::NetworkUnreachable => 0x03,
            std::io::ErrorKind::HostUnreachable => 0x04,
            std::io::ErrorKind::TimedOut => 0x06,
            _ => 0x01,
        },
        _ => 0x01, // General SOCKS server failure
    }
}

async fn serve_socks4<S, F, Fut>(mut stream: S, peer_addr: SocketAddr, dial: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(String, u16, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<ForwardedStream>> + Send + 'static,
{
    // VER(0x04 already read) | CD(1) | DSTPORT(2) | DSTIP(4) | USERID...0x00 [| DOMAIN...0x00]
    let mut req = [0u8; 7];
    stream.read_exact(&mut req).await?;
    let cmd = req[0];
    let target_port = u16::from_be_bytes([req[1], req[2]]);
    let ip_bytes = [req[3], req[4], req[5], req[6]];

    // Read NUL-terminated userid (bounded to prevent DoS).
    let _userid = read_nul_terminated(&mut stream, MAX_SOCKS4_FIELD_LEN).await?;

    // SOCKS4a extension: DSTIP is 0.0.0.x with x != 0 -> read NUL-terminated domain name.
    let target_host = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0
    {
        let host_bytes = read_nul_terminated(&mut stream, MAX_SOCKS4_FIELD_LEN).await?;
        let host = String::from_utf8(host_bytes)
            .map_err(|_| OxError::Protocol("invalid UTF-8 in SOCKS4a hostname".into()))?;
        if host.is_empty() {
            let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return Err(OxError::Protocol("empty SOCKS4a hostname".into()));
        }
        host
    } else {
        Ipv4Addr::from(ip_bytes).to_string()
    };

    if cmd != 0x01 {
        let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        let _ = stream.shutdown().await;
        return Err(OxError::Unsupported(format!(
            "unsupported SOCKS4 command 0x{cmd:02x}"
        )));
    }

    match dial(target_host, target_port, peer_addr).await {
        Ok(remote) => {
            let p = target_port.to_be_bytes();
            stream
                .write_all(&[
                    0x00,
                    0x5A,
                    p[0],
                    p[1],
                    ip_bytes[0],
                    ip_bytes[1],
                    ip_bytes[2],
                    ip_bytes[3],
                ])
                .await?;
            stream.flush().await?;
            let _ = pump_forwarded_stream(stream, remote).await?;
            Ok(())
        }
        Err(err) => {
            let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            let _ = stream.shutdown().await;
            Err(err)
        }
    }
}

async fn read_nul_terminated<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        reader.read_exact(&mut byte).await?;
        if byte[0] == 0 {
            return Ok(out);
        }
        if out.len() >= max_len {
            return Err(OxError::Protocol(format!(
                "SOCKS4 NUL-terminated field exceeded {max_len} bytes"
            )));
        }
        out.push(byte[0]);
    }
}

// ============================================================================
// Agent, X11, and TUN/TAP Forwarding Helpers
// ============================================================================

/// Start SSH agent forwarding (`-A`), bridging server-opened agent channels to the local agent
/// (`SSH_AUTH_SOCK` on Unix or Windows named pipe via [`connect_local_agent`]).
pub async fn start_agent_forwarding(
    transport: &ClientTransport,
    override_path: Option<PathBuf>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    match transport {
        ClientTransport::OxQuic(client) => {
            let mut rx = client.request_agent_forwarding().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(remote) = maybe_ch else { break; };
                            let path = override_path.clone();
                            tokio::spawn(async move {
                                match connect_local_agent(path.as_deref()).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::OxQuic(remote)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "agent forwarding connect_local_agent failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh2(client) => {
            let mut rx = client.register_agent_receiver().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(inbound) = maybe_ch else { break; };
                            let path = override_path.clone();
                            tokio::spawn(async move {
                                match connect_local_agent(path.as_deref()).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::Ssh2(inbound.stream)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "SSH2 agent forwarding connect_local_agent failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh3(client) => {
            let mut rx = client.request_agent_forwarding().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(remote) = maybe_ch else { break; };
                            let path = override_path.clone();
                            tokio::spawn(async move {
                                match connect_local_agent(path.as_deref()).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::Ssh3(remote)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "SSH3 agent forwarding connect_local_agent failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
    }
}

/// Prepared local X11 forwarding state (`DISPLAY`, cookie, screen).
#[derive(Debug, Clone)]
pub struct X11ForwardConfig {
    pub display: X11Display,
    pub auth_protocol: String,
    pub auth_cookie: String,
    pub screen_number: u32,
    pub single_connection: bool,
}

impl X11ForwardConfig {
    /// Prepare X11 forwarding from the `DISPLAY` environment variable and a fresh random cookie.
    pub fn from_env(single_connection: bool) -> Result<Self> {
        let display = parse_env_display()?;
        let auth_cookie = generate_mit_magic_cookie()?;
        let screen_number = u32::from(display.screen_number);
        Ok(Self {
            display,
            auth_protocol: X11_AUTH_PROTOCOL.to_owned(),
            auth_cookie,
            screen_number,
            single_connection,
        })
    }
}

/// Start X11 forwarding (`-X` / `-Y`), connecting incoming server X11 channels to the local X11 display.
pub async fn start_x11_forwarding(
    transport: &ClientTransport,
    cfg: &X11ForwardConfig,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let display = cfg.display.clone();
    match transport {
        ClientTransport::OxQuic(client) => {
            let mut rx = client
                .request_x11_forwarding(
                    cfg.single_connection,
                    &cfg.auth_protocol,
                    &cfg.auth_cookie,
                    cfg.screen_number,
                )
                .await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(ch) = maybe_ch else { break; };
                            let disp = display.clone();
                            tokio::spawn(async move {
                                match connect_local_x11(&disp).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::OxQuic(ch.stream)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "X11 local display connect failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh2(client) => {
            let mut rx = client.register_x11_receiver().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(ch) = maybe_ch else { break; };
                            let disp = display.clone();
                            tokio::spawn(async move {
                                match connect_local_x11(&disp).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::Ssh2(ch.stream)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "SSH2 X11 local display connect failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh3(_) => Err(OxError::Unsupported(
            "X11 forwarding is not supported over SSH3".into(),
        )),
    }
}

/// Start TUN/TAP Layer 3/2 VPN forwarding (`-w local:remote`) between [`oxssh_platform::tunnel::AsyncTunnel`]
/// and [`oxssh_transport::OxTunnelChannel`].
///
/// Returns the local OS tunnel interface name (e.g. `tun0`, `utun3`, `tap0`).
pub async fn start_tunnel_forwarding(
    transport: &ClientTransport,
    mode: TunnelMode,
    local_unit: Option<u32>,
    remote_unit: Option<u32>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<String> {
    let ClientTransport::OxQuic(client) = transport else {
        return Err(OxError::Unsupported(
            "TUN/TAP forwarding (-w) requires native OxSSH QUIC (oxssh/1) transport".into(),
        ));
    };

    let mut local_tun = open_tunnel(mode, local_unit)?;
    let iface_name = local_tun.name().to_owned();
    let ox_tunnel = client.open_tunnel(mode, remote_unit).await?;
    let (mut quic_send, mut quic_recv) = ox_tunnel.split();

    // Split QUIC stream reading/writing into dedicated non-cancelled tasks so
    // `read_message` / `write_message` are never cancelled mid-frame in `select!`.
    let (to_remote_tx, mut to_remote_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_remote_tx, mut from_remote_rx) = mpsc::channel::<Vec<u8>>(256);

    tokio::spawn(async move {
        while let Some(payload) = to_remote_rx.recv().await {
            if write_message(&mut quic_send, &OxMessage::TunnelPacket { payload })
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = quic_send.finish();
    });

    tokio::spawn(async move {
        loop {
            match read_message(&mut quic_recv).await {
                Ok(OxMessage::TunnelPacket { payload }) => {
                    if from_remote_tx.send(payload).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });

    let iface_log = iface_name.clone();
    tokio::spawn(async move {
        let mut read_buf = vec![0u8; 65_536];
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                pkt_res = local_tun.read_packet_into(&mut read_buf) => {
                    match pkt_res {
                        Ok(n) if n > 0 => {
                            if to_remote_tx.try_send(read_buf[..n].to_vec()).is_err()
                                && to_remote_tx.is_closed()
                            {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(iface = %iface_log, error = %e, "TUN read failed");
                            break;
                        }
                    }
                }
                maybe_in = from_remote_rx.recv() => {
                    let Some(pkt) = maybe_in else { break; };
                    if let Err(e) = local_tun.write_packet(&pkt).await {
                        warn!(iface = %iface_log, error = %e, "TUN write failed");
                        break;
                    }
                }
            }
        }
    });

    Ok(iface_name)
}

// ============================================================================
// ForwardRegistryActor (Single-Owner Lock-Free Actor)
// ============================================================================

/// Options governing local socket binding and UDP NAT GC in [`ForwardRegistryActor`].
#[derive(Debug, Clone)]
pub struct ForwardOptions {
    /// Unix socket bind mask (default `0o0177`, yielding `0o600` sockets).
    pub stream_local_bind_mask: u32,
    /// Unlink existing Unix socket file before binding (`StreamLocalBindUnlink`).
    pub stream_local_bind_unlink: bool,
    /// Idle timeout for per-peer UDP NAT entries.
    pub udp_nat_idle_timeout: Duration,
    /// GC interval for per-peer UDP NAT entries.
    pub udp_nat_gc_interval: Duration,
}

impl Default for ForwardOptions {
    fn default() -> Self {
        Self {
            stream_local_bind_mask: 0o0177,
            stream_local_bind_unlink: false,
            udp_nat_idle_timeout: DEFAULT_UDP_NAT_IDLE_TIMEOUT,
            udp_nat_gc_interval: DEFAULT_UDP_NAT_GC_INTERVAL,
        }
    }
}

/// Snapshot metadata for an active forwarding listener (used by `~#` and `ControlMaster`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveForwardEntry {
    pub id: ForwardId,
    pub spec: ForwardSpec,
    pub bound_addr: String,
    pub active_connections: usize,
}

enum RemoteCancelHook {
    None,
    OxQuicTcp { bind_host: String, bind_port: u16 },
    OxQuicUdp { channel_id: u32 },
    OxQuicStreamLocal { socket_path: String },
    Ssh2Tcp { bind_host: String, bind_port: u16 },
    Ssh2StreamLocal { socket_path: String },
}

struct ManagedForward {
    id: ForwardId,
    spec: ForwardSpec,
    bound_addr: String,
    stop_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    remote_cancel: RemoteCancelHook,
    local_unix_cleanup: Option<PathBuf>,
}

impl ManagedForward {
    fn snapshot(&self) -> ActiveForwardEntry {
        ActiveForwardEntry {
            id: self.id,
            spec: self.spec.clone(),
            bound_addr: self.bound_addr.clone(),
            active_connections: self.active_conns.load(Ordering::Relaxed),
        }
    }
}

#[allow(clippy::large_enum_variant, reason = "transport handles are passed by value")]
enum RegistryCmd {
    AddForward {
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<ActiveForwardEntry>>,
    },
    CancelForward {
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<()>>,
    },
    CancelByTarget {
        target: CancelTarget,
        reply: oneshot::Sender<Result<ForwardSpec>>,
    },
    ListForwards {
        reply: oneshot::Sender<Vec<ActiveForwardEntry>>,
    },
    ReplaceTransport {
        transport: ClientTransport,
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Cheaply cloneable, lock-free handle to [`ForwardRegistryActor`].
#[derive(Clone, Debug)]
pub struct ForwardRegistryHandle {
    cmd_tx: mpsc::Sender<RegistryCmd>,
}

impl ForwardRegistryHandle {
    /// Establish and register a new local, remote, UDP, Unix, or SOCKS forward live.
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardEntry> {
        ask(&self.cmd_tx, |reply| RegistryCmd::AddForward { spec, reply }).await?
    }

    /// Cancel an active forward by exact [`ForwardSpec`].
    pub async fn cancel_forward(&self, spec: &ForwardSpec) -> Result<()> {
        let spec = spec.clone();
        ask(&self.cmd_tx, |reply| RegistryCmd::CancelForward {
            spec,
            reply,
        })
        .await?
    }

    /// Cancel an active forward by `~C` [`CancelTarget`] (exact spec OR bind endpoint only).
    pub async fn cancel_by_target(&self, target: &CancelTarget) -> Result<ForwardSpec> {
        let target = target.clone();
        ask(&self.cmd_tx, |reply| RegistryCmd::CancelByTarget {
            target,
            reply,
        })
        .await?
    }

    /// List all currently active forwards and their live connection counts (`~#`).
    pub async fn list_forwards(&self) -> Result<Vec<ActiveForwardEntry>> {
        ask(&self.cmd_tx, |reply| RegistryCmd::ListForwards { reply }).await
    }

    /// Atomically replace the active [`ClientTransport`] after seamless `OxQuic` auto-reconnect,
    /// updating all local listeners in-place and re-establishing active remote (`-R`) listeners.
    pub async fn replace_transport(&self, transport: ClientTransport) -> Result<()> {
        ask(&self.cmd_tx, |reply| RegistryCmd::ReplaceTransport {
            transport,
            reply,
        })
        .await?
    }

    /// Stop all active listeners and shut down the registry actor cleanly.
    pub async fn shutdown(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| RegistryCmd::Shutdown { reply }).await
    }
}

/// Single-owner Tokio actor owning all active forwarding listeners without locks.
pub struct ForwardRegistryActor {
    connector_tx: watch::Sender<ForwardConnector>,
    options: ForwardOptions,
    cmd_rx: mpsc::Receiver<RegistryCmd>,
    next_id: ForwardId,
    forwards: HashMap<ForwardId, ManagedForward>,
    /// Shared receiver for server-initiated SSH3 reverse channels (created lazily).
    ssh3_reverse_tx: Option<mpsc::Sender<Ssh3ReverseReg>>,
}

struct Ssh3ReverseReg {
    bind_host: String,
    bind_port: u16,
    target: Ssh3ReverseTarget,
}

enum Ssh3ReverseTarget {
    Tcp {
        target_host: String,
        target_port: u16,
    },
    ReverseSocks,
}

impl ForwardRegistryActor {
    /// Spawn a new [`ForwardRegistryActor`] bound to `connector`.
    pub fn spawn(
        connector: impl Into<ForwardConnector>,
        options: ForwardOptions,
    ) -> ForwardRegistryHandle {
        let (connector_tx, _rx) = watch::channel(connector.into());
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let actor = Self {
            connector_tx,
            options,
            cmd_rx,
            next_id: 1,
            forwards: HashMap::new(),
            ssh3_reverse_tx: None,
        };
        tokio::spawn(actor.run());
        ForwardRegistryHandle { cmd_tx }
    }

    async fn run(mut self) {
        while let Some(cmd) = self.cmd_rx.recv().await {
            match cmd {
                RegistryCmd::AddForward { spec, reply } => {
                    let res = self.handle_add_forward(spec).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::CancelForward { spec, reply } => {
                    let res = self.handle_cancel_exact(&spec).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::CancelByTarget { target, reply } => {
                    let res = self.handle_cancel_target(&target).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::ListForwards { reply } => {
                    let mut list: Vec<ActiveForwardEntry> =
                        self.forwards.values().map(ManagedForward::snapshot).collect();
                    list.sort_by_key(|e| e.id);
                    let _ = reply.send(list);
                }
                RegistryCmd::ReplaceTransport { transport, reply } => {
                    let res = self.handle_replace_transport(transport).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::Shutdown { reply } => {
                    self.shutdown_all().await;
                    let _ = reply.send(());
                    break;
                }
            }
        }
        self.shutdown_all().await;
    }

    async fn handle_add_forward(&mut self, spec: ForwardSpec) -> Result<ActiveForwardEntry> {
        let id = self.next_id;
        let managed = self.start_forward(id, spec).await?;
        self.next_id = self.next_id.saturating_add(1);
        let entry = managed.snapshot();
        self.forwards.insert(id, managed);
        Ok(entry)
    }

    async fn start_forward(&mut self, id: ForwardId, spec: ForwardSpec) -> Result<ManagedForward> {
        match &spec {
            ForwardSpec::Local { bind, target } => {
                self.start_local_forward(id, spec.clone(), bind.clone(), target.clone())
                    .await
            }
            ForwardSpec::DynamicSocks {
                bind_host,
                bind_port,
            } => {
                self.start_dynamic_socks(id, spec.clone(), bind_host.clone(), *bind_port)
                    .await
            }
            ForwardSpec::Remote { bind, target } => {
                self.start_remote_forward(id, spec.clone(), bind.clone(), target.clone())
                    .await
            }
            ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            } => {
                self.start_reverse_dynamic_socks(id, spec.clone(), bind_host.clone(), *bind_port)
                    .await
            }
            ForwardSpec::Stdio { .. } => Err(OxError::Config(
                "stdio forwarding (-W) cannot be added to the background forward registry".into(),
            )),
        }
    }

    async fn start_local_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
        bind: ForwardEndpoint,
        target: ForwardEndpoint,
    ) -> Result<ManagedForward> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let conn_rx = self.connector_tx.subscribe();

        match bind {
            ForwardEndpoint::Tcp { host, port } => {
                let listener = bind_tcp_listener(&host, port).await?;
                let bound_addr = listener.local_addr()?.to_string();
                let conns = Arc::clone(&active_conns);

                tokio::spawn(async move {
                    let mut stop = stop_rx;
                    loop {
                        tokio::select! {
                            biased;
                            res = stop.changed() => {
                                if res.is_err() || *stop.borrow() {
                                    break;
                                }
                            }
                            accepted = listener.accept() => {
                                match accepted {
                                    Ok((stream, peer)) => {
                                        let _ = stream.set_nodelay(true);
                                        let connector = conn_rx.borrow().clone();
                                        let target_clone = target.clone();
                                        let conns_clone = Arc::clone(&conns);
                                        tokio::spawn(async move {
                                            let _guard = ActiveConnGuard::enter(conns_clone);
                                            let remote_res = match target_clone {
                                                ForwardEndpoint::Tcp { host, port } => {
                                                    connector
                                                        .open_direct_tcp(
                                                            &host,
                                                            port,
                                                            &peer.ip().to_string(),
                                                            peer.port(),
                                                        )
                                                        .await
                                                }
                                                ForwardEndpoint::Unix(path) => {
                                                    connector
                                                        .open_streamlocal(&path.to_string_lossy())
                                                        .await
                                                }
                                                ForwardEndpoint::Udp { .. } => Err(OxError::Config(
                                                    "cannot forward TCP listener directly to UDP target".into(),
                                                )),
                                            };
                                            match remote_res {
                                                Ok(remote) => {
                                                    let _ = pump_forwarded_stream(stream, remote).await;
                                                }
                                                Err(e) => {
                                                    debug!(error = %e, "local TCP forward dial failed");
                                                }
                                            }
                                        });
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "local TCP listener accept error");
                                        tokio::time::sleep(Duration::from_millis(25)).await;
                                    }
                                }
                            }
                        }
                    }
                });

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::None,
                    local_unix_cleanup: None,
                })
            }

            ForwardEndpoint::Unix(local_path) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;

                    if self.options.stream_local_bind_unlink && local_path.exists() {
                        let _ = std::fs::remove_file(&local_path);
                    }
                    let listener = tokio::net::UnixListener::bind(&local_path).map_err(|e| {
                        std::io::Error::new(
                            e.kind(),
                            format!("bind [{}]: {e}", local_path.display()),
                        )
                    })?;
                    let mode = 0o666 & !self.options.stream_local_bind_mask;
                    let _ = std::fs::set_permissions(&local_path, std::fs::Permissions::from_mode(mode));
                    let bound_addr = local_path.display().to_string();
                    let conns = Arc::clone(&active_conns);

                    tokio::spawn(async move {
                        let mut stop = stop_rx;
                        loop {
                            tokio::select! {
                                biased;
                                res = stop.changed() => {
                                    if res.is_err() || *stop.borrow() {
                                        break;
                                    }
                                }
                                accepted = listener.accept() => {
                                    match accepted {
                                        Ok((stream, _peer)) => {
                                            let connector = conn_rx.borrow().clone();
                                            let target_clone = target.clone();
                                            let conns_clone = Arc::clone(&conns);
                                            tokio::spawn(async move {
                                                let _guard = ActiveConnGuard::enter(conns_clone);
                                                let remote_res = match target_clone {
                                                    ForwardEndpoint::Unix(path) => {
                                                        connector
                                                            .open_streamlocal(&path.to_string_lossy())
                                                            .await
                                                    }
                                                    ForwardEndpoint::Tcp { host, port } => {
                                                        connector
                                                            .open_direct_tcp(&host, port, "unix", 0)
                                                            .await
                                                    }
                                                    ForwardEndpoint::Udp { .. } => Err(OxError::Config(
                                                        "cannot forward Unix listener to UDP target".into(),
                                                    )),
                                                };
                                                match remote_res {
                                                    Ok(remote) => {
                                                        let _ = pump_forwarded_stream(stream, remote).await;
                                                    }
                                                    Err(e) => {
                                                        debug!(error = %e, "local Unix forward dial failed");
                                                    }
                                                }
                                            });
                                        }
                                        Err(e) => {
                                            debug!(error = %e, "local Unix accept error");
                                            tokio::time::sleep(Duration::from_millis(25)).await;
                                        }
                                    }
                                }
                            }
                        }
                    });

                    Ok(ManagedForward {
                        id,
                        spec,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        remote_cancel: RemoteCancelHook::None,
                        local_unix_cleanup: Some(local_path),
                    })
                }
                #[cfg(not(unix))]
                {
                    let _ = (local_path, target, conn_rx, stop_rx);
                    Err(OxError::Unsupported(
                        "local Unix domain socket forwarding is not supported on this platform"
                            .into(),
                    ))
                }
            }

            ForwardEndpoint::Udp { host, port } => {
                let ForwardEndpoint::Udp {
                    host: target_host,
                    port: target_port,
                } = target
                else {
                    return Err(OxError::Config(
                        "local UDP forward requires a UDP target endpoint".into(),
                    ));
                };

                // Verify the current transport supports UDP before binding.
                if let ForwardConnector::Transport(t) = &*self.connector_tx.borrow()
                    && matches!(t.as_ref(), ClientTransport::Ssh2(_))
                {
                    return Err(OxError::Unsupported(
                        "UDP forwarding (-L udp:...) requires OxSSH QUIC or SSH3 transport".into(),
                    ));
                }

                let local_sock = Arc::new(bind_udp_socket(&host, port).await?);
                let bound_addr = format!("udp/{}", local_sock.local_addr()?);
                let idle_timeout = self.options.udp_nat_idle_timeout;
                let gc_interval = self.options.udp_nat_gc_interval;
                let conns = Arc::clone(&active_conns);

                // Single-owner per-peer UDP NAT table actor (zero locks!).
                tokio::spawn(run_local_udp_nat_actor(
                    local_sock,
                    target_host,
                    target_port,
                    conn_rx,
                    stop_rx,
                    conns,
                    idle_timeout,
                    gc_interval,
                ));

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::None,
                    local_unix_cleanup: None,
                })
            }
        }
    }

    async fn start_dynamic_socks(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
        bind_host: String,
        bind_port: u16,
    ) -> Result<ManagedForward> {
        let listener = bind_tcp_listener(&bind_host, bind_port).await?;
        let bound_addr = listener.local_addr()?.to_string();
        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let conn_rx = self.connector_tx.subscribe();
        let conns = Arc::clone(&active_conns);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let connector = conn_rx.borrow().clone();
                                let conns_clone = Arc::clone(&conns);
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::enter(conns_clone);
                                    let res = serve_socks_stream(
                                        stream,
                                        peer,
                                        move |target_host, target_port, peer_addr| async move {
                                            connector
                                                .open_direct_tcp(
                                                    &target_host,
                                                    target_port,
                                                    &peer_addr.ip().to_string(),
                                                    peer_addr.port(),
                                                )
                                                .await
                                        },
                                    )
                                    .await;
                                    if let Err(e) = res {
                                        debug!(peer = %peer, error = %e, "SOCKS tunnel ended");
                                    }
                                });
                            }
                            Err(e) => {
                                debug!(error = %e, "SOCKS listener accept error");
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(ManagedForward {
            id,
            spec,
            bound_addr,
            stop_tx,
            active_conns,
            remote_cancel: RemoteCancelHook::None,
            local_unix_cleanup: None,
        })
    }

    async fn start_remote_forward(
        &mut self,
        id: ForwardId,
        spec: ForwardSpec,
        bind: ForwardEndpoint,
        target: ForwardEndpoint,
    ) -> Result<ManagedForward> {
        let connector = self.connector_tx.borrow().clone();
        let ForwardConnector::Transport(transport) = connector else {
            return Err(OxError::Unsupported(
                "remote forwarding (-R) requires an authenticated SSH transport".into(),
            ));
        };
        let transport = *transport;

        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        match bind {
            ForwardEndpoint::Tcp { host, port } => match transport {
                ClientTransport::OxQuic(client) => {
                    let mut listener = client.listen_reverse_tcp(&host, port).await?;
                    let bound_port = listener.bound_port();
                    let bound_addr = format!("{host}:{bound_port}");
                    let conns = Arc::clone(&active_conns);
                    let target_clone = target.clone();

                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                res = stop_rx.changed() => {
                                    if res.is_err() || *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                maybe_in = listener.accept() => {
                                    let Some(inbound) = maybe_in else { break; };
                                    let tgt = target_clone.clone();
                                    let conns_clone = Arc::clone(&conns);
                                    tokio::spawn(async move {
                                        let _guard = ActiveConnGuard::enter(conns_clone);
                                        pump_reverse_target(ForwardedStream::OxQuic(inbound.stream), tgt).await;
                                    });
                                }
                            }
                        }
                    });

                    Ok(ManagedForward {
                        id,
                        spec,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        remote_cancel: RemoteCancelHook::OxQuicTcp {
                            bind_host: host,
                            bind_port: bound_port,
                        },
                        local_unix_cleanup: None,
                    })
                }
                ClientTransport::Ssh2(client) => {
                    let mut listener = client.listen_remote_tcpip(&host, port).await?;
                    let bound_port = listener.bound_port();
                    let bound_addr = format!("{host}:{bound_port}");
                    let conns = Arc::clone(&active_conns);
                    let target_clone = target.clone();

                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                res = stop_rx.changed() => {
                                    if res.is_err() || *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                maybe_in = listener.accept() => {
                                    let Some(inbound) = maybe_in else { break; };
                                    let tgt = target_clone.clone();
                                    let conns_clone = Arc::clone(&conns);
                                    tokio::spawn(async move {
                                        let _guard = ActiveConnGuard::enter(conns_clone);
                                        pump_reverse_target(ForwardedStream::Ssh2(inbound.stream), tgt).await;
                                    });
                                }
                            }
                        }
                    });

                    Ok(ManagedForward {
                        id,
                        spec,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        remote_cancel: RemoteCancelHook::Ssh2Tcp {
                            bind_host: host,
                            bind_port: bound_port,
                        },
                        local_unix_cleanup: None,
                    })
                }
                ClientTransport::Ssh3(client) => {
                    let ForwardEndpoint::Tcp {
                        host: target_host,
                        port: target_port,
                    } = target
                    else {
                        return Err(OxError::Unsupported(
                            "SSH3 reverse forwarding supports TCP targets only".into(),
                        ));
                    };
                    self.ensure_ssh3_reverse_dispatcher(&client).await?;
                    if let Some(ref reg_tx) = self.ssh3_reverse_tx {
                        let _ = reg_tx
                            .send(Ssh3ReverseReg {
                                bind_host: host.clone(),
                                bind_port: port,
                                target: Ssh3ReverseTarget::Tcp {
                                    target_host,
                                    target_port,
                                },
                            })
                            .await;
                    }
                    Ok(ManagedForward {
                        id,
                        spec,
                        bound_addr: format!("{host}:{port}"),
                        stop_tx,
                        active_conns,
                        remote_cancel: RemoteCancelHook::None,
                        local_unix_cleanup: None,
                    })
                }
            },

            ForwardEndpoint::Unix(remote_path) => {
                let remote_str = remote_path.to_string_lossy().into_owned();
                match transport {
                    ClientTransport::OxQuic(client) => {
                        let mut listener = client
                            .listen_streamlocal(
                                &remote_str,
                                self.options.stream_local_bind_mask,
                                self.options.stream_local_bind_unlink,
                            )
                            .await?;
                        let conns = Arc::clone(&active_conns);
                        let target_clone = target.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    res = stop_rx.changed() => {
                                        if res.is_err() || *stop_rx.borrow() {
                                            break;
                                        }
                                    }
                                    maybe_in = listener.accept() => {
                                        let Some(inbound) = maybe_in else { break; };
                                        let tgt = target_clone.clone();
                                        let conns_clone = Arc::clone(&conns);
                                        tokio::spawn(async move {
                                            let _guard = ActiveConnGuard::enter(conns_clone);
                                            pump_reverse_target(ForwardedStream::OxQuic(inbound.stream), tgt).await;
                                        });
                                    }
                                }
                            }
                        });
                        Ok(ManagedForward {
                            id,
                            spec,
                            bound_addr: remote_str.clone(),
                            stop_tx,
                            active_conns,
                            remote_cancel: RemoteCancelHook::OxQuicStreamLocal {
                                socket_path: remote_str,
                            },
                            local_unix_cleanup: None,
                        })
                    }
                    ClientTransport::Ssh2(client) => {
                        let mut listener = client.listen_remote_streamlocal(&remote_str).await?;
                        let conns = Arc::clone(&active_conns);
                        let target_clone = target.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    res = stop_rx.changed() => {
                                        if res.is_err() || *stop_rx.borrow() {
                                            break;
                                        }
                                    }
                                    maybe_in = listener.accept() => {
                                        let Some(inbound) = maybe_in else { break; };
                                        let tgt = target_clone.clone();
                                        let conns_clone = Arc::clone(&conns);
                                        tokio::spawn(async move {
                                            let _guard = ActiveConnGuard::enter(conns_clone);
                                            pump_reverse_target(ForwardedStream::Ssh2(inbound.stream), tgt).await;
                                        });
                                    }
                                }
                            }
                        });
                        Ok(ManagedForward {
                            id,
                            spec,
                            bound_addr: remote_str.clone(),
                            stop_tx,
                            active_conns,
                            remote_cancel: RemoteCancelHook::Ssh2StreamLocal {
                                socket_path: remote_str,
                            },
                            local_unix_cleanup: None,
                        })
                    }
                    ClientTransport::Ssh3(_) => Err(OxError::Unsupported(
                        "SSH3 does not support remote Unix domain socket forwarding".into(),
                    )),
                }
            }

            ForwardEndpoint::Udp { host, port } => {
                let ForwardEndpoint::Udp {
                    host: target_host,
                    port: target_port,
                } = target
                else {
                    return Err(OxError::Config(
                        "remote UDP forward requires a UDP target endpoint".into(),
                    ));
                };
                let ClientTransport::OxQuic(client) = transport else {
                    return Err(OxError::Unsupported(
                        "remote UDP forwarding (-R udp:...) requires native OxSSH QUIC transport"
                            .into(),
                    ));
                };
                let udp_ch = client.listen_reverse_udp(&host, port).await?;
                let channel_id = udp_ch.channel_id();
                let bound_port = udp_ch.bound_port().unwrap_or(port);
                let bound_addr = format!("udp/{host}:{bound_port}");
                let idle_timeout = self.options.udp_nat_idle_timeout;
                let gc_interval = self.options.udp_nat_gc_interval;
                let conns = Arc::clone(&active_conns);

                // Single-owner per-peer remote UDP NAT table actor (zero locks!).
                tokio::spawn(run_remote_udp_nat_actor(
                    udp_ch,
                    target_host,
                    target_port,
                    stop_rx,
                    conns,
                    idle_timeout,
                    gc_interval,
                ));

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::OxQuicUdp { channel_id },
                    local_unix_cleanup: None,
                })
            }
        }
    }

    async fn start_reverse_dynamic_socks(
        &mut self,
        id: ForwardId,
        spec: ForwardSpec,
        bind_host: String,
        bind_port: u16,
    ) -> Result<ManagedForward> {
        let connector = self.connector_tx.borrow().clone();
        let ForwardConnector::Transport(transport) = connector else {
            return Err(OxError::Unsupported(
                "reverse dynamic SOCKS (-R [bind:]port) requires an authenticated SSH transport"
                    .into(),
            ));
        };
        let transport = *transport;

        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        match transport {
            ClientTransport::OxQuic(client) => {
                let mut listener = client.listen_reverse_tcp(&bind_host, bind_port).await?;
                let bound_port = listener.bound_port();
                let bound_addr = format!("{bind_host}:{bound_port}");
                let conns = Arc::clone(&active_conns);

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            maybe_in = listener.accept() => {
                                let Some(inbound) = maybe_in else { break; };
                                let peer = parse_peer_sockaddr(&inbound.peer_host, inbound.peer_port);
                                let conns_clone = Arc::clone(&conns);
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::enter(conns_clone);
                                    let _ = serve_socks_stream(
                                        inbound.stream,
                                        peer,
                                        dial_local_tcp_for_reverse_socks,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                });

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::OxQuicTcp {
                        bind_host,
                        bind_port: bound_port,
                    },
                    local_unix_cleanup: None,
                })
            }
            ClientTransport::Ssh2(client) => {
                let mut listener = client.listen_remote_tcpip(&bind_host, bind_port).await?;
                let bound_port = listener.bound_port();
                let bound_addr = format!("{bind_host}:{bound_port}");
                let conns = Arc::clone(&active_conns);

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            maybe_in = listener.accept() => {
                                let Some(inbound) = maybe_in else { break; };
                                let peer = parse_peer_sockaddr(
                                    &inbound.originator_address,
                                    inbound.originator_port,
                                );
                                let conns_clone = Arc::clone(&conns);
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::enter(conns_clone);
                                    let _ = serve_socks_stream(
                                        inbound.stream,
                                        peer,
                                        dial_local_tcp_for_reverse_socks,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                });

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::Ssh2Tcp {
                        bind_host,
                        bind_port: bound_port,
                    },
                    local_unix_cleanup: None,
                })
            }
            ClientTransport::Ssh3(client) => {
                self.ensure_ssh3_reverse_dispatcher(&client).await?;
                if let Some(ref reg_tx) = self.ssh3_reverse_tx {
                    let _ = reg_tx
                        .send(Ssh3ReverseReg {
                            bind_host: bind_host.clone(),
                            bind_port,
                            target: Ssh3ReverseTarget::ReverseSocks,
                        })
                        .await;
                }
                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr: format!("{bind_host}:{bind_port}"),
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::None,
                    local_unix_cleanup: None,
                })
            }
        }
    }

    async fn ensure_ssh3_reverse_dispatcher(&mut self, client: &Arc<Ssh3Client>) -> Result<()> {
        if self.ssh3_reverse_tx.is_some() {
            return Ok(());
        }
        let mut rx = client.accept_forwarded_channels().await?;
        let (reg_tx, mut reg_rx) = mpsc::channel::<Ssh3ReverseReg>(64);
        tokio::spawn(async move {
            let mut routes: HashMap<(String, u16), Ssh3ReverseTarget> = HashMap::new();
            loop {
                tokio::select! {
                    biased;
                    maybe_reg = reg_rx.recv() => {
                        let Some(reg) = maybe_reg else { break; };
                        routes.insert((reg.bind_host, reg.bind_port), reg.target);
                    }
                    maybe_ch = rx.recv() => {
                        let Some(ch) = maybe_ch else { break; };
                        match ch {
                            Ssh3ForwardedChannel::Tcp {
                                connected_host,
                                connected_port,
                                originator_host,
                                originator_port,
                                stream,
                            } => {
                                let route = routes
                                    .get(&(connected_host.clone(), connected_port))
                                    .or_else(|| {
                                        routes.iter().find_map(|((h, p), t)| {
                                            (*p == connected_port
                                                && (h == "*"
                                                    || h == "0.0.0.0"
                                                    || bind_host_matches(h, &connected_host)))
                                                .then_some(t)
                                        })
                                    });
                                if let Some(route) = route {
                                    match route {
                                        Ssh3ReverseTarget::Tcp { target_host, target_port } => {
                                            let tgt = ForwardEndpoint::Tcp {
                                                host: target_host.clone(),
                                                port: *target_port,
                                            };
                                            tokio::spawn(async move {
                                                pump_reverse_target(ForwardedStream::Ssh3(stream), tgt).await;
                                            });
                                        }
                                        Ssh3ReverseTarget::ReverseSocks => {
                                            let _ = (originator_host, originator_port);
                                            debug!("SSH3 reverse SOCKS channel received");
                                        }
                                    }
                                }
                            }
                            Ssh3ForwardedChannel::Udp { .. } => {}
                        }
                    }
                }
            }
        });
        self.ssh3_reverse_tx = Some(reg_tx);
        Ok(())
    }

    async fn handle_cancel_exact(&mut self, spec: &ForwardSpec) -> Result<()> {
        let Some(id) = self
            .forwards
            .iter()
            .find(|(_, f)| &f.spec == spec)
            .map(|(id, _)| *id)
        else {
            return Err(OxError::Config(format!(
                "no active forward matching '{}'",
                format_forward_spec(spec)
            )));
        };
        self.remove_and_stop(id).await
    }

    async fn handle_cancel_target(&mut self, target: &CancelTarget) -> Result<ForwardSpec> {
        let found = self
            .forwards
            .iter()
            .find(|(_, f)| matches_cancel_target(&f.spec, target))
            .map(|(id, f)| (*id, f.spec.clone()));

        let Some((id, spec)) = found else {
            return Err(OxError::Config(format!(
                "no active forward matching cancel target {target:?}"
            )));
        };
        self.remove_and_stop(id).await?;
        Ok(spec)
    }

    async fn remove_and_stop(&mut self, id: ForwardId) -> Result<()> {
        let Some(managed) = self.forwards.remove(&id) else {
            return Ok(());
        };
        self.stop_managed(managed).await;
        Ok(())
    }

    async fn stop_managed(&self, managed: ManagedForward) {
        let _ = managed.stop_tx.send(true);
        if let Some(ref path) = managed.local_unix_cleanup {
            let _ = std::fs::remove_file(path);
        }
        let connector = self.connector_tx.borrow().clone();
        if let ForwardConnector::Transport(transport) = connector {
            match (*transport, managed.remote_cancel) {
                (
                    ClientTransport::OxQuic(c),
                    RemoteCancelHook::OxQuicTcp {
                        bind_host,
                        bind_port,
                    },
                ) => {
                    let _ = c.cancel_reverse_tcp(&bind_host, bind_port).await;
                }
                (ClientTransport::OxQuic(c), RemoteCancelHook::OxQuicUdp { channel_id }) => {
                    let _ = c.cancel_reverse_udp(channel_id).await;
                }
                (
                    ClientTransport::OxQuic(c),
                    RemoteCancelHook::OxQuicStreamLocal { socket_path },
                ) => {
                    let _ = c.cancel_streamlocal(&socket_path).await;
                }
                (
                    ClientTransport::Ssh2(c),
                    RemoteCancelHook::Ssh2Tcp {
                        bind_host,
                        bind_port,
                    },
                ) => {
                    let _ = c.cancel_remote_tcpip(&bind_host, bind_port).await;
                }
                (
                    ClientTransport::Ssh2(c),
                    RemoteCancelHook::Ssh2StreamLocal { socket_path },
                ) => {
                    let _ = c.cancel_remote_streamlocal(&socket_path).await;
                }
                _ => {}
            }
        }
    }

    async fn handle_replace_transport(&mut self, new_transport: ClientTransport) -> Result<()> {
        // 1. Atomically swap the connector watched by all local `-L` / `-D` listeners!
        let _ = self
            .connector_tx
            .send(ForwardConnector::Transport(Box::new(new_transport)));
        self.ssh3_reverse_tx = None;

        // 2. Re-establish all active remote (`-R`) forwards on the newly reconnected transport.
        let remote_ids: Vec<(ForwardId, ForwardSpec)> = self
            .forwards
            .iter()
            .filter(|(_, f)| {
                matches!(
                    f.spec,
                    ForwardSpec::Remote { .. } | ForwardSpec::ReverseDynamicSocks { .. }
                )
            })
            .map(|(id, f)| (*id, f.spec.clone()))
            .collect();

        for (id, spec) in remote_ids {
            if let Some(old) = self.forwards.remove(&id) {
                let _ = old.stop_tx.send(true);
            }
            match self.start_forward(id, spec.clone()).await {
                Ok(restarted) => {
                    info!(
                        id,
                        bound = %restarted.bound_addr,
                        "re-established remote forward after seamless reconnect"
                    );
                    self.forwards.insert(id, restarted);
                }
                Err(e) => {
                    warn!(
                        id,
                        spec = %format_forward_spec(&spec),
                        error = %e,
                        "failed to re-establish remote forward after reconnect"
                    );
                }
            }
        }
        Ok(())
    }

    async fn shutdown_all(&mut self) {
        let all: Vec<ManagedForward> = self.forwards.drain().map(|(_, v)| v).collect();
        for managed in all {
            self.stop_managed(managed).await;
        }
    }
}

// ============================================================================
// Lock-Free Per-Peer UDP NAT Table Actors (Local `-L udp:` & Remote `-R udp:`)
// ============================================================================

struct LocalUdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Instant,
}

#[allow(clippy::too_many_arguments)]
async fn run_local_udp_nat_actor(
    local_sock: Arc<UdpSocket>,
    target_host: String,
    target_port: u16,
    conn_rx: watch::Receiver<ForwardConnector>,
    mut stop_rx: watch::Receiver<bool>,
    active_conns: Arc<AtomicUsize>,
    idle_timeout: Duration,
    gc_interval: Duration,
) {
    let mut peers: HashMap<SocketAddr, LocalUdpNatEntry> = HashMap::new();
    let mut recv_buf = vec![0u8; 65_535];
    let mut gc_tick = tokio::time::interval(gc_interval.max(Duration::from_millis(100)));
    gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    gc_tick.tick().await;

    loop {
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = gc_tick.tick() => {
                let now = Instant::now();
                peers.retain(|_, entry| {
                    !entry.tx.is_closed() && now.duration_since(entry.last_seen) < idle_timeout
                });
                active_conns.store(peers.len(), Ordering::Relaxed);
            }
            recv_res = local_sock.recv_from(&mut recv_buf) => {
                let (n, peer) = match recv_res {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(error = %e, "local UDP forward socket recv_from failed");
                        break;
                    }
                };
                let payload = recv_buf[..n].to_vec();
                let now = Instant::now();

                if let Some(entry) = peers.get_mut(&peer)
                    && !entry.tx.is_closed()
                {
                    entry.last_seen = now;
                    let _ = entry.tx.try_send(payload);
                    continue;
                }

                // Evict oldest peer if NAT table is full.
                if peers.len() >= MAX_UDP_NAT_PEERS
                    && let Some(oldest_peer) = peers
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen)
                        .map(|(k, _)| *k)
                {
                    peers.remove(&oldest_peer);
                }

                let connector = conn_rx.borrow().clone();
                match connector.open_direct_udp(&target_host, target_port).await {
                    Ok(remote_ch) => {
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(128);
                        let _ = tx.try_send(payload);
                        let sock_clone = Arc::clone(&local_sock);
                        tokio::spawn(pump_single_local_udp_peer(sock_clone, peer, remote_ch, rx));
                        peers.insert(peer, LocalUdpNatEntry { tx, last_seen: now });
                        active_conns.store(peers.len(), Ordering::Relaxed);
                    }
                    Err(e) => {
                        debug!(peer = %peer, error = %e, "open_direct_udp failed for local UDP peer");
                    }
                }
            }
        }
    }
    peers.clear();
    active_conns.store(0, Ordering::Relaxed);
}

async fn pump_single_local_udp_peer(
    local_sock: Arc<UdpSocket>,
    peer: SocketAddr,
    remote_ch: RemoteUdpChannel,
    mut from_local_rx: mpsc::Receiver<Vec<u8>>,
) {
    match remote_ch {
        RemoteUdpChannel::OxQuic(ch) => {
            let (sender, mut receiver) = ch.split();
            let peer_str = peer.to_string();
            loop {
                tokio::select! {
                    biased;
                    maybe_out = from_local_rx.recv() => {
                        let Some(pkt) = maybe_out else { break; };
                        if sender.send(peer_str.clone(), pkt).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = receiver.recv() => {
                        let Some((_, pkt)) = maybe_in else { break; };
                        if local_sock.send_to(&pkt, peer).await.is_err() {
                            break;
                        }
                    }
                }
            }
            receiver.close();
        }
        RemoteUdpChannel::Ssh3(ch) => {
            let (sender, mut receiver) = ch.split();
            loop {
                tokio::select! {
                    biased;
                    maybe_out = from_local_rx.recv() => {
                        let Some(pkt) = maybe_out else { break; };
                        if sender.send(&pkt).is_err() {
                            break;
                        }
                    }
                    maybe_in = receiver.recv() => {
                        let Some(pkt) = maybe_in else { break; };
                        if local_sock.send_to(&pkt, peer).await.is_err() {
                            break;
                        }
                    }
                }
            }
            receiver.close();
        }
        RemoteUdpChannel::DirectLocal(udp) => {
            let mut buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    biased;
                    maybe_out = from_local_rx.recv() => {
                        let Some(pkt) = maybe_out else { break; };
                        if udp.send(&pkt).await.is_err() {
                            break;
                        }
                    }
                    recv_res = udp.recv(&mut buf) => {
                        match recv_res {
                            Ok(n) => {
                                if local_sock.send_to(&buf[..n], peer).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
}

struct RemoteUdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Instant,
}

async fn run_remote_udp_nat_actor(
    udp_ch: OxUdpChannel,
    target_host: String,
    target_port: u16,
    mut stop_rx: watch::Receiver<bool>,
    active_conns: Arc<AtomicUsize>,
    idle_timeout: Duration,
    gc_interval: Duration,
) {
    let (sender, mut receiver) = udp_ch.split();
    let mut peers: HashMap<String, RemoteUdpNatEntry> = HashMap::new();
    let mut gc_tick = tokio::time::interval(gc_interval.max(Duration::from_millis(100)));
    gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    gc_tick.tick().await;

    loop {
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = gc_tick.tick() => {
                let now = Instant::now();
                peers.retain(|_, entry| {
                    !entry.tx.is_closed() && now.duration_since(entry.last_seen) < idle_timeout
                });
                active_conns.store(peers.len(), Ordering::Relaxed);
            }
            maybe_in = receiver.recv() => {
                let Some((peer_addr, payload)) = maybe_in else { break; };
                let now = Instant::now();

                if let Some(entry) = peers.get_mut(&peer_addr)
                    && !entry.tx.is_closed()
                {
                    entry.last_seen = now;
                    let _ = entry.tx.try_send(payload);
                    continue;
                }

                if peers.len() >= MAX_UDP_NAT_PEERS
                    && let Some(oldest_key) = peers
                        .iter()
                        .min_by_key(|(_, e)| e.last_seen)
                        .map(|(k, _)| k.clone())
                {
                    peers.remove(&oldest_key);
                }

                let Ok(mut addrs) = tokio::net::lookup_host((target_host.as_str(), target_port)).await else {
                    continue;
                };
                let Some(target_addr) = addrs.next() else {
                    continue;
                };
                let bind = if target_addr.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let Ok(local_udp) = UdpSocket::bind(bind).await else {
                    continue;
                };
                if local_udp.connect(target_addr).await.is_err() {
                    continue;
                }

                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
                let _ = tx.try_send(payload);
                let sender_clone = sender.clone();
                let peer_key = peer_addr.clone();

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        tokio::select! {
                            biased;
                            maybe_out = rx.recv() => {
                                let Some(pkt) = maybe_out else { break; };
                                if local_udp.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                            recv_res = local_udp.recv(&mut buf) => {
                                match recv_res {
                                    Ok(n) => {
                                        if sender_clone.send(peer_key.clone(), buf[..n].to_vec()).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                });

                peers.insert(peer_addr, RemoteUdpNatEntry { tx, last_seen: now });
                active_conns.store(peers.len(), Ordering::Relaxed);
            }
        }
    }
    peers.clear();
    active_conns.store(0, Ordering::Relaxed);
    receiver.close();
}

// ============================================================================
// Formatting & Internal Utilities
// ============================================================================

/// Format active forwards in an OpenSSH-style `~#` listing.
pub fn format_active_forwards(entries: &[ActiveForwardEntry]) -> String {
    if entries.is_empty() {
        return "No active forwarded connections.\r\n".to_owned();
    }
    let mut out = String::from("The following connections are open:\r\n");
    for e in entries {
        let kind = match &e.spec {
            ForwardSpec::Local { .. } => "local",
            ForwardSpec::Remote { .. } => "remote",
            ForwardSpec::DynamicSocks { .. } => "dynamic-socks",
            ForwardSpec::ReverseDynamicSocks { .. } => "reverse-socks",
            ForwardSpec::Stdio { .. } => "stdio",
        };
        out.push_str(&format!(
            "  #{} [{}] {} (bound: {}, active: {})\r\n",
            e.id,
            kind,
            format_forward_spec(&e.spec),
            e.bound_addr,
            e.active_connections
        ));
    }
    out
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn pump_reverse_target(remote: ForwardedStream, target: ForwardEndpoint) {
    match target {
        ForwardEndpoint::Tcp { host, port } => match TcpStream::connect((host.as_str(), port)).await
        {
            Ok(local) => {
                let _ = local.set_nodelay(true);
                let _ = pump_forwarded_stream(local, remote).await;
            }
            Err(e) => {
                debug!(host = %host, port, error = %e, "reverse TCP forward local connect failed");
            }
        },
        ForwardEndpoint::Unix(path) => {
            #[cfg(unix)]
            {
                match tokio::net::UnixStream::connect(&path).await {
                    Ok(local) => {
                        let _ = pump_forwarded_stream(local, remote).await;
                    }
                    Err(e) => {
                        debug!(path = %path.display(), error = %e, "reverse Unix forward local connect failed");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (path, remote);
            }
        }
        ForwardEndpoint::Udp { .. } => {}
    }
}

async fn dial_local_tcp_for_reverse_socks(
    target_host: String,
    target_port: u16,
    _peer: SocketAddr,
) -> Result<ForwardedStream> {
    let local = TcpStream::connect((target_host.as_str(), target_port)).await?;
    let _ = local.set_nodelay(true);
    Ok(ForwardedStream::DirectTcp(local))
}

fn wrap_bind_io_error(addr: SocketAddr, err: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        err.kind(),
        format!("bind [{}]:{}: {err}", addr.ip(), addr.port()),
    )
}

async fn bind_tcp_listener(host: &str, port: u16) -> Result<TcpListener> {
    let bind_host = normalize_socket_bind_host(host);
    if let Ok(ip) = bind_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return TcpListener::bind(addr)
            .await
            .map_err(|e| OxError::Io(wrap_bind_io_error(addr, e)));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bind_host.as_str(), port))
        .await?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e) => last_err = Some(wrap_bind_io_error(addr, e)),
        }
    }
    Err(OxError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("bind [{host}]:{port}: no bindable address resolved"),
        )
    })))
}

async fn bind_udp_socket(host: &str, port: u16) -> Result<UdpSocket> {
    let bind_host = normalize_socket_bind_host(host);
    if let Ok(ip) = bind_host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return UdpSocket::bind(addr)
            .await
            .map_err(|e| OxError::Io(wrap_bind_io_error(addr, e)));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bind_host.as_str(), port))
        .await?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        match UdpSocket::bind(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(wrap_bind_io_error(addr, e)),
        }
    }
    Err(OxError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("bind [{host}]:{port}: no bindable UDP address resolved"),
        )
    })))
}

fn normalize_socket_bind_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed == "*" {
        "0.0.0.0".to_owned()
    } else if trimmed.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_owned()
    } else {
        trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed)
            .to_owned()
    }
}

fn parse_peer_sockaddr(host: &str, port: u16) -> SocketAddr {
    host.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, port))
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}

fn matches_cancel_target(spec: &ForwardSpec, target: &CancelTarget) -> bool {
    match target {
        CancelTarget::ExactSpec(wanted) => spec == wanted,
        CancelTarget::LocalBind(ep) => matches!(spec, ForwardSpec::Local { bind, .. } if bind_matches(bind, ep)),
        CancelTarget::RemoteBind(ep) => match spec {
            ForwardSpec::Remote { bind, .. } => bind_matches(bind, ep),
            ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            } => matches!(
                ep,
                ForwardEndpoint::Tcp { host, port }
                if bind_host_matches(bind_host, host) && *bind_port == *port
            ),
            _ => false,
        },
        CancelTarget::DynamicBind {
            bind_host,
            bind_port,
        } => matches!(
            spec,
            ForwardSpec::DynamicSocks { bind_host: h, bind_port: p }
            if bind_host_matches(h, bind_host) && *p == *bind_port
        ),
    }
}

fn bind_matches(actual: &ForwardEndpoint, wanted: &ForwardEndpoint) -> bool {
    match (actual, wanted) {
        (
            ForwardEndpoint::Tcp { host: h1, port: p1 },
            ForwardEndpoint::Tcp { host: h2, port: p2 },
        )
        | (
            ForwardEndpoint::Udp { host: h1, port: p1 },
            ForwardEndpoint::Udp { host: h2, port: p2 },
        ) => *p1 == *p2 && bind_host_matches(h1, h2),
        (ForwardEndpoint::Unix(p1), ForwardEndpoint::Unix(p2)) => {
            Path::new(p1) == Path::new(p2)
        }
        _ => false,
    }
}

fn bind_host_matches(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    normalize_socket_bind_host(a) == normalize_socket_bind_host(b)
}
