use super::*;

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
                        Err(e) => {
                            return Err(OxError::Transport(format!("stdio recv failed: {e}")));
                        }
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
pub async fn serve_socks_stream<S, F, Fut>(stream: S, peer_addr: SocketAddr, dial: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(String, u16, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<ForwardedStream>> + Send + 'static,
{
    serve_registry_socks(stream, peer_addr, move |host, port, peer| async move {
        dial(host, port, peer).await.map(RegistryStream::from)
    })
    .await
}

pub(super) async fn serve_registry_socks<S, F, Fut>(
    mut stream: S,
    peer_addr: SocketAddr,
    dial: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(String, u16, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<RegistryStream>> + Send + 'static,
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

pub(super) async fn serve_socks5<S, F, Fut>(
    mut stream: S,
    peer_addr: SocketAddr,
    dial: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(String, u16, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<RegistryStream>> + Send + 'static,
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
            String::from_utf8(domain)
                .map_err(|_| OxError::Protocol("invalid UTF-8 in SOCKS5 domain name".into()))?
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
            let _ = pump_registry_stream(stream, remote).await?;
            Ok(())
        }
        Err(err) => {
            let rep = map_error_to_socks5_rep(&err);
            send_socks5_reply(&mut stream, rep).await;
            Err(err)
        }
    }
}

pub(super) async fn send_socks5_reply<W: AsyncWrite + Unpin>(writer: &mut W, rep: u8) {
    let _ = writer
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

pub(super) fn map_error_to_socks5_rep(err: &OxError) -> u8 {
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
