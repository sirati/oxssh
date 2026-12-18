use super::*;

pub(super) async fn serve_socks4<S, F, Fut>(
    mut stream: S,
    peer_addr: SocketAddr,
    dial: F,
) -> Result<()>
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
    let target_host =
        if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0 {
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

pub(super) async fn read_nul_terminated<R: AsyncRead + Unpin>(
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
