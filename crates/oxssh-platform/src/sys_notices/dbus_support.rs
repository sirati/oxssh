use super::*;

#[cfg(unix)]
pub(super) async fn read_dbus_sasl_line(
    stream: &mut tokio::net::UnixStream,
) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;

    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while line.len() < 512 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF during D-Bus SASL handshake",
            ));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            let text = String::from_utf8_lossy(&line[..line.len() - 2]).into_owned();
            return Ok(text);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "D-Bus SASL line exceeded 512 bytes",
    ))
}

#[cfg(unix)]
pub(super) async fn read_dbus_frame(
    stream: &mut tokio::net::UnixStream,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut hdr = [0u8; 16];
    stream.read_exact(&mut hdr).await?;
    let little_endian = match hdr[0] {
        b'l' => true,
        b'B' => false,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid D-Bus endianness byte",
            ));
        }
    };
    if hdr[3] != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported D-Bus protocol version",
        ));
    }

    let body_len = read_u32_endian(&hdr, 4, little_endian).unwrap_or(0) as usize;
    let fields_len = read_u32_endian(&hdr, 12, little_endian).unwrap_or(0) as usize;
    if fields_len > DBUS_MAX_FIELDS_BYTES || body_len > DBUS_MAX_BODY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "D-Bus frame exceeded maximum size",
        ));
    }

    let body_start = align_up(16 + fields_len, 8);
    let total_len = body_start + body_len;
    let mut frame = vec![0u8; total_len];
    frame[..16].copy_from_slice(&hdr);
    if total_len > 16 {
        stream.read_exact(&mut frame[16..]).await?;
    }
    Ok(frame)
}

#[cfg(unix)]
pub(super) async fn run_dbus_logind_monitor(
    socket_path: PathBuf,
    tx: mpsc::Sender<SystemNoticeEvent>,
) {
    use tokio::io::AsyncWriteExt;

    let mut stream = match tokio::net::UnixStream::connect(&socket_path).await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(
                path = %socket_path.display(),
                error = %err,
                "systemd-logind D-Bus socket unavailable; disabling D-Bus notice monitor"
            );
            return;
        }
    };

    let auth_line = format_dbus_auth_external(crate::privsep::current_euid());
    if stream.write_all(&auth_line).await.is_err() || stream.flush().await.is_err() {
        return;
    }

    let Ok(Ok(reply)) =
        tokio::time::timeout(Duration::from_secs(5), read_dbus_sasl_line(&mut stream)).await
    else {
        tracing::debug!("D-Bus SASL authentication timed out or failed");
        return;
    };
    if !reply.starts_with("OK ") {
        tracing::debug!(%reply, "D-Bus SASL EXTERNAL authentication rejected");
        return;
    }

    if stream.write_all(b"BEGIN\r\n").await.is_err() {
        return;
    }
    let hello = encode_dbus_hello_call(1);
    let add_match = encode_dbus_add_match_call(2, DBUS_MATCH_LOGIN1_SIGNALS);
    if stream.write_all(&hello).await.is_err()
        || stream.write_all(&add_match).await.is_err()
        || stream.flush().await.is_err()
    {
        return;
    }

    tracing::debug!(
        path = %socket_path.display(),
        "subscribed to org.freedesktop.login1.Manager D-Bus power/shutdown signals"
    );

    loop {
        tokio::select! {
            biased;
            _ = tx.closed() => break,
            res = read_dbus_frame(&mut stream) => {
                match res {
                    Ok(frame) => {
                        if let Some(ev) = parse_dbus_login1_signal(&frame)
                            && tx.send(ev).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "D-Bus notice stream closed");
                        break;
                    }
                }
            }
        }
    }
}
