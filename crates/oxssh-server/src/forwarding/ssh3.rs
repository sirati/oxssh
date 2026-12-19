use super::*;

// ============================================================================
// SSH3 (`h3`) Forwarding Handlers
// ============================================================================

/// Bridge an [`Ssh3TcpStream`] bidirectionally with any `AsyncRead + AsyncWrite + Unpin` stream
/// without using `tokio::io::split` (zero locks!).
pub(super) async fn bridge_ssh3_tcp_stream<S>(ssh3: Ssh3TcpStream, mut io: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ssh3_writer, mut ssh3_reader) = ssh3.split();
    let (in_tx, mut in_rx) = mpsc::channel::<bytes::Bytes>(128);
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(chunk)) = ssh3_reader.recv().await {
            if in_tx.send(chunk).await.is_err() {
                break;
            }
        }
    });

    let mut read_buf = vec![0u8; 16 * 1024];
    let mut ssh3_eof = false;

    loop {
        tokio::select! {
            n = io.read(&mut read_buf) => {
                match n {
                    Ok(0) | Err(_) => {
                        let _ = ssh3_writer.finish();
                        break;
                    }
                    Ok(n) => {
                        if ssh3_writer
                            .send(bytes::Bytes::copy_from_slice(&read_buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            chunk = in_rx.recv(), if !ssh3_eof => {
                match chunk {
                    Some(data) => {
                        if io.write_all(&data).await.is_err() {
                            break;
                        }
                        let _ = io.flush().await;
                    }
                    None => {
                        ssh3_eof = true;
                        let _ = io.shutdown().await;
                    }
                }
            }
        }
    }

    reader_task.abort();
}

pub(crate) fn spawn_ssh3_direct_tcp_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    stream: Ssh3TcpStream,
) {
    if policy.check_local_tcp(&target_host, target_port).is_err() {
        return;
    }
    legacy_api::spawn_forward(
        owner,
        oxssh_platform::inventory::Service::Tcp,
        format!("incoming stream {target_host}:{target_port}"),
        async move {
            if let Ok(tcp) = TcpStream::connect((target_host.as_str(), target_port)).await {
                let _ = tcp.set_nodelay(true);
                bridge_ssh3_tcp_stream(stream, tcp).await;
            }
        },
    );
}

pub(crate) fn spawn_ssh3_direct_udp_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    mut channel: Ssh3UdpChannel,
) {
    if policy.check_local_udp(&target_host, target_port).is_err() {
        return;
    }
    legacy_api::spawn_forward(
        owner,
        oxssh_platform::inventory::Service::Udp,
        format!("incoming stream udp/{target_host}:{target_port}"),
        async move {
            let target_addr: SocketAddr =
                match tokio::net::lookup_host((target_host.as_str(), target_port)).await {
                    Ok(mut it) => match it.next() {
                        Some(a) => a,
                        None => return,
                    },
                    Err(_) => return,
                };
            let bind_ip = if target_addr.is_ipv6() {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
                return;
            };
            if sock.connect(target_addr).await.is_err() {
                return;
            }

            let mut buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    dgram = channel.recv() => {
                        match dgram {
                            Some(payload) => {
                                let _ = sock.send(&payload).await;
                            }
                            None => break,
                        }
                    }
                    res = sock.recv(&mut buf) => {
                        match res {
                            Ok(n) => {
                                if channel.send(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        },
    );
}

pub fn handle_ssh3_agent_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conv: AuthenticatedConversation,
    expected_uid: u32,
) -> bool {
    if policy.check_agent_forwarding().is_err() {
        return false;
    }
    let Ok(listener) = AgentForwardListener::bind(expected_uid) else {
        return false;
    };
    let (_sock_path, mut rx, guard) = listener.into_parts();
    state.agent = Some(guard);

    tokio::spawn(async move {
        while let Some(local_agent) = rx.recv().await {
            let conv_c = conv.clone();
            tokio::spawn(async move {
                if let Ok(ch) = conv_c.open_auth_agent_channel().await {
                    bridge_ssh3_tcp_stream(ch, local_agent).await;
                }
            });
        }
    });
    true
}

// ============================================================================
// X11 Display Allocation Helpers
// ============================================================================

pub(super) async fn bind_x11_display_listener(
    offset: u32,
    use_localhost: bool,
) -> Result<(TcpListener, u16, u16)> {
    let bind_host = if use_localhost {
        "127.0.0.1"
    } else {
        "0.0.0.0"
    };
    let start = u16::try_from(offset).unwrap_or(10);
    for delta in 0..1000u16 {
        let Some(disp) = start.checked_add(delta) else {
            break;
        };
        let Some(port) = X11_TCP_BASE_PORT.checked_add(disp) else {
            break;
        };
        if let Ok(listener) = TcpListener::bind((bind_host, port)).await {
            return Ok((listener, disp, port));
        }
    }
    Err(OxError::Transport(
        "failed to allocate available X11 forwarding display port".into(),
    ))
}

pub(super) fn format_remote_x11_display(
    use_localhost: bool,
    display_num: u16,
    screen_number: u32,
) -> String {
    if use_localhost {
        format!("localhost:{display_num}.{screen_number}")
    } else {
        let host = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .unwrap_or_else(|| "localhost".to_owned());
        format!("{host}:{display_num}.{screen_number}")
    }
}
