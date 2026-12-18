use super::*;

pub(super) fn spawn_stdin_reader(escape_char: EscapeChar) -> StdinReaderHandle {
    let (tx, rx) = mpsc::channel(64);
    let (user_disconnect_tx, user_disconnect_rx) = watch::channel(false);
    let escape_ctrl = Arc::new(StdinEscapeControl::new());
    let thread_escape_ctrl = Arc::clone(&escape_ctrl);
    let stdin_is_tty = io::stdin().is_terminal();
    let disconnect_chunk = move || {
        if stdin_is_tty {
            StdinChunk::TtyRevoked
        } else {
            StdinChunk::Eof
        }
    };
    std::thread::Builder::new()
        .name("oxssh-stdin".into())
        .spawn(move || {
            #[cfg(unix)]
            let mut stdin = match open_unbuffered_stdin() {
                Ok(file) => file,
                Err(_) => {
                    let _ = tx.blocking_send(disconnect_chunk());
                    return;
                }
            };
            #[cfg(not(unix))]
            let mut stdin = io::stdin();

            let mut buf = vec![0u8; STDIN_READ_CHUNK_BYTES];
            let mut scanner = match escape_char {
                EscapeChar::Char(esc) => Some(EmergencyDisconnectScanner::new(esc)),
                EscapeChar::None => None,
            };

            if let Some(ref mut scanner) = scanner {
                // Interactive PTY mode: NEVER block in `tx.blocking_send(...)`! Keep a bounded
                // local queue so even if the async session task is wedged on a blackholed socket,
                // fd 0 stays continuously polled and `Enter ~.` fires in milliseconds.
                let mut pending: VecDeque<StdinChunk> = VecDeque::new();
                loop {
                    while let Some(chunk) = pending.pop_front() {
                        match tx.try_send(chunk) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(chunk)) => {
                                pending.push_front(chunk);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    if tx.is_closed() {
                        break;
                    }
                    let poll_timeout = if pending.is_empty() {
                        Duration::from_millis(50)
                    } else {
                        Duration::from_millis(10)
                    };
                    match poll_stdin_readable(poll_timeout) {
                        Ok(None) => continue,
                        Ok(Some(StdinPollOutcome::Hangup)) | Err(_) => {
                            let _ = tx.try_send(disconnect_chunk());
                            break;
                        }
                        Ok(Some(StdinPollOutcome::Readable)) => {}
                    }
                    match stdin.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx.try_send(StdinChunk::Eof);
                            break;
                        }
                        Ok(n) => {
                            let slice = &buf[..n];
                            if thread_escape_ctrl
                                .reset_line_start
                                .swap(false, Ordering::AcqRel)
                            {
                                scanner.reset_line_start();
                            }
                            if !thread_escape_ctrl.paused.load(Ordering::Acquire)
                                && scanner.feed(slice)
                            {
                                user_disconnect_tx.send_replace(true);
                                break;
                            }
                            let chunk = StdinChunk::Data(slice.to_vec());
                            if pending.is_empty() {
                                match tx.try_send(chunk) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(chunk)) => {
                                        pending.push_back(chunk);
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                                }
                            } else {
                                if pending.len() >= STDIN_PENDING_QUEUE_MAX {
                                    pending.pop_front();
                                }
                                pending.push_back(chunk);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            let _ = tx.try_send(disconnect_chunk());
                            break;
                        }
                    }
                }
            } else {
                // Non-PTY / piped binary transfer mode (e.g. `nix copy`, `scp`, `sftp`, `tar`):
                // preserve strict lossless backpressure with zero dropped chunks.
                loop {
                    if tx.is_closed() {
                        break;
                    }
                    match poll_stdin_readable(Duration::from_millis(100)) {
                        Ok(None) => continue,
                        Ok(Some(StdinPollOutcome::Hangup)) => {
                            let _ = tx.blocking_send(disconnect_chunk());
                            break;
                        }
                        Ok(Some(StdinPollOutcome::Readable)) => {}
                        Err(_) => {
                            let _ = tx.blocking_send(disconnect_chunk());
                            break;
                        }
                    }
                    match stdin.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx.blocking_send(StdinChunk::Eof);
                            break;
                        }
                        Ok(n) => {
                            if tx
                                .blocking_send(StdinChunk::Data(buf[..n].to_vec()))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            let _ = tx.blocking_send(disconnect_chunk());
                            break;
                        }
                    }
                }
            }
        })
        .ok();
    StdinReaderHandle {
        rx,
        user_disconnect_rx,
        escape_ctrl,
    }
}

pub(super) fn format_jump_chain(
    jump_specs: &[JumpConnectSpec],
    target_host: &str,
    target_port: u16,
) -> Option<String> {
    if jump_specs.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = jump_specs
        .iter()
        .map(|j| format!("{}:{}", j.params.host, j.params.port))
        .collect();
    parts.push(format!("{target_host}:{target_port}"));
    Some(parts.join(" -> "))
}

pub(super) fn format_transport_kind_label(
    kind: OxTransportKind,
    qmux_links: Option<usize>,
) -> String {
    match kind {
        OxTransportKind::DirectUdp => "direct UDP QUIC".to_owned(),
        OxTransportKind::TcpQmux => match qmux_links {
            Some(n) => format!("TCP QMUX ({n} TCP links)"),
            None => "TCP QMUX".to_owned(),
        },
    }
}

pub(super) fn format_quic_path_metrics(
    rtt_ms: u64,
    tx_dgrams: u64,
    rx_dgrams: u64,
    lost_pkts: u64,
    raw_loss_rate: Option<f64>,
    redundancy_factor: Option<u8>,
) -> String {
    let mut out = format!("rtt={rtt_ms}ms, tx={tx_dgrams}, rx={rx_dgrams} dgrams");
    if lost_pkts > 0 && tx_dgrams > 0 {
        let pct = (lost_pkts as f64 / tx_dgrams as f64) * 100.0;
        out.push_str(&format!(", drops={lost_pkts} ({pct:.1}%)"));
    } else if lost_pkts > 0 {
        out.push_str(&format!(", drops={lost_pkts}"));
    } else {
        out.push_str(", drops=0");
    }
    if let Some(loss) = raw_loss_rate
        && loss > 0.0005
    {
        out.push_str(&format!(", loss_ewma={:.1}%", loss * 100.0));
    }
    if let Some(rf) = redundancy_factor
        && rf > 1
    {
        out.push_str(&format!(", redundancy={rf}x"));
    }
    out
}

pub(super) fn format_split_policy(policy: &SplitPolicy) -> String {
    match policy {
        SplitPolicy::Auto => "auto".to_owned(),
        SplitPolicy::FastestOnly => "fastest".to_owned(),
        SplitPolicy::EqualSplit => "equal".to_owned(),
        SplitPolicy::Weighted(_) => "weighted".to_owned(),
    }
}
