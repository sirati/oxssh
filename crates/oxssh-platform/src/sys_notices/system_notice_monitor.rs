use super::*;

/// Spawn the lock-free system notice monitor actor.
///
/// The background actor exits cleanly as soon as the returned receiver is dropped.
pub fn spawn_system_notice_monitor(
    cfg: SystemNoticeMonitorConfig,
) -> mpsc::Receiver<SystemNoticeEvent> {
    let cap = cfg.channel_capacity.max(8);
    let (out_tx, out_rx) = mpsc::channel::<SystemNoticeEvent>(cap);

    tokio::spawn(async move {
        let mut dbus_rx: Option<mpsc::Receiver<SystemNoticeEvent>> = None;

        #[cfg(unix)]
        if let Some(ref sock_path) = cfg.dbus_socket_path {
            let (d_tx, d_rx) = mpsc::channel::<SystemNoticeEvent>(32);
            let path = sock_path.clone();
            tokio::spawn(async move {
                run_dbus_logind_monitor(path, d_tx).await;
            });
            dbus_rx = Some(d_rx);
        }

        let poll_dur = cfg.poll_interval.max(Duration::from_millis(50));
        let mut ticker = tokio::time::interval(poll_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut last_scheduled: Option<ScheduledShutdown> = None;
        let mut last_nologin: Option<String> = None;
        let mut clock_detector = if cfg.detect_clock_jump {
            Some(ClockJumpDetector::new(cfg.clock_jump_threshold))
        } else {
            None
        };
        let mut last_resume_emitted: Option<Instant> = None;

        loop {
            tokio::select! {
                biased;

                _ = out_tx.closed() => {
                    tracing::debug!("system notice monitor stopping (receiver dropped)");
                    break;
                }

                maybe_dbus = async {
                    match dbus_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match maybe_dbus {
                        Some(ev) => {
                            if ev.kind == SystemNoticeKind::Resume {
                                if let Some(prev) = last_resume_emitted
                                    && prev.elapsed() < RESUME_DEDUP_WINDOW
                                {
                                    continue;
                                }
                                last_resume_emitted = Some(Instant::now());
                            }
                            if out_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            dbus_rx = None;
                        }
                    }
                }

                _ = ticker.tick() => {
                    // 1. Scheduled shutdown file watcher.
                    if let Some(ref sched_path) = cfg.scheduled_shutdown_path {
                        match std::fs::read_to_string(sched_path) {
                            Ok(content) => {
                                if let Some(parsed) = parse_scheduled_shutdown(&content)
                                    && last_scheduled.as_ref() != Some(&parsed)
                                {
                                    let ev = parsed.to_notice_event(current_unix_secs());
                                    last_scheduled = Some(parsed);
                                    if out_tx.send(ev).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                if let Some(prev) = last_scheduled.take() {
                                    let now = current_unix_secs();
                                    if now < prev.unix_secs {
                                        let ev = SystemNoticeEvent::new(
                                            SystemNoticeKind::General,
                                            CANCELLED_SHUTDOWN_MESSAGE,
                                        );
                                        if out_tx.send(ev).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(_) => {}
                        }
                    }

                    // 2. `/run/nologin` & `/etc/nologin` appearance watcher.
                    if !cfg.nologin_paths.is_empty() {
                        let current = check_nologin_in_paths(&cfg.nologin_paths);
                        if current != last_nologin {
                            if let Some(ref msg) = current {
                                let ev = SystemNoticeEvent::new(
                                    SystemNoticeKind::NoLogin,
                                    msg.clone(),
                                );
                                if out_tx.send(ev).await.is_err() {
                                    break;
                                }
                            }
                            last_nologin = current;
                        }
                    }

                    // 3. Cross-platform monotonic vs wall-clock suspend/wake jump detector.
                    if let Some(ref mut det) = clock_detector
                        && let Some(drift) = det.check()
                    {
                        let dup = last_resume_emitted
                            .is_some_and(|prev| prev.elapsed() < RESUME_DEDUP_WINDOW);
                        if !dup {
                            last_resume_emitted = Some(Instant::now());
                            let ev = SystemNoticeEvent::new(
                                SystemNoticeKind::Resume,
                                format!(
                                    "The system has resumed from sleep / hibernate (elapsed {}s).",
                                    drift.as_secs()
                                ),
                            );
                            if out_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    out_rx
}

// ============================================================================
// Pure-Rust D-Bus Wire Framing & `org.freedesktop.login1.Manager` Parser
// ============================================================================

#[inline]
pub(super) const fn align_up(offset: usize, align: usize) -> usize {
    let rem = offset % align;
    if rem == 0 {
        offset
    } else {
        offset + (align - rem)
    }
}

#[inline]
pub(super) fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let target = align_up(buf.len(), align);
    buf.resize(target, 0);
}

#[inline]
pub(super) fn read_u32_endian(buf: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let slice: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    })
}

pub(super) fn push_dbus_header_field(
    buf: &mut Vec<u8>,
    code: u8,
    sig: &str,
    value: &str,
    little_endian: bool,
) {
    pad_to(buf, 8);
    buf.push(code);
    // Variant signature `g`: u8 length + ASCII bytes + NUL.
    buf.push(sig.len() as u8);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);

    match sig {
        "s" | "o" => {
            pad_to(buf, 4);
            let len = value.len() as u32;
            if little_endian {
                buf.extend_from_slice(&len.to_le_bytes());
            } else {
                buf.extend_from_slice(&len.to_be_bytes());
            }
            buf.extend_from_slice(value.as_bytes());
            buf.push(0);
        }
        "g" => {
            buf.push(value.len() as u8);
            buf.extend_from_slice(value.as_bytes());
            buf.push(0);
        }
        _ => {}
    }
}

pub(super) fn encode_dbus_message(
    msg_type: u8,
    serial: u32,
    fields: &[(u8, &str, &str)],
    body: &[u8],
    little_endian: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + body.len());
    buf.push(if little_endian { b'l' } else { b'B' });
    buf.push(msg_type);
    buf.push(0); // flags
    buf.push(1); // protocol version 1

    let body_len = body.len() as u32;
    if little_endian {
        buf.extend_from_slice(&body_len.to_le_bytes());
        buf.extend_from_slice(&serial.to_le_bytes());
    } else {
        buf.extend_from_slice(&body_len.to_be_bytes());
        buf.extend_from_slice(&serial.to_be_bytes());
    }

    // Placeholder for header fields array length (`a(yv)`).
    buf.extend_from_slice(&0u32.to_le_bytes());
    let fields_start = buf.len();
    for &(code, sig, val) in fields {
        push_dbus_header_field(&mut buf, code, sig, val, little_endian);
    }
    let fields_len = (buf.len() - fields_start) as u32;
    let fields_len_bytes = if little_endian {
        fields_len.to_le_bytes()
    } else {
        fields_len.to_be_bytes()
    };
    buf[12..16].copy_from_slice(&fields_len_bytes);

    pad_to(&mut buf, 8);
    buf.extend_from_slice(body);
    buf
}

/// Encode a D-Bus `org.freedesktop.DBus.Hello` method call (little-endian).
pub fn encode_dbus_hello_call(serial: u32) -> Vec<u8> {
    encode_dbus_message(
        1, // METHOD_CALL
        serial,
        &[
            (1, "o", "/org/freedesktop/DBus"),
            (6, "s", "org.freedesktop.DBus"),
            (2, "s", "org.freedesktop.DBus"),
            (3, "s", "Hello"),
        ],
        &[],
        true,
    )
}

/// Encode a D-Bus `org.freedesktop.DBus.AddMatch(rule)` method call (little-endian).
pub fn encode_dbus_add_match_call(serial: u32, rule: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(5 + rule.len());
    body.extend_from_slice(&(rule.len() as u32).to_le_bytes());
    body.extend_from_slice(rule.as_bytes());
    body.push(0);

    encode_dbus_message(
        1, // METHOD_CALL
        serial,
        &[
            (1, "o", "/org/freedesktop/DBus"),
            (6, "s", "org.freedesktop.DBus"),
            (2, "s", "org.freedesktop.DBus"),
            (3, "s", "AddMatch"),
            (8, "g", "s"),
        ],
        &body,
        true,
    )
}
