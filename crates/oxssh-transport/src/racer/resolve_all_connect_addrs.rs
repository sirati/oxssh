use super::*;

impl LinkConnector for OxQuicDirectTcpMuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let stream = self
            .bastion
            .open_direct_tcp(&self.target_host, self.target_port, "127.0.0.1", 0)
            .await?;
        let (mut send, recv) = stream.split();
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut send, &hello).await?;
        Ok((Box::new(recv), Box::new(send)))
    }
}

// ============================================================================
// Helpers
// ============================================================================

pub(super) fn unified_auth_has_1rtt_fallback(auth: &UnifiedAuthConfig) -> bool {
    (auth.pubkey_auth
        && (!auth.in_memory_keys.is_empty() || !auth.identity_files.is_empty() || auth.try_agent))
        || (auth.password_auth && (auth.password.is_some() || auth.password_provider.is_some()))
        || (auth.kbd_interactive_auth && auth.kbd_interactive_handler.is_some())
        || auth.session_resume.is_some()
        || auth.forward_grant.is_some()
}

pub(super) fn random_handshake_id() -> HandshakeId {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    HandshakeId(id)
}

pub(super) fn address_family_filter(family: AddressFamily) -> AddressFamilyFilter {
    match family {
        AddressFamily::Any => AddressFamilyFilter::Any,
        AddressFamily::Inet => AddressFamilyFilter::V4Only,
        AddressFamily::Inet6 => AddressFamilyFilter::V6Only,
    }
}

pub(super) fn transport_mode_label(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Auto => "auto",
        TransportMode::Quic => "quic",
        TransportMode::Ssh3 => "ssh3",
        TransportMode::Ssh2Tcp => "ssh2",
        TransportMode::QuicOverUdpMux => "udpmux",
    }
}

/// Convert a client [`MultipathMode`] config value into the multipath scheduler's [`SplitPolicy`].
pub fn split_policy_from_multipath_mode(mode: MultipathMode) -> SplitPolicy {
    match mode {
        MultipathMode::Auto => SplitPolicy::Auto,
        MultipathMode::Off | MultipathMode::FastestOnly => SplitPolicy::FastestOnly,
        MultipathMode::EqualSplit => SplitPolicy::EqualSplit,
    }
}

pub(super) async fn resolve_all_connect_addrs(
    params: &ConnectParams,
    default_port: u16,
) -> Result<Vec<SocketAddr>> {
    let mut specs = Vec::with_capacity(1 + params.alt_targets.len());
    specs.push(parse_target_spec(
        params.effective_dial_host(),
        default_port,
    )?);
    for raw in &params.alt_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_target_spec(trimmed, default_port) {
            Ok(spec) => specs.push(spec),
            Err(e) => warn!(
                target = trimmed,
                error = %e,
                "ignoring invalid alternate target specification"
            ),
        }
    }

    let dns_started = Instant::now();
    let family = address_family_filter(params.address_family);
    let resolved = resolve_all_targets(&specs, default_port, family).await?;

    let mut addrs = Vec::with_capacity(resolved.len().min(MAX_CONCURRENT_DIAL_ENDPOINTS));
    for item in resolved {
        if !addrs.contains(&item.addr) {
            addrs.push(item.addr);
            if addrs.len() >= MAX_CONCURRENT_DIAL_ENDPOINTS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return Err(OxError::Transport(format!(
            "DNS lookup returned no addresses for {}:{default_port}",
            params.effective_dial_host()
        )));
    }
    let addr_list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
    debug!(
        target: "oxssh_diag::d2",
        "DNS resolved {} port {} in {:.1}ms: [{}]",
        params.effective_dial_host(),
        default_port,
        dns_started.elapsed().as_secs_f64() * 1000.0,
        addr_list.join(", ")
    );
    Ok(addrs)
}

pub(super) fn apply_redundancy_mode(sock: &AdaptiveRedundancySocket, mode: RedundancyMode) {
    match mode {
        RedundancyMode::Auto => {
            sock.pin_redundancy_factor(None);
            sock.set_enabled(true);
        }
        RedundancyMode::Fixed(0) => {
            sock.pin_redundancy_factor(None);
            sock.set_enabled(false);
        }
        RedundancyMode::Fixed(n) => {
            sock.set_enabled(true);
            sock.pin_redundancy_factor(Some(n));
        }
    }
}

pub(super) fn persist_verified_host_if_needed(
    verified_rx: &mut tokio::sync::mpsc::UnboundedReceiver<VerifiedServerHost>,
    params: &ConnectParams,
) -> Option<String> {
    let mut last_status = None;
    while let Ok(verified) = verified_rx.try_recv() {
        let alg = verified.presented_key.algorithm().to_string();
        let mut persisted_note = String::new();
        if verified.should_persist
            && let Some(ref path) = params.known_hosts_write_path
        {
            match append_known_host(
                path,
                &verified.host,
                verified.port,
                &verified.presented_key,
                params.hash_known_hosts,
            ) {
                Ok(()) => persisted_note = format!(" and added to {}", path.display()),
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed to persist known_hosts entry");
                }
            }
        }
        let status = match verified.verify_result {
            HostVerifyResult::Trusted => format!("known and matches the {alg} host key"),
            HostVerifyResult::Unknown => format!(
                "accepted (StrictHostKeyChecking={:?}){persisted_note}",
                params.host_key_policy
            ),
            _ => format!(
                "verified under policy {:?}{persisted_note}",
                params.host_key_policy
            ),
        };
        debug!(
            target: "oxssh_diag::d2",
            "QUIC server host key verified: {} {} ({})", alg, verified.fingerprint_sha256, status
        );
        last_status = Some(status);
    }
    last_status
}

pub(super) fn map_quinn_connect_err(e: quinn::ConnectionError) -> OxError {
    let text = e.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("missing required oxssh host key binding extension") {
        debug!(target: "oxssh_diag::d2", "QUIC peer lacks OxSSH host key extension: {}", text);
        return OxError::Protocol(text);
    }
    if lower.contains("certificate")
        || lower.contains("host key")
        || lower.contains("revoked")
        || lower.contains("identification has changed")
    {
        debug!(target: "oxssh_diag::d1", "QUIC host key verification failed: {}", text);
        return OxError::HostKeyMismatch(text);
    }
    if matches!(e, quinn::ConnectionError::TimedOut) {
        return OxError::Timeout(text);
    }
    OxError::Transport(format!("QUIC handshake failed: {e}"))
}

pub(super) fn is_qmux_probe_error(msg: &str) -> bool {
    msg.contains("did not accept QMUX")
        || msg.contains("rejected QMUX")
        || msg.contains("QMUX rejected")
        || msg.contains("QMUX probe cancelled")
        || msg.contains("QMUX connect gate closed")
}

pub(super) fn error_priority(err: &OxError) -> u8 {
    match err {
        OxError::HostKeyMismatch(_) => 6,
        OxError::ReplayRejected(_) => 5,
        OxError::AuthFailed(msg) if msg.starts_with("Permission denied (") => 4,
        OxError::AuthFailed(_) => 3,
        OxError::RateLimited(_) => 2,
        OxError::DuplicateHandshake => 0,
        OxError::Protocol(msg) if is_qmux_probe_error(msg) => 0,
        _ => 1,
    }
}

pub(super) fn merge_race_error(existing: Option<OxError>, candidate: OxError) -> Option<OxError> {
    match existing {
        None => Some(candidate),
        Some(prev) if error_priority(&candidate) > error_priority(&prev) => Some(candidate),
        Some(prev) => Some(prev),
    }
}

pub(super) async fn attach_guard_to_raced(
    conn: &RacedConnection,
    guard: Arc<dyn Any + Send + Sync>,
) {
    match conn {
        RacedConnection::OxQuic(c) => c.attach_keep_alive(guard).await,
        RacedConnection::Ssh3(c) => keep_alive_until_quic_closed(c.connection().clone(), guard),
        RacedConnection::Ssh2(_) => {}
    }
}

pub(super) fn keep_alive_until_quic_closed(
    conn: quinn::Connection,
    guard: Arc<dyn Any + Send + Sync>,
) {
    tokio::spawn(async move {
        let _ = conn.closed().await;
        drop(guard);
    });
}

pub(super) fn attach_auto_tcp_companion(
    winner: &RacedConnection,
    tcp_addr: SocketAddr,
    params: &ConnectParams,
    ready_qmux: Option<RawMuxQuicHandshake>,
    pending_qmux: Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
) {
    let cleanup = |ready: Option<RawMuxQuicHandshake>,
                   pending: Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>| {
        if let Some(raw) = ready {
            raw.conn.close(0u32.into(), b"tcp companion not needed");
        }
        if let Some(h) = pending {
            h.abort();
        }
    };
    let RacedConnection::OxQuic(client) = winner else {
        cleanup(ready_qmux, pending_qmux);
        return;
    };
    if params.transport_mode == TransportMode::Quic
        || params.tcp_companion == TcpCompanionMode::No
        || client.is_tcp_qmux()
        || !client.capabilities().multipath
    {
        cleanup(ready_qmux, pending_qmux);
        return;
    }

    let source = if params.tcp_companion == TcpCompanionMode::Auto {
        cleanup(ready_qmux, pending_qmux);
        InFlightQmux::OnDemandOnly
    } else if let Some(raw) = ready_qmux {
        InFlightQmux::Ready(Box::new(raw))
    } else if let Some(handle) = pending_qmux {
        InFlightQmux::Pending(handle)
    } else {
        InFlightQmux::DialFresh
    };
    spawn_tcp_companion_bonding_task(client.clone(), tcp_addr, params.clone(), source);
}
