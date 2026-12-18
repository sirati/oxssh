use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn dial(
    ep: &Endpoint,
    addr: SocketAddr,
    pin: [u8; 32],
    pq: bool,
    secret: [u8; 32],
    mux: bool,
    pool: Option<&oxssh_udpmux::MuxPoolHandle>,
    adaptive: Option<Arc<quinn_flaky::AdaptiveRedundancySocket>>,
) -> Result<Connection> {
    let tls = build_pinned_client_tls_config_with_pq(pin, vec![ALPN_OXSSH_BULK_V1.to_vec()], pq)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| OxError::Crypto(e.to_string()))?;
    let registration = crate::bulk_dcid::Registration::new(adaptive);
    registration.enable();
    let mut cfg = quinn::ClientConfig::new(Arc::new(crate::bulk_dcid::Client(
        Arc::new(crypto),
        registration,
    )));
    let (transport, _) = quinn_bulk::BulkTransportConfig::new(
        Duration::from_millis(100),
        quinn_bulk::MemoryBudget::default(),
    )
    .with_path_kind(if mux {
        quinn_bulk::PathKind::ReliableUnderlayMux
    } else {
        quinn_bulk::PathKind::DirectUdp
    })
    .build();
    cfg.transport_config(Arc::new(transport));
    let c = ep
        .connect_with(cfg, addr, "oxssh-bulk")
        .map_err(|e| OxError::Transport(e.to_string()))?
        .await
        .map_err(|e| OxError::Transport(e.to_string()))?;
    if crate::negotiated_alpn(&c).as_deref() != Some(ALPN_OXSSH_BULK_V1) {
        return Err(OxError::Protocol("expected relay oxssh-bulk/1 ALPN".into()));
    }
    let (mut send, mut recv) = c
        .open_bi()
        .await
        .map_err(|e| OxError::Transport(e.to_string()))?;
    let exporter = export_oxssh_auth_secret(&c)?;
    let mut ticket = blake3::hash(&secret).as_bytes().to_vec();
    let mac = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, &secret),
        &[LEG, &exporter].concat(),
    );
    ticket.extend(mac.as_ref());
    write_message(
        &mut send,
        &OxMessage::TrustedRelayOpen {
            transfer_id: 0,
            target_host: String::new(),
            target_port: 0,
            ticket,
            custody_ram_bytes: 0,
        },
    )
    .await?;
    let _ = send.finish();
    match read_message(&mut recv).await? {
        OxMessage::ChannelResponse {
            ok: true, message, ..
        } => {
            if let Some(pool) = pool
                && message == "relay leg + qmux-order/1"
            {
                pool.enable_relay_ordering();
            }
            Ok(c)
        }
        _ => Err(OxError::AuthFailed("relay leg rejected".into())),
    }
}

pub(super) async fn downstream(
    host: &str,
    port: u16,
    ticket: &[u8],
) -> Result<(
    Connection,
    Option<(SupervisorGroup, oxssh_udpmux::MuxPoolHandle)>,
)> {
    let addr = tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| OxError::Transport("no relay address".into()))?;
    let links = ticket[0] as usize;
    let (ep, group) = if links == 0 {
        let bind = SocketAddr::new(
            if addr.is_ipv6() {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            },
            0,
        );
        (
            Endpoint::new(
                quinn_flaky::flaky_endpoint_config(),
                None,
                std::net::UdpSocket::bind(bind)?,
                Arc::new(quinn::TokioRuntime),
            )?,
            None,
        )
    } else {
        let (pool, rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: links,
            ..Default::default()
        })?;
        let connector = Arc::new(TcpLinkConnector::new(
            addr,
            random_session_token(),
            links as u16,
        ));
        let group = spawn_link_supervisors(pool.clone(), connector, links);
        let socket = Arc::new(VirtualUdpSocket::new(pool.clone(), rx, addr).await?);
        (
            socket.into_quinn_endpoint(quinn_flaky::flaky_endpoint_config(), None)?,
            Some((group, pool)),
        )
    };
    Ok((
        dial(
            &ep,
            addr,
            ticket[2..34].try_into().unwrap(),
            ticket[1] != 0,
            ticket[34..66].try_into().unwrap(),
            links > 0,
            group.as_ref().map(|(_, p)| p),
            None,
        )
        .await?,
        group,
    ))
}

impl Reservation {
    pub(super) fn take(used: &Arc<AtomicU64>, bytes: u64, limit: u64) -> Option<Self> {
        if bytes < 256 * 1024 {
            return None;
        }
        let mut current = used.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(bytes).filter(|total| *total <= limit)?;
            match used.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        Some(Self(used.clone(), bytes))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}
