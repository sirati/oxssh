//! Opt-in custody route. Only a pinned, dedicated QUIC leg receives datagrams.
//! The regular end-to-end sidecar retains all manifests, feedback and commits.
//! Tickets attach to one receiver and can never authenticate a login.
use crate::{OxQuicClient, OxServerEvent, export_oxssh_auth_secret};
use aws_lc_rs::hmac;
use oxssh_core::{ALPN_OXSSH_BULK_V1, EXT_TRUSTED_PROXY_V1, OxError, Result};
use oxssh_crypto::build_pinned_client_tls_config_with_pq;
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_udpmux::{
    MuxPool, MuxPoolConfig, SupervisorGroup, TcpLinkConnector, VirtualUdpSocket,
    random_session_token, spawn_link_supervisors,
};
use quinn::{Connection, Endpoint};
use quinn_bulk::{BulkConfig, BulkSidecarDriver};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};

const TTL: Duration = Duration::from_secs(30);
const DIAL: Duration = Duration::from_secs(8);
const LEG: &[u8] = b"oxssh-relay-binding-v1";

pub(crate) struct Route {
    pub bastion: OxQuicClient,
    pub host: String,
    pub port: u16,
    pub links: u8,
}

pub(crate) struct Prepared {
    route: Arc<Route>,
    pub secret: [u8; 32],
    pin: [u8; 32],
    pq: bool,
}

impl OxQuicClient {
    pub(crate) async fn prepare_trusted_relay(&self, pq: bool) -> Option<Prepared> {
        let route = self.trusted_route.as_ref()?;
        if !route
            .bastion
            .negotiate_extensions(&[EXT_TRUSTED_PROXY_V1])
            .await
            .ok()?
            .supports_trusted_proxy()
        {
            return None;
        }
        Some(Prepared {
            route: route.clone(),
            secret: rand::random(),
            pin: self.peer_leaf_cert_sha256().ok()?,
            pq,
        })
    }
}

impl Prepared {
    pub(crate) async fn connect(self) -> Result<Connection> {
        let ab: [u8; 32] = rand::random();
        let b = &self.route.bastion;
        let mut ticket = vec![self.route.links, u8::from(self.pq)];
        ticket.extend(self.pin);
        ticket.extend(self.secret);
        ticket.extend(ab);
        let (_tx, _rx, _grant) = b
            .open_trusted_relay(
                rand::random(),
                &self.route.host,
                self.route.port,
                ticket,
                16 * 1024 * 1024,
            )
            .await?;
        let ep = b
            .endpoint
            .clone()
            .ok_or_else(|| OxError::Unsupported("no relay endpoint".into()))?;
        tokio::time::timeout(
            DIAL,
            dial(
                &ep,
                b.connection().remote_address(),
                b.peer_leaf_cert_sha256()?,
                self.pq,
                ab,
                b.is_tcp_qmux(),
                None,
                b.adaptive_socket(),
            ),
        )
        .await
        .map_err(|_| OxError::Timeout("trusted upstream".into()))?
    }
}

type LegReceiver = watch::Receiver<Option<Connection>>;
struct Pending {
    secret: [u8; 32],
    sender: watch::Sender<Option<Connection>>,
    expires: Instant,
}
enum Request {
    Register([u8; 32], oneshot::Sender<Option<LegReceiver>>),
    Attach(
        [u8; 32],
        [u8; 32],
        [u8; 32],
        Connection,
        oneshot::Sender<bool>,
    ),
}

#[derive(Clone)]
pub(crate) struct RelayRegistry(mpsc::Sender<Request>);
impl RelayRegistry {
    pub fn spawn() -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut pending = HashMap::<[u8; 32], Pending>::new();
            while let Some(req) = rx.recv().await {
                let now = Instant::now();
                pending.retain(|_, p| p.expires > now && !p.sender.is_closed());
                match req {
                    Request::Register(secret, reply) => {
                        let id = *blake3::hash(&secret).as_bytes();
                        if pending.len() >= 1024 || pending.contains_key(&id) {
                            let _ = reply.send(None);
                            continue;
                        }
                        let (sender, receiver) = watch::channel(None);
                        pending.insert(
                            id,
                            Pending {
                                secret,
                                sender,
                                expires: now + TTL,
                            },
                        );
                        let _ = reply.send(Some(receiver));
                    }
                    Request::Attach(id, mac, exporter, conn, reply) => {
                        let valid = pending.get(&id).is_some_and(|p| {
                            hmac::verify(
                                &hmac::Key::new(hmac::HMAC_SHA256, p.secret.as_slice()),
                                &[LEG, &exporter].concat(),
                                &mac,
                            )
                            .is_ok()
                        });
                        let sent = valid
                            && pending
                                .remove(&id)
                                .is_some_and(|p| p.sender.send(Some(conn)).is_ok());
                        let _ = reply.send(sent);
                    }
                }
            }
        });
        Self(tx)
    }
    async fn register(&self, secret: [u8; 32]) -> Result<LegReceiver> {
        let (tx, rx) = oneshot::channel();
        let _ = self.0.send(Request::Register(secret, tx)).await;
        rx.await
            .ok()
            .flatten()
            .ok_or_else(|| OxError::PermissionDenied("relay grant unavailable".into()))
    }
    pub async fn attach(&self, ticket: &[u8], conn: &Connection) -> bool {
        if ticket.len() != 64 {
            return false;
        }
        let Ok(exporter) = export_oxssh_auth_secret(conn) else {
            return false;
        };
        let (tx, rx) = oneshot::channel();
        let _ = self
            .0
            .send(Request::Attach(
                ticket[..32].try_into().unwrap(),
                ticket[32..].try_into().unwrap(),
                exporter,
                conn.clone(),
                tx,
            ))
            .await;
        rx.await.unwrap_or(false)
    }
}

#[derive(Clone, Debug)]
pub struct BulkSidecarServerHandle {
    cc_bridge: Option<Arc<quinn_bulk::CcTelemetryBridge>>,
    kind: quinn_bulk::PathKind,
    conn: Connection,
    leg: Option<LegReceiver>,
}
impl BulkSidecarServerHandle {
    pub(crate) async fn new(
        conn: Connection,
        kind: quinn_bulk::PathKind,
        cc_bridge: Option<Arc<quinn_bulk::CcTelemetryBridge>>,
        secret: Option<[u8; 32]>,
        registry: &RelayRegistry,
    ) -> Result<Self> {
        let leg = match secret {
            Some(s) => Some(registry.register(s).await?),
            None => None,
        };
        Ok(Self {
            conn,
            kind,
            cc_bridge,
            leg,
        })
    }
    pub fn cc_telemetry(&self) -> Option<&Arc<quinn_bulk::CcTelemetryBridge>> {
        self.cc_bridge.as_ref()
    }
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
    pub fn driver(&self, config: BulkConfig) -> BulkSidecarDriver {
        Self::multipath_driver(vec![self.clone()], config)
    }
    pub fn multipath_driver(handles: Vec<Self>, config: BulkConfig) -> BulkSidecarDriver {
        let leg = handles
            .first()
            .and_then(|h| h.leg.as_ref()?.borrow().clone());
        let kinds = handles.iter().map(|h| h.kind).collect();
        let bridges = handles.iter().map(|h| h.cc_bridge.clone()).collect();
        let driver = BulkSidecarDriver::new(handles.into_iter().map(|h| h.conn).collect(), config)
            .expect("primary bulk connection required")
            .with_path_kinds(kinds)
            .with_cc_bridges(bridges);
        if let Some(leg) = leg {
            driver.with_custody_leg(leg)
        } else {
            driver
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial(
    ep: &Endpoint,
    addr: SocketAddr,
    pin: [u8; 32],
    pq: bool,
    secret: [u8; 32],
    mux: bool,
    pool: Option<&oxssh_udpmux::MuxPoolHandle>,
    adaptive: Option<Arc<oxssh_flaky::AdaptiveRedundancySocket>>,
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

async fn downstream(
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
                oxssh_flaky::flaky_endpoint_config(),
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
            socket.into_quinn_endpoint(oxssh_flaky::flaky_endpoint_config(), None)?,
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

// All multiplexed sessions sharing a login also share one custody budget.
// Keep the allocation until both relay legs are dropped, including cancellation.
struct Reservation(Arc<AtomicU64>, u64);
impl Reservation {
    fn take(used: &Arc<AtomicU64>, bytes: u64, limit: u64) -> Option<Self> {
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

/// Only invoke after applying login, PermitBulkRelay and target forwarding policy.
/// A zero budget rejects the request without initiating DNS or network access.
pub async fn serve_trusted_relay(event: OxServerEvent, limit: u64) -> Result<()> {
    let OxServerEvent::TrustedRelayOpen {
        conn,
        target_host,
        target_port,
        ticket,
        custody_ram_bytes,
        mut send,
        ..
    } = event
    else {
        return Err(OxError::Protocol("expected relay open".into()));
    };
    let grant = limit.min(custody_ram_bytes);
    let reservation = Reservation::take(&conn.relay_bytes, grant, limit);
    let allowed = reservation.is_some()
        && conn.scoped_session_id.is_none()
        && ticket.len() == 98
        && ticket[0] <= 20
        && ticket[1] <= 1;
    let setup = async {
        if !allowed {
            return Err(OxError::PermissionDenied("relay denied".into()));
        }
        let leg = conn
            .relay_registry
            .register(ticket[66..].try_into().unwrap())
            .await?;
        let downstream = downstream(&target_host, target_port, &ticket).await?;
        Ok((leg, downstream))
    };
    let result = tokio::time::timeout(DIAL, setup)
        .await
        .unwrap_or_else(|_| Err(OxError::Timeout("relay downstream".into())));
    write_message(
        &mut send,
        &OxMessage::TrustedRelayAck {
            accepted: result.is_ok(),
            custody_ram_bytes: if result.is_ok() { grant } else { 0 },
            message: if result.is_ok() {
                "ready"
            } else {
                "relay unavailable"
            }
            .into(),
        },
    )
    .await?;
    let _ = send.finish();
    let (mut leg, (down, group)) = result?;
    tokio::time::timeout(DIAL, leg.changed())
        .await
        .map_err(|_| OxError::Timeout("relay upstream".into()))?
        .map_err(|_| OxError::Transport("relay closed".into()))?;
    let up = leg
        .borrow()
        .clone()
        .ok_or_else(|| OxError::Transport("relay unavailable".into()))?;
    tokio::select! {
        _=conn.connection().closed()=>Ok(()),
        result=crate::bulk_sidecar::bridge(up,down,grant as usize,group.as_ref().map(|(_,pool)|pool.clone()),None)=>result.map(|_|()),
    }
}
