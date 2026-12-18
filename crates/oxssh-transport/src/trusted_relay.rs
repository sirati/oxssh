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

#[derive(Clone, Debug)]
pub struct BulkSidecarServerHandle {
    cc_bridge: Option<Arc<quinn_bulk::CcTelemetryBridge>>,
    kind: quinn_bulk::PathKind,
    conn: Connection,
    leg: Option<LegReceiver>,
}

// All multiplexed sessions sharing a login also share one custody budget.
// Keep the allocation until both relay legs are dropped, including cancellation.
struct Reservation(Arc<AtomicU64>, u64);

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

mod bulk_sidecar_server_handle;
mod dial;
mod prepared;
mod relay_registry;
use dial::*;
mod serve_trusted_relay;
pub use serve_trusted_relay::*;
