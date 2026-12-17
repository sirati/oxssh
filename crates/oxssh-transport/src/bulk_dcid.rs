//! Track the short-header destination CID of each bulk connection. Quinn does
//! not expose a connection's current CID, and migration can rotate it. Observe
//! the public header at the point where Quinn applies header protection, with
//! all key operations and packet contents passed unchanged to rustls.
//!
//! Only the sending socket needs a registration: OxSSH disables fixed-bit
//! greasing and can already demultiplex plain and wrapped UDP on receipt.
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use oxssh_flaky::AdaptiveRedundancySocket;
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError,
    crypto::{self, HeaderKey, KeyPair, Keys, PacketKey, Session},
    transport_parameters::TransportParameters,
};

pub(crate) struct Registration {
    enabled: AtomicBool,
    current: AtomicU64,
    table: Option<Arc<oxssh_flaky::AtomicBulkDcidTable>>,
}

impl Registration {
    pub(crate) fn new(socket: Option<Arc<AdaptiveRedundancySocket>>) -> Arc<Self> {
        Arc::new(Self {
            enabled: AtomicBool::new(false),
            current: AtomicU64::new(0),
            table: socket.map(|socket| socket.bulk_dcid_table()),
        })
    }

    pub(crate) fn enable(&self) {
        self.enabled.store(true, Ordering::Release);
    }

    fn observe(&self, dcid: [u8; 8]) {
        let next = u64::from_be_bytes(dcid);
        if next == 0 || self.current.load(Ordering::Relaxed) == next {
            return;
        }
        // Quinn serializes packet assembly per connection. A full table
        // gracefully falls back to the normal framed path.
        self.remove();
        if let Some(socket) = &self.table {
            socket.register(dcid);
        }
        oxssh_udpmux::register_bulk_dcid(dcid);
        self.current.store(next, Ordering::Release);
    }

    fn remove(&self) {
        let old = self.current.swap(0, Ordering::AcqRel);
        if old != 0 {
            if let Some(socket) = &self.table {
                socket.unregister(old.to_be_bytes());
            }
            oxssh_udpmux::unregister_bulk_dcid(old.to_be_bytes());
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.remove();
    }
}

struct ObservedHeader(Box<dyn HeaderKey>, Arc<Registration>);
impl HeaderKey for ObservedHeader {
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.0.encrypt(pn_offset, packet);
        // Only the default eight-byte CIDs, never coalesced long headers.
        if pn_offset == 9 && packet[0] & 0x80 == 0 && self.1.enabled.load(Ordering::Acquire) {
            self.1
                .observe(packet[1..9].try_into().expect("8 byte DCID"));
        }
    }
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.0.decrypt(pn_offset, packet);
    }
    fn sample_size(&self) -> usize {
        self.0.sample_size()
    }
}

pub(crate) struct Client(pub Arc<dyn crypto::ClientConfig>, pub Arc<Registration>);
impl crypto::ClientConfig for Client {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let session = self.0.clone().start_session(version, name, params)?;
        Ok(Box::new(ObservedSession(session, self.1.clone())))
    }
}

pub(crate) struct Server(pub Arc<dyn crypto::ServerConfig>, pub Arc<Registration>);
impl crypto::ServerConfig for Server {
    fn initial_keys(
        &self,
        version: u32,
        cid: &ConnectionId,
    ) -> Result<Keys, crypto::UnsupportedVersion> {
        self.0.initial_keys(version, cid)
    }
    fn retry_tag(&self, version: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.retry_tag(version, cid, packet)
    }
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(ObservedSession(
            self.0.clone().start_session(version, params),
            self.1.clone(),
        ))
    }
}

struct ObservedSession(Box<dyn Session>, Arc<Registration>);
impl Session for ObservedSession {
    fn initial_keys(&self, cid: &ConnectionId, side: Side) -> Keys {
        self.0.initial_keys(cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.handshake_data()
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0.peer_identity()
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.0.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.0.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }
    fn read_handshake(&mut self, data: &[u8]) -> Result<bool, TransportError> {
        self.0.read_handshake(data)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.0.transport_parameters()
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let mut keys = self.0.write_handshake(buf)?;
        // Leave interactive and SSH3 sessions on their original header keys.
        if self
            .0
            .handshake_data()
            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|h| h.protocol)
            .as_deref()
            == Some(oxssh_core::ALPN_OXSSH_BULK_V1)
        {
            keys.header.local = Box::new(ObservedHeader(keys.header.local, self.1.clone()));
        }
        Some(keys)
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.0.next_1rtt_keys()
    }
    fn is_valid_retry(&self, cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.0.is_valid_retry(cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), crypto::ExportKeyingMaterialError> {
        self.0.export_keying_material(output, label, context)
    }
}
