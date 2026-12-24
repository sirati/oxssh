//! Native `"oxssh/1"` QUIC client ([`OxQuicClient`]) and server ([`OxQuicServer`]) driver.
//!
//! Architectural guarantees:
//! - `#![forbid(unsafe_code)]`
//! - Zero locks: all shared mutable state lives inside single-owner Tokio actor tasks
//!   communicating over `mpsc`, `oneshot`, and `watch` channels plus lock-free atomics.
//! - Stream prioritization: every QUIC stream explicitly sets `StreamPriority`
//!   (`Control(30) > Shell(20) > Agent(15) > Forward(10) > Tunnel(8) > X11(5) > Bulk(-10)`).
//! - Adaptive flaky-link resilience: spawns [`quinn_flaky::spawn_quinn_loss_feeder`] and
//!   supports proactive connection migration via [`quinn_flaky::migrate_adaptive_endpoint`].
//! - Full authentication: 0-RTT pre-encrypted `ResumeSession` & `FreshConnect`, TLS-exporter-bound
//!   `PublicKey` (with `PublicKeyProbe` first) & OpenSSH user certs, `Password`, and
//!   `KeyboardInteractive`.

mod client_control;
use client_control::spawn_client_control_actor;

mod pre_auth;

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use oxssh_core::{
    ALPN_OXSSH_BULK_V1, ALPN_OXSSH_V1, DEFAULT_MAX_CHANNELS_PER_CONN, EXT_BULK_TRANSPORT_V1,
    FlakyMetrics, HandshakeId, OxError, Result, ResumeSecret, SessionId, StreamPriority,
    TunnelMode, WindowSize, actor::ask,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, AuthorizedPermissions, ChallengeVerifyOutcome, EmbeddedHostKeyBinding,
    HostKeyPair, OXSSH_TLS_EXPORTER_LABEL, ServerChallengePoolHandle,
    build_pinned_client_tls_config_with_pq, build_tls_binding_sshsig, ct_eq_sha256,
    dummy_ed25519_public_key, dummy_tls_binding_signature, dummy_zero_rtt_fresh_bound_signature,
    extract_and_verify_host_key_binding, format_openssh_pubkey, parse_openssh_pubkey,
    sign_tls_binding, sign_zero_rtt_fresh, sign_zero_rtt_fresh_bound, ssh_fingerprint_sha256,
    tls_binding_signed_data, validate_certificate_keys, validate_private_key, validate_public_key,
    verified_challenge_algorithm_bound, verify_tls_binding, verify_zero_rtt_fresh_bound,
};
use oxssh_multipath::{
    DeliveredFrame, JoinOutcome, MissingSeqRequest, MultipathBond, MultipathBondConfig,
    MultipathBondHandle, MultipathBondSnapshot, MultipathGroupHandle, MultipathGroupId,
    MultipathGroupRegistry, MultipathJoinPacket, PathId, PathIdentity, PathMetrics, SplitPolicy,
    StripeAck, StripeFrame, TrafficClass, derive_group_secret,
};
use oxssh_proto::{
    AuthFrame, AuthMethodPayload, AuthMethodsQuery, AuthMethodsReply, BulkSidecarGrantWire,
    Capabilities, DedupOutcome, ForwardGrantBind, ForwardGrantCtrl, ForwardGrantReply,
    IssuedChallengeWire, OXSSH_PROTO_VERSION, OxMessage, SessionSummary, SystemNoticeEvent,
    SystemNoticeKind, ZeroRttEnvelope, ZeroRttIntent, ZeroRttPlaintext, decode_payload,
    encode_payload, open_zero_rtt, read_auth_frame, read_forward_grant_reply, read_message,
    seal_zero_rtt, write_auth_methods_query, write_auth_methods_reply, write_forward_grant_bind,
    write_forward_grant_ctrl, write_forward_grant_reply, write_forward_resume_auth, write_message,
};
use oxssh_ssh2::{
    AgentConnectSpec, InMemoryIdentity, KbdInteractiveCallback, KbdInteractiveChallenge,
    KbdInteractivePrompt, PassphraseCallback, PasswordCallback, connect_agent_client,
    default_authorized_permissions,
};
use quinn_flaky::{AdaptiveRedundancySocket, migrate_adaptive_endpoint, spawn_quinn_loss_feeder};
use rand::RngCore;
use rustls::pki_types::CertificateDer;
use ssh_key::{Certificate, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error};
use zeroize::Zeroizing;

use crate::bulk_sidecar::{
    BulkSidecarClientHandle, BulkSidecarRegistry, ExtensionNegotiateAnswer, NegotiatedExtensions,
    compute_bulk_binding_mac, peer_leaf_cert_sha256,
};
use crate::ddos::{DdosHandle, StartupPermit};

mod protocol_limits;
pub use protocol_limits::*;

// ============================================================================
// Shared Bidirectional Byte Stream (TCP / Stdio / StreamLocal / Agent / X11)
// ============================================================================

mod channel_types;
pub use channel_types::*;

// ============================================================================
// OxQuicClient Control Actor & Inbound Stream Dispatcher
// ============================================================================

mod client_state;
pub use client_state::*;

// ============================================================================
// OxQuicServer & Pluggable Lock-Free Event Backend
// ============================================================================

mod server_state;
pub use server_state::*;

mod login_state;
use login_state::*;

mod validate_server_hello;
pub use validate_server_hello::*;
mod probe_extensions;
#[cfg(test)]
mod server_hello_must_respect_version_tests;
use probe_extensions::*;
#[cfg(test)]
mod bulk_sidecar_legacy_probe_tolerates_tests;
mod multipath_metrics_feeder;
pub use multipath_metrics_feeder::*;
mod datagram_demux_handle;
mod ox_udp_channel;
mod ox_udp_receiver;
mod ox_udp_sender;
pub use ox_udp_channel::*;
mod zero_rtt_client_spec;
pub use zero_rtt_client_spec::*;
mod ox_transport_kind_types;
pub use ox_transport_kind_types::*;
mod ox_session_writer;

impl OxSessionReader {
    /// Read the next `OxMessage` on this session stream, returning `Ok(None)` on clean EOF.
    /// Automatically decompresses `SessionData { compressed_zstd: true, .. }` payloads.
    pub async fn recv_message(&mut self) -> Result<Option<OxMessage>> {
        match read_message(&mut self.recv).await {
            Ok(OxMessage::SessionData {
                offset,
                is_stderr,
                compressed_zstd: true,
                payload,
            }) => {
                let raw = zstd::bulk::decompress(&payload, oxssh_core::MAX_FRAME_BYTES)
                    .map_err(|e| OxError::Protocol(format!("zstd decompress failed: {e}")))?;
                Ok(Some(OxMessage::SessionData {
                    offset,
                    is_stderr,
                    compressed_zstd: false,
                    payload: raw,
                }))
            }
            Ok(msg) => Ok(Some(msg)),
            Err(OxError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn into_recv_stream(self) -> quinn::RecvStream {
        self.recv
    }
}

mod ox_session_stream;
pub use ox_session_stream::*;

impl OxReverseStreamLocalListener {
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub async fn accept(&mut self) -> Option<OxStreamLocalStream> {
        self.rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<OxStreamLocalStream> {
        self.rx
    }

    pub async fn cancel(self) -> Result<()> {
        self.client.cancel_streamlocal(&self.socket_path).await
    }
}

mod client_inbound_dispatcher;
mod ox_tunnel_channel;
use client_inbound_dispatcher::*;

impl fmt::Debug for OxQuicClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxQuicClient")
            .field("username", &self.username)
            .field("remote_addr", &self.conn.remote_address())
            .field("handshake_id", &self.handshake_id)
            .field("attempt_idx", &self.attempt_idx)
            .field("capabilities", &self.capabilities)
            .field("resumed_session", &self.resumed_session)
            .finish()
    }
}

mod ox_quic_client_attach_sibling_path_with_meta;
mod ox_quic_client_connection;
mod ox_quic_client_forward_grant;
mod ox_quic_client_handshake_and_auth;
mod ox_quic_client_open_bulk_path;
mod ox_quic_client_open_direct_udp;
mod ox_quic_client_open_proxy_jump_udp;
mod ox_quic_client_open_session;
mod ox_quic_client_take_multipath_receiver;
use ox_quic_client_open_proxy_jump_udp::*;
mod client_auth_sequence;
use client_auth_sequence::*;

// A probe only authorizes the signing step. Authentication requires a separate
// successful response after submission of the TLS exporter signature.
fn probe_accepted(reply: OxMessage) -> Result<bool> {
    match reply {
        OxMessage::AuthResult {
            ok: false,
            key_accepted_probe,
            ..
        } => Ok(key_accepted_probe),
        _ => Err(OxError::Protocol("invalid PublicKeyProbe response".into())),
    }
}

mod pubkey_auth_one;
#[cfg(test)]
mod public_key_probe_cannot_complete_tests;
use pubkey_auth_one::*;
mod agent_auth_sequence;
use agent_auth_sequence::*;
mod login_policy;
pub use login_policy::*;
mod ox_server_auth;
pub use ox_server_auth::*;
mod ox_multipath_hub_default;
mod ox_quic_server_config;
pub use ox_quic_server_config::*;
mod ox_channel_responder;
mod ox_udp_channel_responder;

impl OxControlReply {
    pub fn ok(bound_port: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            ok: true,
            bound_port,
            message: message.into(),
        }
    }

    pub fn reject(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            bound_port: None,
            message: message.into(),
        }
    }
}

mod ox_server_connection_handle;
mod ox_server_event;
pub use ox_server_event::*;
mod forward_grant;
pub use forward_grant::*;
mod forward_grant_auth;
use forward_grant_auth::*;
mod forward_grant_post_auth;
use forward_grant_post_auth::GrantFailureBudget;
mod dispatch_stream_open;
mod ox_quic_server_connection_with_socket;
mod ox_quic_server_dispatch_control_msg;
mod ox_quic_server_drive_multipath_sibling;
mod ox_quic_server_new;
mod ox_quic_server_resolve_pubkey_verifier;
mod ox_quic_server_standard_auth_loop;
pub use dispatch_stream_open::*;
mod serve_udp_relay;
pub use serve_udp_relay::*;
