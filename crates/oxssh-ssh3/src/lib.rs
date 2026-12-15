//! SSH3 (HTTP/3 Extended CONNECT over QUIC, ALPN `"h3"`) client and server
//! interoperability crate for OxSSH.
//!
//! Wire-compatible with `draft-michel-remote-terminal-http3`, `francoismichel/ssh3`,
//! `h4sh5/sshoq`, and `nagual2/ssh3-*`.
//!
//! # Architectural Guarantees
//! - `#![forbid(unsafe_code)]`: zero unsafe code.
//! - Zero locks: no `Mutex` or `RwLock` anywhere; all shared state is owned by
//!   single-owner Tokio actor tasks communicating via `mpsc`, `oneshot`, and `watch`.
//! - Bounded allocations: every peer-controlled QUIC varint length is validated against
//!   `MAX_WIRE_STRING_BYTES` / `MAX_FRAME_BYTES` before allocating memory.

#![forbid(unsafe_code)]

pub mod channel;
pub mod client;
pub mod h3_connect;
pub mod server;
pub mod wire;

pub use channel::{
    Ssh3TcpReader, Ssh3TcpStream, Ssh3TcpWriter, Ssh3UdpChannel, Ssh3UdpReceiver, Ssh3UdpSender,
};
pub use client::{
    CommandOutput, DEFAULT_SSH3_CONNECT_TIMEOUT, Ssh3Client, Ssh3ClientAuth, Ssh3ClientConfig,
    Ssh3ExitInfo, Ssh3ForwardedChannel, Ssh3Session, Ssh3SessionEvent, Ssh3SessionReader,
    Ssh3SessionWriter, Ssh3UdpProxy,
};
pub use h3_connect::{
    DEFAULT_MAX_FIELD_SECTION_SIZE, ExtendedConnectRequest, ExtendedConnectResponse,
    H3ControlHandle, LocalH3Settings, PeerH3Settings, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM,
};
pub use server::{
    AuthenticatedConversation, AuthorizedKeysLookup, OidcTokenVerifier, PasswordVerifier,
    Ssh3AuthMethod, Ssh3ServerConfig, Ssh3ServerEvent, Ssh3ServerHandler, Ssh3ServerSession,
    Ssh3ServerSessionReader, Ssh3ServerSessionWriter,
};
pub use wire::{
    CHANNEL_TYPE_AUTH_AGENT, CHANNEL_TYPE_DIRECT_TCPIP, CHANNEL_TYPE_DIRECT_UDP,
    CHANNEL_TYPE_FORWARDED_TCPIP, CHANNEL_TYPE_FORWARDED_UDP, CHANNEL_TYPE_SESSION,
    MAX_QUIC_VARINT, SSH3_ALPN, SSH3_CHANNEL_DATA, SSH3_CHANNEL_EXTENDED_DATA,
    SSH3_CHANNEL_REQUEST, SSH3_CHANNEL_SIGNAL_VALUE, SSH3_CONVERSATION_ID_LEN,
    SSH3_DEFAULT_MAX_PACKET_SIZE, SSH3_EXPORTER_LABEL, SSH3_EXTENDED_DATA_STDERR, SSH3_PROTOCOL,
    SSH3_USER_AGENT, Ssh3AuthHeader, Ssh3ChannelHeader, Ssh3ChannelMessage, Ssh3ChannelRequest,
    Ssh3ChannelType, Ssh3JwtAlgorithm, Ssh3JwtClaims, Ssh3JwtHeader, VerifiedSsh3Jwt,
    decode_h3_ssh3_datagram, decode_ssh3_udp_datagram, decode_varint, encode_h3_ssh3_datagram,
    encode_ssh3_udp_datagram, encode_varint, export_ssh3_conversation_id, peek_ssh3_jwt_claims,
    sign_ssh3_jwt, sign_ssh3_jwt_at, verify_ssh3_jwt, verify_ssh3_jwt_against_authorized_keys,
    verify_ssh3_jwt_at,
};

/// Build a [`quinn::TransportConfig`] configured with QUIC datagrams enabled for SSH3
/// (`direct-udp` / `forwarded-udp` / `proxy_jump_udp`).
pub fn default_ssh3_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65_536));
    transport.datagram_send_buffer_size(65_536);
    transport
}
