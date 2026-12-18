#![forbid(unsafe_code)]
//! Post-quantum standard SSHv2 client and server for OxSSH, built on `russh 0.66`
//! and `russh-sftp 4.0` with zero locks (`#![forbid(unsafe_code)]`).
//!
//! - [`kex`]: Post-quantum hybrid KEX-first `russh::Preferred` configuration
//!   (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, AEAD ciphers,
//!   strict KEX, Ed25519/ECDSA/RSA-SHA2/ML-DSA host keys).
//! - [`stream`]: [`PrefixedStream`] for dual-protocol `"SSH-"` vs `"QMUX"` TCP demuxing
//!   and lock-free `russh::Channel` splitting into `oxssh_udpmux::{BoxRead, BoxWrite}`.
//! - [`client`]: Lock-free actor-backed [`Ssh2Client`], full OpenSSH auth sequence
//!   (`ssh-agent` with `session-bind@openssh.com`, private keys, OpenSSH user certs,
//!   keyboard-interactive, password), session/exec/shell/PTY/SFTP/forwarding, and
//!   [`Ssh2ParallelTcpConnector`] implementing [`oxssh_udpmux::LinkConnector`].
//! - [`server`]: Lock-free actor-backed [`Ssh2Server`] serving `TcpListener` and
//!   pre-peeked streams with `oxssh_crypto::authorized_keys::AuthorizedKeysVerifier`.

pub mod client;
pub mod kex;
pub mod server;
pub mod stream;

pub use client::{
    AgentConnectSpec, AuthOutcome, AuthSummary, BoxAgentStream, CustomAgentConnector,
    DEFAULT_CLIENT_ID, ExecOutput, HostKeyPromptFn, HostKeyPromptInfo, InMemoryIdentity,
    InboundAgentChannel, InboundForwardedStreamLocal, InboundForwardedTcpip, InboundX11Channel,
    KbdInteractiveCallback, KbdInteractiveChallenge, KbdInteractivePrompt, PassphraseCallback,
    PasswordCallback, QmuxHelloConfig, RemoteStreamLocalForward, RemoteTcpipForward,
    SessionChannelEvent, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig, Ssh2ConnectionInfo,
    Ssh2ParallelTcpConnector, Ssh2SessionChannel, Ssh2SessionReader, Ssh2SessionWriter,
    connect_agent_client, host_key_policy_from_config, list_agent_identities, security_key_pin_callback,
};
pub use kex::{
    NegotiatedAlgorithms, OXSSH_CIPHER_ORDER, OXSSH_COMPRESSION_ORDER, OXSSH_HOST_CERT_ALGORITHMS,
    OXSSH_KEX_ORDER, OXSSH_KEY_ORDER, OXSSH_MAC_ORDER, OXSSH_PQ_ONLY_KEX_ORDER,
    apply_compat_overrides, default_preferred, is_post_quantum_kex, is_post_quantum_kex_name,
    post_quantum_only_preferred, preferred_algorithms, validate_ssh2_sig_algorithm,
};
pub use russh::{self, ChannelId, ChannelOpenFailure, ChannelStream, Pty, Sig};
pub use russh_sftp;
pub use server::{
    AuthorizedKeysResolver, ChannelOpenAcceptor, ConnectionId, DEFAULT_SERVER_ID,
    KbdInteractiveStep, KbdInteractiveVerifier, PasswordVerifier, PubkeyAuthSource,
    SessionRequestReply, Ssh2NologinCheck, Ssh2Server, Ssh2ServerAuth, Ssh2ServerBackend,
    Ssh2ServerConfig, Ssh2ServerEvent, Ssh2ServerHandler, Ssh2ServerSession, TcpipForwardReply,
    UserGroupsResolver,
    default_authorized_permissions,
};
pub use stream::{GuardedAsyncWrite, OwnedChannelRead, PrefixedStream, map_russh_error, split_channel_boxed};
