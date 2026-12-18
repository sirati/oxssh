#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use oxssh_core::{OxError, WindowSize};
use oxssh_crypto::authorized_keys::{AuthorizedKeysVerifier, RevokedKeys};
use oxssh_crypto::keys::{HostKeyPair, parse_openssh_certificate, ssh_fingerprint_sha256};
use oxssh_crypto::known_hosts::{HostKeyPolicy, KnownHostsStore, append_known_host};
use oxssh_ssh2::{
    AgentConnectSpec, ChannelOpenFailure, ConnectionId, KbdInteractiveStep, SessionChannelEvent,
    SessionRequestReply, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig, Ssh2ParallelTcpConnector,
    Ssh2Server, Ssh2ServerAuth, Ssh2ServerBackend, Ssh2ServerConfig, Ssh2ServerEvent,
    TcpipForwardReply, default_authorized_permissions,
};
use oxssh_udpmux::{
    Frame, MuxPool, MuxPoolConfig, random_session_token, read_frame, read_hello, write_frame,
};
use rand::RngCore;
use russh::ChannelId;
use russh_sftp::protocol::{
    Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
};
use ssh_key::certificate::{Builder as CertBuilder, CertType};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, Certificate, LineEnding, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

fn gen_ed25519() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("ed25519 keygen")
}

fn sign_cert(
    subject_key: &PrivateKey,
    ca_key: &PrivateKey,
    cert_type: CertType,
    principal: &str,
    serial: u64,
    key_id: &str,
) -> Certificate {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut rng = UnwrapErr(SysRng);
    let mut builder = CertBuilder::new_with_random_nonce(
        &mut rng,
        subject_key.public_key(),
        now - 60,
        now + 3600,
    )
    .expect("cert builder");
    builder.serial(serial).unwrap();
    builder.key_id(key_id).unwrap();
    builder.cert_type(cert_type).unwrap();
    builder.valid_principal(principal).unwrap();
    if cert_type == CertType::User {
        builder.extension("permit-pty", "").unwrap();
        builder.extension("permit-port-forwarding", "").unwrap();
        builder.extension("permit-agent-forwarding", "").unwrap();
    }
    builder.sign(ca_key).expect("sign cert")
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let dir = std::env::temp_dir().join(format!("oxssh-ssh2-{tag}-{}", hex::encode(r)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn known_hosts_for(host: &str, port: u16, host_key: &PrivateKey) -> KnownHostsStore {
    let pk_str = host_key.public_key().to_openssh().unwrap();
    let line = if port == 22 {
        format!("{host} {pk_str}\n")
    } else {
        format!("[{host}]:{port} {pk_str}\n")
    };
    KnownHostsStore::parse(&line)
}

/// Minimal in-memory SFTP server handler for testing `Ssh2Client::open_sftp`.
struct TestSftpHandler;

async fn start_server(
    host_pair: &HostKeyPair,
    auth: Ssh2ServerAuth,
    record_events: bool,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    Option<mpsc::UnboundedReceiver<String>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Ssh2ServerConfig::from_host_key_pair(host_pair, auth);
    let (server, backend) = Ssh2Server::new(cfg).unwrap();

    let (ev_tx, ev_rx) = if record_events {
        let (tx, rx) = mpsc::unbounded_channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    spawn_test_backend(backend, ev_tx);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    (addr, shutdown_tx, ev_rx)
}

fn find_binary(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[path = "integration/test_backend.rs"]
mod test_backend;
#[path = "integration/test_sftp_handler.rs"]
mod test_sftp_handler;
use test_backend::*;
#[path = "integration/agent_forwarding_executes_openssh_session_tests.rs"]
mod agent_forwarding_executes_openssh_session_tests;
#[cfg(unix)]
#[path = "integration/explicit_identity_file_tried_before_tests.rs"]
mod explicit_identity_file_tried_before_tests;
#[path = "integration/openssh_user_and_host_certificates_tests.rs"]
mod openssh_user_and_host_certificates_tests;
#[path = "integration/parallel_ssh2_connector_opens_independent_tests.rs"]
mod parallel_ssh2_connector_opens_independent_tests;
#[path = "integration/pq_kex_ed25519_auth_exec_tests.rs"]
mod pq_kex_ed25519_auth_exec_tests;
#[path = "integration/real_openssh_keygen_and_ssh_tests.rs"]
mod real_openssh_keygen_and_ssh_tests;
#[cfg(unix)]
#[path = "integration/ssh_agent_authentication_via_uds_tests.rs"]
mod ssh_agent_authentication_via_uds_tests;
#[cfg(unix)]
#[path = "integration/unsigned_pubkey_offers_do_not_tests.rs"]
mod unsigned_pubkey_offers_do_not_tests;
#[path = "integration/multifactor.rs"]
mod multifactor;
