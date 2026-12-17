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
    let mut builder =
        CertBuilder::new_with_random_nonce(&mut rng, subject_key.public_key(), now - 60, now + 3600)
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

impl russh_sftp::server::Handler for TestSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let resolved = if path == "." || path.is_empty() {
            "/virtual".to_owned()
        } else {
            path
        };
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn open(
        &mut self,
        id: u32,
        _filename: String,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        Ok(Handle {
            id,
            handle: "h1".into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        _len: u32,
    ) -> Result<Data, Self::Error> {
        let payload = b"hello from oxssh sftp!";
        if offset as usize >= payload.len() {
            return Err(StatusCode::Eof);
        }
        Ok(Data {
            id,
            data: payload[offset as usize..].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".into(),
            language_tag: "en".into(),
        })
    }
}

/// Spawn a lock-free backend actor driving exec, PTY/shell, SFTP, direct-tcpip, and `-R` tcpip-forward.
fn spawn_test_backend(
    mut backend: Ssh2ServerBackend,
    recorded_events_tx: Option<mpsc::UnboundedSender<String>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut env_by_chan: HashMap<(ConnectionId, ChannelId), HashMap<String, String>> =
            HashMap::new();
        let mut pty_by_chan: HashMap<(ConnectionId, ChannelId), (String, WindowSize)> =
            HashMap::new();
        let mut remote_listeners: HashMap<(ConnectionId, String, u16), watch::Sender<bool>> =
            HashMap::new();

        let record = |msg: String| {
            if let Some(ref tx) = recorded_events_tx {
                let _ = tx.send(msg);
            }
        };

        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::Authenticated {
                    conn_id,
                    user,
                    permissions,
                    ..
                } => {
                    record(format!(
                        "auth:{}:{}:cert_serial={:?}",
                        conn_id, user, permissions.cert_serial
                    ));
                }
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::PtyRequest {
                    conn_id,
                    channel_id,
                    term,
                    window,
                    reply,
                    ..
                } => {
                    record(format!("pty:{term}:{}x{}", window.cols, window.rows));
                    pty_by_chan.insert((conn_id, channel_id), (term, window));
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::WindowChangeRequest {
                    conn_id,
                    channel_id,
                    window,
                    reply,
                } => {
                    record(format!("winch:{}x{}", window.cols, window.rows));
                    if let Some(entry) = pty_by_chan.get_mut(&(conn_id, channel_id)) {
                        entry.1 = window;
                    }
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::EnvRequest {
                    conn_id,
                    channel_id,
                    name,
                    value,
                    reply,
                } => {
                    record(format!("env:{name}={value}"));
                    env_by_chan
                        .entry((conn_id, channel_id))
                        .or_default()
                        .insert(name, value);
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::AgentRequest { reply, .. } => {
                    record("agent_req".into());
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::X11Request { reply, .. } => {
                    record("x11_req".into());
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::ExecRequest {
                    conn_id,
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let cmd_str = String::from_utf8_lossy(&command).into_owned();
                    let envs = env_by_chan
                        .remove(&(conn_id, channel_id))
                        .unwrap_or_default();
                    let _ = reply.send(SessionRequestReply::AcceptEvents);

                    tokio::spawn(async move {
                        let (stdout, stderr, code): (Vec<u8>, Vec<u8>, u32) =
                            if let Some(rest) = cmd_str.strip_prefix("echo ") {
                                (format!("{rest}\n").into_bytes(), Vec::new(), 0)
                            } else if cmd_str == "show-env" {
                                let v = envs.get("OX_TEST").cloned().unwrap_or_default();
                                (format!("OX_TEST={v}\n").into_bytes(), Vec::new(), 0)
                            } else if cmd_str == "fail-with-stderr" {
                                (b"partial\n".to_vec(), b"boom\n".to_vec(), 42)
                            } else {
                                (format!("ran:{cmd_str}\n").into_bytes(), Vec::new(), 0)
                            };

                        if !stdout.is_empty() {
                            let _ = session_handle.data(channel_id, stdout).await;
                        }
                        if !stderr.is_empty() {
                            let _ = session_handle.extended_data(channel_id, 1, stderr).await;
                        }
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, code).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::ShellRequest {
                    channel_id,
                    session_handle,
                    channel,
                    reply,
                    ..
                } => {
                    let Some(ch) = channel else {
                        let _ = reply.send(SessionRequestReply::Reject);
                        continue;
                    };
                    let _ = reply.send(SessionRequestReply::AcceptStream);
                    tokio::spawn(async move {
                        let mut stream = ch.into_stream();
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let mut out = b"shell:".to_vec();
                            out.extend_from_slice(&buf[..n]);
                            if stream.write_all(&out).await.is_err() {
                                break;
                            }
                            if buf[..n].contains(&b'\n') {
                                break;
                            }
                        }
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::SubsystemRequest {
                    name,
                    channel,
                    reply,
                    ..
                } => {
                    if name == "sftp"
                        && let Some(ch) = channel
                    {
                        let _ = reply.send(SessionRequestReply::AcceptStream);
                        russh_sftp::server::run(ch.into_stream(), TestSftpHandler).await;
                    } else {
                        let _ = reply.send(SessionRequestReply::Reject);
                    }
                }
                Ssh2ServerEvent::Signal { signal, .. } => {
                    record(format!("signal:{signal:?}"));
                }
                Ssh2ServerEvent::DirectTcpipOpen {
                    conn_id,
                    host_to_connect,
                    port_to_connect,
                    channel,
                    acceptor,
                    ..
                } => {
                    record(format!(
                        "direct_tcpip:{conn_id}:{host_to_connect}:{port_to_connect}"
                    ));
                    tokio::spawn(async move {
                        match TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await
                        {
                            Ok(mut target) => {
                                let _ = target.set_nodelay(true);
                                acceptor.accept().await;
                                let mut ssh_stream = channel.into_stream();
                                let _ =
                                    tokio::io::copy_bidirectional(&mut ssh_stream, &mut target)
                                        .await;
                            }
                            Err(_) => {
                                acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                            }
                        }
                    });
                }
                Ssh2ServerEvent::TcpipForward {
                    conn_id,
                    address,
                    port,
                    session_handle,
                    reply,
                } => {
                    let bind_ip = if address.is_empty() || address == "localhost" {
                        "127.0.0.1"
                    } else {
                        address.as_str()
                    };
                    match TcpListener::bind((bind_ip, port)).await {
                        Ok(listener) => {
                            let local = listener.local_addr().unwrap();
                            let bound_port = local.port();
                            let (stop_tx, mut stop_rx) = watch::channel(false);
                            remote_listeners.insert((conn_id, address.clone(), bound_port), stop_tx);
                            let _ = reply.send(TcpipForwardReply::Accepted { bound_port });

                            let advertised_addr = address.clone();
                            tokio::spawn(async move {
                                loop {
                                    tokio::select! {
                                        biased;
                                        changed = stop_rx.changed() => {
                                            if changed.is_err() || *stop_rx.borrow() {
                                                break;
                                            }
                                        }
                                        accepted = listener.accept() => {
                                            let Ok((mut tcp, peer)) = accepted else { break };
                                            let sh = session_handle.clone();
                                            let caddr = advertised_addr.clone();
                                            tokio::spawn(async move {
                                                if let Ok(ch) = sh
                                                    .channel_open_forwarded_tcpip(
                                                        caddr,
                                                        u32::from(bound_port),
                                                        peer.ip().to_string(),
                                                        u32::from(peer.port()),
                                                    )
                                                    .await
                                                {
                                                    let mut ssh_stream = ch.into_stream();
                                                    let _ = tokio::io::copy_bidirectional(
                                                        &mut tcp,
                                                        &mut ssh_stream,
                                                    )
                                                    .await;
                                                }
                                            });
                                        }
                                    }
                                }
                            });
                        }
                        Err(_) => {
                            let _ = reply.send(TcpipForwardReply::Rejected);
                        }
                    }
                }
                Ssh2ServerEvent::CancelTcpipForward {
                    conn_id,
                    address,
                    port,
                    reply,
                } => {
                    let removed = remote_listeners
                        .remove(&(conn_id, address, port))
                        .map(|tx| {
                            let _ = tx.send(true);
                        })
                        .is_some();
                    let _ = reply.send(removed);
                }
                #[cfg(unix)]
                Ssh2ServerEvent::DirectStreamLocalOpen {
                    socket_path,
                    channel,
                    acceptor,
                    ..
                } => {
                    tokio::spawn(async move {
                        match tokio::net::UnixStream::connect(&socket_path).await {
                            Ok(mut uds) => {
                                acceptor.accept().await;
                                let mut ssh_stream = channel.into_stream();
                                let _ =
                                    tokio::io::copy_bidirectional(&mut ssh_stream, &mut uds).await;
                            }
                            Err(_) => {
                                acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                            }
                        }
                    });
                }
                #[cfg(unix)]
                Ssh2ServerEvent::StreamLocalForward {
                    conn_id,
                    socket_path,
                    session_handle,
                    reply,
                } => {
                    let _ = std::fs::remove_file(&socket_path);
                    match tokio::net::UnixListener::bind(&socket_path) {
                        Ok(listener) => {
                            let (stop_tx, mut stop_rx) = watch::channel(false);
                            remote_listeners.insert((conn_id, socket_path.clone(), 0), stop_tx);
                            let _ = reply.send(true);
                            let path_clone = socket_path.clone();
                            tokio::spawn(async move {
                                loop {
                                    tokio::select! {
                                        biased;
                                        changed = stop_rx.changed() => {
                                            if changed.is_err() || *stop_rx.borrow() {
                                                break;
                                            }
                                        }
                                        accepted = listener.accept() => {
                                            let Ok((mut uds, _)) = accepted else { break };
                                            let sh = session_handle.clone();
                                            let sp = path_clone.clone();
                                            tokio::spawn(async move {
                                                if let Ok(ch) =
                                                    sh.channel_open_forwarded_streamlocal(sp).await
                                                {
                                                    let mut ssh_stream = ch.into_stream();
                                                    let _ = tokio::io::copy_bidirectional(
                                                        &mut uds,
                                                        &mut ssh_stream,
                                                    )
                                                    .await;
                                                }
                                            });
                                        }
                                    }
                                }
                                let _ = std::fs::remove_file(&path_clone);
                            });
                        }
                        Err(_) => {
                            let _ = reply.send(false);
                        }
                    }
                }
                #[cfg(unix)]
                Ssh2ServerEvent::CancelStreamLocalForward {
                    conn_id,
                    socket_path,
                    reply,
                } => {
                    let removed = remote_listeners
                        .remove(&(conn_id, socket_path, 0))
                        .map(|tx| {
                            let _ = tx.send(true);
                        })
                        .is_some();
                    let _ = reply.send(removed);
                }
                Ssh2ServerEvent::Disconnected { conn_id, .. } => {
                    remote_listeners.retain(|(cid, _, _), tx| {
                        if *cid == conn_id {
                            let _ = tx.send(true);
                            false
                        } else {
                            true
                        }
                    });
                }
                _ => {}
            }
        }
    })
}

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

#[tokio::test]
async fn pq_kex_ed25519_auth_exec_shell_pty_env_and_sftp() {
    let host_pair = HostKeyPair::generate_ed25519("host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let (addr, shutdown_tx, mut ev_rx) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), true).await;

    let mut client_cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    client_cfg.host_key_policy = HostKeyPolicy::Yes;
    client_cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    client_cfg.require_post_quantum = true;

    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, summary) = Ssh2Client::connect_tcp_and_authenticate(addr, client_cfg, &auth)
        .await
        .expect("PQ SSH2 connect & auth");

    assert_eq!(summary.username, "alice");
    let info = client.connection_info().expect("handshake info");
    assert_eq!(info.negotiated.kex, "mlkem768x25519-sha256");
    assert!(info.negotiated.is_post_quantum);
    assert!(info.negotiated.strict_kex);
    assert_eq!(
        info.negotiated.client_to_server_cipher,
        "chacha20-poly1305@openssh.com"
    );
    assert!(info.has_agent_session_binding);

    // 1. Exec capture (stdout + exit 0)
    let out = client.exec_capture("echo post-quantum").await.unwrap();
    assert_eq!(out.stdout, b"post-quantum\n");
    assert!(out.stderr.is_empty());
    assert_eq!(out.exit_status, Some(0));

    // 2. Exec capture with stderr + non-zero exit
    let fail_out = client.exec_capture("fail-with-stderr").await.unwrap();
    assert_eq!(fail_out.stdout, b"partial\n");
    assert_eq!(fail_out.stderr, b"boom\n");
    assert_eq!(fail_out.exit_status, Some(42));

    // 3. Session with PTY + env + window_change + signal + shell streaming
    let mut sess = client.open_session().await.unwrap();
    sess.set_env("OX_TEST", "magic42", true).await.unwrap();
    sess.request_pty(
        "xterm-256color",
        WindowSize {
            cols: 120,
            rows: 40,
            pixel_width: 0,
            pixel_height: 0,
        },
        &[],
        true,
    )
    .await
    .unwrap();
    sess.window_change(WindowSize {
        cols: 160,
        rows: 50,
        pixel_width: 0,
        pixel_height: 0,
    })
    .await
    .unwrap();
    sess.request_shell(true).await.unwrap();
    sess.write_stdin(Bytes::from_static(b"ping\n")).await.unwrap();

    let mut shell_out = Vec::new();
    let mut shell_exit = None;
    while let Some(ev) = sess.next_event().await {
        match ev {
            SessionChannelEvent::Stdout(b) => shell_out.extend_from_slice(&b),
            SessionChannelEvent::ExitStatus(code) => shell_exit = Some(code),
            SessionChannelEvent::Closed => break,
            _ => {}
        }
    }
    assert_eq!(shell_out, b"shell:ping\n");
    assert_eq!(shell_exit, Some(0));

    // 4. SFTP subsystem over the same authenticated SSH2 connection
    let sftp = client.open_sftp().await.expect("open SFTP");
    let canonical = sftp.canonicalize(".").await.expect("sftp realpath");
    assert_eq!(canonical, "/virtual");
    let mut file = sftp.open("/virtual/demo.txt").await.expect("sftp open");
    let mut contents = String::new();
    file.read_to_string(&mut contents).await.expect("sftp read");
    assert_eq!(contents, "hello from oxssh sftp!");
    sftp.close().await.unwrap();

    // Verify backend observed PTY, winch, and env events.
    let mut seen = Vec::new();
    let rx = ev_rx.as_mut().unwrap();
    while let Ok(ev) = rx.try_recv() {
        seen.push(ev);
    }
    assert!(seen.iter().any(|s| s == "pty:xterm-256color:120x40"));
    assert!(seen.iter().any(|s| s == "winch:160x50"));
    assert!(seen.iter().any(|s| s == "env:OX_TEST=magic42"));

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn openssh_user_and_host_certificates_and_known_hosts_policies() {
    let host_ca = gen_ed25519();
    let user_ca = gen_ed25519();
    let host_raw = HostKeyPair::generate_ed25519("cert-host").unwrap();
    let host_cert = sign_cert(
        host_raw.private_key(),
        &host_ca,
        CertType::Host,
        "myhost.internal",
        101,
        "host-cert-1",
    );
    let host_pair = host_raw.with_host_certificate(host_cert).unwrap();

    let user_key = gen_ed25519();
    let user_cert = sign_cert(
        &user_key,
        &user_ca,
        CertType::User,
        "bob",
        555,
        "bob-cert-555",
    );
    let wrong_user_cert = sign_cert(
        &user_key,
        &user_ca,
        CertType::User,
        "mallory",
        556,
        "mallory-cert",
    );

    let revoked_key = gen_ed25519();
    let revoked_cert = sign_cert(
        &revoked_key,
        &user_ca,
        CertType::User,
        "bob",
        999,
        "revoked-cert",
    );
    let mut revoked = RevokedKeys::new();
    revoked.revoke_cert_serial(ssh_fingerprint_sha256(user_ca.public_key()), 999);

    let verifier = AuthorizedKeysVerifier::new()
        .with_trusted_user_cas(vec![user_ca.public_key().clone()])
        .unwrap()
        .with_revoked_keys(revoked);

    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(verifier), false).await;

    // Client trusts `@cert-authority *.internal` -> server presents host cert, client accepts!
    let kh_text = format!(
        "@cert-authority *.internal {}\n",
        host_ca.public_key().to_openssh().unwrap()
    );
    let mut cfg = Ssh2ClientConfig::new("myhost.internal", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = KnownHostsStore::parse(&kh_text);

    // 1. Valid user cert authenticates cleanly.
    let auth_ok = Ssh2AuthConfig::with_certificate("bob", user_key.clone(), user_cert);
    let (client, summary) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_ok)
        .await
        .expect("host cert + user cert auth");
    assert_eq!(summary.method, "publickey(cert)");
    let out = client.exec_capture("echo cert-ok").await.unwrap();
    assert_eq!(out.stdout, b"cert-ok\n");
    client.disconnect().await.unwrap();

    // 2. Wrong principal user cert is rejected.
    let auth_wrong = Ssh2AuthConfig::with_certificate("bob", user_key.clone(), wrong_user_cert);
    let err = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_wrong)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    // 3. Revoked serial user cert is rejected.
    let auth_revoked = Ssh2AuthConfig::with_certificate("bob", revoked_key, revoked_cert);
    let err = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_revoked)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    // 4. Unknown host rejected under HostKeyPolicy::Yes.
    let mut strict_cfg = Ssh2ClientConfig::new("myhost.internal", addr.port());
    strict_cfg.host_key_policy = HostKeyPolicy::Yes;
    let err = Ssh2Client::connect_tcp(addr, strict_cfg).await.unwrap_err();
    assert!(matches!(err, OxError::HostKeyMismatch(_)));

    // 5. HostKeyPolicy::AcceptNew persists hashed entry, then HostKeyPolicy::Yes trusts it.
    let dir = temp_test_dir("tofu");
    let kh_path = dir.join("known_hosts");
    let mut tofu_cfg = Ssh2ClientConfig::new("myhost.internal", addr.port());
    tofu_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    tofu_cfg.known_hosts_write_path = Some(kh_path.clone());
    tofu_cfg.hash_known_hosts = true;
    let c_tofu = Ssh2Client::connect_tcp(addr, tofu_cfg).await.unwrap();
    c_tofu.disconnect().await.unwrap();

    let saved_text = std::fs::read_to_string(&kh_path).unwrap();
    assert!(saved_text.contains("|1|"));

    let mut strict_after = Ssh2ClientConfig::new("myhost.internal", addr.port());
    strict_after.host_key_policy = HostKeyPolicy::Yes;
    strict_after.known_hosts = KnownHostsStore::from_file(&kh_path).unwrap();
    let c_strict = Ssh2Client::connect_tcp(addr, strict_after).await.unwrap();
    c_strict.disconnect().await.unwrap();

    // 6. `@revoked` host key is rejected even with HostKeyPolicy::No.
    let mut revoked_kh = Ssh2ClientConfig::new("myhost.internal", addr.port());
    revoked_kh.host_key_policy = HostKeyPolicy::No;
    revoked_kh.known_hosts = KnownHostsStore::parse(&format!(
        "@revoked * {}\n",
        host_pair.public_key().to_openssh().unwrap()
    ));
    let err = Ssh2Client::connect_tcp(addr, revoked_kh).await.unwrap_err();
    assert!(matches!(err, OxError::HostKeyMismatch(_)));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn direct_tcpip_and_remote_tcpip_forward() {
    let host_pair = HostKeyPair::generate_ed25519("fwd-host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));
    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), false).await;

    // Echo TCP target for `direct-tcpip` (-L).
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .unwrap();

    // 1. Streaming `direct-tcpip` round-trip (multi-chunk 128 KiB payload).
    let direct = client
        .open_direct_tcpip("127.0.0.1", echo_port, "127.0.0.1", 12345)
        .await
        .expect("open direct-tcpip");
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
    let write_payload = payload.clone();
    let (mut rd, mut wr) = tokio::io::split(direct);
    let writer_task = tokio::spawn(async move {
        wr.write_all(&write_payload).await.unwrap();
        wr.flush().await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut echoed = vec![0u8; payload.len()];
    rd.read_exact(&mut echoed).await.unwrap();
    writer_task.await.unwrap();
    assert_eq!(echoed, payload);

    // 2. Remote `-R` `tcpip_forward` with ephemeral port 0.
    let mut remote_fwd = client
        .listen_remote_tcpip("127.0.0.1", 0)
        .await
        .expect("listen remote tcpip");
    let bound_port = remote_fwd.bound_port();
    assert!(bound_port > 0);

    let accept_task = tokio::spawn(async move {
        let mut inbound = remote_fwd.accept().await.expect("inbound forwarded-tcpip");
        assert_eq!(inbound.connected_port, bound_port);
        let mut msg = [0u8; 11];
        inbound.stream.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"hello-rev-R");
        inbound.stream.write_all(b"reply-rev-R").await.unwrap();
        inbound.stream.flush().await.unwrap();
        remote_fwd
    });

    let mut ext_tcp = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
    ext_tcp.write_all(b"hello-rev-R").await.unwrap();
    let mut reply = [0u8; 11];
    ext_tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply-rev-R");

    let remote_fwd = accept_task.await.unwrap();
    remote_fwd.cancel().await.expect("cancel remote tcpip");

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn serve_prefixed_stream_with_peeked_ssh_magic_and_connect_stream() {
    let host_pair = HostKeyPair::generate_ed25519("demux-host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let server_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_pair,
        Ssh2ServerAuth::authorized_keys(ak),
    );
    let (server, backend) = Ssh2Server::new(server_cfg).unwrap();
    spawn_test_backend(backend, None);

    // Dual-protocol TCP demultiplexer simulation: read 4 bytes, assert "SSH-", pass prefixed stream.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_clone = server.clone();
    tokio::spawn(async move {
        let (mut tcp, peer) = listener.accept().await.unwrap();
        let mut magic = [0u8; 4];
        tcp.read_exact(&mut magic).await.unwrap();
        assert_eq!(&magic, b"SSH-");
        let sess = server_clone
            .serve_prefixed_stream(Bytes::copy_from_slice(&magic), tcp, Some(peer))
            .await
            .expect("serve_prefixed_stream");
        let _ = sess.await;
    });

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("alice", user_key.clone());
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth)
        .await
        .expect("connect to demuxed SSH- server");
    let out = client.exec_capture("echo demux-works").await.unwrap();
    assert_eq!(out.stdout, b"demux-works\n");
    client.disconnect().await.unwrap();

    // Also verify `connect_stream` + `serve_stream` over an in-memory duplex stream (ProxyJump / ProxyCommand).
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_clone2 = server.clone();
    tokio::spawn(async move {
        let sess = server_clone2.serve_stream(server_io, None).await.unwrap();
        let _ = sess.await;
    });
    let (duplex_client, _) =
        Ssh2Client::connect_stream_and_authenticate(client_io, cfg, &auth)
            .await
            .expect("connect_stream over duplex");
    let out2 = duplex_client.exec_capture("echo via-stream").await.unwrap();
    assert_eq!(out2.stdout, b"via-stream\n");
    duplex_client.disconnect().await.unwrap();
}

#[tokio::test]
async fn password_kbd_interactive_and_encrypted_key_auth() {
    let host_pair = HostKeyPair::generate_ed25519("auth-host").unwrap();
    let enc_key = gen_ed25519();
    let dir = temp_test_dir("enckey");
    let enc_path = dir.join("id_ed25519_enc");
    let encrypted = enc_key.encrypt(&mut SysRng, "top-secret-pass").unwrap();
    let pem = encrypted.to_openssh(LineEnding::LF).unwrap();
    std::fs::write(&enc_path, pem.as_bytes()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&enc_path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();

    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        enc_key.public_key().to_openssh().unwrap()
    ));

    let server_auth = Ssh2ServerAuth::authorized_keys(ak)
        .with_password_verifier(Arc::new(|user, pw, _ip| {
            Box::pin(async move {
                if user == "pwuser" && *pw == "hunter2" {
                    Ok(Some(default_authorized_permissions()))
                } else {
                    Ok(None)
                }
            })
        }))
        .with_kbd_interactive_verifier(Arc::new(|user, _sub, _ip, answers| {
            Box::pin(async move {
                if user != "otpuser" {
                    return Ok(KbdInteractiveStep::Reject);
                }
                match answers {
                    None => Ok(KbdInteractiveStep::Prompt {
                        name: "OTP".into(),
                        instructions: "Enter 6-digit code".into(),
                        prompts: vec![("Code: ".into(), false)],
                    }),
                    Some(resps) if resps.as_slice() == ["654321"] => {
                        Ok(KbdInteractiveStep::Accept(default_authorized_permissions()))
                    }
                    Some(_) => Ok(KbdInteractiveStep::Reject),
                }
            })
        }));

    let (addr, shutdown_tx, _) = start_server(&host_pair, server_auth, false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    // 1. Password auth
    let pw_auth = Ssh2AuthConfig::with_password("pwuser", "hunter2");
    let (c1, s1) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &pw_auth)
        .await
        .expect("password auth");
    assert_eq!(s1.method, "password");
    c1.disconnect().await.unwrap();

    // 2. Keyboard-interactive auth
    let mut kbd_auth = Ssh2AuthConfig::new("otpuser");
    kbd_auth.pubkey_auth = false;
    kbd_auth.try_agent = false;
    kbd_auth.password_auth = false;
    kbd_auth.kbd_interactive_handler = Some(Arc::new(|challenge| {
        Box::pin(async move {
            assert_eq!(challenge.prompts.len(), 1);
            Some(vec!["654321".into()])
        })
    }));
    let (c2, s2) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &kbd_auth)
        .await
        .expect("kbd-interactive auth");
    assert_eq!(s2.method, "keyboard-interactive");
    c2.disconnect().await.unwrap();

    // 3. Encrypted identity file with passphrase callback
    let mut enc_auth = Ssh2AuthConfig::new("keyuser");
    enc_auth.try_agent = false;
    enc_auth.password_auth = false;
    enc_auth.kbd_interactive_auth = false;
    enc_auth.identity_files = vec![enc_path.clone()];
    enc_auth.passphrase_provider = Some(Arc::new(|_p| {
        Box::pin(async { Some(Zeroizing::new("top-secret-pass".into())) })
    }));
    let (c3, s3) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &enc_auth)
        .await
        .expect("encrypted key file auth");
    assert_eq!(s3.method, "publickey");
    c3.disconnect().await.unwrap();

    let _ = std::fs::remove_dir_all(&dir);
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn parallel_ssh2_connector_opens_independent_tcp_connections_for_udpmux() {
    let host_pair = HostKeyPair::generate_ed25519("bastion").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let (bastion_addr, shutdown_tx, mut ev_rx) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), true).await;

    // Target QMUX echo server receiving 4 independent `direct-tcpip` links.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let token = random_session_token();
    let num_links = 4usize;
    let seen_slots = Arc::new(AtomicUsize::new(0));
    let seen_slots_srv = seen_slots.clone();

    tokio::spawn(async move {
        for _ in 0..num_links {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let counter = seen_slots_srv.clone();
            tokio::spawn(async move {
                let hello = read_hello(&mut sock).await.expect("read QMUX hello");
                assert_eq!(hello.session_token, token);
                assert_eq!(hello.total_slots, num_links as u16);
                counter.fetch_add(1, Ordering::Relaxed);
                while let Ok(frame) = read_frame(&mut sock).await {
                    if write_frame(&mut sock, &frame).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut client_cfg = Ssh2ClientConfig::new("127.0.0.1", bastion_addr.port());
    client_cfg.host_key_policy = HostKeyPolicy::Yes;
    client_cfg.known_hosts = known_hosts_for("127.0.0.1", bastion_addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("tunnel", user_key);

    let connector = Ssh2ParallelTcpConnector::new(
        bastion_addr.to_string(),
        client_cfg,
        auth,
        "127.0.0.1",
        target_port,
    )
    .with_qmux_hello(token, num_links as u16);

    // Wire directly into `oxssh_udpmux::MuxPool` via `LinkConnector`!
    let pool_cfg = MuxPoolConfig {
        num_links,
        enable_keepalives: false,
        ..MuxPoolConfig::default()
    };
    let (pool, mut inbound_rx) = MuxPool::spawn(pool_cfg).unwrap();
    let links = connector.connect_parallel(num_links).await.unwrap();
    assert_eq!(links.len(), num_links);
    for (idx, (rd, wr)) in links.into_iter().enumerate() {
        let _down_rx = pool.install_link(idx, rd, wr).await.unwrap();
    }
    assert_eq!(pool.wait_for_links(num_links, Duration::from_secs(5)).await, num_links);

    // Send 16 datagrams round-robin across the 4 independent SSH2 TCP connections and verify echo.
    for i in 0u8..16 {
        let f = Frame::data(0, Bytes::from(vec![i; 64]), false);
        pool.send_frame(f).await.unwrap();
    }
    let mut received = HashSet::new();
    for _ in 0..16 {
        let got = tokio::time::timeout(Duration::from_secs(5), inbound_rx.recv())
            .await
            .expect("receive echoed mux frame")
            .unwrap();
        assert_eq!(got.payload.len(), 64);
        received.insert(got.payload[0]);
    }
    assert_eq!(received.len(), 16);

    // Prove that `Ssh2Server` saw 4 DISTINCT `ConnectionId`s (4 independent TCP SSH2 connections!).
    let mut distinct_conns = HashSet::new();
    let rx = ev_rx.as_mut().unwrap();
    while let Ok(ev) = rx.try_recv() {
        if let Some(rest) = ev.strip_prefix("direct_tcpip:")
            && let Some((cid, _)) = rest.split_once(':')
        {
            distinct_conns.insert(cid.to_owned());
        }
    }
    assert_eq!(
        distinct_conns.len(),
        num_links,
        "expected {num_links} independent SSH2 TCP connections, got {distinct_conns:?}"
    );
    assert_eq!(seen_slots.load(Ordering::Relaxed), num_links);

    pool.shutdown().await.unwrap();
    let _ = shutdown_tx.send(true);
}

#[cfg(unix)]
#[tokio::test]
async fn ssh_agent_authentication_via_uds() {
    use russh::keys::agent::client::AgentClient;
    use russh::keys::agent::server::Agent;

    #[derive(Clone)]
    struct TestAgent;
    impl Agent for TestAgent {
        fn confirm(
            self,
            _: Arc<PrivateKey>,
        ) -> Box<dyn std::future::Future<Output = (Self, bool)> + Send + Unpin> {
            Box::new(futures::future::ready((self, true)))
        }
    }

    let dir = temp_test_dir("agent");
    let sock_path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let agent_task = tokio::spawn(async move {
        let incoming = Box::pin(futures::stream::unfold(listener, |l| async move {
            match l.accept().await {
                Ok((stream, _)) => Some((Ok::<_, std::io::Error>(stream), l)),
                Err(e) => Some((Err(e), l)),
            }
        }));
        let _ = russh::keys::agent::server::serve(incoming, TestAgent).await;
    });

    let user_key = gen_ed25519();
    let mut ac = AgentClient::connect_uds(&sock_path).await.unwrap();
    ac.add_identity(&user_key, &[]).await.unwrap();
    drop(ac);

    let host_pair = HostKeyPair::generate_ed25519("agent-host").unwrap();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));
    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    let mut auth = Ssh2AuthConfig::new("agentuser");
    auth.try_agent = true;
    auth.agent = AgentConnectSpec::Path(sock_path.clone());
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;

    let (client, summary) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .expect("ssh-agent auth");
    assert_eq!(summary.method, "publickey(agent)");
    let out = client.exec_capture("echo via-agent").await.unwrap();
    assert_eq!(out.stdout, b"via-agent\n");

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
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

#[tokio::test]
async fn real_openssh_keygen_and_ssh_client_interop() {
    let Some(ssh_keygen) = find_binary("ssh-keygen") else {
        eprintln!("skipping OpenSSH interop test: ssh-keygen not on PATH");
        return;
    };

    let dir = temp_test_dir("openssh-interop");
    let ed_key_path = dir.join("id_ed25519");
    let rsa_key_path = dir.join("id_rsa");
    let ca_key_path = dir.join("user_ca");

    // Generate REAL OpenSSH Ed25519 key, 2048-bit RSA key, and CA + signed OpenSSH user certificate.
    let status = Command::new(&ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&ed_key_path)
        .status()
        .expect("run ssh-keygen ed25519");
    assert!(status.success(), "ssh-keygen ed25519 failed");

    let status = Command::new(&ssh_keygen)
        .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
        .arg(&rsa_key_path)
        .status()
        .expect("run ssh-keygen rsa");
    assert!(status.success(), "ssh-keygen rsa failed");

    let status = Command::new(&ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&ca_key_path)
        .status()
        .expect("run ssh-keygen ca");
    assert!(status.success(), "ssh-keygen ca failed");

    let ed_pub_path = dir.join("id_ed25519.pub");
    let status = Command::new(&ssh_keygen)
        .args(["-q", "-s"])
        .arg(&ca_key_path)
        .args(["-I", "openssh-cert-id", "-n", "interopuser", "-V", "-5m:+1h"])
        .arg(&ed_pub_path)
        .status()
        .expect("run ssh-keygen sign cert");
    assert!(status.success(), "ssh-keygen sign cert failed");

    // Verify our parser + validator handle real ssh-keygen keys and certificates.
    let ed_pub_str = std::fs::read_to_string(&ed_pub_path).unwrap();
    let rsa_pub_str = std::fs::read_to_string(dir.join("id_rsa.pub")).unwrap();
    let ca_pub_str = std::fs::read_to_string(dir.join("user_ca.pub")).unwrap();
    let cert_str = std::fs::read_to_string(dir.join("id_ed25519-cert.pub")).unwrap();
    let parsed_cert = parse_openssh_certificate(&cert_str).expect("parse real ssh-keygen cert");
    assert_eq!(parsed_cert.key_id(), "openssh-cert-id");

    // Start our Ssh2Server trusting both the RSA key and the user CA.
    let host_pair = HostKeyPair::generate_ed25519("interop-host").unwrap();
    let ca_pk = oxssh_crypto::keys::parse_openssh_pubkey(&ca_pub_str).unwrap();
    let ak_content = format!("{ed_pub_str}\n{rsa_pub_str}\n");
    let verifier = AuthorizedKeysVerifier::parse(&ak_content)
        .with_trusted_user_cas(vec![ca_pk])
        .unwrap();

    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(verifier), false).await;

    // 1. Verify our Ssh2Client authenticates with real ssh-keygen RSA-2048 key and Ed25519+cert!
    let kh_path = dir.join("known_hosts");
    append_known_host(&kh_path, "127.0.0.1", addr.port(), host_pair.public_key(), false).unwrap();
    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = KnownHostsStore::from_file(&kh_path).unwrap();

    let mut rsa_auth = Ssh2AuthConfig::new("interopuser");
    rsa_auth.try_agent = false;
    rsa_auth.password_auth = false;
    rsa_auth.kbd_interactive_auth = false;
    rsa_auth.identity_files = vec![rsa_key_path.clone()];
    let (c_rsa, s_rsa) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &rsa_auth)
        .await
        .expect("Ssh2Client auth with real ssh-keygen RSA key");
    assert_eq!(s_rsa.method, "publickey");
    let out = c_rsa.exec_capture("echo rsa-ok").await.unwrap();
    assert_eq!(out.stdout, b"rsa-ok\n");
    c_rsa.disconnect().await.unwrap();

    // Auto-discovery of companion `<key>-cert.pub` generated by ssh-keygen!
    let mut cert_auth = Ssh2AuthConfig::new("interopuser");
    cert_auth.try_agent = false;
    cert_auth.password_auth = false;
    cert_auth.kbd_interactive_auth = false;
    cert_auth.identity_files = vec![ed_key_path.clone()];
    let (c_cert, s_cert) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &cert_auth)
        .await
        .expect("Ssh2Client auth with real ssh-keygen cert");
    assert_eq!(s_cert.method, "publickey(cert)");
    let out = c_cert.exec_capture("echo cert-interop").await.unwrap();
    assert_eq!(out.stdout, b"cert-interop\n");
    c_cert.disconnect().await.unwrap();

    // 2. If real `ssh` binary is on PATH, verify genuine OpenSSH wire compatibility!
    if let Some(ssh_bin) = find_binary("ssh") {
        let output = tokio::process::Command::new(&ssh_bin)
            .args([
                "-F",
                "/dev/null",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-i",
            ])
            .arg(&ed_key_path)
            .args(["-p", &addr.port().to_string(), "interopuser@127.0.0.1", "echo hello"])
            .output()
            .await
            .expect("spawn real ssh binary");

        assert!(
            output.status.success(),
            "real OpenSSH client failed (status={:?}): stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hello",
            "unexpected stdout from real OpenSSH client"
        );

        // Also verify real `ssh` authenticating with the RSA-2048 key (proving rsa-sha2-512/256 interop).
        let output_rsa = tokio::process::Command::new(&ssh_bin)
            .args([
                "-F",
                "/dev/null",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-i",
            ])
            .arg(&rsa_key_path)
            .args(["-p", &addr.port().to_string(), "interopuser@127.0.0.1", "echo rsa-hello"])
            .output()
            .await
            .expect("spawn real ssh binary with RSA key");

        assert!(
            output_rsa.status.success(),
            "real OpenSSH RSA auth failed: stderr={}",
            String::from_utf8_lossy(&output_rsa.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output_rsa.stdout).trim(), "rsa-hello");

        // Also verify real `ssh` authenticating ONLY via OpenSSH user certificate (raw key NOT in
        // authorized_keys) and explicitly requesting post-quantum `mlkem768x25519-sha256`!
        let ca_only_pk = oxssh_crypto::keys::parse_openssh_pubkey(&ca_pub_str).unwrap();
        let ca_only_verifier = AuthorizedKeysVerifier::new()
            .with_trusted_user_cas(vec![ca_only_pk])
            .unwrap();
        let (cert_addr, cert_shutdown_tx, _) = start_server(
            &host_pair,
            Ssh2ServerAuth::authorized_keys(ca_only_verifier),
            false,
        )
        .await;

        let output_cert = tokio::process::Command::new(&ssh_bin)
            .args([
                "-F",
                "/dev/null",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "KexAlgorithms=mlkem768x25519-sha256",
                "-i",
            ])
            .arg(&ed_key_path)
            .args([
                "-p",
                &cert_addr.port().to_string(),
                "interopuser@127.0.0.1",
                "echo pq-cert-hello",
            ])
            .output()
            .await
            .expect("spawn real ssh binary with cert + PQ KEX");

        assert!(
            output_cert.status.success(),
            "real OpenSSH PQ+cert auth failed: stderr={}",
            String::from_utf8_lossy(&output_cert.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output_cert.stdout).trim(),
            "pq-cert-hello"
        );
        let _ = cert_shutdown_tx.send(true);
    }

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_forwarding_executes_openssh_session_bind() {
    use russh::keys::ssh_encoding::{Decode, Decoder, Encode};

    let host_pair = HostKeyPair::generate_ed25519("agent-fwd-host").unwrap();
    let user_key = gen_ed25519();
    let agent_pub_key = gen_ed25519().public_key().clone();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (server, mut backend) = Ssh2Server::new(Ssh2ServerConfig::from_host_key_pair(
        &host_pair,
        Ssh2ServerAuth::authorized_keys(ak),
    ))
    .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    // Server backend opens `auth-agent@openssh.com` back to the client when `AgentRequest` arrives.
    let (server_got_id_tx, server_got_id_rx) = tokio::sync::oneshot::channel::<usize>();
    tokio::spawn(async move {
        let mut id_tx = Some(server_got_id_tx);
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::AgentRequest {
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(true);
                    let tx = id_tx.take();
                    tokio::spawn(async move {
                        let ch = session_handle
                            .channel_open_agent()
                            .await
                            .expect("server open agent channel");
                        let mut remote_agent =
                            russh::keys::agent::client::AgentClient::connect(ch.into_stream());
                        let ids = remote_agent
                            .request_identities()
                            .await
                            .expect("remote request_identities over forwarded agent");
                        if let Some(tx) = tx {
                            let _ = tx.send(ids.len());
                        }
                    });
                }
                _ => {}
            }
        }
    });

    // Mock local SSH agent verifying `session-bind@openssh.com` with `forwarding == 1`.
    let (bind_flag_tx, mut bind_flag_rx) = mpsc::channel::<bool>(4);
    let mock_pub = agent_pub_key.clone();
    let custom_agent = AgentConnectSpec::Custom(Arc::new(move || {
        let bind_flag_tx = bind_flag_tx.clone();
        let mock_pub = mock_pub.clone();
        Box::pin(async move {
            let (client_end, mut agent_end) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 4];
                    if agent_end.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len];
                    if agent_end.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    match body.first().copied() {
                        // SSH_AGENTC_EXTENSION (27)
                        Some(27) => {
                            let mut dec = Decoder::new(&body[1..]).unwrap();
                            let ext_name = String::decode(&mut dec).unwrap();
                            let _host_key = Vec::<u8>::decode(&mut dec).unwrap();
                            let _session_id = Vec::<u8>::decode(&mut dec).unwrap();
                            let _sig = Vec::<u8>::decode(&mut dec).unwrap();
                            let is_forwarding = u8::decode(&mut dec).unwrap();
                            let ok = ext_name == "session-bind@openssh.com" && is_forwarding == 1;
                            let _ = bind_flag_tx.send(ok).await;
                            // SSH_AGENT_SUCCESS (6)
                            let _ = agent_end.write_all(&[0, 0, 0, 1, 6]).await;
                            let _ = agent_end.flush().await;
                        }
                        // SSH_AGENTC_REQUEST_IDENTITIES (11)
                        Some(11) => {
                            let mut resp = vec![12u8]; // SSH_AGENT_IDENTITIES_ANSWER
                            1u32.encode(&mut resp).unwrap();
                            let mut blob = Vec::new();
                            mock_pub.key_data().encode(&mut blob).unwrap();
                            blob.encode(&mut resp).unwrap();
                            "bound-agent-key".encode(&mut resp).unwrap();
                            let _ = agent_end
                                .write_all(&(resp.len() as u32).to_be_bytes())
                                .await;
                            let _ = agent_end.write_all(&resp).await;
                            let _ = agent_end.flush().await;
                        }
                        _ => {
                            let _ = agent_end.write_all(&[0, 0, 0, 1, 5]).await;
                            let _ = agent_end.flush().await;
                        }
                    }
                }
            });
            Ok(Box::new(client_end) as oxssh_ssh2::BoxAgentStream)
        })
    }));

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    cfg.forward_agent = Some(custom_agent);
    cfg.require_agent_session_bind = true;

    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .expect("connect with agent forwarding");

    let mut sess = client.open_session().await.unwrap();
    sess.request_agent_forwarding(true).await.unwrap();
    let ack = sess.next_event().await;
    assert!(matches!(ack, Some(SessionChannelEvent::Success)));

    let saw_forwarding_bind = tokio::time::timeout(Duration::from_secs(5), bind_flag_rx.recv())
        .await
        .expect("agent session-bind timeout")
        .expect("agent session-bind flag");
    assert!(
        saw_forwarding_bind,
        "expected session-bind@openssh.com with forwarding=1"
    );

    let num_ids = tokio::time::timeout(Duration::from_secs(5), server_got_id_rx)
        .await
        .expect("server agent identities timeout")
        .unwrap();
    assert_eq!(num_ids, 1);

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_streamlocal_direct_and_remote_forwarding() {
    let dir = temp_test_dir("streamlocal");
    let target_sock = dir.join("target.sock");
    let remote_sock = dir.join("remote.sock");

    // Local Unix echo server for `direct-streamlocal@openssh.com`.
    let uds_listener = tokio::net::UnixListener::bind(&target_sock).unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = uds_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let host_pair = HostKeyPair::generate_ed25519("uds-host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));
    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .unwrap();

    // 1. Direct streamlocal (-L /path/to/sock)
    let mut direct_uds = client
        .open_direct_streamlocal(target_sock.to_str().unwrap())
        .await
        .expect("open direct-streamlocal");
    direct_uds.write_all(b"uds-direct").await.unwrap();
    let mut got = [0u8; 10];
    direct_uds.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"uds-direct");

    // 2. Remote streamlocal (-R /path/to/remote.sock)
    let mut remote_uds = client
        .listen_remote_streamlocal(remote_sock.to_str().unwrap())
        .await
        .expect("listen remote streamlocal");

    let accept_task = tokio::spawn(async move {
        let mut inbound = remote_uds.accept().await.expect("inbound streamlocal");
        let mut req = [0u8; 10];
        inbound.stream.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"uds-rev-in");
        inbound.stream.write_all(b"uds-rev-ok").await.unwrap();
        inbound.stream.flush().await.unwrap();
        remote_uds
    });

    let mut ext_uds = tokio::net::UnixStream::connect(&remote_sock).await.unwrap();
    ext_uds.write_all(b"uds-rev-in").await.unwrap();
    let mut resp = [0u8; 10];
    ext_uds.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"uds-rev-ok");

    let remote_uds = accept_task.await.unwrap();
    remote_uds.cancel().await.expect("cancel remote streamlocal");

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn explicit_identity_file_tried_before_unrelated_agent_keys() {
    use russh::keys::agent::client::AgentClient;
    use russh::keys::agent::server::Agent;

    #[derive(Clone)]
    struct TestAgent;
    impl Agent for TestAgent {
        fn confirm(
            self,
            _: Arc<PrivateKey>,
        ) -> Box<dyn std::future::Future<Output = (Self, bool)> + Send + Unpin> {
            Box::new(futures::future::ready((self, true)))
        }
    }

    let dir = temp_test_dir("explicit-id-ordering");
    let sock_path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let agent_task = tokio::spawn(async move {
        let incoming = Box::pin(futures::stream::unfold(listener, |l| async move {
            match l.accept().await {
                Ok((stream, _)) => Some((Ok::<_, std::io::Error>(stream), l)),
                Err(e) => Some((Err(e), l)),
            }
        }));
        let _ = russh::keys::agent::server::serve(incoming, TestAgent).await;
    });

    // Load 15 unrelated keys into ssh-agent first (simulating 1Password SSH agent),
    // plus one encrypted key's identity at position #16.
    let agent_matched_key = gen_ed25519();
    let disk_only_key = gen_ed25519();
    let wrong_disk_key = gen_ed25519();

    let mut ac = AgentClient::connect_uds(&sock_path).await.unwrap();
    for _ in 0..15 {
        let dummy = gen_ed25519();
        ac.add_identity(&dummy, &[]).await.unwrap();
    }
    ac.add_identity(&agent_matched_key, &[]).await.unwrap();
    drop(ac);

    // Write disk-only unencrypted key, encrypted key (also in agent) + .pub, and wrong key.
    let disk_key_path = dir.join("id_disk_only");
    std::fs::write(
        &disk_key_path,
        disk_only_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();

    let enc_key_path = dir.join("id_enc_in_agent");
    let encrypted = agent_matched_key
        .encrypt(&mut SysRng, "never-prompted-pass")
        .unwrap();
    std::fs::write(
        &enc_key_path,
        encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::write(
        dir.join("id_enc_in_agent.pub"),
        format!("{}\n", agent_matched_key.public_key().to_openssh().unwrap()),
    )
    .unwrap();

    let wrong_key_path = dir.join("id_wrong");
    std::fs::write(
        &wrong_key_path,
        wrong_disk_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();

    #[cfg(unix)]
    for key in [&disk_key_path, &enc_key_path, &wrong_key_path] {
        std::fs::set_permissions(key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    }
    // Server authorizes BOTH `disk_only_key` and `agent_matched_key`, counting verifier invocations.
    let host_pair = HostKeyPair::generate_ed25519("order-host").unwrap();
    let verifier = Arc::new(AuthorizedKeysVerifier::parse(&format!(
        "{}\n{}\n",
        disk_only_key.public_key().to_openssh().unwrap(),
        agent_matched_key.public_key().to_openssh().unwrap(),
    )));
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let resolver_calls_srv = Arc::clone(&resolver_calls);
    let verifier_srv = Arc::clone(&verifier);
    let server_auth = Ssh2ServerAuth::dynamic_authorized_keys(
        Arc::new(move |_user, _ip| {
            resolver_calls_srv.fetch_add(1, Ordering::Relaxed);
            let v = Arc::clone(&verifier_srv);
            Box::pin(async move { Ok(v) })
        }),
        false,
    );
    let (addr, shutdown_tx, _) = start_server(&host_pair, server_auth, false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    // 1. Explicit `-i id_disk_only` (NOT in agent) succeeds immediately without trying the 15+
    //    unrelated agent keys (only 2 server resolver calls: 1 offer + 1 signed verification).
    resolver_calls.store(0, Ordering::Relaxed);
    let mut auth_disk = Ssh2AuthConfig::new("alice");
    auth_disk.try_agent = true;
    auth_disk.agent = AgentConnectSpec::Path(sock_path.clone());
    auth_disk.identities_only = false;
    auth_disk.identity_files = vec![disk_key_path.clone()];
    auth_disk.password_auth = false;
    auth_disk.kbd_interactive_auth = false;

    let (c1, s1) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_disk)
        .await
        .expect("explicit disk identity should authenticate before unrelated agent keys");
    assert_eq!(s1.method, "publickey");
    assert_eq!(
        s1.key_fingerprint.as_deref(),
        Some(ssh_fingerprint_sha256(disk_only_key.public_key()).as_str())
    );
    assert_eq!(
        resolver_calls.load(Ordering::Relaxed),
        2,
        "expected exactly 1 offer + 1 signed auth (zero unrelated agent keys offered)"
    );
    c1.disconnect().await.unwrap();

    // 2. Explicit `-i id_enc_in_agent` (encrypted on disk, present at #16 in agent) matches the
    //    agent identity FIRST without trying the 15 unrelated agent keys and without prompting
    //    for a passphrase!
    resolver_calls.store(0, Ordering::Relaxed);
    let passphrase_prompts = Arc::new(AtomicUsize::new(0));
    let pp_counter = Arc::clone(&passphrase_prompts);
    let mut auth_agent_match = Ssh2AuthConfig::new("alice");
    auth_agent_match.try_agent = true;
    auth_agent_match.agent = AgentConnectSpec::Path(sock_path.clone());
    auth_agent_match.identities_only = false;
    auth_agent_match.identity_files = vec![enc_key_path.clone()];
    auth_agent_match.passphrase_provider = Some(Arc::new(move |_p| {
        pp_counter.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { None })
    }));
    auth_agent_match.password_auth = false;
    auth_agent_match.kbd_interactive_auth = false;

    let (c2, s2) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_agent_match)
        .await
        .expect("matching agent identity should authenticate ahead of generic agent keys");
    assert_eq!(s2.method, "publickey(agent)");
    assert_eq!(
        passphrase_prompts.load(Ordering::Relaxed),
        0,
        "matching agent key must avoid decrypting encrypted disk key"
    );
    assert_eq!(
        resolver_calls.load(Ordering::Relaxed),
        2,
        "expected exactly 1 offer + 1 signed auth (zero unrelated agent keys offered)"
    );
    c2.disconnect().await.unwrap();

    // 3. `IdentitiesOnly=yes` with unauthorized `-i id_wrong` must NOT fall back to agent keys.
    let mut auth_only = Ssh2AuthConfig::new("alice");
    auth_only.try_agent = true;
    auth_only.agent = AgentConnectSpec::Path(sock_path.clone());
    auth_only.identities_only = true;
    auth_only.identity_files = vec![wrong_key_path];
    auth_only.password_auth = false;
    auth_only.kbd_interactive_auth = false;

    let err = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth_only)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    let _ = shutdown_tx.send(true);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn unsigned_pubkey_offers_do_not_consume_max_auth_tries() {
    use russh::keys::agent::client::AgentClient;
    use russh::keys::agent::server::Agent;

    #[derive(Clone)]
    struct TestAgent;
    impl Agent for TestAgent {
        fn confirm(
            self,
            _: Arc<PrivateKey>,
        ) -> Box<dyn std::future::Future<Output = (Self, bool)> + Send + Unpin> {
            Box::new(futures::future::ready((self, true)))
        }
    }

    let dir = temp_test_dir("max-auth-tries");
    let sock_path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let agent_task = tokio::spawn(async move {
        let incoming = Box::pin(futures::stream::unfold(listener, |l| async move {
            match l.accept().await {
                Ok((stream, _)) => Some((Ok::<_, std::io::Error>(stream), l)),
                Err(e) => Some((Err(e), l)),
            }
        }));
        let _ = russh::keys::agent::server::serve(incoming, TestAgent).await;
    });

    // Load 15 unauthorized keys followed by the 1 authorized key (position #16).
    let good_key = gen_ed25519();
    let mut ac = AgentClient::connect_uds(&sock_path).await.unwrap();
    for _ in 0..15 {
        let dummy = gen_ed25519();
        ac.add_identity(&dummy, &[]).await.unwrap();
    }
    ac.add_identity(&good_key, &[]).await.unwrap();
    drop(ac);

    // Server configured with a strict `max_auth_attempts = 3` and `auth_rejection_time = 200ms`.
    let host_pair = HostKeyPair::generate_ed25519("maxtries-host").unwrap();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        good_key.public_key().to_openssh().unwrap()
    ));
    let server_auth = Ssh2ServerAuth::authorized_keys(ak).with_password_verifier(Arc::new(
        |user, pw, _ip| {
            Box::pin(async move {
                if user == "alice" && *pw == "correct-secret" {
                    Ok(Some(default_authorized_permissions()))
                } else {
                    Ok(None)
                }
            })
        },
    ));
    let mut server_cfg = Ssh2ServerConfig::from_host_key_pair(&host_pair, server_auth);
    server_cfg.max_auth_attempts = 3;
    server_cfg.auth_rejection_time = Duration::from_millis(50);

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let (server, backend) = Ssh2Server::new(server_cfg).unwrap();
    spawn_test_backend(backend, None);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(tcp_listener, shutdown_rx).await;
    });

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    // 1. Generic agent auth with 15 rejected unsigned `PublicKeyOffer`s before key #16 MUST
    //    succeed despite `max_auth_attempts = 3` (and without sleeping 15x auth_rejection_time).
    let mut agent_auth = Ssh2AuthConfig::new("alice");
    agent_auth.try_agent = true;
    agent_auth.agent = AgentConnectSpec::Path(sock_path.clone());
    agent_auth.identities_only = false;
    agent_auth.password_auth = false;
    agent_auth.kbd_interactive_auth = false;

    let (c1, s1) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &agent_auth)
        .await
        .expect("15 unsigned pubkey offers must not trip max_auth_attempts=3");
    assert_eq!(s1.method, "publickey(agent)");
    let out = c1.exec_capture("echo offers-ok").await.unwrap();
    assert_eq!(out.stdout, b"offers-ok\n");
    c1.disconnect().await.unwrap();

    // 2. Send 10 unauthorized unsigned pubkey offers + 2 wrong passwords, then the valid password
    //    (3rd real attempt of 3): MUST still succeed because the 10 offers burned 0 attempts.
    let c2 = Ssh2Client::connect_tcp(addr, cfg.clone()).await.unwrap();
    for _ in 0..10 {
        let wrong_key = gen_ed25519();
        let outcome = c2
            .authenticate_private_key("alice", wrong_key, None)
            .await
            .expect("unsigned offer rejection should not disconnect");
        assert!(matches!(outcome, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    }
    for _ in 0..2 {
        let outcome = c2
            .authenticate_password("alice", "wrong-pass")
            .await
            .expect("first 2 wrong passwords should be rejected without disconnect");
        assert!(matches!(outcome, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    }
    let final_ok = c2
        .authenticate_password("alice", "correct-secret")
        .await
        .expect("3rd real auth attempt must succeed after 10 unsigned offers + 2 wrong passwords");
    assert!(final_ok.is_success());
    c2.disconnect().await.unwrap();

    // 3. Exceeding `max_auth_attempts = 3` with 3 real failed password attempts disconnects the
    //    client so a 4th attempt with the valid password CANNOT succeed.
    let c3 = Ssh2Client::connect_tcp(addr, cfg.clone()).await.unwrap();
    for _ in 0..2 {
        let outcome = c3
            .authenticate_password("alice", "wrong-pass")
            .await
            .expect("wrong password #1/#2");
        assert!(matches!(outcome, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    }
    // 3rd wrong password reaches max_auth_attempts=3 and triggers server disconnect.
    let _third = c3.authenticate_password("alice", "wrong-pass").await;
    // Give the disconnect frame/EOF a brief moment to propagate, then verify valid password fails.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_limit = c3.authenticate_password("alice", "correct-secret").await;
    assert!(
        !matches!(after_limit, Ok(oxssh_ssh2::AuthOutcome::Success)),
        "valid password must not succeed after max_auth_attempts failed password attempts"
    );

    // 4. Signed OpenSSH user certificate failures also count toward `max_auth_attempts`.
    let user_ca = gen_ed25519();
    let user_key = gen_ed25519();
    let bad_cert = sign_cert(&user_key, &user_ca, CertType::User, "mallory", 1, "bad");
    let good_cert = sign_cert(&user_key, &user_ca, CertType::User, "alice", 2, "good");
    let ca_verifier = AuthorizedKeysVerifier::new()
        .with_trusted_user_cas(vec![user_ca.public_key().clone()])
        .unwrap();
    let mut ca_srv_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_pair, Ssh2ServerAuth::authorized_keys(ca_verifier));
    ca_srv_cfg.max_auth_attempts = 2;
    ca_srv_cfg.auth_rejection_time = Duration::from_millis(10);
    let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca_addr = ca_listener.local_addr().unwrap();
    let (ca_server, ca_backend) = Ssh2Server::new(ca_srv_cfg).unwrap();
    spawn_test_backend(ca_backend, None);
    let (ca_shutdown_tx, ca_shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = ca_server.serve_listener(ca_listener, ca_shutdown_rx).await;
    });

    let mut ca_cfg = Ssh2ClientConfig::new("127.0.0.1", ca_addr.port());
    ca_cfg.host_key_policy = HostKeyPolicy::Yes;
    ca_cfg.known_hosts = known_hosts_for("127.0.0.1", ca_addr.port(), host_pair.private_key());
    let c4 = Ssh2Client::connect_tcp(ca_addr, ca_cfg).await.unwrap();
    let r1 = c4
        .authenticate_private_key("alice", user_key.clone(), Some(bad_cert.clone()))
        .await
        .expect("1st bad cert");
    assert!(matches!(r1, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    let _r2 = c4
        .authenticate_private_key("alice", user_key.clone(), Some(bad_cert))
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r3 = c4
        .authenticate_private_key("alice", user_key, Some(good_cert))
        .await;
    assert!(
        !matches!(r3, Ok(oxssh_ssh2::AuthOutcome::Success)),
        "valid cert must not succeed after max_auth_attempts signed cert failures"
    );

    let _ = ca_shutdown_tx.send(true);
    let _ = shutdown_tx.send(true);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
