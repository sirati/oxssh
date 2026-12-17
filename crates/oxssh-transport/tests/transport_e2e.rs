//! End-to-end async integration tests for `oxssh-transport` running live on loopback.
//!
//! Verifies:
//! 1. Dual-UDP + TCP race against `DualServer`: UDP wins (`OxQuic`), sibling UDP attempt 1
//!    is deduplicated as `BenignDuplicate` (zero penalty), and replay of attempt 0 or 1 is
//!    rejected as `ReplayAttack` (with DDoS penalty).
//! 2. 0-RTT pre-encrypted `ResumeSession` and `FreshConnect` sealed to the server's static
//!    X25519 host key (and anti-replay rejection of a captured 0-RTT envelope).
//! 3. Graceful TCP fallback when UDP is unreachable (only TCP `Ssh2Server` listening).
//! 4. ALPN `"h3"` interoperability against a vanilla `Ssh3ServerHandler`-only QUIC endpoint.
//! 5. All 4 ProxyJump topologies (QUIC->QUIC UDP relay, QUIC->SSH2 TCP stream, plain SSH2->
//!    8-link `oxssh-udpmux`->QUIC target, and plain SSH2->plain SSH2 automatic fallback).
//! 6. DDoS penalty actor (repeated failed auths trigger block, IPv6 `/64` bucketing, exempt
//!    CIDRs bypass penalties, QUIC stateless Retry under startup load) + live socket migration,
//!    UDP datagram + reliable stream fallback, reverse TCP, agent forwarding, and restart notices.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use oxssh_config::{AddressFamily, MaxStartups, MultipathMode, PenaltyConfig, resolve_from_str};
use oxssh_core::{
    ALPN_HTTP3, HandshakeId, OxError, ResumeSecret, SessionId, TransportMode, WindowSize,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientChallengeVault, HostKeyPair, HostKeyPolicy, IssuedChallenge,
    KnownHostsStore, ServerChallengePool, ServerChallengePoolConfig, ServerTlsOptions,
    build_server_tls_config,
};
use oxssh_multipath::{MultipathJoinPacket, PathId, SplitPolicy, TrafficClass};
use oxssh_proto::{Capabilities, OxMessage, ZeroRttIntent, read_message, write_message};
use oxssh_ssh2::{
    ChannelOpenFailure, SessionRequestReply, Ssh2Server, Ssh2ServerAuth, Ssh2ServerBackend,
    Ssh2ServerConfig, Ssh2ServerEvent,
};
use oxssh_ssh3::{
    Ssh3ChannelMessage, Ssh3ChannelRequest, Ssh3ServerConfig, Ssh3ServerEvent, Ssh3ServerHandler,
    default_ssh3_transport_config,
};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, JumpConnectSpec,
    OxControlReply, OxKbdStep, OxMultipathHub, OxQuicServerConfig, OxResumeVerifier, OxServerAuth,
    OxServerEvent, UnifiedAuthConfig, ZeroRttClientIntent, ZeroRttClientSpec, now_unix_ms,
    send_raw_multipath_join, serve_direct_tcp_relay, serve_udp_relay, unrestricted_permissions,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

// ============================================================================
// Shared Test Helpers (Zero Locks)
// ============================================================================

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

fn verifier_for_keys(keys: &[&PrivateKey]) -> AuthorizedKeysVerifier {
    let lines: Vec<String> = keys
        .iter()
        .map(|k| k.public_key().to_openssh().unwrap())
        .collect();
    AuthorizedKeysVerifier::parse(&lines.join("\n"))
}

fn make_connect_params(
    port: u16,
    username: &str,
    key: PrivateKey,
    mode: TransportMode,
) -> ConnectParams {
    let mut p = ConnectParams::new("localhost", port, UnifiedAuthConfig::with_private_key(username, key));
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = mode;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

type AuthObsTx = mpsc::Sender<(String, Option<String>, Option<SessionId>)>;

/// Spawn a mock `oxssh/1` backend handling sessions (exec echo), ProxyJump UDP relay,
/// direct TCP relay, direct UDP relay, stdio forward, reverse TCP, agent forward, and
/// forwarding `Authenticated` events on an optional observer channel.
fn spawn_ox_backend(
    mut rx: mpsc::Receiver<OxServerEvent>,
    tag: &'static str,
    auth_obs: Option<AuthObsTx>,
) {
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                OxServerEvent::Authenticated {
                    conn,
                    zero_rtt_fresh,
                    resumed_session,
                } => {
                    if let Some(ref tx) = auth_obs {
                        let cmd = zero_rtt_fresh.and_then(|f| f.initial_command);
                        let _ = tx.send((conn.username.clone(), cmd, resumed_session)).await;
                    }
                }
                OxServerEvent::SessionOpen {
                    conn,
                    mut send,
                    mut recv,
                    ..
                } => {
                    let user = conn.username.clone();
                    tokio::spawn(async move {
                        let mut sid = [0u8; 16];
                        let mut secret = [0u8; 32];
                        rand::rng().fill_bytes(&mut sid);
                        rand::rng().fill_bytes(&mut secret);
                        if write_message(
                            &mut send,
                            &OxMessage::SessionOpened {
                                session_id: SessionId(sid),
                                resume_secret: ResumeSecret(secret),
                            },
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                        if let Ok(OxMessage::ExecRequest { command }) =
                            read_message(&mut recv).await
                        {
                            let out = format!("{tag}:user={user}:cmd={command}");
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: out.into_bytes(),
                                },
                            )
                            .await;
                            let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 })
                                .await;
                            let _ = send.finish();
                        }
                    });
                }
                OxServerEvent::DirectTcpOpen {
                    target_host,
                    target_port,
                    recv,
                    responder,
                    ..
                }
                | OxServerEvent::StdioForwardOpen {
                    target_host,
                    target_port,
                    recv,
                    responder,
                    ..
                } => {
                    tokio::spawn(async move {
                        let _ =
                            serve_direct_tcp_relay(&target_host, target_port, recv, responder)
                                .await;
                    });
                }
                OxServerEvent::DirectUdpOpen {
                    target_host,
                    target_port,
                    responder,
                    ..
                }
                | OxServerEvent::ProxyJumpUdpOpen {
                    target_host,
                    target_port,
                    responder,
                    ..
                } => {
                    tokio::spawn(async move {
                        let _ = serve_udp_relay(&target_host, target_port, responder).await;
                    });
                }
                OxServerEvent::ReverseTcpListen {
                    conn,
                    bind_host,
                    bind_port,
                    reply,
                } => {
                    let bind_str = if bind_host.is_empty() {
                        "127.0.0.1".to_owned()
                    } else {
                        bind_host.clone()
                    };
                    match TcpListener::bind((bind_str.as_str(), bind_port)).await {
                        Ok(listener) => {
                            let port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
                            let _ = reply.send(OxControlReply::ok(Some(port), "listening"));
                            tokio::spawn(async move {
                                if let Ok((mut tcp, peer)) = listener.accept().await
                                    && let Ok(mut ch) = conn
                                        .open_reverse_tcp_channel(
                                            &bind_str,
                                            port,
                                            &peer.ip().to_string(),
                                            peer.port(),
                                        )
                                        .await
                                {
                                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch).await;
                                }
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(OxControlReply::reject(e.to_string()));
                        }
                    }
                }
                OxServerEvent::ReverseTcpCancel { reply, .. } => {
                    let _ = reply.send(OxControlReply::ok(None, "cancelled"));
                }
                OxServerEvent::AgentForwardRequest { conn, reply } => {
                    let _ = reply.send(OxControlReply::ok(None, "agent enabled"));
                    // Proactively open an agent test channel back to the client!
                    tokio::spawn(async move {
                        if let Ok(mut ch) = conn.open_agent_channel().await {
                            let _ = ch.write_all(b"agent-ping").await;
                            let _ = ch.flush().await;
                        }
                    });
                }
                _ => {}
            }
        }
    });
}

/// Spawn a mock SSHv2 backend supporting `exec` AND vanilla `direct-tcpip` TCP forwarding
/// (simulating a standard OpenSSH bastion server!).
fn spawn_ssh2_backend(mut backend: Ssh2ServerBackend, tag: &'static str) {
    tokio::spawn(async move {
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    tokio::spawn(async move {
                        let cmd_str = String::from_utf8_lossy(&command);
                        let out = format!("{tag}:ssh2:{cmd_str}");
                        let _ = session_handle
                            .data(channel_id, Bytes::from(out))
                            .await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::DirectTcpipOpen {
                    host_to_connect,
                    port_to_connect,
                    channel,
                    acceptor,
                    ..
                } => {
                    tokio::spawn(async move {
                        match TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await {
                            Ok(mut tcp) => {
                                let _ = tcp.set_nodelay(true);
                                acceptor.accept().await;
                                let mut stream = channel.into_stream();
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                            }
                            Err(_) => {
                                acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                            }
                        }
                    });
                }
                _ => {}
            }
        }
    });
}

/// Spawn a standalone TCP-only vanilla `Ssh2Server` on `127.0.0.1:0`.
async fn spawn_tcp_only_ssh2_server(
    user_key: &PrivateKey,
    tag: &'static str,
) -> (SocketAddr, watch::Sender<bool>) {
    let host_key = HostKeyPair::generate_ed25519("ssh2-only-host").unwrap();
    let cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[user_key])),
    );
    let (server, backend) = Ssh2Server::new(cfg).unwrap();
    spawn_ssh2_backend(backend, tag);

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, stop_rx).await;
    });
    (addr, stop_tx)
}

/// Spawn a full `DualServer` (UDP + TCP on the same ephemeral port).
async fn spawn_dual_server(
    host_key: Arc<HostKeyPair>,
    user_keys: &[&PrivateKey],
    ddos: DdosConfig,
    resume_verifier: Option<OxResumeVerifier>,
    tag: &'static str,
    auth_obs: Option<AuthObsTx>,
) -> DualServer {
    let verifier = verifier_for_keys(user_keys);
    let mut ox_auth = OxServerAuth::authorized_keys(verifier.clone());
    if let Some(rv) = resume_verifier {
        ox_auth = ox_auth.with_resume_verifier(rv);
    }
    let ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), ox_auth);
    let ssh3_cfg = Ssh3ServerConfig::new("/ssh3-term", verifier.clone());
    let ssh2_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier),
    );

    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        Some(ssh3_cfg),
        Some(ssh2_cfg),
    );
    cfg.ddos = ddos;

    let (server, backends) = DualServer::start(cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, tag, auth_obs);

    // Also drive SSH3 backend for dual-protocol tests.
    let mut ssh3_rx = backends.ssh3_rx;
    tokio::spawn(async move {
        while let Some(ev) = ssh3_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let user = conversation.username.clone();
                tokio::spawn(async move {
                    if let Ok(Some(Ssh3ChannelMessage::Request {
                        request: Ssh3ChannelRequest::Exec { command },
                        ..
                    })) = session.recv_message().await
                    {
                        let _ = session
                            .send_stdout(Bytes::from(format!("{tag}:ssh3:{user}:{command}")))
                            .await;
                        let _ = session.send_exit_status(0).await;
                        let _ = session.finish();
                    }
                });
            }
        }
    });

    // Drive SSH2 backend.
    let mut ssh2_rx = backends.ssh2_rx;
    tokio::spawn(async move {
        while let Some(ev) = ssh2_rx.recv().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    tokio::spawn(async move {
                        let cmd_str = String::from_utf8_lossy(&command);
                        let _ = session_handle
                            .data(channel_id, Bytes::from(format!("{tag}:ssh2:{cmd_str}")))
                            .await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::DirectTcpipOpen {
                    host_to_connect,
                    port_to_connect,
                    channel,
                    acceptor,
                    ..
                } => {
                    tokio::spawn(async move {
                        if let Ok(mut tcp) =
                            TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await
                        {
                            let _ = tcp.set_nodelay(true);
                            acceptor.accept().await;
                            let mut s = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut tcp).await;
                        } else {
                            acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                        }
                    });
                }
                _ => {}
            }
        }
    });

    server
}

// ============================================================================
// Test 1: Dual-UDP + TCP race, BenignDuplicate dedup, ReplayAttack rejection
// ============================================================================

#[tokio::test]
async fn test1_dual_udp_tcp_race_benign_duplicate_and_replay_rejection() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("dual-test-host").unwrap());
    let user_key = gen_ed25519_key();

    // Configure penalties with min_secs=5, authfail_secs=5 so any replay attack immediately
    // triggers a measurable penalty, while BenignDuplicate MUST record zero penalty!
    let ddos_cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 5,
            noauth_secs: 2,
            grace_timeout_secs: 10,
            crash_secs: 30,
            min_secs: 5,
            max_secs: 60,
            ..PenaltyConfig::default()
        },
        ..DdosConfig::default()
    };

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos_cfg,
        None,
        "dual",
        None,
    )
    .await;
    let addr = server.local_addr();
    assert_eq!(server.udp_addr(), Some(addr));
    assert_eq!(server.tcp_addr(), Some(addr));

    // 1. Auto-race (2x UDP QUIC + 1x TCP SSH2): UDP MUST win with RacedConnection::OxQuic!
    let raced = HandshakeRacer::connect(make_connect_params(
        addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ))
    .await
    .expect("Auto race against DualServer must succeed");

    let client = raced
        .into_ox_quic()
        .expect("UDP OxQuic must win race against DualServer");
    assert_eq!(client.username(), "alice");
    assert_eq!(
        client.server_x25519_pub(),
        Some(host_key.x25519_public_bytes())
    );

    // Ping + session exec over the winning OxQuic connection.
    let rtt = client.ping().await.expect("control ping");
    assert!(rtt < Duration::from_secs(2));

    let (_sid, _secret, mut session) = client.open_session(Some("main".into()), true).await.unwrap();
    session.request_exec("hello-dual").await.unwrap();
    match session.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"dual:user=alice:cmd=hello-dual");
        }
        other => panic!("expected SessionData, got {other:?}"),
    }
    assert!(matches!(
        session.recv_message().await.unwrap().unwrap(),
        OxMessage::ExitStatus { code: 0 }
    ));

    // Confirm zero DDoS penalty after dual-UDP racing!
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(
        server.ddos().is_blocked(loopback).await.unwrap().is_none(),
        "benign dual-UDP racing must incur zero penalty"
    );
    client.close();

    // 2. Deterministic verification of BenignDuplicate (zero penalty) vs ReplayAttack (penalized):
    //    Connect with a known HandshakeId and attempt_idx = 0 directly.
    let fixed_hid = HandshakeId([0x42; 16]);
    let mut p0 = make_connect_params(addr.port(), "alice", user_key.clone(), TransportMode::Quic);
    p0.handshake_id = Some(fixed_hid);
    // Dial attempt 0 using a single direct QUIC connection helper via OxQuicClient.
    let conn0 = dial_single_ox_attempt(addr, &host_key, "alice", &user_key, fixed_hid, 0, None)
        .await
        .expect("attempt 0 must succeed");

    // Sibling attempt 1 with SAME handshake_id -> BenignDuplicate, ZERO penalty!
    let dup_err = dial_single_ox_attempt(addr, &host_key, "alice", &user_key, fixed_hid, 1, None)
        .await
        .expect_err("sibling attempt 1 must be deduplicated");
    assert!(
        matches!(dup_err, OxError::DuplicateHandshake),
        "expected DuplicateHandshake, got {dup_err:?}"
    );
    assert!(
        server.ddos().is_blocked(loopback).await.unwrap().is_none(),
        "BenignDuplicate must NOT penalize peer"
    );

    // Replay of attempt 0 -> ReplayAttack -> penalized & blocked!
    let replay0_err =
        dial_single_ox_attempt(addr, &host_key, "alice", &user_key, fixed_hid, 0, None)
            .await
            .expect_err("replay of attempt 0 must be rejected");
    assert!(
        matches!(replay0_err, OxError::ReplayRejected(_)),
        "expected ReplayRejected for attempt 0 replay, got {replay0_err:?}"
    );
    assert!(
        server.ddos().is_blocked(loopback).await.unwrap().is_some(),
        "ReplayAttack must trigger DDoS penalty"
    );

    // Also confirm direct replay check rejects attempt 1 replay too!
    let now = now_unix_ms();
    assert_eq!(
        server
            .ddos()
            .check_and_record_handshake(fixed_hid, 1, now, now)
            .await
            .unwrap(),
        oxssh_proto::DedupOutcome::ReplayAttack
    );

    conn0.close();
    server.shutdown().await;
}

/// Helper dialing a single QUIC connection with an explicit `(handshake_id, attempt_idx)`.
async fn dial_single_ox_attempt(
    addr: SocketAddr,
    _host_key: &HostKeyPair,
    username: &str,
    user_key: &PrivateKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    prebuilt_env: Option<oxssh_proto::ZeroRttEnvelope>,
) -> oxssh_core::Result<oxssh_transport::OxQuicClient> {
    use oxssh_crypto::{ClientTlsOptions, build_client_tls_config};
    use oxssh_flaky::{
        AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
        flaky_transport_config,
    };
    use oxssh_transport::{OxAuthConfig, OxHandshakeOptions, OxQuicClient};

    let sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::client(),
    )?;
    let (client_tls, _rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".to_owned(),
        target_port: addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![oxssh_core::ALPN_OXSSH_V1.to_vec()],
        enable_zero_rtt: true,
    })?;
    let qcfg = build_client_config(client_tls, Arc::new(flaky_transport_config(true, 30, 5)))?;
    let mut ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )?;
    ep.set_default_client_config(qcfg);
    let conn = ep.connect(addr, "localhost").unwrap().await.map_err(|e| {
        OxError::Transport(format!("direct QUIC connect failed: {e}"))
    })?;

    let opts = OxHandshakeOptions {
        handshake_id,
        attempt_idx,
        capabilities: Capabilities::all(),
        multipath_policy: SplitPolicy::Auto,
        auth: OxAuthConfig::with_private_key(username, user_key.clone()),
        zero_rtt: None,
        prebuilt_zero_rtt_envelope: prebuilt_env,
        forward_secret_zero_rtt_envelopes: None,
        timeout: Duration::from_secs(5),
    };
    OxQuicClient::handshake_and_auth(conn, Some(ep), Some(sock), opts).await
}

// ============================================================================
// Test 2: 0-RTT Pre-Encrypted ResumeSession AND FreshConnect
// ============================================================================

#[tokio::test]
async fn test2_zero_rtt_fresh_connect_and_resume_session() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("0rtt-host").unwrap());
    let user_key = gen_ed25519_key();
    let expected_sid = SessionId([0x77; 16]);
    let expected_secret = ResumeSecret([0x99; 32]);

    let resume_verifier: OxResumeVerifier = {
        let secret_copy = expected_secret.clone();
        Arc::new(move |user, sid, secret, _offset, _ip| {
            let expected_s = secret_copy.clone();
            Box::pin(async move {
                if user == "alice" && sid == expected_sid && secret == expected_s {
                    Ok(Some(unrestricted_permissions()))
                } else {
                    Ok(None)
                }
            })
        })
    };

    let (auth_obs_tx, mut auth_obs_rx) = mpsc::channel(16);
    // Exempt loopback here so negative 0-RTT test doesn't block subsequent subtests.
    let ddos = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into()],
        ..DdosConfig::default()
    };

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos,
        Some(resume_verifier),
        "0rtt",
        Some(auth_obs_tx),
    )
    .await;
    let port = server.local_addr().port();

    // ---- 2a. 0-RTT FreshConnect (no fallback credentials -> proves 0-RTT auth succeeded!) ----
    let mut fresh_auth = UnifiedAuthConfig::new("alice");
    fresh_auth.pubkey_auth = false;
    fresh_auth.password_auth = false;
    fresh_auth.kbd_interactive_auth = false;

    let mut fresh_params = ConnectParams::new("localhost", port, fresh_auth);
    fresh_params.connect_host = Some("127.0.0.1".to_owned());
    fresh_params.transport_mode = TransportMode::Quic;
    fresh_params.host_key_policy = HostKeyPolicy::AcceptNew;
    fresh_params.zero_rtt = Some(ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::FreshConnect {
            private_key: user_key.clone(),
            initial_command: Some("uname -a".into()),
            pty: Some(WindowSize {
                cols: 120,
                rows: 40,
                pixel_width: 0,
                pixel_height: 0,
            }),
        },
    });

    let fresh_conn = HandshakeRacer::connect(fresh_params)
        .await
        .expect("0-RTT FreshConnect must authenticate immediately")
        .into_ox_quic()
        .unwrap();
    assert!(fresh_conn.ping().await.is_ok());

    let (obs_user, obs_cmd, obs_resumed) =
        tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(obs_user, "alice");
    assert_eq!(obs_cmd.as_deref(), Some("uname -a"));
    assert_eq!(obs_resumed, None);
    fresh_conn.close();

    // ---- 2b. 0-RTT ResumeSession (no fallback credentials -> proves 0-RTT resume auth!) ----
    let mut resume_auth = UnifiedAuthConfig::new("alice");
    resume_auth.pubkey_auth = false;
    resume_auth.password_auth = false;
    resume_auth.kbd_interactive_auth = false;

    let mut resume_params = ConnectParams::new("localhost", port, resume_auth.clone());
    resume_params.connect_host = Some("127.0.0.1".to_owned());
    resume_params.transport_mode = TransportMode::Quic;
    resume_params.host_key_policy = HostKeyPolicy::AcceptNew;
    resume_params.zero_rtt = Some(ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::ResumeSession {
            session_id: expected_sid,
            resume_secret: expected_secret.clone(),
            last_acked_offset: 4096,
        },
    });

    let resumed_conn = HandshakeRacer::connect(resume_params)
        .await
        .expect("0-RTT ResumeSession must authenticate immediately")
        .into_ox_quic()
        .unwrap();
    assert_eq!(resumed_conn.resumed_session(), Some(expected_sid));
    assert!(resumed_conn.ping().await.is_ok());

    let (obs_user2, obs_cmd2, obs_resumed2) =
        tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(obs_user2, "alice");
    assert_eq!(obs_cmd2, None);
    assert_eq!(obs_resumed2, Some(expected_sid));
    resumed_conn.close();

    // ---- 2c. Replaying an exact captured 0-RTT envelope MUST be rejected! ----
    let replay_hid = HandshakeId([0xEE; 16]);
    let spec = ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::ResumeSession {
            session_id: expected_sid,
            resume_secret: expected_secret,
            last_acked_offset: 128,
        },
    };
    let captured_env = spec
        .seal_for_attempt(replay_hid, 0, "alice", now_unix_ms())
        .unwrap();

    // First use succeeds.
    let first = dial_single_ox_attempt(
        server.local_addr(),
        &host_key,
        "alice",
        &user_key,
        replay_hid,
        0,
        Some(captured_env.clone()),
    )
    .await
    .expect("first 0-RTT envelope use must succeed");
    first.close();

    // Exact replay MUST fail with the generic collapsed 0-RTT rejection (no wire replay oracle)!
    let replay_res = dial_single_ox_attempt(
        server.local_addr(),
        &host_key,
        "alice",
        &user_key,
        replay_hid,
        0,
        Some(captured_env),
    )
    .await
    .expect_err("replayed 0-RTT envelope must be rejected");
    assert!(
        matches!(
            replay_res,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ),
        "expected generic 0-RTT AuthFailed for replay, got {replay_res:?}"
    );

    server.shutdown().await;
}

// ============================================================================
// Test 3: Graceful Fallback When UDP Is Unreachable (TCP-only Ssh2Server)
// ============================================================================

#[tokio::test]
async fn test3_graceful_fallback_to_ssh2_when_udp_unreachable() {
    let user_key = gen_ed25519_key();
    let (tcp_addr, stop_tx) = spawn_tcp_only_ssh2_server(&user_key, "vanilla").await;

    // Auto mode races UDP-0 + UDP-1 + TCP; UDP gets unreachable -> TCP wins seamlessly!
    let conn = HandshakeRacer::connect(make_connect_params(
        tcp_addr.port(),
        "alice",
        user_key,
        TransportMode::Auto,
    ))
    .await
    .expect("Auto racer must fall back to SSH2 TCP");

    let ssh2 = conn
        .into_ssh2()
        .expect("expected RacedConnection::Ssh2 when only TCP SSH2 is listening");
    let out = ssh2.exec_capture("fallback-test").await.unwrap();
    assert_eq!(out.stdout, b"vanilla:ssh2:fallback-test");
    assert_eq!(out.exit_status, Some(0));

    let _ = ssh2.disconnect().await;
    let _ = stop_tx.send(true);
}

// ============================================================================
// Test 4: ALPN "h3" Interoperability Against an Ssh3ServerHandler-Only Endpoint
// ============================================================================

#[tokio::test]
async fn test4_alpn_h3_interop_against_ssh3_only_endpoint() {
    let host_key = HostKeyPair::generate_ed25519("ssh3-only-host").unwrap();
    let user_key = gen_ed25519_key();

    // Build a VANILLA Quinn server endpoint (NO AdaptiveRedundancySocket!) speaking ONLY ALPN "h3".
    let server_tls = build_server_tls_config(
        &host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let qcrypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let mut qcfg = quinn::ServerConfig::with_crypto(Arc::new(qcrypto));
    qcfg.transport_config(Arc::new(default_ssh3_transport_config()));

    let server_ep = quinn::Endpoint::server(
        qcfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let addr = server_ep.local_addr().unwrap();

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let handler = Ssh3ServerHandler::new(Ssh3ServerConfig::new(
        "/ssh3-secret",
        verifier_for_keys(&[&user_key]),
    ));
    let ep_accept = server_ep.clone();
    tokio::spawn(async move {
        while let Some(inc) = ep_accept.accept().await {
            let h = handler.clone();
            let tx = ev_tx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    let _ = h.handle_connection(conn, tx).await;
                }
            });
        }
    });

    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let user = conversation.username.clone();
                tokio::spawn(async move {
                    if let Ok(Some(Ssh3ChannelMessage::Request {
                        request: Ssh3ChannelRequest::Exec { command },
                        ..
                    })) = session.recv_message().await
                    {
                        let _ = session
                            .send_stdout(Bytes::from(format!("h3-only:{user}:{command}")))
                            .await;
                        let _ = session.send_exit_status(0).await;
                        let _ = session.finish();
                    }
                });
            }
        }
    });

    // Racer in Auto mode offering ["oxssh/1", "h3"] MUST negotiate "h3" and return Ssh3Client!
    let mut params = make_connect_params(addr.port(), "alice", user_key, TransportMode::Auto);
    params.ssh3_url_path = "/ssh3-secret".to_owned();

    let conn = HandshakeRacer::connect(params)
        .await
        .expect("Auto racer must connect to Ssh3ServerHandler-only endpoint");
    let ssh3 = conn
        .into_ssh3()
        .expect("expected RacedConnection::Ssh3 on ALPN h3 endpoint");

    let out = ssh3.exec("hello-h3").await.unwrap();
    assert_eq!(out.stdout, b"h3-only:alice:hello-h3");
    assert_eq!(out.exit_status, Some(0));

    ssh3.close();
    server_ep.close(0u32.into(), b"done");
}

// ============================================================================
// Test 5: Mixed ProxyJump Topologies (All 4 Topologies End-to-End!)
// ============================================================================

#[tokio::test]
async fn test5a_proxy_jump_quic_bastion_to_quic_target_udp_relay() {
    let bastion_key = Arc::new(HostKeyPair::generate_ed25519("bastion-q").unwrap());
    let target_key = Arc::new(HostKeyPair::generate_ed25519("target-q").unwrap());
    let user_key = gen_ed25519_key();

    let bastion = spawn_dual_server(
        bastion_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "bastion",
        None,
    )
    .await;
    let target = spawn_dual_server(
        target_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "target-quic",
        None,
    )
    .await;

    let hop = JumpConnectSpec::new(make_connect_params(
        bastion.local_addr().port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ));
    let target_params = make_connect_params(
        target.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 1 (QUIC bastion -> QUIC target) must succeed");
    let client = conn
        .into_ox_quic()
        .expect("Topology 1 must return RacedConnection::OxQuic end-to-end");

    assert!(client.ping().await.is_ok());
    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.request_exec("topo1-udp-relay").await.unwrap();
    match sess.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"target-quic:user=alice:cmd=topo1-udp-relay");
        }
        other => panic!("unexpected session message: {other:?}"),
    }

    client.close();
    bastion.shutdown().await;
    target.shutdown().await;
}

#[tokio::test]
async fn test5b_proxy_jump_quic_bastion_to_plain_ssh2_target() {
    let bastion_key = Arc::new(HostKeyPair::generate_ed25519("bastion-q2").unwrap());
    let user_key = gen_ed25519_key();

    let bastion = spawn_dual_server(
        bastion_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "bastion",
        None,
    )
    .await;
    let (target_addr, target_stop) = spawn_tcp_only_ssh2_server(&user_key, "target-ssh2").await;

    let hop = JumpConnectSpec::new(make_connect_params(
        bastion.local_addr().port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ));
    let target_params = make_connect_params(
        target_addr.port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 2 (QUIC bastion -> plain SSH2 target) must succeed");
    let ssh2 = conn
        .into_ssh2()
        .expect("Topology 2 must return RacedConnection::Ssh2 end-to-end");

    let out = ssh2.exec_capture("topo2-direct-tcp").await.unwrap();
    assert_eq!(out.stdout, b"target-ssh2:ssh2:topo2-direct-tcp");
    assert_eq!(out.exit_status, Some(0));

    let _ = ssh2.disconnect().await;
    let _ = target_stop.send(true);
    bastion.shutdown().await;
}

#[tokio::test]
async fn test5c_proxy_jump_plain_ssh2_bastion_udpmux_to_quic_target() {
    let target_key = Arc::new(HostKeyPair::generate_ed25519("target-qmux").unwrap());
    let user_key = gen_ed25519_key();

    // Vanilla TCP-only SSH2 bastion (NO QUIC, NO UDP!)
    let (bastion_addr, bastion_stop) = spawn_tcp_only_ssh2_server(&user_key, "bastion-ssh2").await;

    // OxSSH DualServer target (accepts "QMUX" on TCP and bridges to local QUIC UDP!)
    let target_ddos = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into()],
        ..DdosConfig::default()
    };
    let target = spawn_dual_server(
        target_key,
        &[&user_key],
        target_ddos,
        None,
        "target-udpmux",
        None,
    )
    .await;

    // Topology 3: 8 independent TCP SSH2 connections -> QMUX -> VirtualUdpSocket -> OxQuic!
    let hop = JumpConnectSpec::new(make_connect_params(
        bastion_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ))
    .with_udpmux_links(8);

    let target_params = make_connect_params(
        target.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 3 (plain SSH2 bastion -> 8-link udpmux -> QUIC target) must succeed");
    let client = conn
        .into_ox_quic()
        .expect("Topology 3 must return RacedConnection::OxQuic end-to-end through SSH2 bastion!");

    // Confirm the server's MuxServerBridge registered our active QMUX session!
    assert_eq!(
        target.mux_bridge().unwrap().active_sessions().await.unwrap(),
        1
    );

    assert!(client.ping().await.is_ok());
    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.request_exec("topo3-udpmux-8links").await.unwrap();
    match sess.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"target-udpmux:user=alice:cmd=topo3-udpmux-8links");
        }
        other => panic!("unexpected session message: {other:?}"),
    }

    client.close();
    let _ = bastion_stop.send(true);
    target.shutdown().await;
}

#[tokio::test]
async fn test5d_proxy_jump_plain_ssh2_bastion_to_plain_ssh2_target_fallback() {
    let user_key = gen_ed25519_key();
    let (bastion_addr, bastion_stop) = spawn_tcp_only_ssh2_server(&user_key, "bastion-ssh2").await;
    let (target_addr, target_stop) = spawn_tcp_only_ssh2_server(&user_key, "target-ssh2").await;

    // Topology 4 via Auto mode: detects SSH2 banner on QMUX probe and falls back cleanly!
    let hop = JumpConnectSpec::new(make_connect_params(
        bastion_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ))
    .with_udpmux_links(4);
    let target_params = make_connect_params(
        target_addr.port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 4 (plain SSH2 bastion -> plain SSH2 target) must succeed");
    let ssh2 = conn
        .into_ssh2()
        .expect("Topology 4 must fall back to RacedConnection::Ssh2");

    let out = ssh2.exec_capture("topo4-fallback").await.unwrap();
    assert_eq!(out.stdout, b"target-ssh2:ssh2:topo4-fallback");
    assert_eq!(out.exit_status, Some(0));

    let _ = ssh2.disconnect().await;
    let _ = bastion_stop.send(true);
    let _ = target_stop.send(true);
}

// ============================================================================
// Test 6: DDoS Penalty Actor, IPv6 /64 Bucketing, Exempt CIDRs, QUIC Retry,
//         TCP Garbage Penalty, Socket Migration, and Forwarding Features
// ============================================================================

#[tokio::test]
async fn test6_ddos_penalties_ipv6_exempt_quic_retry_and_forwarding() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("ddos-host").unwrap());
    let good_key = gen_ed25519_key();
    let bad_key = gen_ed25519_key();

    // ---- 6a. DDoS penalty blocking, IPv6 /64 bucketing, and exempt CIDR bypass ----
    let ddos_cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 10,
            noauth_secs: 5,
            grace_timeout_secs: 15,
            crash_secs: 30,
            min_secs: 15,
            max_secs: 60,
            ..PenaltyConfig::default()
        },
        exempt_list: vec!["192.0.2.0/24".into(), "2001:db8:eeee::/48".into()],
        max_startups: MaxStartups {
            start: 4,
            rate: 100,
            full: 8,
        },
        max_startups_per_ip: 8,
        ..DdosConfig::default()
    };

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&good_key],
        ddos_cfg,
        None,
        "ddos",
        None,
    )
    .await;
    let ddos = server.ddos().clone();

    // Exempt CIDR never gets penalized or blocked.
    let exempt_ip: IpAddr = "192.0.2.55".parse().unwrap();
    for _ in 0..5 {
        let st = ddos.record_auth_fail(exempt_ip).await.unwrap();
        assert!(st.exempt && !st.blocked);
    }
    assert!(ddos.is_blocked(exempt_ip).await.unwrap().is_none());

    // IPv6 /64 bucketing: two different addresses in the same /64 accumulate together -> blocked!
    let v6_1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xaaaa, 0xbbbb, 0, 0, 0, 1));
    let v6_2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xaaaa, 0xbbbb, 1, 2, 3, 4));
    let v6_other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xaaaa, 0xcccc, 0, 0, 0, 1));
    assert!(!ddos.record_auth_fail(v6_1).await.unwrap().blocked); // 10s < 15s
    assert!(ddos.record_auth_fail(v6_2).await.unwrap().blocked); // 20s >= 15s -> blocked!
    assert!(ddos.is_blocked(v6_1).await.unwrap().is_some());
    assert!(ddos.is_blocked(v6_2).await.unwrap().is_some());
    assert!(ddos.is_blocked(v6_other).await.unwrap().is_none());

    // ---- 6b. QUIC Stateless Retry under startup load (> half of MaxStartups.start = 2) ----
    // Hold 3 startup permits from dummy peers -> active_startups (3) > 4/2 (2) -> retry enabled!
    let p1 = ddos
        .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
        .await
        .unwrap();
    let p2 = ddos
        .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
        .await
        .unwrap();
    let p3 = ddos
        .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)))
        .await
        .unwrap();
    assert!(ddos.should_require_quic_retry());

    // Connecting a legitimate client while QUIC stateless Retry is active MUST succeed cleanly!
    let client = HandshakeRacer::connect(make_connect_params(
        server.local_addr().port(),
        "alice",
        good_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("QUIC client must transparently handle server stateless Retry")
    .into_ox_quic()
    .unwrap();
    drop(p1);
    drop(p2);
    drop(p3);
    assert!(!ddos.should_require_quic_retry());

    // ---- 6c. Live OxQuic features: migration, UDP datagram + oversized stream fallback,
    //          reverse TCP, agent forwarding, keystroke chaff, and flaky metrics ----
    let old_addr = client.adaptive_socket().unwrap().local_addr().unwrap();
    let new_addr = client
        .migrate_local_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("proactive socket migration must succeed");
    assert_ne!(old_addr, new_addr);
    assert!(client.ping().await.is_ok());
    let _metrics = *client.flaky_metrics().borrow();
    client.send_keystroke_chaff(vec![0u8; 64]).await.unwrap();

    // Direct UDP forwarding: verify BOTH small datagram AND oversized (>2000 B) stream fallback!
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });
    let mut udp_ch = client
        .open_direct_udp("127.0.0.1", udp_echo_addr.port())
        .await
        .unwrap();
    // Small packet -> QUIC datagram path.
    udp_ch.send("", b"small-dgram".to_vec()).await.unwrap();
    let (_, small_reply) = tokio::time::timeout(Duration::from_secs(2), udp_ch.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(small_reply, b"small-dgram");

    // Large packet (3000 bytes > max_datagram_size) -> automatic reliable stream fallback!
    let large_payload = vec![0x5Au8; 3000];
    udp_ch.send("", large_payload.clone()).await.unwrap();
    let (_, large_reply) = tokio::time::timeout(Duration::from_secs(2), udp_ch.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(large_reply, large_payload);

    // Reverse TCP forwarding (-R) + Agent forwarding!
    let mut rev_listener = client.listen_reverse_tcp("127.0.0.1", 0).await.unwrap();
    let rev_port = rev_listener.bound_port();
    assert_ne!(rev_port, 0);
    let mut ext_tcp = TcpStream::connect(("127.0.0.1", rev_port)).await.unwrap();
    ext_tcp.write_all(b"hello-rev").await.unwrap();
    let mut incoming_rev = tokio::time::timeout(Duration::from_secs(2), rev_listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut rbuf = [0u8; 9];
    incoming_rev.stream.read_exact(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf, b"hello-rev");
    rev_listener.cancel().await.unwrap();

    let mut agent_rx = client.request_agent_forwarding().await.unwrap();
    let mut agent_ch = tokio::time::timeout(Duration::from_secs(2), agent_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let mut abuf = [0u8; 10];
    agent_ch.read_exact(&mut abuf).await.unwrap();
    assert_eq!(&abuf, b"agent-ping");

    client.close();

    // ---- 6d. Unknown TCP prefix & repeated failed auths penalize and block loopback ----
    // Send 3 garbage TCP prefixes ("HTTP") -> 3 * noauth(5s) = 15s >= min_secs(15s) -> blocked!
    for _ in 0..3 {
        if let Ok(mut s) = TcpStream::connect(server.local_addr()).await {
            let _ = s.write_all(b"HTTP").await;
            let _ = s.flush().await;
            let mut b = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        ddos.is_blocked(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap()
            .is_some(),
        "repeated unknown TCP prefixes must trigger noauth block"
    );

    // Even with a valid key (or bad key), a blocked peer is now refused!
    let mut blocked_params = make_connect_params(
        server.local_addr().port(),
        "alice",
        bad_key,
        TransportMode::Ssh2Tcp,
    );
    blocked_params.connect_timeout = Duration::from_secs(2);
    assert!(
        HandshakeRacer::connect(blocked_params).await.is_err(),
        "blocked peer must be rejected by DualServer"
    );

    server.shutdown().await;
}

// ============================================================================
// Test 7: Direct QuicOverUdpMux, Password/KbdInteractive Auth, Persistent
//         Stateless Reset Key, GracefulRestartNotice, and Failed-Auth DDoS Block
// ============================================================================

#[tokio::test]
async fn test7_direct_udpmux_password_kbd_auth_restart_notice_and_authfail_block() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("extra-host").unwrap());
    let good_key = gen_ed25519_key();
    let bad_key = gen_ed25519_key();

    // Persistent stateless reset key directory in temp dir.
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let state_dir = std::env::temp_dir().join(format!(
        "oxssh-transport-test-{:016x}",
        u64::from_be_bytes(r)
    ));
    std::fs::create_dir_all(&state_dir).unwrap();

    let verifier = verifier_for_keys(&[&good_key]);
    let ox_auth = OxServerAuth::authorized_keys(verifier.clone())
        .with_password_verifier(Arc::new(|user, pw, _ip| {
            Box::pin(async move {
                if user == "pwuser" && *pw == "hunter2" {
                    Ok(Some(unrestricted_permissions()))
                } else {
                    Ok(None)
                }
            })
        }))
        .with_kbd_interactive_verifier(Arc::new(|user, _ip, responses| {
            Box::pin(async move {
                if user != "otpuser" {
                    return Ok(OxKbdStep::Reject);
                }
                if responses.is_empty() {
                    Ok(OxKbdStep::Challenge {
                        name: "2FA".into(),
                        instruction: "Enter OTP".into(),
                        prompts: vec![("Code: ".into(), true)],
                    })
                } else if responses.first().map(String::as_str) == Some("654321") {
                    Ok(OxKbdStep::Accept(unrestricted_permissions()))
                } else {
                    Ok(OxKbdStep::Reject)
                }
            })
        }));

    let ddos_cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 8,
            noauth_secs: 2,
            grace_timeout_secs: 10,
            crash_secs: 30,
            min_secs: 15,
            max_secs: 60,
            ..PenaltyConfig::default()
        },
        ..DdosConfig::default()
    };

    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        Some(OxQuicServerConfig::new(Arc::clone(&host_key), ox_auth)),
        Some(Ssh3ServerConfig::new("/ssh3-term", verifier.clone())),
        Some(Ssh2ServerConfig::from_host_key_pair(
            &host_key,
            Ssh2ServerAuth::authorized_keys(verifier),
        )),
    );
    cfg.ddos = ddos_cfg;
    cfg.stateless_reset_key_dir = Some(state_dir.clone());

    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let port = server.local_addr().port();
    assert!(
        state_dir.join(oxssh_crypto::STATELESS_RESET_KEY_FILENAME).exists(),
        "DualServer must persist stateless reset key on disk"
    );

    // Backend task: sends GracefulRestartNotice to "pwuser" right after auth and serves sessions.
    let mut ox_rx = backends.ox_quic_rx;
    tokio::spawn(async move {
        while let Some(ev) = ox_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated { conn, .. } => {
                    if conn.username == "pwuser" {
                        let _ = conn.send_graceful_restart(250).await;
                    }
                }
                OxServerEvent::SessionList { reply, .. } => {
                    let _ = reply.send(vec![]);
                }
                _ => {}
            }
        }
    });

    // 1. Direct QuicOverUdpMux (4 parallel TCP links -> QMUX -> DualServer QUIC)
    let mut mux_params = make_connect_params(
        port,
        "alice",
        good_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    mux_params.udpmux_links = 4;
    let mux_client = HandshakeRacer::connect(mux_params)
        .await
        .expect("direct QuicOverUdpMux must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(mux_client.ping().await.is_ok());
    assert!(mux_client.list_sessions().await.unwrap().is_empty());
    mux_client.close();

    // 2. Password auth + GracefulRestartNotice watch channel
    let mut pw_params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_password("pwuser", "hunter2"),
    );
    pw_params.connect_host = Some("127.0.0.1".to_owned());
    pw_params.transport_mode = TransportMode::Quic;
    pw_params.host_key_policy = HostKeyPolicy::AcceptNew;

    let pw_client = HandshakeRacer::connect(pw_params)
        .await
        .expect("oxssh/1 password auth must succeed")
        .into_ox_quic()
        .unwrap();
    let mut restart_rx = pw_client.graceful_restart_rx();
    let notice = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(ms) = *restart_rx.borrow() {
                return ms;
            }
            restart_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("must receive GracefulRestartNotice");
    assert_eq!(notice, 250);
    pw_client.close();

    // 3. Keyboard-interactive auth over oxssh/1
    let mut kbd_auth = UnifiedAuthConfig::new("otpuser");
    kbd_auth.pubkey_auth = false;
    kbd_auth.password_auth = false;
    kbd_auth.kbd_interactive_auth = true;
    kbd_auth.kbd_interactive_handler = Some(Arc::new(|challenge| {
        Box::pin(async move {
            assert_eq!(challenge.name, "2FA");
            Some(vec!["654321".to_owned()])
        })
    }));
    let mut kbd_params = ConnectParams::new("localhost", port, kbd_auth);
    kbd_params.connect_host = Some("127.0.0.1".to_owned());
    kbd_params.transport_mode = TransportMode::Quic;
    kbd_params.host_key_policy = HostKeyPolicy::AcceptNew;
    let kbd_client = HandshakeRacer::connect(kbd_params)
        .await
        .expect("oxssh/1 keyboard-interactive auth must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(kbd_client.ping().await.is_ok());
    kbd_client.close();

    // 4. Repeated failed password auths trigger DDoS authfail block (2 * 8s = 16s >= 15s)!
    for _ in 0..2 {
        let mut bad_pw = ConnectParams::new(
            "localhost",
            port,
            UnifiedAuthConfig::with_password("pwuser", "wrong-password"),
        );
        bad_pw.connect_host = Some("127.0.0.1".to_owned());
        bad_pw.transport_mode = TransportMode::Quic;
        bad_pw.host_key_policy = HostKeyPolicy::AcceptNew;
        bad_pw.connect_timeout = Duration::from_secs(3);
        assert!(HandshakeRacer::connect(bad_pw).await.is_err());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        server
            .ddos()
            .is_blocked(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap()
            .is_some(),
        "repeated failed oxssh/1 authentications must trigger DDoS block"
    );

    let _ = bad_key;
    let _ = &mut backends.ssh2_rx;
    let _ = &mut backends.ssh3_rx;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

// ============================================================================
// Test 8: Multi-Target Alias Dialing (Dead Primary -> Live Alternate) & Config Defaults
// ============================================================================

#[tokio::test]
async fn test8_multi_target_alias_dialing_bypasses_dead_primary_and_config_defaults() {
    // 1. Verify ConnectParams::from_resolved opt-in defaults vs explicit enablement.
    let default_cfg = resolve_from_str(
        "Host multi\n\
         HostName 100.110.132.92\n\
         Port 2323\n\
         HostNames 192.168.1.50:2323, [fd7a:115c:a1e0::92]:2323\n\
         User alice\n",
        "multi",
    )
    .unwrap();
    let default_params = ConnectParams::from_resolved(&default_cfg).unwrap();
    assert_eq!(default_params.effective_dial_host(), "100.110.132.92");
    assert_eq!(default_params.port, 2323);
    assert_eq!(
        default_params.alt_targets,
        vec!["192.168.1.50:2323", "[fd7a:115c:a1e0::92]:2323"]
    );
    assert_eq!(default_params.address_family, AddressFamily::Any);
    assert_eq!(default_params.multipath_mode, MultipathMode::Auto);
    assert!(!default_params.capabilities.screen_diff);
    assert!(!default_params.capabilities.shell_assist);
    assert!(!default_params.capabilities.nested_passthrough);
    assert!(default_params.capabilities.multipath);

    let optin_cfg = resolve_from_str(
        "Host optin\n\
         HostName 127.0.0.1\n\
         Port 2222\n\
         AddressFamily inet\n\
         ScreenDiff auto\n\
         ShellAssist yes\n\
         NestedTerminalPassthrough yes\n\
         Multipath no\n",
        "optin",
    )
    .unwrap();
    let optin_params = ConnectParams::from_resolved(&optin_cfg).unwrap();
    assert_eq!(optin_params.address_family, AddressFamily::Inet);
    assert_eq!(optin_params.multipath_mode, MultipathMode::Off);
    assert!(optin_params.capabilities.screen_diff);
    assert!(optin_params.capabilities.shell_assist);
    assert!(optin_params.capabilities.nested_passthrough);
    assert!(!optin_params.capabilities.multipath);
    assert!(!optin_params.effective_capabilities().multipath);

    // 2. Allocate an unreachable/closed port for Target 1 and a live DualServer for Target 2.
    let dead_port = {
        let tcp = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let port = tcp.local_addr().unwrap().port();
        drop(tcp);
        port
    };

    let host_key = Arc::new(HostKeyPair::generate_ed25519("multi-target-host").unwrap());
    let user_key = gen_ed25519_key();
    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        DdosConfig::default(),
        None,
        "alt-live",
        None,
    )
    .await;
    let live_port = server.local_addr().port();

    let mut params = make_connect_params(dead_port, "alice", user_key, TransportMode::Auto);
    params.alt_targets = vec![format!("127.0.0.1:{live_port}")];
    params.connect_timeout = Duration::from_secs(6);

    let started = std::time::Instant::now();
    let raced = HandshakeRacer::connect(params)
        .await
        .expect("multi-target dialing must seamlessly connect via live Target 2");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "dead primary target must not stall connect via live alternate target"
    );

    let client = raced
        .into_ox_quic()
        .expect("live DualServer alternate target must negotiate OxQuic");
    assert_eq!(client.connection().remote_address().port(), live_port);
    assert!(client.ping().await.is_ok());

    let (_sid, _secret, mut session) = client.open_session(Some("alt".into()), false).await.unwrap();
    session.request_exec("multi-target-ok").await.unwrap();
    match session.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"alt-live:user=alice:cmd=multi-target-ok");
        }
        other => panic!("expected SessionData, got {other:?}"),
    }

    client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 9: Dual-Endpoint Multipath Bonding, Single Auth, Striping & Replay Rejection
// ============================================================================

async fn dial_raw_quic_for_test(
    addr: SocketAddr,
) -> (quinn::Connection, quinn::Endpoint, Arc<oxssh_flaky::AdaptiveRedundancySocket>) {
    use oxssh_crypto::{ClientTlsOptions, build_client_tls_config};
    use oxssh_flaky::{
        AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
        flaky_transport_config,
    };

    let bind = if addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = AdaptiveRedundancySocket::bind(bind, RedundancyConfig::client()).unwrap();
    let (client_tls, _rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".to_owned(),
        target_port: addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![oxssh_core::ALPN_OXSSH_V1.to_vec()],
        enable_zero_rtt: true,
    })
    .unwrap();
    let qcfg = build_client_config(client_tls, Arc::new(flaky_transport_config(true, 30, 5)))
        .unwrap();
    let mut ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    ep.set_default_client_config(qcfg);
    let conn = ep.connect(addr, "localhost").unwrap().await.unwrap();
    (conn, ep, sock)
}

#[tokio::test]
async fn test9_dual_endpoint_multipath_bonding_single_auth_striping_and_replay_rejection() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("multipath-host").unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);

    // Shared lock-free multipath hub across TWO independent DualServer listeners
    // (simulating dual-stack IPv4 + IPv6 or multi-interface Tailscale + LAN endpoints).
    let shared_hub = OxMultipathHub::spawn_default();
    let (auth_obs_tx, mut auth_obs_rx) = mpsc::channel(16);

    let ddos = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into(), "::1/128".into()],
        ..DdosConfig::default()
    };

    let make_server = |bind_addr: SocketAddr,
                       host_key: Arc<HostKeyPair>,
                       verifier: AuthorizedKeysVerifier,
                       hub: OxMultipathHub,
                       ddos: DdosConfig,
                       obs: mpsc::Sender<(String, Option<String>, Option<SessionId>)>| async move {
        let ox_cfg = OxQuicServerConfig::new(
            Arc::clone(&host_key),
            OxServerAuth::authorized_keys(verifier.clone()),
        )
        .with_multipath_hub(hub);
        let mut cfg = DualServerConfig::new(bind_addr, host_key, Some(ox_cfg), None, None);
        cfg.tcp_enabled = false;
        cfg.ddos = ddos;
        let (srv, backends) = DualServer::start(cfg).await.unwrap();
        spawn_ox_backend(backends.ox_quic_rx, "mp", Some(obs));
        srv
    };

    let server_a = make_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        verifier.clone(),
        shared_hub.clone(),
        ddos.clone(),
        auth_obs_tx.clone(),
    )
    .await;
    let server_b = make_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        verifier,
        shared_hub.clone(),
        ddos,
        auth_obs_tx,
    )
    .await;

    let addr_a = server_a.local_addr();
    let addr_b = server_b.local_addr();
    assert_ne!(addr_a, addr_b);

    let mut params = make_connect_params(addr_a.port(), "alice", user_key, TransportMode::Quic);
    params.alt_targets = vec![format!("127.0.0.1:{}", addr_b.port())];
    params.multipath_mode = MultipathMode::EqualSplit;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("dual-endpoint multipath connect must succeed")
        .into_ox_quic()
        .expect("must connect as OxQuicClient");
    assert_eq!(client.multipath_policy(), SplitPolicy::EqualSplit);

    // Wait deterministically via lock-free watch receiver for sibling path bonding to complete!
    let mut bonded_rx = client.bonded_path_count_rx();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if *bonded_rx.borrow() >= 2 {
                return;
            }
            bonded_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("sibling path must bond within 3s");
    assert!(client.bonded_path_count() >= 2);

    // Verify primary authenticated EXACTLY ONCE (zero duplicate SSH auth across sibling!).
    let (auth_user, _, _) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(auth_user, "alice");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        auth_obs_rx.try_recv().is_err(),
        "sibling MultipathJoin MUST NOT trigger a second SSH authentication event"
    );

    // Verify server-side group snapshot shows 2 bonded active paths sharing one handshake_id.
    let (group_id, group_secret, primary_pid) = client
        .request_multipath_group()
        .await
        .expect("idempotent request_multipath_group must return active group");
    assert_eq!(primary_pid, PathId(1));
    assert_eq!(client.multipath_group_id(), Some(group_id));

    let srv_group = shared_hub
        .groups()
        .get_group(group_id)
        .await
        .unwrap()
        .expect("server multipath group must exist");
    assert_eq!(srv_group.handshake_id, client.handshake_id());
    assert_eq!(srv_group.active_count, 2);

    // Verify bidirectional lossless ordered multipath striping across both bonded paths!
    let mut srv_delivered = shared_hub
        .take_delivered_rx(group_id)
        .await
        .expect("server multipath delivered_rx must be available");
    for i in 0..12u32 {
        let payload = Bytes::from(format!("client-stripe-{i:02}"));
        let seq = client
            .send_multipath_stripe(7, TrafficClass::Bulk, payload)
            .await
            .unwrap();
        assert_eq!(seq, u64::from(i));
    }
    for i in 0..12u32 {
        let frame = tokio::time::timeout(Duration::from_secs(3), srv_delivered.recv())
            .await
            .expect("server must receive striped frame in time")
            .expect("server delivered_rx closed unexpectedly");
        assert_eq!(frame.stripe_seq, u64::from(i));
        assert_eq!(frame.stream_id, 7);
        assert_eq!(frame.payload, Bytes::from(format!("client-stripe-{i:02}")));
    }

    // Server -> client striping across bonded paths.
    let srv_bond = shared_hub
        .get_bond(group_id)
        .await
        .expect("server MultipathBondHandle must exist");
    let mut cli_delivered = client
        .take_multipath_receiver()
        .await
        .unwrap()
        .expect("client multipath receiver must be available");
    for i in 0..6u32 {
        let seq = srv_bond
            .send(9, TrafficClass::Bulk, Bytes::from(format!("srv-stripe-{i}")))
            .await
            .unwrap();
        assert_eq!(seq, u64::from(i));
    }
    for i in 0..6u32 {
        let frame = tokio::time::timeout(Duration::from_secs(3), cli_delivered.recv())
            .await
            .expect("client must receive server stripe in time")
            .expect("client delivered_rx closed unexpectedly");
        assert_eq!(frame.stripe_seq, u64::from(i));
        assert_eq!(frame.stream_id, 9);
        assert_eq!(frame.payload, Bytes::from(format!("srv-stripe-{i}")));
    }

    // Verify anti-replay protection on MultipathJoin!
    // 1. Fresh signed MultipathJoin for PathId(77) is accepted on server_b.
    let join_pkt = MultipathJoinPacket::sign(
        &group_secret,
        client.handshake_id(),
        group_id,
        PathId(77),
        3,
        now_unix_ms(),
    );
    let (conn1, _ep1, _sock1) = dial_raw_quic_for_test(addr_b).await;
    let ack1 = send_raw_multipath_join(&conn1, &join_pkt, Duration::from_secs(5))
        .await
        .expect("first MultipathJoin must receive MultipathJoinAck");
    match ack1 {
        OxMessage::MultipathJoinAck {
            accepted: true,
            active_paths,
            path_id,
            ..
        } => {
            assert_eq!(path_id, 77);
            assert!(active_paths >= 3);
        }
        other => panic!("expected accepted MultipathJoinAck, got {other:?}"),
    }

    // 2. Replaying the EXACT same MultipathJoin packet on server_a MUST be rejected (accepted == false)!
    let (conn2, _ep2, _sock2) = dial_raw_quic_for_test(addr_a).await;
    let ack_replay = send_raw_multipath_join(&conn2, &join_pkt, Duration::from_secs(5))
        .await
        .expect("replayed MultipathJoin must receive MultipathJoinAck { accepted: false }");
    match ack_replay {
        OxMessage::MultipathJoinAck {
            accepted: false,
            message,
            ..
        } => {
            assert!(
                message.to_ascii_lowercase().contains("replay"),
                "expected replay rejection reason, got: {message}"
            );
        }
        other => panic!("expected rejected MultipathJoinAck on replay, got {other:?}"),
    }

    // 3. Forged MAC on MultipathJoin MUST also be rejected (accepted == false)!
    let mut bad_pkt = MultipathJoinPacket::sign(
        &group_secret,
        client.handshake_id(),
        group_id,
        PathId(78),
        4,
        now_unix_ms(),
    );
    bad_pkt.join_mac[0] ^= 0xFF;
    let (conn3, _ep3, _sock3) = dial_raw_quic_for_test(addr_b).await;
    let ack_forged = send_raw_multipath_join(&conn3, &bad_pkt, Duration::from_secs(5))
        .await
        .expect("forged MultipathJoin must receive MultipathJoinAck { accepted: false }");
    assert!(
        matches!(ack_forged, OxMessage::MultipathJoinAck { accepted: false, .. }),
        "expected rejected MultipathJoinAck for forged MAC, got {ack_forged:?}"
    );

    conn1.close(0u32.into(), b"done");
    conn2.close(0u32.into(), b"done");
    conn3.close(0u32.into(), b"done");
    client.close();
    server_a.shutdown().await;
    server_b.shutdown().await;
}

// ============================================================================
// Test 10: Session Wire Helpers (ScreenDiffControl, ShellAssistConfig, ShellAssistPrefetch)
// ============================================================================

#[tokio::test]
async fn test10_session_wire_helpers_screen_diff_and_shell_assist_roundtrip() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("session-helpers-host").unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);

    let ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = false;

    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let port = server.local_addr().port();

    let (seen_tx, mut seen_rx) = mpsc::channel::<OxMessage>(16);
    tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send,
                mut recv,
                ..
            } = ev
            {
                let tx = seen_tx.clone();
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x11; 16]),
                            resume_secret: ResumeSecret([0x22; 32]),
                        },
                    )
                    .await;
                    for _ in 0..3 {
                        if let Ok(msg) = read_message(&mut recv).await {
                            let _ = tx.send(msg).await;
                        }
                    }
                });
            }
        }
    });

    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut session) = client.open_session(Some("assist".into()), false).await.unwrap();
    session.send_screen_diff_control(true, true).await.unwrap();
    session.send_shell_assist_config(true, false, 1000).await.unwrap();
    session
        .send_shell_assist_prefetch("git st".into(), false, 32, 2)
        .await
        .unwrap();

    let m1 = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let m2 = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let m3 = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        m1,
        OxMessage::ScreenDiffControl {
            enabled: true,
            request_full_resync: true,
        }
    );
    assert_eq!(
        m2,
        OxMessage::ShellAssistConfig {
            enabled: true,
            nested_passthrough: false,
            max_history: 1000,
        }
    );
    assert_eq!(
        m3,
        OxMessage::ShellAssistPrefetch {
            prefix: "git st".into(),
            is_filepath: false,
            max_candidates: 32,
            max_depth: 2,
        }
    );

    client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 11: Single-Use Forward-Secret Challenge-Pool 0-RTT Full Lifecycle
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test11_forward_secret_challenge_pool_zero_rtt_lifecycle() {
    let base_dir = std::env::temp_dir().join(format!(
        "oxssh-transport-fs0rtt-{}",
        rand::random::<u64>()
    ));
    let srv_dir = base_dir.join("server");
    let cli_dir = base_dir.join("client");
    std::fs::create_dir_all(&srv_dir).unwrap();
    std::fs::create_dir_all(&cli_dir).unwrap();

    let host_key_1 = Arc::new(HostKeyPair::generate_ed25519("fs0rtt-host-v1").unwrap());
    let user_key = gen_ed25519_key();
    let other_key = gen_ed25519_key();
    let user_ed25519_pub = user_key.public_key().key_data().ed25519().unwrap().0;
    let verifier = verifier_for_keys(&[&user_key]);

    // Configure pool with a 600ms sibling window (long enough for intra-window replay checks
    // under parallel test load, short enough to verify post-burn zeroization quickly).
    let pool_cfg = ServerChallengePoolConfig {
        data_dir: Some(srv_dir.clone()),
        sibling_window: Duration::from_millis(600),
        sweep_interval: Duration::from_millis(50),
        ..ServerChallengePoolConfig::default()
    };
    let pool1 = ServerChallengePool::spawn(&host_key_1, pool_cfg.clone()).unwrap();
    let wrong_host = Arc::new(HostKeyPair::generate_ed25519("unrelated").unwrap());
    let mismatched = OxQuicServerConfig::new(
        wrong_host,
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_challenge_pool(pool1.clone());
    assert!(oxssh_transport::oxssh_quic::OxQuicServer::new(mismatched).challenge_pool().is_none());


    let ddos_cfg = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into()],
        max_startups: MaxStartups {
            start: 8,
            rate: 100,
            full: 16,
        },
        max_startups_per_ip: 16,
        ..DdosConfig::default()
    };

    let ox_cfg1 = OxQuicServerConfig::new(
        Arc::clone(&host_key_1),
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_challenge_pool(pool1.clone())
    .with_zero_rtt_challenge_pool_size(16);

    let mut dual_cfg1 = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key_1),
        Some(ox_cfg1),
        None,
        None,
    );
    dual_cfg1.tcp_enabled = false;
    dual_cfg1.ddos = ddos_cfg.clone();

    let (server1, backends1) = DualServer::start(dual_cfg1).await.unwrap();
    let port1 = server1.local_addr().port();
    let (auth_obs_tx1, mut auth_obs_rx1) = mpsc::channel(16);
    spawn_ox_backend(backends1.ox_quic_rx, "fs0rtt-v1", Some(auth_obs_tx1));

    // ---- Step 1: 1-RTT Ed25519 auth -> request & persist forward-secret challenge pool ----
    let client1 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("initial 1-RTT Ed25519 connect must succeed")
    .into_ox_quic()
    .unwrap();
    let _ = auth_obs_rx1.recv().await;

    let mut vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let device_binding = vault.device_binding_for_host(host_key_1.fingerprint_sha256());

    let (issued_fp, wire_challenges) = client1
        .request_zero_rtt_challenges(device_binding, 8)
        .await
        .expect("ZeroRttDeviceRegister replenishment must succeed");
    assert_eq!(issued_fp, host_key_1.fingerprint_sha256());
    assert_eq!(wire_challenges.len(), 8);

    let issued: Vec<IssuedChallenge> = wire_challenges
        .into_iter()
        .map(IssuedChallenge::from)
        .collect();
    vault
        .store_challenges_encrypted_ed25519(
            &issued_fp,
            client1.server_x25519_pub().unwrap(),
            issued,
            &user_ed25519_pub,
            16,
        )
        .unwrap();
    assert_eq!(vault.unused_count(&issued_fp), 8);
    client1.close();

    // ---- Step 2: Pop ONE challenge -> seal 2 unlinkable ~258 B spearheads -> 0-RTT connect! ----
    let fresh_intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: Some("fs-0rtt-ok".into()),
        pty: None,
    };
    let batch1 = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .expect("vault must yield a challenge");
    assert_eq!(batch1.envelopes.len(), 2);
    assert_eq!(batch1.remaining_challenges, 7);
    assert_ne!(
        batch1.envelopes[0], batch1.envelopes[1],
        "parallel spearhead envelopes must be cryptographically unlinkable"
    );
    assert!(
        batch1.envelopes[0].len() <= 320 && batch1.envelopes[1].len() <= 320,
        "Ed25519 forward-secret envelopes must stay compact (got {} and {} bytes)",
        batch1.envelopes[0].len(),
        batch1.envelopes[1].len()
    );

    // Disable ALL 1-RTT fallback auth methods -> proves authentication happened strictly in 0-RTT!
    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;

    let mut params_0rtt = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    params_0rtt.connect_host = Some("127.0.0.1".to_owned());
    params_0rtt.transport_mode = TransportMode::Quic;
    params_0rtt.host_key_policy = HostKeyPolicy::AcceptNew;
    params_0rtt.set_forward_secret_zero_rtt(&batch1);

    let client_0rtt = HandshakeRacer::connect(params_0rtt)
        .await
        .expect("2-spearhead forward-secret 0-RTT connect must succeed")
        .into_ox_quic()
        .unwrap();
    let winner_idx = client_0rtt.winning_attempt_idx() as usize;
    let loser_idx = 1 - winner_idx;
    assert!(client_0rtt.ping().await.is_ok());

    let (obs_user, obs_cmd, _) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(obs_user, "alice");
    assert_eq!(obs_cmd.as_deref(), Some("fs-0rtt-ok"));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        auth_obs_rx1.try_recv().is_err(),
        "sibling spearhead must deduplicate cleanly with only one Authenticated session"
    );
    client_0rtt.close();

    // ---- Step 3: Replaying EITHER spearhead envelope MUST be rejected! ----
    // 3a. Replaying the winning spearhead inside `sibling_window` MUST be rejected with the
    //     collapsed generic 0-RTT error (without leaking replay vs invalid signature on the wire).
    let mut replay_winner = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    replay_winner.connect_host = Some("127.0.0.1".to_owned());
    replay_winner.transport_mode = TransportMode::Quic;
    replay_winner.host_key_policy = HostKeyPolicy::AcceptNew;
    replay_winner.handshake_id = Some(batch1.handshake_id);
    replay_winner.forward_secret_zero_rtt_envelopes = Some(vec![batch1.envelopes[winner_idx].clone()]);
    let replay_err = HandshakeRacer::connect(replay_winner)
        .await
        .expect_err("replaying winning spearhead must be rejected");
    assert!(
        matches!(
            replay_err,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ),
        "expected generic 0-RTT rejection for replayed winning spearhead, got {replay_err:?}"
    );

    // 3b. Replaying the sibling spearhead MUST also be rejected (either generic 0-RTT rejection
    //     if the raced sibling already reached the server, or DuplicateHandshake on first arrival
    //     and strictly generic 0-RTT rejection on subsequent replay).
    let mut replay_loser = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    replay_loser.connect_host = Some("127.0.0.1".to_owned());
    replay_loser.transport_mode = TransportMode::Quic;
    replay_loser.host_key_policy = HostKeyPolicy::AcceptNew;
    replay_loser.handshake_id = Some(batch1.handshake_id);
    replay_loser.forward_secret_zero_rtt_envelopes = Some(vec![batch1.envelopes[loser_idx].clone()]);
    let err_loser_1 = HandshakeRacer::connect(replay_loser.clone())
        .await
        .expect_err("replaying sibling spearhead must be rejected");
    assert!(
        matches!(
            err_loser_1,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ) || matches!(err_loser_1, OxError::DuplicateHandshake),
        "unexpected error replaying sibling spearhead: {err_loser_1:?}"
    );
    let err_loser_2 = HandshakeRacer::connect(replay_loser)
        .await
        .expect_err("second replay of sibling spearhead must be strictly rejected");
    assert!(
        matches!(
            err_loser_2,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ),
        "expected generic 0-RTT rejection on second replay of sibling spearhead, got {err_loser_2:?}"
    );

    // 3c. Wait past the 600ms sibling window so the claimed challenge is permanently zeroized & burned,
    //     and confirm an attacker replaying the burned envelope without SSH key still fails!
    tokio::time::sleep(Duration::from_millis(700)).await;
    let stats_after_burn = pool1.stats().await.unwrap();
    assert_eq!(stats_after_burn.claimed_count, 0);
    assert!(stats_after_burn.total_burned >= 1);

    let mut post_burn_replay = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    post_burn_replay.connect_host = Some("127.0.0.1".to_owned());
    post_burn_replay.transport_mode = TransportMode::Quic;
    post_burn_replay.host_key_policy = HostKeyPolicy::AcceptNew;
    post_burn_replay.handshake_id = Some(batch1.handshake_id);
    post_burn_replay.forward_secret_zero_rtt_envelopes =
        Some(vec![batch1.envelopes[winner_idx].clone()]);
    assert!(
        HandshakeRacer::connect(post_burn_replay).await.is_err(),
        "post-burn replay without SSH private key must be rejected"
    );

    // ---- Step 4: Under UDP flood load (> 50% MaxStartups = 4), 0-RTT is shed without vault work ----
    let unused_before_flood = pool1.stats().await.unwrap().unused_count;
    let mut flood_permits = Vec::new();
    for octet in 10..15u8 {
        flood_permits.push(
            server1
                .ddos()
                .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)))
                .await
                .unwrap(),
        );
    }
    assert!(server1.ddos().should_require_quic_retry());

    let batch_flood = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .unwrap();
    let mut flood_params =
        make_connect_params(port1, "alice", user_key.clone(), TransportMode::Quic);
    flood_params.set_forward_secret_zero_rtt(&batch_flood);

    let flood_client = HandshakeRacer::connect(flood_params)
        .await
        .expect("under flood load, client must cleanly fall back from 0-RTT to 1-RTT")
        .into_ox_quic()
        .unwrap();
    assert!(flood_client.ping().await.is_ok());
    // Server MUST NOT have touched/claimed the challenge pool while shedding 0-RTT under flood!
    assert_eq!(
        pool1.stats().await.unwrap().unused_count,
        unused_before_flood,
        "server must skip challenge pool verification completely under UDP flood load"
    );
    flood_client.close();
    drop(flood_permits);

    server1.shutdown().await;
    let _ = pool1.shutdown().await;

    // ---- Step 5: Revoked key MUST NOT authenticate even with valid persisted unused challenge ----
    let pool_revoked = ServerChallengePool::spawn(&host_key_1, pool_cfg.clone()).unwrap();
    assert!(
        pool_revoked.stats().await.unwrap().unused_count >= 1,
        "unused challenges must persist across restart with same host key"
    );
    let ox_cfg_revoked = OxQuicServerConfig::new(
        Arc::clone(&host_key_1),
        OxServerAuth::authorized_keys(verifier_for_keys(&[&other_key])),
    )
    .with_challenge_pool(pool_revoked.clone());
    let mut dual_revoked = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key_1),
        Some(ox_cfg_revoked),
        None,
        None,
    );
    dual_revoked.tcp_enabled = false;
    dual_revoked.ddos = ddos_cfg.clone();
    let (srv_revoked, _backends_revoked) = DualServer::start(dual_revoked).await.unwrap();

    let batch_revoked = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .unwrap();
    let mut revoked_params =
        ConnectParams::new("localhost", srv_revoked.local_addr().port(), pure_0rtt_auth);
    revoked_params.connect_host = Some("127.0.0.1".to_owned());
    revoked_params.transport_mode = TransportMode::Quic;
    revoked_params.host_key_policy = HostKeyPolicy::AcceptNew;
    revoked_params.set_forward_secret_zero_rtt(&batch_revoked);

    let revoked_err = HandshakeRacer::connect(revoked_params)
        .await
        .expect_err("revoked SSH key must be rejected even with a valid unused 0-RTT challenge");
    assert!(
        matches!(revoked_err, OxError::AuthFailed(_)),
        "expected AuthFailed for revoked key, got {revoked_err:?}"
    );
    srv_revoked.shutdown().await;
    let _ = pool_revoked.shutdown().await;

    // ---- Step 6: Rotating server host key invalidates saved challenges -> clean 1-RTT fallback! ----
    let host_key_2 = Arc::new(HostKeyPair::generate_ed25519("fs0rtt-host-v2-rotated").unwrap());
    let pool2 = ServerChallengePool::spawn(&host_key_2, pool_cfg).unwrap();
    assert_eq!(
        pool2.stats().await.unwrap().unused_count,
        0,
        "rotating server host key must automatically invalidate all prior persisted challenges"
    );

    let ox_cfg2 = OxQuicServerConfig::new(
        Arc::clone(&host_key_2),
        OxServerAuth::authorized_keys(verifier),
    )
    .with_challenge_pool(pool2.clone());
    let mut dual_cfg2 = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key_2),
        Some(ox_cfg2),
        None,
        None,
    );
    dual_cfg2.tcp_enabled = false;
    dual_cfg2.ddos = ddos_cfg;

    let (server2, backends2) = DualServer::start(dual_cfg2).await.unwrap();
    let port2 = server2.local_addr().port();
    spawn_ox_backend(backends2.ox_quic_rx, "fs0rtt-v2", None);

    // Client pops one of its remaining old challenges (sealed to old host_key_1) and connects
    // with valid Ed25519 fallback key -> server rejects stale 0-RTT -> client falls back cleanly to 1-RTT!
    let batch_stale = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .expect("vault still has saved challenges from old host key");
    let mut rotated_params = make_connect_params(port2, "alice", user_key, TransportMode::Quic);
    rotated_params.set_forward_secret_zero_rtt(&batch_stale);

    let fallback_client = HandshakeRacer::connect(rotated_params)
        .await
        .expect("after server host key rotation, client must fall back cleanly to 1-RTT")
        .into_ox_quic()
        .unwrap();
    assert_eq!(
        fallback_client.server_x25519_pub(),
        Some(host_key_2.x25519_public_bytes())
    );
    assert!(fallback_client.ping().await.is_ok());

    let (_sid, _sec, mut sess) = fallback_client.open_session(None, false).await.unwrap();
    sess.request_exec("after-host-rotation").await.unwrap();
    match sess.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"fs0rtt-v2:user=alice:cmd=after-host-rotation");
        }
        other => panic!("expected SessionData, got {other:?}"),
    }

    fallback_client.close();
    server2.shutdown().await;
    let _ = pool2.shutdown().await;
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[tokio::test]
async fn test_ox_quic_server_broadcast_system_notice_reaches_active_clients() {
    use oxssh_proto::SystemNoticeKind;

    let host_key = Arc::new(HostKeyPair::generate_ed25519("notice-host").unwrap());
    let user_key = gen_ed25519_key();
    let mut ddos_cfg = DdosConfig::default();
    ddos_cfg.penalties.enabled = false;

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos_cfg,
        None,
        "notice",
        None,
    )
    .await;
    let port = server.local_addr().port();

    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();
    let mut rx = client.system_notice_rx();

    // Ensure server control writer task has subscribed by completing one roundtrip ping.
    assert!(client.ping().await.is_ok());

    let ox_srv = server.ox_quic_server().expect("ox_quic_server");
    let reached = ox_srv.broadcast_system_notice(
        SystemNoticeKind::Wall,
        "Direct OxQuicServer broadcast test",
        None,
    );
    assert_eq!(reached, 1);

    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("notice timeout")
        .expect("notice recv");
    assert_eq!(ev.kind, SystemNoticeKind::Wall);
    assert_eq!(ev.message, "Direct OxQuicServer broadcast test");
    assert_eq!(ev.scheduled_unix_secs, None);

    client.close();
    server.shutdown().await;
}

#[test]
fn flaky_mtu_upper_bound_fits_qmux_single_segment_budget() {
    use oxssh_flaky::FLAKY_MTU_UPPER_BOUND;
    use oxssh_proto::redundancy::REDUNDANCY_HEADER_LEN;
    use oxssh_udpmux::{DEFAULT_MAX_FRAME_BYTES, Frame, HEADER_LEN};

    let mtu = usize::from(FLAKY_MTU_UPPER_BOUND);
    assert!(
        mtu + HEADER_LEN <= DEFAULT_MAX_FRAME_BYTES,
        "FLAKY_MTU_UPPER_BOUND ({mtu}) + QMUX HEADER_LEN ({HEADER_LEN}) must fit inside DEFAULT_MAX_FRAME_BYTES ({DEFAULT_MAX_FRAME_BYTES})"
    );
    assert!(
        mtu + REDUNDANCY_HEADER_LEN <= DEFAULT_MAX_FRAME_BYTES,
        "FLAKY_MTU_UPPER_BOUND ({mtu}) + REDUNDANCY_HEADER_LEN ({REDUNDANCY_HEADER_LEN}) must fit inside DEFAULT_MAX_FRAME_BYTES ({DEFAULT_MAX_FRAME_BYTES})"
    );

    let max_frame = Frame::data(0, bytes::Bytes::from(vec![0xAB; mtu]), false)
        .encode()
        .expect("encode max MTU QMUX frame");
    assert!(
        max_frame.len() <= DEFAULT_MAX_FRAME_BYTES,
        "encoded max-MTU QMUX frame ({}) must fit inside single-segment budget ({DEFAULT_MAX_FRAME_BYTES})",
        max_frame.len()
    );
}

#[tokio::test]
async fn control_stream_reader_survives_concurrent_metrics_and_bulk_traffic_with_tcp_companion() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cancel-safe-ctrl").unwrap());
    let user_key = gen_ed25519_key();
    let mut ddos_cfg = DdosConfig::default();
    ddos_cfg.penalties.enabled = false;

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos_cfg,
        None,
        "cancel-safe",
        None,
    )
    .await;
    let port = server.local_addr().port();

    let mut params = make_connect_params(port, "alice", user_key, TransportMode::Auto);
    params.tcp_companion = oxssh_config::TcpCompanionMode::Auto;
    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect with warm TCP companion")
        .into_ox_quic()
        .expect("OxQuic");
    assert!(!client.is_tcp_qmux());

    // Wait for warm TCP QMUX companion to bond.
    let mut comp_rx = client.tcp_companion_rx();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !*comp_rx.borrow() {
            comp_rx.changed().await.expect("tcp_companion_rx");
        }
    })
    .await
    .expect("warm TCP companion must bond");
    assert!(client.has_tcp_companion());

    // Hammer concurrent control RPCs while pumping bulk session frames (which rapidly trigger
    // `sock_metrics_rx.changed()` on the client control actor and `accept_bi()` on the server).
    let ctrl_client = client.clone();
    let ctrl_task = tokio::spawn(async move {
        for _ in 0..25 {
            ctrl_client.ping().await.expect("control ping must succeed");
        }
    });

    let (_sid, _sec, mut stream) = client.open_session(None, false).await.expect("open_session");
    stream.request_exec("echo-bulk").await.expect("exec");
    let chunk = vec![0x7Au8; 16 * 1024];
    for seq in 1..=64u64 {
        stream.send_input(seq, chunk.clone()).await.expect("send_input");
    }

    tokio::time::timeout(Duration::from_secs(5), ctrl_task)
        .await
        .expect("control RPCs timed out")
        .expect("control RPCs panicked");
    assert!(
        client.has_tcp_companion(),
        "warm TCP companion must stay bonded without control-stream framing corruption"
    );

    drop(stream);
    client.close();
    server.shutdown().await;
}

#[tokio::test]
async fn bulk_sidecar_binds_authenticated_udp_and_qmux_paths_and_rejects_replay() {
    use oxssh_core::EXT_BULK_TRANSPORT_V1;
    use oxssh_transport::{BulkSidecarServerHandle, ExtensionNegotiateAnswer};
    use quinn_bulk::{BulkConfig, MemoryBulkSink, MemoryBulkSource};
    let host = Arc::new(HostKeyPair::generate_ed25519("bulk-host").unwrap());
    let key = gen_ed25519_key();
    let ox_cfg = OxQuicServerConfig::new(
        host.clone(),
        OxServerAuth::authorized_keys(verifier_for_keys(&[&key])),
    );
    let mut cfg = DualServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        host,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.ddos.penalties.enabled = false;
    cfg.ddos.max_startups = MaxStartups { start: 8, rate: 0, full: 32 };
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    tokio::spawn(async move {
        let mut primary_peer = None;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated { conn, .. } => primary_peer = Some(conn.peer_addr),
                OxServerEvent::ExtensionNegotiate { extensions, reply, .. } => {
                    let _ = reply.send(ExtensionNegotiateAnswer {
                        supported: extensions.into_iter().filter(|v| v == EXT_BULK_TRANSPORT_V1).collect(),
                        max_rx_ram_bytes: 16 << 20,
                        max_datagram_bytes: 0,
                    });
                }
                OxServerEvent::BulkSidecarAttached { username, group_id, sidecar, max_rx_ram_bytes, .. } => {
                    if let Some(peer) = primary_peer.take() {
                        assert_eq!(peer, sidecar.connection().remote_address(), "primary and sidecar must share the UDP 4-tuple");
                    }
                    tx.send((username, group_id, sidecar, max_rx_ram_bytes)).await.unwrap();
                }
                _ => {}
            }
        }
    });
    let mut params = make_connect_params(server.local_addr().port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = oxssh_config::TcpCompanionMode::Auto;
    let client = HandshakeRacer::connect(params).await.unwrap().into_ox_quic().unwrap();
    let mut companion = client.tcp_companion_rx();
    tokio::time::timeout(Duration::from_secs(5), companion.wait_for(|ready| *ready)).await.unwrap().unwrap();
    // A future append-only tag is rejected on this bi-stream only, just as
    // an older daemon would reject the first ExtensionNegotiate tag.
    let (mut probe, mut answer) = client.connection().open_bi().await.unwrap();
    probe.write_all(&[0, 0, 0, 2, 0xff, 0x7f]).await.unwrap();
    probe.finish().unwrap();
    let reset = tokio::time::timeout(Duration::from_secs(2), answer.read_to_end(256)).await.unwrap();
    assert!(matches!(reset, Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))));
    client.ping().await.unwrap();
    let unsupported = client.negotiate_extensions(&["future-extension"]).await.unwrap();
    assert!(unsupported.supported.is_empty());
    assert!(unsupported.bulk_grant.is_none());
    let ext = client.negotiate_extensions(&[EXT_BULK_TRANSPORT_V1]).await.unwrap();
    let grant = ext.bulk_grant.unwrap();
    let mut mismatched = grant.clone();
    mismatched.handshake_id[0] ^= 1;
    assert!(matches!(
        client.open_bulk_sidecar(&mismatched, 8 << 20, true, false).await,
        Err(OxError::Protocol(_))
    ));
    // A warm TCP backup can remain attached to the primary session
    // without absorbing application traffic in automatic SFTP mode.
    let automatic = client.open_bulk_sidecar_with_companion(&grant, 8 << 20, true, false, false).await.unwrap();
    assert_eq!(automatic.path_count(), 1);
    let (_, group, direct, _) = rx.recv().await.unwrap();
    assert_eq!(group, grant.grant_token[..16]);
    assert!(client.has_tcp_companion());
    automatic.close();
    drop(direct);
    let grant = client.negotiate_extensions(&[EXT_BULK_TRANSPORT_V1]).await.unwrap().bulk_grant.unwrap();
    // Request stateless Retry on both sidecars. Congestion profiles must
    // survive the new post-Retry CID, but never authorize the transfer.
    let mut permits = Vec::new();
    for i in 1..=5 {
        permits.push(server.ddos().try_acquire_startup(Ipv4Addr::new(192, 0, 2, i).into()).await.unwrap());
    }
    assert!(server.ddos().should_require_quic_retry());
    let handle = client.open_bulk_sidecar(&grant, 8 << 20, true, false).await.unwrap();
    drop(permits);
    assert_eq!(handle.path_count(), 2);
    assert_eq!(handle.server_max_rx_ram_bytes(), 8 << 20);
    let mut paths = Vec::new();
    for _ in 0..handle.path_count() {
        let (username, group_id, sidecar, ram) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
        assert_eq!(username, "alice");
        assert_eq!(group_id, grant.grant_token[..16]);
        assert_eq!(ram, 8 << 20);
        let cc = sidecar.cc_telemetry().expect("server selected bulk controller despite Retry").snapshot();
        assert_eq!(cc.is_reliable_underlay, !paths.is_empty());
        assert!(cc.delay_target_mode);
        paths.push(sidecar);
    }
    let sender = handle.driver(BulkConfig::default());
    let receiver = BulkSidecarServerHandle::multipath_driver(paths, BulkConfig::default());
    let mut sink = MemoryBulkSink::new();
    let mut data = vec![0; 512 * 1024];
    rand::rng().fill_bytes(&mut data);
    let source = MemoryBulkSource::new(42, data.clone());
    let (sent, received, control) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(sender.send_object(7, source), receiver.receive_into_sink(&mut sink), client.ping())
    }).await.unwrap();
    sent.unwrap();
    received.unwrap();
    control.unwrap();
    assert_eq!(sink.get(42), Some(data.as_slice()));
    let mut download = MemoryBulkSink::new();
    let source = MemoryBulkSource::new(43, data.clone());
    let (sent, received) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(receiver.send_object(8, source), sender.receive_into_sink(&mut download))
    }).await.unwrap();
    sent.unwrap();
    received.unwrap();
    assert_eq!(download.get(43), Some(data.as_slice()));
    assert!(client.adaptive_socket().unwrap().bulk_bypass_packets_sent() > 0);
    assert!(server.adaptive_socket().unwrap().bulk_bypass_packets_sent() > 0);
    assert!(client.open_bulk_sidecar(&grant, 8 << 20, true, false).await.is_err());
    assert!(rx.try_recv().is_err());
    client.ping().await.unwrap();
    client.close();
    tokio::time::timeout(Duration::from_secs(3), handle.connection().closed()).await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn trusted_relay_both_directions_and_untrusted_fallback() {
    relay_fixture(false).await;
}

// Delay both directions independently, preserving stream ordering per TCP
// connection. Every 50th read gets one extra RTT of head-of-line blocking.
// This models retransmission stalls; it is not kernel packet loss.
async fn delayed_tcp_half(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
) {
    let (tx, mut rx) = mpsc::channel::<(tokio::time::Instant, Bytes)>(512);
    let read = async {
        let mut seq = 0;
        let mut buf = vec![0; 1460];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            seq += 1;
            let delay = if seq % 50 == 0 { 375 } else { 125 };
            if tx
                .send((
                    tokio::time::Instant::now() + Duration::from_millis(delay),
                    Bytes::copy_from_slice(&buf[..n]),
                ))
                .await
                .is_err()
            {
                break;
            }
        }
        drop(tx);
    };
    let write = async {
        while let Some((due, data)) = rx.recv().await {
            if tokio::time::Instant::now() < due {
                tokio::time::sleep_until(due).await;
            }
            if w.write_all(&data).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(read, write);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "WAN benchmark with a lossy UDP hop and 20 delayed TCP links"]
async fn trusted_relay_paired_wan_benchmark() {
    relay_fixture(true).await;
}

async fn relay_fixture(bench: bool) {
    use oxssh_core::{EXT_BULK_TRANSPORT_V1, EXT_TRUSTED_PROXY_V1};
    use oxssh_transport::{BulkSidecarServerHandle, ExtensionNegotiateAnswer, serve_trusted_relay};
    use quinn_bulk::{BulkConfig, MemoryBulkSink, MemoryBulkSource};
    let key = gen_ed25519_key();
    let (tx, mut rx) = mpsc::channel::<BulkSidecarServerHandle>(8);
    let mut servers = Vec::new();
    for tag in ["proxy", "target"] {
        let host = Arc::new(HostKeyPair::generate_ed25519(tag).unwrap());
        let ox = OxQuicServerConfig::new(
            host.clone(),
            OxServerAuth::authorized_keys(verifier_for_keys(&[&key])),
        );
        let mut cfg =
            DualServerConfig::new("127.0.0.1:0".parse().unwrap(), host, Some(ox), None, None);
        cfg.ddos.penalties.enabled = false;
        let (server, mut backends) = DualServer::start(cfg).await.unwrap();
        servers.push(server);
        let tx = tx.clone();
        tokio::spawn(async move {
            while let Some(event) = backends.ox_quic_rx.recv().await {
                match event {
                    OxServerEvent::ExtensionNegotiate {
                        extensions, reply, ..
                    } => {
                        let _ = reply.send(ExtensionNegotiateAnswer {
                            supported: extensions
                                .into_iter()
                                .filter(|v| {
                                    v == EXT_BULK_TRANSPORT_V1
                                        || (tag == "proxy" && v == EXT_TRUSTED_PROXY_V1)
                                })
                                .collect(),
                            max_rx_ram_bytes: 8 << 20,
                            max_datagram_bytes: 0,
                        });
                    }
                    OxServerEvent::ProxyJumpUdpOpen {
                        target_host,
                        target_port,
                        responder,
                        ..
                    } => {
                        tokio::spawn(async move {
                            serve_udp_relay(&target_host, target_port, responder)
                                .await
                                .unwrap();
                        });
                    }
                    OxServerEvent::DirectTcpOpen {
                        target_host,
                        target_port,
                        recv,
                        responder,
                        ..
                    } => {
                        tokio::spawn(async move {
                            let _ =
                                serve_direct_tcp_relay(&target_host, target_port, recv, responder)
                                    .await;
                        });
                    }
                    OxServerEvent::TrustedRelayOpen { .. } => {
                        assert_eq!(tag, "proxy");
                        tokio::spawn(serve_trusted_relay(event, 8 << 20));
                    }
                    OxServerEvent::BulkSidecarAttached { sidecar, .. } => {
                        assert_eq!(tag, "target");
                        tx.send(sidecar).await.unwrap();
                    }
                    _ => {}
                }
            }
        });
    }
    let mut cases = vec![
        (false, TransportMode::Quic),
        (true, TransportMode::Quic),
        (true, TransportMode::QuicOverUdpMux),
    ];
    let mut target = servers[1].local_addr();
    if bench {
        cases = vec![
            (false, TransportMode::QuicOverUdpMux),
            (true, TransportMode::QuicOverUdpMux),
        ];
        let dst = target;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((a, _)) = listener.accept().await {
                let b = TcpStream::connect(dst).await.unwrap();
                a.set_nodelay(true).unwrap();
                b.set_nodelay(true).unwrap();
                let (ar, aw) = a.into_split();
                let (br, bw) = b.into_split();
                tokio::spawn(delayed_tcp_half(ar, bw));
                tokio::spawn(delayed_tcp_half(br, aw));
            }
        });
    }
    let mut elapsed = Vec::new();
    for (trusted, mode) in cases {
        let mut bastion = servers[0].local_addr();
        let udp = if bench {
            let bridge = oxssh_flaky::LossyUdpBridge::start(
                bastion,
                oxssh_flaky::LossSimConfig::with_jitter(0.03, 49, 2, 1177),
            )
            .await
            .unwrap();
            bastion = bridge.client_facing_addr();
            Some(bridge)
        } else {
            None
        };
        let hop = JumpConnectSpec::new(make_connect_params(
            bastion.port(),
            "alice",
            key.clone(),
            TransportMode::Quic,
        ))
        .with_trusted_relay(trusted);
        let mut params = make_connect_params(target.port(), "alice", key.clone(), mode);
        params.udpmux_links = if bench { 20 } else { 2 };
        let client = HandshakeRacer::connect_with_proxy_jump(&[hop], params)
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        let grant = client
            .negotiate_extensions(&[EXT_BULK_TRANSPORT_V1])
            .await
            .unwrap()
            .bulk_grant
            .unwrap();
        let handle = client
            .open_bulk_sidecar(&grant, 8 << 20, true, false)
            .await
            .unwrap();
        assert_eq!(handle.has_relay(), trusted, "mode {mode:?}");
        let peer = rx.recv().await.unwrap();
        let sender = handle.driver(BulkConfig::default());
        let receiver = peer.driver(BulkConfig::default());
        for (i, (s, r)) in [(&sender, &receiver), (&receiver, &sender)]
            .into_iter()
            .enumerate()
        {
            if bench && i > 0 {
                break;
            }
            let mut data = vec![
                0;
                if bench {
                    25 * 1024 * 1024
                } else {
                    96 * 1024 + i
                }
            ];
            blake3::Hasher::new()
                .update(b"paired-bulk-jump")
                .finalize_xof()
                .fill(&mut data);
            let mut sink = MemoryBulkSink::new();
            let source = MemoryBulkSource::new(55, data.clone());
            let (sent, received) =
                tokio::time::timeout(Duration::from_secs(if bench { 180 } else { 12 }), async {
                    tokio::join!(
                        s.send_object(7 + i as u32, source),
                        r.receive_into_sink(&mut sink)
                    )
                })
                .await
                .unwrap();
            let sent = sent.unwrap();
            let received = received.unwrap();
            if bench {
                eprintln!(
                    "trusted={trusted} UDP {:?} sent {sent:?} received {received:?}",
                    udp.as_ref().unwrap().stats()
                );
                elapsed.push(sent.elapsed.as_secs_f64());
            }
            assert_eq!(sink.get(55), Some(data.as_slice()));
        }
        client.ping().await.unwrap();
        handle.close();
        client.close();
    }
    if bench {
        eprintln!("trusted throughput ratio {:.3}x", elapsed[0] / elapsed[1]);
    }
    for server in servers {
        server.shutdown().await;
    }
}
