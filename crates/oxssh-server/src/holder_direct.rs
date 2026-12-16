//! Lightweight, zero-lock direct survival listener run inside each detached
//! `oxsshd --session-holder` subprocess.
//!
//! Security model (privilege separation 100% preserved):
//! - Never touches or sees the SSH host private key.
//! - Generates a fresh ephemeral Ed25519 self-signed X.509 certificate and exposes
//!   its SHA-256 fingerprint (`holder_cert_sha256: [u8; 32]`) to `oxsshd`, which
//!   delivers `OxMessage::SessionHandoff` to the client over the already-authenticated
//!   primary `oxssh/1` session.
//! - Accepts ONLY the single owned `(session_id, resume_secret)` verified in constant
//!   time (256-bit CSPRNG secret).
//! - Serves BOTH UDP QUIC (`ALPN "oxssh/1"`) AND TCP `"QMUX"` (bridged into the local
//!   UDP QUIC endpoint via `MuxServerBridge`) on ephemeral high ports so clients stay
//!   seamlessly connected even when `oxsshd` stops completely and even on UDP-blocked
//!   networks!
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oxssh_core::{
    ALPN_OXSSH_V1, OxError, Result, ResumeSecret, SessionId, StreamPriority, TCP_MAGIC_QMUX,
    WindowSize,
};
use oxssh_crypto::build_pinned_server_tls_config_with_pq;
use oxssh_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
    flaky_transport_config,
};
use oxssh_proto::{
    AuthMethodPayload, Capabilities, DedupOutcome, OXSSH_PROTO_VERSION, OxMessage, read_message,
    write_message,
};
use oxssh_session::{AttachAuth, DirectSurvivalEndpoint, SessionHolderHandle};
use oxssh_shell::BandwidthTier;
use oxssh_transport::{
    DdosConfig, DdosHandle, OXSSH_APP_ERR_AUTH_FAILED, OXSSH_APP_ERR_DUPLICATE,
    OXSSH_APP_ERR_OK, OXSSH_APP_ERR_PROTOCOL, OXSSH_APP_ERR_REPLAY, negotiated_alpn, now_unix_ms,
};
use oxssh_udpmux::{MuxServerBridge, MuxServerBridgeHandle, MuxServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::backend::bridge_ox_session_attachment_shifted;
use crate::shell_assist::{ShellAssistController, ShellAssistSessionConfig};

const DIRECT_TCP_PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const DIRECT_LOGIN_GRACE: Duration = Duration::from_secs(15);
const DIRECT_MAX_AUTH_TRIES: usize = 3;

/// Configuration for [`DirectSurvivalServer`] inside `oxsshd --session-holder`.
#[derive(Clone)]
pub struct DirectSurvivalConfig {
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub username: String,
    pub bind_ip: Option<IpAddr>,
    pub require_post_quantum: bool,
    pub default_cwd: Option<PathBuf>,
    pub handle: SessionHolderHandle,
}

/// Running direct survival UDP QUIC + TCP `QMUX` endpoint owned by a detached `--session-holder`.
pub struct DirectSurvivalServer {
    endpoint_info: DirectSurvivalEndpoint,
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    quic_endpoint: quinn::Endpoint,
    mux_bridge: MuxServerBridgeHandle,
    ddos: DdosHandle,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DirectSurvivalServer {
    /// Bind ephemeral UDP + TCP sockets, generate an ephemeral self-signed TLS 1.3 cert,
    /// and start accepting authenticated `SessionResume` connections for `cfg.handle`.
    pub async fn start(cfg: DirectSurvivalConfig) -> Result<Self> {
        let (tcp_listener, udp_sock) = bind_ephemeral_survival_sockets(cfg.bind_ip)?;
        let tcp_addr = tcp_listener.local_addr()?;
        let udp_addr = udp_sock.local_addr()?;

        let (server_tls, holder_cert_sha256) = build_pinned_server_tls_config_with_pq(
            vec![ALPN_OXSSH_V1.to_vec()],
            &["localhost".to_owned()],
            cfg.require_post_quantum,
        )?;

        let transport = Arc::new(flaky_transport_config(true, 300, 15));
        let quic_srv_cfg = build_server_config(server_tls, transport)?;
        let quic_endpoint = quinn::Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            Some(quic_srv_cfg),
            Arc::clone(&udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
            Arc::new(quinn::TokioRuntime),
        )?;

        let target_udp = normalize_loopback_target(udp_addr);
        let mux_bridge = MuxServerBridge::spawn(MuxServerConfig::new(target_udp));

        let mut ddos_cfg = DdosConfig::default();
        ddos_cfg.penalties.enabled = false;
        let ddos = DdosHandle::spawn(ddos_cfg);

        let (shutdown_tx, _) = watch::channel(false);
        let endpoint_info = DirectSurvivalEndpoint {
            direct_udp_port: udp_addr.port(),
            direct_tcp_port: tcp_addr.port(),
            holder_cert_sha256,
        };

        let mut tasks = Vec::new();
        tasks.push(spawn_direct_tcp_qmux_loop(
            tcp_listener,
            mux_bridge.clone(),
            shutdown_tx.subscribe(),
        ));
        tasks.push(spawn_direct_udp_quic_loop(
            quic_endpoint.clone(),
            ddos.clone(),
            cfg,
            endpoint_info,
            shutdown_tx.subscribe(),
        ));

        Ok(Self {
            endpoint_info,
            udp_addr,
            tcp_addr,
            quic_endpoint,
            mux_bridge,
            ddos,
            shutdown_tx,
            tasks,
        })
    }

    pub fn endpoint_info(&self) -> DirectSurvivalEndpoint {
        self.endpoint_info
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Gracefully shut down the direct survival listener and free its ephemeral ports.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        self.quic_endpoint
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), b"session ended");
        let _ = self.mux_bridge.shutdown().await;
        for t in self.tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.ddos.shutdown().await;
    }
}

impl Drop for DirectSurvivalServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.quic_endpoint
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), b"holder dropped");
    }
}

fn bind_tcp_ephemeral(addr: SocketAddr) -> Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&addr.into())?;
    sock.listen(64)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

fn bind_ephemeral_survival_sockets(
    preferred_ip: Option<IpAddr>,
) -> Result<(TcpListener, Arc<AdaptiveRedundancySocket>)> {
    let candidate_ips: Vec<IpAddr> = match preferred_ip {
        Some(ip) => vec![ip],
        None => vec![
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ],
    };

    let mut last_err: Option<OxError> = None;
    for ip in candidate_ips {
        let tcp = match bind_tcp_ephemeral(SocketAddr::new(ip, 0)) {
            Ok(l) => l,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let bound_tcp = tcp.local_addr()?;
        // Try matching the same ephemeral port on UDP first, then fall back to any ephemeral UDP port.
        match AdaptiveRedundancySocket::bind(bound_tcp, RedundancyConfig::server())
            .or_else(|_| AdaptiveRedundancySocket::bind(SocketAddr::new(ip, 0), RedundancyConfig::server()))
        {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        OxError::Transport("failed to bind ephemeral direct survival sockets".into())
    }))
}

fn normalize_loopback_target(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

fn secrets_equal_ct(a: &ResumeSecret, b: &ResumeSecret) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.0.iter().zip(b.0.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn spawn_direct_tcp_qmux_loop(
    listener: TcpListener,
    mux_bridge: MuxServerBridgeHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut stream, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            debug!(error = %e, "direct survival TCP accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let bridge = mux_bridge.clone();
                    tokio::spawn(async move {
                        let mut magic = [0u8; 4];
                        if tokio::time::timeout(DIRECT_TCP_PEEK_TIMEOUT, stream.read_exact(&mut magic))
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_none()
                        {
                            return;
                        }
                        if &magic == TCP_MAGIC_QMUX
                            && let Err(e) = bridge.accept_after_magic(stream).await
                        {
                            debug!(%peer_addr, error = %e, "direct survival QMUX link failed");
                        }
                    });
                }
            }
        }
    })
}

fn spawn_direct_udp_quic_loop(
    endpoint: quinn::Endpoint,
    ddos: DdosHandle,
    cfg: DirectSurvivalConfig,
    endpoint_info: DirectSurvivalEndpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_incoming = endpoint.accept() => {
                    let Some(incoming) = maybe_incoming else {
                        break;
                    };
                    let peer_addr = incoming.remote_address();
                    let ddos_c = ddos.clone();
                    let cfg_c = cfg.clone();
                    let conn_shutdown = shutdown_rx.clone();

                    tokio::spawn(async move {
                        let Ok(connecting) = incoming.accept() else {
                            return;
                        };
                        let Ok(Ok(conn)) =
                            tokio::time::timeout(DIRECT_LOGIN_GRACE, connecting).await
                        else {
                            return;
                        };
                        if negotiated_alpn(&conn).as_deref() != Some(ALPN_OXSSH_V1) {
                            conn.close(
                                quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                b"unsupported ALPN",
                            );
                            return;
                        }
                        if let Err(e) = handle_direct_holder_connection(
                            conn,
                            ddos_c,
                            cfg_c,
                            endpoint_info,
                            conn_shutdown,
                        )
                        .await
                        {
                            debug!(%peer_addr, error = %e, "direct survival connection ended");
                        }
                    });
                }
            }
        }
    })
}

async fn handle_direct_holder_connection(
    conn: quinn::Connection,
    ddos: DdosHandle,
    cfg: DirectSurvivalConfig,
    endpoint_info: DirectSurvivalEndpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let auth_fut = async {
        let (mut ctrl_send, mut ctrl_recv) = conn
            .accept_bi()
            .await
            .map_err(|e| OxError::Transport(format!("accept direct control stream failed: {e}")))?;
        let _ = ctrl_send.set_priority(StreamPriority::Control.as_i32());

        let OxMessage::ClientHello {
            version,
            handshake_id,
            attempt_idx,
            capabilities: client_caps,
            ..
        } = read_message(&mut ctrl_recv).await?
        else {
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                b"expected ClientHello",
            );
            return Err(OxError::Protocol(
                "direct survival endpoint expects ClientHello".into(),
            ));
        };

        if version != OXSSH_PROTO_VERSION {
            let _ = write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: Capabilities::default(),
                    server_time_ms: now_unix_ms(),
                    banner: Some(format!("unsupported version {version}")),
                    resumed_session: None,
                },
            )
            .await;
            let _ = ctrl_send.finish();
            return Err(OxError::Protocol(format!("unsupported version {version}")));
        }

        let now_ms = now_unix_ms();
        match ddos
            .check_and_record_handshake(handshake_id, attempt_idx, now_ms, now_ms)
            .await?
        {
            DedupOutcome::AcceptFirst => {}
            DedupOutcome::BenignDuplicate { .. } => {
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: false,
                        duplicate_winner: true,
                        capabilities: Capabilities::default(),
                        server_time_ms: now_ms,
                        banner: Some("duplicate winner".into()),
                        resumed_session: None,
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"benign duplicate",
                );
                return Err(OxError::DuplicateHandshake);
            }
            DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: false,
                        duplicate_winner: false,
                        capabilities: Capabilities::default(),
                        server_time_ms: now_ms,
                        banner: Some("handshake replay rejected".into()),
                        resumed_session: None,
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                    b"replay rejected",
                );
                return Err(OxError::ReplayRejected(
                    "direct survival handshake replay rejected".into(),
                ));
            }
        }

        let mut holder_caps = Capabilities::all();
        holder_caps.multipath = false;
        let negotiated_caps = client_caps.intersect(holder_caps);

        write_message(
            &mut ctrl_send,
            &OxMessage::ServerHello {
                version: OXSSH_PROTO_VERSION,
                accepted: true,
                duplicate_winner: false,
                capabilities: negotiated_caps,
                server_time_ms: now_ms,
                banner: None,
                resumed_session: None,
            },
        )
        .await?;

        let mut failed = 0usize;
        loop {
            let OxMessage::AuthRequest { method, .. } = read_message(&mut ctrl_recv).await? else {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"expected AuthRequest",
                );
                return Err(OxError::Protocol("expected AuthRequest".into()));
            };

            let accepted = match method {
                AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret,
                } => session_id == cfg.session_id && secrets_equal_ct(&resume_secret, &cfg.resume_secret),
                _ => false,
            };

            if accepted {
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: true,
                        key_accepted_probe: false,
                        message: "direct session-holder resume authenticated".into(),
                        server_x25519_pub: None,
                    },
                )
                .await?;
                return Ok((negotiated_caps, ctrl_send, ctrl_recv));
            }

            failed += 1;
            write_message(
                &mut ctrl_send,
                &OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    message: "direct session-holder requires valid SessionResume credentials".into(),
                    server_x25519_pub: None,
                },
            )
            .await?;

            if failed >= DIRECT_MAX_AUTH_TRIES {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"auth failed",
                );
                return Err(OxError::AuthFailed(
                    "direct session-holder authentication failed".into(),
                ));
            }
        }
    };

    let (negotiated_caps, mut ctrl_send, mut ctrl_recv) =
        tokio::time::timeout(DIRECT_LOGIN_GRACE, auth_fut)
            .await
            .map_err(|_| {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"login grace timeout",
                );
                OxError::Timeout("direct survival login grace expired".into())
            })??;

    // Refresh SessionHandoff on the direct connection's control stream.
    let _ = write_message(
        &mut ctrl_send,
        &OxMessage::SessionHandoff {
            session_id: cfg.session_id,
            direct_udp_port: endpoint_info.direct_udp_port,
            direct_tcp_port: endpoint_info.direct_tcp_port,
            holder_cert_sha256: endpoint_info.holder_cert_sha256,
        },
    )
    .await;

    // Dedicated cancel-safe control reader so `read_message` is never dropped mid-frame.
    let (ctrl_in_tx, mut ctrl_in_rx) = tokio::sync::mpsc::channel::<Result<OxMessage>>(64);
    let ctrl_reader_task = tokio::spawn(async move {
        loop {
            let res = read_message(&mut ctrl_recv).await;
            let stop = res.is_err();
            if ctrl_in_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_ctrl = ctrl_in_rx.recv() => {
                let Some(ctrl_msg) = maybe_ctrl else { break; };
                match ctrl_msg {
                    Ok(OxMessage::Ping { id, sent_ms }) => {
                        if write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(OxMessage::SessionListRequest) => {
                        let sessions = match cfg.handle.info().await {
                            Ok(info) => vec![info.to_summary()],
                            Err(_) => Vec::new(),
                        };
                        if write_message(&mut ctrl_send, &OxMessage::SessionListResponse { sessions })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(OxMessage::SessionEnd { session_id }) => {
                        if session_id == cfg.session_id {
                            let _ = cfg.handle.terminate().await;
                        }
                    }
                    Ok(OxMessage::KeystrokeChaff { .. }) | Ok(OxMessage::RedundancyFeedback { .. }) => {}
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            bi = conn.accept_bi() => {
                let (mut send, mut recv) = match bi {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let handle = cfg.handle.clone();
                let expected_sid = cfg.session_id;
                let default_cwd = cfg.default_cwd.clone();
                let conn_c = conn.clone();
                tokio::spawn(async move {
                    match read_message(&mut recv).await {
                        Ok(OxMessage::SessionResume {
                            session_id,
                            resume_secret,
                            last_acked_offset,
                        }) => {
                            if session_id != expected_sid {
                                let _ = write_message(
                                    &mut send,
                                    &OxMessage::ErrorNotice {
                                        code: 404,
                                        message: "unknown session on direct holder".into(),
                                    },
                                )
                                .await;
                                let _ = send.finish();
                                return;
                            }
                            let _ = send.set_priority(StreamPriority::Shell.as_i32());
                            let mut att = match handle
                                .attach(AttachAuth::ResumeSecret(resume_secret), last_acked_offset)
                                .await
                            {
                                Ok(a) => a,
                                Err(err) => {
                                    let _ = write_message(
                                        &mut send,
                                        &OxMessage::ErrorNotice {
                                            code: 403,
                                            message: err.to_string(),
                                        },
                                    )
                                    .await;
                                    let _ = send.finish();
                                    return;
                                }
                            };

                            if write_message(
                                &mut send,
                                &OxMessage::SessionResumed {
                                    session_id,
                                    replay_from_offset: att.replay_from_offset(),
                                    truncated: att.truncated(),
                                    last_input_seq: att.last_input_seq().unwrap_or(0),
                                },
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }

                            let initial_snap = att.snapshot_terminal().await.ok().flatten();
                            let is_pty = initial_snap.is_some();
                            let initial_size = initial_snap
                                .as_ref()
                                .map(|s| WindowSize {
                                    cols: u32::from(s.cols),
                                    rows: u32::from(s.rows),
                                    pixel_width: 0,
                                    pixel_height: 0,
                                })
                                .unwrap_or_default();

                            if is_pty && negotiated_caps.screen_diff {
                                let _ = att.take_replay_chunks();
                                let _ = att.set_screen_diff(true, true).await;
                            }

                            let stats = conn_c.stats().path;
                            let rtt_ms = stats.rtt.as_millis().min(u128::from(u32::MAX)) as u32;
                            let loss_ppm = stats
                                .lost_packets
                                .saturating_mul(1_000_000)
                                .checked_div(stats.sent_packets)
                                .unwrap_or(0)
                                .min(1_000_000) as u32;
                            let bw_tier = BandwidthTier::from_metrics(rtt_ms, loss_ppm);

                            let assist_cfg = ShellAssistSessionConfig {
                                is_pty,
                                initial_size,
                                shell_assist_enabled: is_pty && negotiated_caps.shell_assist,
                                nested_passthrough_enabled: is_pty
                                    && negotiated_caps.nested_passthrough,
                                max_history: 1000,
                                default_cwd,
                                user_home_dir: None,
                                user_uid: None,
                                user_gid: None,
                                enable_zstd: negotiated_caps.zstd_compression,
                                bandwidth_tier: bw_tier,
                            };

                            bridge_ox_session_attachment_shifted(
                                att,
                                send,
                                recv,
                                negotiated_caps.zstd_compression,
                                true,
                                0,
                                ShellAssistController::new(assist_cfg),
                            )
                            .await;
                        }
                        Ok(other) => {
                            warn!(?other, "unsupported stream message on direct survival holder");
                            let _ = write_message(
                                &mut send,
                                &OxMessage::ChannelResponse {
                                    ok: false,
                                    bound_port: None,
                                    message: "direct survival endpoint only serves SessionResume".into(),
                                },
                            )
                            .await;
                            let _ = send.finish();
                        }
                        Err(_) => {}
                    }
                });
            }
        }
    }

    ctrl_reader_task.abort();
    let _ = ctrl_send.finish();
    Ok(())
}
