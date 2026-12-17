//! End-to-end tests for zero-drop client survival across `oxsshd` stop/restart,
//! always-on dual UDP + TCP (`QMUX`) companion failover, and non-disruptive SSHv2 drain.
//!
//! Covers:
//! 1. `oxsshd` Complete Stop Survival & Rediscovery:
//!    - Start `oxsshd` #1 with real detached `--session-holder` subprocess.
//!    - Connect client, open persistent PTY shell (`HISTFILE=/dev/null`), verify `SessionHandoff`
//!      (ephemeral direct UDP + TCP ports + pinned `holder_cert_sha256`).
//!    - Run `export SURVIVE=YES_42`.
//!    - **Completely STOP `oxsshd` #1** (zero `oxsshd` daemons running!).
//!    - Verify wrong `holder_cert_sha256` pin and wrong `resume_secret` are strictly rejected.
//!    - Connect directly to detached `--session-holder` over BOTH direct UDP QUIC and direct
//!      TCP `QMUX` while NO `oxsshd` daemon runs -> verify `echo $SURVIVE` prints `YES_42`!
//!    - Start `oxsshd` #2 on the SAME port & `sessions_dir` -> verify rediscovery preserves
//!      `direct_endpoint` -> reconnect via `oxsshd` #2 -> `echo $SURVIVE` still prints `YES_42`!
//! 2. UDP Blackhole -> TCP `QMUX` Auto Upgrade & Mid-Session Failover + UDP Recovery:
//!    - Lock-free local TCP+UDP proxy with an `AtomicBool` UDP blackhole kill-switch.
//!    - Part A: Initial `TransportMode::Auto` connect with UDP blackholed upgrades to
//!      `RacedConnection::OxQuic` over TCP `QMUX` (`is_tcp_qmux() == true`, NOT plain SSHv2!).
//!    - Part B: Initial `TransportMode::Auto` connect with UDP open wins Direct UDP AND
//!      automatically bonds warm companion TCP `QMUX` (`has_tcp_companion() == true`), runs
//!      `export FAILOVER=OK_99`, then flips `drop_udp = true` mid-session -> detects UDP stall ->
//!      fails over seamlessly to TCP `QMUX` via 1-RTT `SessionResume` -> `echo $FAILOVER` prints
//!      `OK_99` -> un-blackholes UDP (`drop_udp = false`) -> non-destructive UDP probe succeeds
//!      without disturbing live TCP `QMUX` -> upgrades seamlessly back to Direct UDP!
//! 3. Non-Disruptive SSHv2 Drain & Immediate Port Rebind:
//!    - Active SSHv2 session on `oxsshd` #1 -> `graceful_restart_with_drain` immediately frees
//!      listening sockets -> `oxsshd` #2 binds the EXACT same port while #1 drains -> existing
//!      SSHv2 session on #1 continues serving commands until it disconnects cleanly!

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use oxssh_config::{ServerConfig, TcpCompanionMode};
use oxssh_core::{SessionId, TransportMode, WindowSize};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::OxMessage;
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_transport::{
    ConnectParams, DirectHolderConnectParams, HandshakeRacer, OxQuicClient, OxSessionStream,
    RacedConnection, SessionHandoffInfo, UnifiedAuthConfig,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

// ============================================================================
// Shared Zero-Lock Test Helpers
// ============================================================================

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("gen ed25519 key")
}

fn verifier_for_keys(keys: &[&PrivateKey]) -> AuthorizedKeysVerifier {
    let lines: Vec<String> = keys
        .iter()
        .map(|k| k.public_key().to_openssh().unwrap())
        .collect();
    AuthorizedKeysVerifier::parse(&lines.join("\n"))
}

fn base_test_server_config(port: u16) -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)],
        udp_enabled: true,
        tcp_enabled: true,
        print_motd: false,
        accept_env: vec![
            "LANG".to_owned(),
            "LC_*".to_owned(),
            "HISTFILE".to_owned(),
            "HISTFILESIZE".to_owned(),
            "SAVEHIST".to_owned(),
        ],
        ..Default::default()
    };
    cfg.set_env.insert("HISTFILE".to_owned(), "/dev/null".to_owned());
    cfg.set_env.insert("HISTFILESIZE".to_owned(), "0".to_owned());
    cfg.set_env.insert("SAVEHIST".to_owned(), "0".to_owned());
    cfg.per_source_penalties.enabled = false;
    cfg
}

fn make_server_options(
    cfg: ServerConfig,
    host_key: HostKeyPair,
    base_dir: &Path,
    user_keys: &[&PrivateKey],
) -> RunningServerOptions {
    let mut opts = RunningServerOptions::new(
        cfg,
        host_key,
        base_dir.join("data"),
        base_dir.join("sessions"),
    );
    opts.strict_modes = false;
    opts.auth_overrides = ServerAuthOverrides {
        static_authorized_keys: Some(Arc::new(verifier_for_keys(user_keys))),
        allow_virtual_users: true,
        ..ServerAuthOverrides::default()
    };
    opts
}

fn make_connect_params(
    port: u16,
    username: &str,
    key: PrivateKey,
    mode: TransportMode,
) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = mode;
    p.tcp_companion = TcpCompanionMode::Auto;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

async fn wait_for_handoff(
    client: &OxQuicClient,
    session_id: SessionId,
) -> SessionHandoffInfo {
    if let Some(h) = client.session_handoff(session_id) {
        return h;
    }
    let mut rx = client.session_handoff_rx();
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(h) = client.session_handoff(session_id) {
                return h;
            }
            rx.changed().await.expect("handoff watch channel closed");
        }
    })
    .await
    .expect("timed out waiting for SessionHandoff")
}

/// Read `SessionData` frames from `sess` until the accumulated UTF-8 lossy output contains
/// `needle`, updating `last_offset` monotonically and sending `SessionAck`.
async fn read_until_marker(
    sess: &mut OxSessionStream,
    last_offset: &mut u64,
    needle: &str,
) -> String {
    let mut acc = Vec::new();
    timeout(Duration::from_secs(10), async {
        loop {
            if String::from_utf8_lossy(&acc).contains(needle) {
                break;
            }
            match sess.recv_message().await.expect("recv_message") {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    let end = offset.saturating_add(payload.len() as u64);
                    if end > *last_offset {
                        let skip = last_offset.saturating_sub(offset) as usize;
                        acc.extend_from_slice(&payload[skip.min(payload.len())..]);
                        *last_offset = end;
                    }
                }
                Some(OxMessage::ErrorNotice { code, message }) => {
                    panic!(
                        "unexpected ErrorNotice ({code}: {message}) while waiting for `{needle}`; got: {:?}",
                        String::from_utf8_lossy(&acc)
                    );
                }
                Some(OxMessage::ExitStatus { code }) => {
                    panic!(
                        "session exited unexpectedly with code {code} while waiting for `{needle}`; got: {:?}",
                        String::from_utf8_lossy(&acc)
                    );
                }
                Some(_) => {}
                None => {
                    panic!(
                        "session stream EOF while waiting for `{needle}`; got: {:?}",
                        String::from_utf8_lossy(&acc)
                    );
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for `{needle}`; collected: {:?}",
            String::from_utf8_lossy(&acc)
        )
    });
    let _ = sess.send_ack(*last_offset).await;
    String::from_utf8_lossy(&acc).into_owned()
}

/// Zero-lock local TCP+UDP proxy on a single loopback port with a live UDP blackhole switch.
struct UdpBlackholeProxy {
    proxy_port: u16,
    drop_udp: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
}

impl UdpBlackholeProxy {
    async fn start(upstream_addr: SocketAddr, initial_drop_udp: bool) -> Self {
        let mut bound = None;
        for _ in 0..16 {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind proxy tcp");
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                bound = Some((tcp, udp, port));
                break;
            }
        }
        let (tcp_listener, front_udp, proxy_port) = bound.expect("bind matched TCP+UDP proxy port");
        let drop_udp = Arc::new(AtomicBool::new(initial_drop_udp));
        let (stop_tx, stop_rx) = watch::channel(false);

        // TCP forwarder loop (always passes TCP transparently).
        {
            let mut stop_tcp = stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_tcp.changed() => {
                            if res.is_err() || *stop_tcp.borrow() {
                                break;
                            }
                        }
                        accepted = tcp_listener.accept() => {
                            let Ok((mut inbound, _)) = accepted else {
                                break;
                            };
                            let _ = inbound.set_nodelay(true);
                            tokio::spawn(async move {
                                if let Ok(mut outbound) = TcpStream::connect(upstream_addr).await {
                                    let _ = outbound.set_nodelay(true);
                                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                }
                            });
                        }
                    }
                }
            });
        }

        // Single-owner UDP NAT/forwarder loop (zero locks!). Drops all UDP when `drop_udp` is true.
        {
            let front_udp = Arc::new(front_udp);
            let drop_flag = Arc::clone(&drop_udp);
            let mut stop_udp = stop_rx;
            tokio::spawn(async move {
                let mut peers: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
                let mut buf = vec![0u8; 65_535];
                loop {
                    tokio::select! {
                        biased;
                        res = stop_udp.changed() => {
                            if res.is_err() || *stop_udp.borrow() {
                                break;
                            }
                        }
                        recv = front_udp.recv_from(&mut buf) => {
                            let Ok((n, client_addr)) = recv else {
                                break;
                            };
                            if drop_flag.load(Ordering::Relaxed) {
                                continue;
                            }
                            let upstream_sock = if let Some(s) = peers.get(&client_addr) {
                                Arc::clone(s)
                            } else {
                                let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                                    continue;
                                };
                                if sock.connect(upstream_addr).await.is_err() {
                                    continue;
                                }
                                let sock = Arc::new(sock);
                                let rev_sock = Arc::clone(&sock);
                                let rev_front = Arc::clone(&front_udp);
                                let rev_drop = Arc::clone(&drop_flag);
                                let mut rev_stop = stop_udp.clone();
                                tokio::spawn(async move {
                                    let mut rbuf = vec![0u8; 65_535];
                                    loop {
                                        tokio::select! {
                                            biased;
                                            res = rev_stop.changed() => {
                                                if res.is_err() || *rev_stop.borrow() {
                                                    break;
                                                }
                                            }
                                            res = rev_sock.recv(&mut rbuf) => {
                                                let Ok(rn) = res else {
                                                    break;
                                                };
                                                if !rev_drop.load(Ordering::Relaxed) {
                                                    let _ = rev_front.send_to(&rbuf[..rn], client_addr).await;
                                                }
                                            }
                                        }
                                    }
                                });
                                peers.insert(client_addr, Arc::clone(&sock));
                                sock
                            };
                            let _ = upstream_sock.send(&buf[..n]).await;
                        }
                    }
                }
            });
        }

        Self {
            proxy_port,
            drop_udp,
            stop_tx,
        }
    }

    fn port(&self) -> u16 {
        self.proxy_port
    }

    fn set_drop_udp(&self, drop_udp: bool) {
        self.drop_udp.store(drop_udp, Ordering::Relaxed);
    }
}

impl Drop for UdpBlackholeProxy {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

// ============================================================================
// Test 1: `oxsshd` Complete Stop Survival (Direct `--session-holder`) & Rediscovery
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test1_oxsshd_complete_stop_survival_and_rediscovery() {
    let tmp = TempDirGuard::new("oxsshd-stop-survival");
    let host_key = HostKeyPair::generate_ed25519("survival-host").unwrap();
    let user_key = gen_ed25519_key();
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    // 1. Start `oxsshd` #1 with real detached `--session-holder` subprocesses.
    let mut opts1 = make_server_options(
        base_test_server_config(0),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    );
    opts1.use_subprocess_holders = true;
    opts1.holder_executable = Some(oxsshd_bin.clone());

    let server1 = RunningServer::start(opts1).await.expect("start oxsshd #1");
    let port1 = server1.local_addr().port();

    let params1 = make_connect_params(port1, "alice", user_key.clone(), TransportMode::Auto);
    let client1 = HandshakeRacer::connect(params1.clone())
        .await
        .expect("connect to oxsshd #1")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(
        !client1.is_tcp_qmux(),
        "direct UDP should win when UDP is reachable"
    );
    let mut restart_rx = client1.graceful_restart_rx();

    // 2. Open persistent PTY shell (with HISTFILE=/dev/null) and export shell state.
    let (session_id, resume_secret, mut sess1) = client1
        .open_session(Some("survive-stop".into()), true)
        .await
        .expect("open persistent session");
    let _ = sess1.set_env("HISTFILE", "/dev/null").await;
    let _ = sess1.set_env("HISTFILESIZE", "0").await;
    let _ = sess1.set_env("SAVEHIST", "0").await;
    sess1
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .expect("request_pty");
    sess1.request_shell().await.expect("request_shell");

    // Verify client received `SessionHandoff` with detached holder's direct ports + pinned cert!
    let handoff = wait_for_handoff(&client1, session_id).await;
    assert_eq!(handoff.session_id, session_id);
    assert_ne!(handoff.direct_udp_port, 0, "holder direct UDP port must be set");
    assert_ne!(handoff.direct_tcp_port, 0, "holder direct TCP port must be set");
    assert_ne!(
        handoff.holder_cert_sha256, [0u8; 32],
        "holder cert SHA-256 pin must be non-zero"
    );

    let mut last_offset = 0u64;
    let mut seq = 1u64;
    sess1
        .send_input(
            seq,
            b"export HISTFILE=/dev/null SURVIVE=YES_42; printf 'MARK1_%s\\n' \"$SURVIVE\"\n"
                .to_vec(),
        )
        .await
        .expect("send export");
    seq += 1;
    let _ = read_until_marker(&mut sess1, &mut last_offset, "MARK1_YES_42").await;

    // 3. COMPLETELY STOP `oxsshd` #1! Do NOT start `oxsshd` #2 yet!
    server1
        .graceful_restart(500)
        .await
        .expect("stop oxsshd #1 cleanly");

    timeout(Duration::from_secs(2), async {
        while *restart_rx.borrow() != Some(500) {
            restart_rx.changed().await.expect("restart_rx");
        }
    })
    .await
    .expect("client1 must receive GracefulRestartNotice");
    drop(sess1);
    client1.close();

    // Confirm `oxsshd` #1 port is completely dead (NO `oxsshd` daemon running!).
    let mut dead_probe = params1.clone();
    dead_probe.connect_timeout = Duration::from_millis(600);
    assert!(
        HandshakeRacer::connect(dead_probe).await.is_err(),
        "oxsshd #1 port must be down before direct holder survival check"
    );

    // 4a. Security checks on direct `--session-holder`: wrong cert SHA-256 pin MUST fail!
    let mut bad_pin_handoff = handoff;
    bad_pin_handoff.holder_cert_sha256[0] ^= 0x01;
    let mut bad_pin_params = DirectHolderConnectParams::from_connect_params(
        &params1,
        bad_pin_handoff,
        resume_secret.clone(),
    );
    bad_pin_params.connect_timeout = Duration::from_secs(3);
    assert!(
        HandshakeRacer::connect_direct_holder_udp_only(bad_pin_params)
            .await
            .is_err(),
        "mismatched holder_cert_sha256 pin MUST be strictly rejected"
    );

    // Wrong 256-bit resume_secret MUST fail!
    let mut wrong_secret = resume_secret.clone();
    wrong_secret.0[31] ^= 0xff;
    let mut bad_sec_params = DirectHolderConnectParams::from_connect_params(
        &params1,
        handoff,
        wrong_secret,
    );
    bad_sec_params.connect_timeout = Duration::from_secs(3);
    assert!(
        HandshakeRacer::connect_direct_holder_udp_only(bad_sec_params)
            .await
            .is_err(),
        "wrong resume_secret MUST be rejected by direct --session-holder"
    );

    // 4b. Connect directly to detached `--session-holder` over UDP QUIC while NO `oxsshd` runs!
    let holder_params = DirectHolderConnectParams::from_connect_params(
        &params1,
        handoff,
        resume_secret.clone(),
    );
    let direct_udp_client = HandshakeRacer::connect_direct_holder(holder_params.clone())
        .await
        .expect("direct survival connection to detached --session-holder must succeed while oxsshd is stopped");
    assert!(
        !direct_udp_client.is_tcp_qmux(),
        "direct UDP should win against detached holder when UDP is open"
    );

    let (resumed_udp, mut direct_sess) = direct_udp_client
        .resume_session(session_id, resume_secret.clone(), last_offset)
        .await
        .expect("resume directly against detached --session-holder");
    assert_eq!(resumed_udp.session_id, session_id);
    seq = seq.max(resumed_udp.last_input_seq.saturating_add(1));

    direct_sess
        .send_input(seq, b"printf 'DIRECT_UDP_%s\\n' \"$SURVIVE\"\n".to_vec())
        .await
        .expect("send echo via direct UDP holder");
    seq += 1;
    let out_direct_udp =
        read_until_marker(&mut direct_sess, &mut last_offset, "DIRECT_UDP_YES_42").await;
    assert!(out_direct_udp.contains("DIRECT_UDP_YES_42"));
    drop(direct_sess);
    direct_udp_client.close();

    // 4c. ALSO verify direct TCP `QMUX` against detached `--session-holder` while NO `oxsshd` runs!
    let direct_tcp_client = HandshakeRacer::connect_direct_holder_tcp_only(holder_params)
        .await
        .expect("direct TCP QMUX survival connection to detached --session-holder must succeed");
    assert!(
        direct_tcp_client.is_tcp_qmux(),
        "direct TCP survival path must report is_tcp_qmux() == true"
    );
    let (resumed_tcp, mut direct_tcp_sess) = direct_tcp_client
        .resume_session(session_id, resume_secret.clone(), last_offset)
        .await
        .expect("resume over direct TCP QMUX");
    seq = seq.max(resumed_tcp.last_input_seq.saturating_add(1));

    direct_tcp_sess
        .send_input(seq, b"printf 'DIRECT_TCP_%s\\n' \"$SURVIVE\"\n".to_vec())
        .await
        .expect("send echo via direct TCP QMUX holder");
    seq += 1;
    let out_direct_tcp =
        read_until_marker(&mut direct_tcp_sess, &mut last_offset, "DIRECT_TCP_YES_42").await;
    assert!(out_direct_tcp.contains("DIRECT_TCP_YES_42"));
    drop(direct_tcp_sess);
    direct_tcp_client.close();

    // 4d. Verify `connect_direct_holder` dual race falls back seamlessly to holder's TCP `QMUX`
    //     when high-port UDP is blocked by a firewall!
    let silent_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole udp port");
    let mut udp_blocked_handoff = handoff;
    udp_blocked_handoff.direct_udp_port = silent_udp.local_addr().unwrap().port();
    let mut raced_holder_params = DirectHolderConnectParams::from_connect_params(
        &params1,
        udp_blocked_handoff,
        resume_secret.clone(),
    );
    raced_holder_params.udp_preference_grace = Duration::from_millis(100);
    let raced_tcp_fallback = HandshakeRacer::connect_direct_holder(raced_holder_params)
        .await
        .expect("connect_direct_holder must fall back to TCP QMUX when holder UDP is blackholed");
    assert!(
        raced_tcp_fallback.is_tcp_qmux(),
        "fallback winner must be holder TCP QMUX"
    );
    raced_tcp_fallback.close();
    drop(silent_udp);

    // 5. Start `oxsshd` #2 on the EXACT SAME port1 & SAME sessions_dir!
    let mut opts2 = make_server_options(
        base_test_server_config(port1),
        host_key,
        tmp.path(),
        &[&user_key],
    );
    opts2.use_subprocess_holders = true;
    opts2.holder_executable = Some(oxsshd_bin);

    let server2 = RunningServer::start(opts2)
        .await
        .expect("start oxsshd #2 on same port");
    assert_eq!(server2.local_addr().port(), port1);

    // Verify `oxsshd` #2 rediscovered the surviving detached holder INCLUDING its `direct_endpoint`!
    let discovered = server2.sessions().list_sessions().await.expect("list sessions");
    assert!(
        discovered.iter().any(|s| s.session_id == session_id),
        "oxsshd #2 must rediscover surviving --session-holder"
    );
    let rediscovered_ep = server2
        .sessions()
        .get_info(session_id)
        .await
        .expect("get_info for rediscovered session")
        .direct_endpoint
        .expect("rediscovered SessionInfo must preserve direct_endpoint");
    assert_eq!(rediscovered_ep.direct_udp_port, handoff.direct_udp_port);
    assert_eq!(rediscovered_ep.direct_tcp_port, handoff.direct_tcp_port);
    assert_eq!(rediscovered_ep.holder_cert_sha256, handoff.holder_cert_sha256);

    // 6. Reconnect via `oxsshd` #2 main port using 1-RTT `SessionResume` auth (zero key prompts!).
    let mut resume_auth = UnifiedAuthConfig::new("alice");
    resume_auth.pubkey_auth = false;
    resume_auth.password_auth = false;
    resume_auth.kbd_interactive_auth = false;
    resume_auth.session_resume = Some((session_id, resume_secret.clone()));

    let mut params2 = ConnectParams::new("localhost", port1, resume_auth);
    params2.connect_host = Some("127.0.0.1".to_owned());
    params2.transport_mode = TransportMode::Auto;
    params2.host_key_policy = HostKeyPolicy::AcceptNew;
    params2.connect_timeout = Duration::from_secs(10);

    let client2 = HandshakeRacer::connect(params2)
        .await
        .expect("reconnect to oxsshd #2 via SessionResume")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (resumed2, mut sess2) = client2
        .resume_session(session_id, resume_secret, last_offset)
        .await
        .expect("resume session through oxsshd #2");
    seq = seq.max(resumed2.last_input_seq.saturating_add(1));

    // Verify `oxsshd` #2 re-advertises the exact same `SessionHandoff` after reattach!
    let handoff2 = wait_for_handoff(&client2, session_id).await;
    assert_eq!(handoff2, handoff);

    sess2
        .send_input(seq, b"printf 'AFTER_OXSSHD2_%s\\n' \"$SURVIVE\"\n".to_vec())
        .await
        .expect("send echo via oxsshd #2");
    seq += 1;
    let out2 = read_until_marker(&mut sess2, &mut last_offset, "AFTER_OXSSHD2_YES_42").await;
    assert!(out2.contains("AFTER_OXSSHD2_YES_42"));

    // Clean exit 0 so the detached `--session-holder` shuts down cleanly!
    sess2
        .send_input(seq, b"exit 0\n".to_vec())
        .await
        .expect("send exit");
    timeout(Duration::from_secs(5), async {
        loop {
            match sess2.recv_message().await.expect("recv exit") {
                Some(OxMessage::ErrorNotice { code, message }) => {
                    panic!("unexpected ErrorNotice ({code}: {message}) while waiting for exit");
                }
                Some(OxMessage::ExitStatus { code }) => {
                    assert_eq!(code, 0);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("waiting for clean exit 0");

    drop(sess2);
    client2.close();
    let _ = server2.sessions().terminate(session_id).await;
    server2.shutdown().await;
}

// ============================================================================
// Test 2: UDP Blackhole -> TCP `QMUX` Auto Upgrade + Mid-Session Failover + UDP Upgrade
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test2_udp_blackhole_auto_tcp_qmux_and_mid_session_failover() {
    let tmp = TempDirGuard::new("oxsshd-udp-blackhole");
    let host_key = HostKeyPair::generate_ed25519("blackhole-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start oxsshd");
    let proxy = UdpBlackholeProxy::start(server.local_addr(), true).await;

    // ------------------------------------------------------------------------
    // Part A: Initial `TransportMode::Auto` connect when UDP is dropped MUST
    // upgrade to native `oxssh/1` over TCP `QMUX` (NOT plain SSHv2!).
    // ------------------------------------------------------------------------
    let qmux_auto_params =
        make_connect_params(proxy.port(), "alice", user_key.clone(), TransportMode::Auto);
    let raced_a = HandshakeRacer::connect(qmux_auto_params)
        .await
        .expect("Auto connect with UDP blackholed must succeed via TCP QMUX");
    let client_a = match raced_a {
        RacedConnection::OxQuic(c) => c,
        other => panic!(
            "expected native OxQuic over TCP QMUX when UDP is dropped, got {:?}",
            std::mem::discriminant(&other)
        ),
    };
    assert!(
        client_a.is_tcp_qmux(),
        "Auto connect over UDP-blocked path must report is_tcp_qmux() == true"
    );

    let (_sid_a, _sec_a, mut sess_a) = client_a
        .open_session(None, false)
        .await
        .expect("open exec over Auto TCP QMUX");
    sess_a
        .request_exec("printf 'QMUX_AUTO_OK\\n'")
        .await
        .expect("exec");
    sess_a.finish().expect("finish");
    let mut off_a = 0u64;
    let out_a = read_until_marker(&mut sess_a, &mut off_a, "QMUX_AUTO_OK").await;
    assert!(out_a.contains("QMUX_AUTO_OK"));
    drop(sess_a);
    client_a.close();

    // ------------------------------------------------------------------------
    // Part B: UDP open -> Direct UDP wins + warm companion TCP `QMUX` bonds ->
    // mid-session UDP blackhole -> seamless TCP `QMUX` failover -> UDP recovery!
    // ------------------------------------------------------------------------
    proxy.set_drop_udp(false);

    let params_b =
        make_connect_params(proxy.port(), "alice", user_key.clone(), TransportMode::Auto);
    let udp_client = HandshakeRacer::connect(params_b.clone())
        .await
        .expect("Auto connect with UDP open")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(
        !udp_client.is_tcp_qmux(),
        "Direct UDP must win when UDP is open"
    );

    // Wait for background warm TCP `QMUX` companion to finish bonding via `OxMultipathHub`!
    let mut comp_rx = udp_client.tcp_companion_rx();
    timeout(Duration::from_secs(5), async {
        while !*comp_rx.borrow() {
            comp_rx.changed().await.expect("tcp_companion_rx");
        }
    })
    .await
    .expect("warm TCP QMUX companion must bond automatically in Auto mode");
    assert!(udp_client.has_tcp_companion());

    // Start a persistent PTY shell and establish shell state.
    let (session_id, resume_secret, mut sess_udp) = udp_client
        .open_session(Some("failover-shell".into()), true)
        .await
        .expect("open persistent shell");
    let _ = sess_udp.set_env("HISTFILE", "/dev/null").await;
    let _ = sess_udp.set_env("HISTFILESIZE", "0").await;
    let _ = sess_udp.set_env("SAVEHIST", "0").await;
    sess_udp
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .expect("request_pty");
    sess_udp.request_shell().await.expect("request_shell");

    let mut last_offset = 0u64;
    let mut seq = 1u64;
    sess_udp
        .send_input(
            seq,
            b"export HISTFILE=/dev/null FAILOVER=OK_99; printf 'BEFORE_DROP_%s\\n' \"$FAILOVER\"\n"
                .to_vec(),
        )
        .await
        .expect("send export");
    seq += 1;
    let _ = read_until_marker(&mut sess_udp, &mut last_offset, "BEFORE_DROP_OK_99").await;

    // FLIP THE UDP BLACKHOLE SWITCH MID-SESSION!
    proxy.set_drop_udp(true);

    // Confirm Direct UDP path stalls immediately (ping times out).
    assert!(
        timeout(Duration::from_millis(800), udp_client.ping())
            .await
            .is_err(),
        "Direct UDP ping must stall when UDP is blackholed"
    );

    // Fail over seamlessly to TCP `QMUX` using 1-RTT `SessionResume` auth (zero key prompts!).
    let mut failover_auth = UnifiedAuthConfig::new("alice");
    failover_auth.pubkey_auth = false;
    failover_auth.password_auth = false;
    failover_auth.kbd_interactive_auth = false;
    failover_auth.session_resume = Some((session_id, resume_secret.clone()));

    let mut qmux_params = ConnectParams::new("localhost", proxy.port(), failover_auth.clone());
    qmux_params.connect_host = Some("127.0.0.1".to_owned());
    qmux_params.transport_mode = TransportMode::QuicOverUdpMux;
    qmux_params.udpmux_links = 4;
    qmux_params.host_key_policy = HostKeyPolicy::AcceptNew;
    qmux_params.connect_timeout = Duration::from_secs(10);

    let tcp_client = HandshakeRacer::connect(qmux_params)
        .await
        .expect("TCP QMUX failover must succeed immediately while UDP is blackholed")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(tcp_client.is_tcp_qmux());

    let (resumed_tcp, mut sess_tcp) = tcp_client
        .resume_session(session_id, resume_secret.clone(), last_offset)
        .await
        .expect("resume session over TCP QMUX");
    seq = seq.max(resumed_tcp.last_input_seq.saturating_add(1));

    drop(sess_udp);
    udp_client.close();

    // Verify shell state survived the mid-session UDP blackhole intact!
    sess_tcp
        .send_input(seq, b"printf 'AFTER_FAILOVER_%s\\n' \"$FAILOVER\"\n".to_vec())
        .await
        .expect("send echo over TCP QMUX");
    seq += 1;
    let out_tcp = read_until_marker(&mut sess_tcp, &mut last_offset, "AFTER_FAILOVER_OK_99").await;
    assert!(out_tcp.contains("AFTER_FAILOVER_OK_99"));

    // UN-BLACKHOLE UDP! Probe Direct UDP with 1-RTT `SessionResume` auth and verify:
    // 1. Probing does NOT displace the live TCP `QMUX` attachment before swap!
    // 2. Swapping upgrades seamlessly back to Direct UDP (`!is_tcp_qmux()`)!
    proxy.set_drop_udp(false);

    let mut probe_params = ConnectParams::new("localhost", proxy.port(), failover_auth);
    probe_params.connect_host = Some("127.0.0.1".to_owned());
    probe_params.transport_mode = TransportMode::Quic;
    probe_params.tcp_companion = TcpCompanionMode::No;
    probe_params.host_key_policy = HostKeyPolicy::AcceptNew;
    probe_params.connect_timeout = Duration::from_secs(5);

    let udp_upgraded = HandshakeRacer::connect(probe_params)
        .await
        .expect("UDP recovery probe must succeed once UDP un-blackholes")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(!udp_upgraded.is_tcp_qmux());

    // Live TCP QMUX shell MUST STILL be alive before we call `udp_upgraded.resume_session`!
    sess_tcp
        .send_input(seq, b"printf 'STILL_ON_TCP_%s\\n' \"$FAILOVER\"\n".to_vec())
        .await
        .expect("live TCP QMUX stream must remain undisturbed by UDP probe");
    seq += 1;
    let out_still = read_until_marker(&mut sess_tcp, &mut last_offset, "STILL_ON_TCP_OK_99").await;
    assert!(out_still.contains("STILL_ON_TCP_OK_99"));

    // Now swap cleanly onto the recovered Direct UDP connection!
    let (resumed_udp, mut sess_upgraded) = udp_upgraded
        .resume_session(session_id, resume_secret, last_offset)
        .await
        .expect("upgrade resume onto recovered Direct UDP");
    seq = seq.max(resumed_udp.last_input_seq.saturating_add(1));
    drop(sess_tcp);
    tcp_client.close();

    sess_upgraded
        .send_input(seq, b"printf 'UPGRADED_UDP_%s\\n' \"$FAILOVER\"\n".to_vec())
        .await
        .expect("send echo over upgraded Direct UDP");
    seq += 1;
    let out_up =
        read_until_marker(&mut sess_upgraded, &mut last_offset, "UPGRADED_UDP_OK_99").await;
    assert!(out_up.contains("UPGRADED_UDP_OK_99"));

    sess_upgraded
        .send_input(seq, b"exit 0\n".to_vec())
        .await
        .expect("send exit");
    timeout(Duration::from_secs(5), async {
        loop {
            match sess_upgraded.recv_message().await.expect("recv exit") {
                Some(OxMessage::ErrorNotice { code, message }) => {
                    panic!("unexpected ErrorNotice ({code}: {message}) while waiting for exit");
                }
                Some(OxMessage::ExitStatus { code }) => {
                    assert_eq!(code, 0);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("waiting for clean exit 0");

    drop(sess_upgraded);
    udp_upgraded.close();
    drop(proxy);
    server.shutdown().await;
}

// ============================================================================
// Test 3: Non-Disruptive SSHv2 Shutdown Drain & Immediate Port Rebind
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test3_ssh2_non_disruptive_shutdown_drain_and_immediate_rebind() {
    let tmp = TempDirGuard::new("oxsshd-ssh2-drain");
    let host_key = HostKeyPair::generate_ed25519("drain-host").unwrap();
    let user_key = gen_ed25519_key();

    let server1 = RunningServer::start(make_server_options(
        base_test_server_config(0),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start oxsshd #1");
    let port1 = server1.local_addr().port();

    // 1. Connect an active SSHv2 client to `oxsshd` #1.
    let ssh2_client1 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key.clone(),
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("connect SSHv2 client #1")
    .into_ssh2()
    .expect("expected Ssh2");

    let before = ssh2_client1
        .exec_capture("printf 'BEFORE_DRAIN'")
        .await
        .expect("exec before drain");
    assert_eq!(before.stdout, b"BEFORE_DRAIN");
    assert_eq!(server1.active_ssh2_connections(), 1);

    // 2. Initiate non-disruptive `graceful_restart_with_drain` on `oxsshd` #1 in the background!
    let drain_task = tokio::spawn(async move {
        server1
            .graceful_restart_with_drain(500, Duration::from_secs(10))
            .await
    });

    // 3. `oxsshd` #1 immediately dropped its listening sockets so `oxsshd` #2 binds the EXACT
    //    same port right away while #1 is still draining SSHv2 client #1!
    let server2 = timeout(Duration::from_secs(5), async {
        loop {
            match RunningServer::start(make_server_options(
                base_test_server_config(port1),
                host_key.clone(),
                tmp.path(),
                &[&user_key],
            ))
            .await
            {
                Ok(s) => return s,
                Err(_) => tokio::time::sleep(Duration::from_millis(40)).await,
            }
        }
    })
    .await
    .expect("oxsshd #2 must rebind the same port immediately while #1 drains SSHv2");

    // 4. Existing SSHv2 client #1 on `oxsshd` #1 MUST STILL BE ALIVE and execute commands cleanly!
    let during = ssh2_client1
        .exec_capture("printf 'STILL_ALIVE_DURING_DRAIN'")
        .await
        .expect("active SSHv2 client on draining oxsshd #1 must not be reset");
    assert_eq!(during.stdout, b"STILL_ALIVE_DURING_DRAIN");
    assert_eq!(during.exit_status, Some(0));

    // 5. Meanwhile, a brand-new client connects seamlessly to `oxsshd` #2 on the SAME port!
    let ssh2_client2 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key,
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("new SSHv2 client connects to oxsshd #2 on same port")
    .into_ssh2()
    .expect("expected Ssh2");
    let on_new = ssh2_client2
        .exec_capture("printf 'SERVED_BY_SERVER2'")
        .await
        .expect("exec on oxsshd #2");
    assert_eq!(on_new.stdout, b"SERVED_BY_SERVER2");

    // 6. Disconnect SSHv2 client #1 -> `oxsshd` #1's drain task exits cleanly right away!
    let _ = ssh2_client1.disconnect().await;
    timeout(Duration::from_secs(5), drain_task)
        .await
        .expect("draining oxsshd #1 must finish quickly once active SSHv2 client disconnects")
        .expect("drain task join")
        .expect("graceful_restart_with_drain result");

    let _ = ssh2_client2.disconnect().await;
    server2.shutdown().await;
}

// ============================================================================
// Test 4: Bulk Half-Duplex Stdin Without EOF + Warm TCP QMUX Companion
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test4_bulk_half_duplex_stdin_without_eof_with_warm_tcp_companion() {
    let tmp = TempDirGuard::new("oxsshd-bulk-halfduplex");
    let host_key = HostKeyPair::generate_ed25519("bulk-halfduplex-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start oxsshd");

    let mut params = make_connect_params(
        server.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );
    params.tcp_companion = TcpCompanionMode::Auto;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect Auto with warm TCP companion")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(!client.is_tcp_qmux(), "Direct UDP must win on loopback");

    let mut comp_rx = client.tcp_companion_rx();
    timeout(Duration::from_secs(5), async {
        while !*comp_rx.borrow() {
            comp_rx.changed().await.expect("tcp_companion_rx");
        }
    })
    .await
    .expect("warm TCP QMUX companion must bond");
    assert!(client.has_tcp_companion());

    // Transfer 4 MiB + 13,712 bytes WITHOUT sending stdin EOF, mirroring `nix copy` ->
    // `nix-daemon --stdio` waiting for a stdout reply while stdin stays open.
    const TOTAL_BYTES: usize = 4 * 1024 * 1024 + 13_712;
    let (_sid, _sec, mut sess) = client
        .open_session(None, false)
        .await
        .expect("open ephemeral non-PTY exec");
    let cmd = format!("head -c {TOTAL_BYTES} | wc -c");
    sess.request_exec(&cmd).await.expect("request_exec");

    let (mut writer, mut reader) = sess.split();
    let send_task = tokio::spawn(async move {
        let chunk = vec![0x5Au8; 32 * 1024];
        let mut remaining = TOTAL_BYTES;
        let mut seq = 1u64;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            writer
                .send_input(seq, chunk[..n].to_vec())
                .await
                .expect("send_input");
            seq += 1;
            remaining -= n;
        }
        // Intentionally do NOT call `writer.finish()` (no stdin EOF!).
        writer
    });

    let mut stdout_buf = Vec::new();
    timeout(Duration::from_secs(15), async {
        while let Some(msg) = reader.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData {
                    is_stderr: false,
                    payload,
                    ..
                } => {
                    stdout_buf.extend_from_slice(&payload);
                    if stdout_buf.ends_with(b"\n") {
                        break;
                    }
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("half-duplex bulk transfer without stdin EOF must complete without stalling");

    let _writer = send_task.await.expect("send_task join");
    let count_str = String::from_utf8_lossy(&stdout_buf).trim().to_owned();
    assert_eq!(count_str, TOTAL_BYTES.to_string());
    assert!(client.has_tcp_companion());

    client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 5: Concurrent Multi-Client Resume (oxsshd + direct --session-holder)
//         Must NEVER Displace or Emit `409` and Must Deduplicate Shared Input Seq
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test5_concurrent_resume_across_oxsshd_and_direct_holder_never_displaces() {
    let tmp = TempDirGuard::new("concurrent-resume-no-409");
    let host_key = HostKeyPair::generate_ed25519("multi-attach-host").unwrap();
    let user_key = gen_ed25519_key();
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    let mut opts = make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    );
    opts.use_subprocess_holders = true;
    opts.holder_executable = Some(oxsshd_bin);

    let server = RunningServer::start(opts).await.expect("start oxsshd");
    let port = server.local_addr().port();

    let params1 = make_connect_params(port, "alice", user_key.clone(), TransportMode::Auto);
    let client1 = HandshakeRacer::connect(params1.clone())
        .await
        .expect("connect primary")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (session_id, resume_secret, mut sess1) = client1
        .open_session(Some("multi-resume".into()), true)
        .await
        .expect("open persistent PTY session");
    let _ = sess1.set_env("HISTFILE", "/dev/null").await;
    let _ = sess1.set_env("HISTFILESIZE", "0").await;
    let _ = sess1.set_env("SAVEHIST", "0").await;
    sess1
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .expect("request_pty");
    sess1.request_shell().await.expect("request_shell");

    let handoff = wait_for_handoff(&client1, session_id).await;

    let mut off1 = 0u64;
    sess1
        .send_input(1, b"export HISTFILE=/dev/null; printf 'INIT_OK\\n'\n".to_vec())
        .await
        .expect("init input");
    let _ = read_until_marker(&mut sess1, &mut off1, "INIT_OK").await;

    // Concurrently attach client #2 via `oxsshd` AND client #3 directly to `--session-holder`
    // while `sess1` remains live (mirrors simultaneous multi-path reconnect / transport upgrade).
    let mut resume_params = make_connect_params(port, "alice", user_key, TransportMode::Auto);
    resume_params.auth.pubkey_auth = false;
    resume_params.auth.session_resume = Some((session_id, resume_secret.clone()));
    let client2 = HandshakeRacer::connect(resume_params)
        .await
        .expect("connect client2 via SessionResume")
        .into_ox_quic()
        .expect("expected OxQuic");
    let (_info2, mut sess2) = client2
        .resume_session(session_id, resume_secret.clone(), off1)
        .await
        .expect("resume client2");

    let holder_params =
        DirectHolderConnectParams::from_connect_params(&params1, handoff, resume_secret.clone());
    let client3 = HandshakeRacer::connect_direct_holder(holder_params)
        .await
        .expect("connect client3 directly to --session-holder");
    let (_info3, mut sess3) = client3
        .resume_session(session_id, resume_secret.clone(), off1)
        .await
        .expect("resume client3");

    let mut off2 = off1;
    let mut off3 = off1;

    // Send the SAME input sequence number (`seq = 2`) over BOTH `sess2` and `sess3`:
    // the holder must deduplicate it so the counter increments only ONCE, while ALL THREE
    // live attachments stay open (zero `409` / zero displacement) and observe the output!
    let cmd = b"CNT=$(( ${CNT:-0} + 1 )); printf 'DEDUP_CNT_%s\\n' \"$CNT\"\n".to_vec();
    let (r2, r3) = tokio::join!(sess2.send_input(2, cmd.clone()), sess3.send_input(2, cmd));
    r2.expect("sess2 send seq=2");
    r3.expect("sess3 send seq=2");

    let (o1, o2, o3) = tokio::join!(
        read_until_marker(&mut sess1, &mut off1, "DEDUP_CNT_1"),
        read_until_marker(&mut sess2, &mut off2, "DEDUP_CNT_1"),
        read_until_marker(&mut sess3, &mut off3, "DEDUP_CNT_1"),
    );
    assert!(!o1.contains("DEDUP_CNT_2"), "duplicate seq=2 must not execute twice (s1): {o1:?}");
    assert!(!o2.contains("DEDUP_CNT_2"), "duplicate seq=2 must not execute twice (s2): {o2:?}");
    assert!(!o3.contains("DEDUP_CNT_2"), "duplicate seq=2 must not execute twice (s3): {o3:?}");

    // Closing `sess1` and `sess2` must leave `sess3` completely healthy until clean exit.
    drop(sess1);
    client1.close();
    drop(sess2);
    client2.close();

    sess3
        .send_input(3, b"printf 'FINAL_SURVIVOR_OK\\n'; exit 0\n".to_vec())
        .await
        .expect("sess3 exit");
    let _ = read_until_marker(&mut sess3, &mut off3, "FINAL_SURVIVOR_OK").await;

    let exit_code = timeout(Duration::from_secs(5), async {
        while let Some(msg) = sess3.recv_message().await.expect("recv exit") {
            match msg {
                OxMessage::ExitStatus { code } => return code,
                OxMessage::ErrorNotice { code, message } => {
                    panic!("unexpected ErrorNotice ({code}: {message}) during clean exit");
                }
                _ => {}
            }
        }
        panic!("stream ended without ExitStatus");
    })
    .await
    .expect("timed out waiting for ExitStatus");
    assert_eq!(exit_code, 0);

    client3.close();
    server.shutdown().await;
}

// ============================================================================
// Test 6: Non-PTY Persistent Session via Real `--session-holder` Subprocess
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test6_non_pty_persistent_session_via_subprocess_holder() {
    let tmp = TempDirGuard::new("non-pty-persist-holder");
    let host_key = HostKeyPair::generate_ed25519("non-pty-persist-host").unwrap();
    let user_key = gen_ed25519_key();
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    let mut opts = make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    );
    opts.use_subprocess_holders = true;
    opts.holder_executable = Some(oxsshd_bin);

    let server = RunningServer::start(opts).await.expect("start oxsshd");
    let port = server.local_addr().port();

    let params = make_connect_params(port, "alice", user_key, TransportMode::Auto);
    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (_sid, _secret, mut sess) = client
        .open_session(None, true)
        .await
        .expect("open non-PTY persistent session");
    sess.request_exec("echo NON_PTY_PERSIST_OK")
        .await
        .expect("request_exec");

    let mut off = 0u64;
    let out = read_until_marker(&mut sess, &mut off, "NON_PTY_PERSIST_OK").await;
    assert!(out.contains("NON_PTY_PERSIST_OK"));

    let exit_code = timeout(Duration::from_secs(5), async {
        while let Some(msg) = sess.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ExitStatus { code } => return code,
                OxMessage::ErrorNotice { code, message } => {
                    panic!("unexpected ErrorNotice ({code}: {message}) on non-PTY persist");
                }
                _ => {}
            }
        }
        panic!("missing ExitStatus");
    })
    .await
    .expect("timed out waiting for ExitStatus");
    assert_eq!(exit_code, 0);

    client.close();
    server.shutdown().await;
}
