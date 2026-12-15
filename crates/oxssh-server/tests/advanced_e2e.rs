//! Advanced end-to-end integration tests for `oxssh-server` (`oxsshd`):
//!
//! 1. Default client (`screen_diff: false`, `shell_assist: false`, `nested_passthrough: false`)
//!    receives 100% raw byte-exact PTY passthrough with zero `ScreenDiffFrame`, zero
//!    `ShellAssistPayload`, zero APC stripping, and zero server-side PTY probing.
//! 2. Opt-in double-sided `ScreenDiff`: client sending `ScreenDiffControl { enabled: true,
//!    request_full_resync: true }` receives `OxMessage::ScreenDiffFrame` that decodes via
//!    `oxssh_term::ClientScreenDecoder` to match live PTY output, plus capability-negotiated
//!    opt-in on session open and resume.
//! 3. Opt-in `ShellAssist` + `NestedTerminalPassthrough`: verifies `ShellAssistConfig` +
//!    `ShellHookHello` recent history delivery, strict rejection of untrusted user-owned
//!    `shell_binary_path` (temp script is NEVER executed!), dual-opt-in nested relay gate
//!    (blocked if either outer or inner declines), and grid viewport discovery via
//!    `att.snapshot_terminal()` + `detect_viewport_in_snapshot`.
//! 4. Forward-secret single-use 0-RTT challenge pool end-to-end against `RunningServer`:
//!    1-RTT replenish -> RAM-only server pool (zero disk writes) ->
//!    2-spearhead 0-RTT reconnect -> replay rejected!

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::ServerConfig;
use oxssh_core::{TransportMode, WindowSize};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientChallengeVault, HostKeyPair, HostKeyPolicy, IssuedChallenge,
    KnownHostsStore, MAX_ZERO_RTT_ENVELOPE_BYTES, SERVER_CHALLENGE_VAULT_FILENAME,
};
use oxssh_proto::{OxMessage, ZeroRttIntent};
use oxssh_server::{
    RunningServer, RunningServerOptions, ServerAuthOverrides, decode_shell_assist_payload,
};
use oxssh_session::{DEFAULT_MAX_DECOMPRESSED_BYTES, ScreenDiffChunk};
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, CompletionCandidate,
    NestedViewport, ShellKind, encode_apc_frame, encode_nested_screen_diff, render_discovery_grid,
};
use oxssh_term::ClientScreenDecoder;
use oxssh_transport::{ConnectParams, HandshakeRacer, OxQuicClient, UnifiedAuthConfig};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::time::timeout;

// ============================================================================
// Helpers (Zero Locks)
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

fn base_test_server_config() -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: false,
        print_motd: false,
        ..Default::default()
    };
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

fn make_connect_params(port: u16, username: &str, key: PrivateKey) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

async fn ox_exec_collect(client: &OxQuicClient, cmd: &str) -> (Vec<u8>, i32) {
    let (_sid, _secret, mut session) = client
        .open_session(None, false)
        .await
        .expect("open_session");
    session.request_exec(cmd).await.expect("request_exec");
    session.finish().expect("finish send");

    let mut stdout = Vec::new();
    let mut exit_code = -1;

    timeout(Duration::from_secs(10), async {
        while let Some(msg) = session.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData {
                    is_stderr: false,
                    compressed_zstd,
                    payload,
                    ..
                } => {
                    let bytes = if compressed_zstd {
                        oxssh_session::decompress_output(&payload, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .expect("decompress")
                    } else {
                        payload
                    };
                    stdout.extend_from_slice(&bytes);
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("exec timeout");

    (stdout, exit_code)
}

fn snapshot_all_text(snap: &oxssh_term::ScreenSnapshot) -> String {
    let mut out = String::new();
    for r in 0..snap.rows {
        out.push_str(&snap.row_text(r));
        out.push('\n');
    }
    out
}

// ============================================================================
// Test 1: Default Client (screen_diff=false, shell_assist=false) ->
//         100% Raw Byte-Exact PTY Passthrough, Zero ScreenDiff, Zero Probing
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test1_default_client_raw_pty_passthrough_zero_screendiff_zero_probing() {
    let tmp = TempDirGuard::new("oxsshd-default-raw");
    let host_key = HostKeyPair::generate_ed25519("raw-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // Explicitly verify default client capabilities have opt-in features OFF.
    let params = make_connect_params(port, "alice", user_key);
    assert!(!params.capabilities.screen_diff);
    assert!(!params.capabilities.shell_assist);
    assert!(!params.capabilities.nested_passthrough);

    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect default client")
        .into_ox_quic()
        .unwrap();

    // Server advertises support, intersection keeps opt-in features strictly OFF.
    assert!(!client.capabilities().screen_diff);
    assert!(!client.capabilities().shell_assist);
    assert!(!client.capabilities().nested_passthrough);

    // Prepare a real OXSSH1 APC frame to verify it passes through untouched when dormant.
    let raw_apc = encode_apc_frame(&AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Bash,
        shell_binary_path: None,
        cwd: Some("/".into()),
        prompt_epoch: 1,
        recent_history: vec!["echo secret".into()],
    })
    .unwrap();
    let apc_file = tmp.path().join("apc.bin");
    std::fs::write(&apc_file, &raw_apc).unwrap();

    // Run a PTY process that displays a tempting bash-like prompt, prints the raw APC frame,
    // waits 400ms (well past DEFAULT_IDLE_PROBE_DELAY=150ms) checking if ANY bytes were
    // injected into stdin by probing, and reports CLEAN vs POLLUTED.
    let script = format!(
        "stty -echo raw 2>/dev/null || true; \
         printf 'user@host:~$ '; \
         cat '{}'; \
         if dd bs=1 count=1 iflag=nonblock 2>/dev/null | grep -q .; then \
             printf 'EARLY_POLLUTED\\n'; \
         fi; \
         sleep 0.4; \
         if dd bs=1 count=1 iflag=nonblock 2>/dev/null | grep -q .; then \
             printf 'PROBE_CHECK=POLLUTED\\n'; \
         else \
             printf 'PROBE_CHECK=CLEAN\\n'; \
         fi",
        apc_file.display()
    );

    let (_sid, _sec, mut session) = client.open_session(None, false).await.unwrap();
    session
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .unwrap();
    session.request_exec(&script).await.unwrap();

    let mut raw_output = Vec::new();
    let mut exit_code = -1;

    timeout(Duration::from_secs(10), async {
        while let Some(msg) = session.recv_message().await.expect("recv") {
            match msg {
                OxMessage::SessionData {
                    compressed_zstd,
                    payload,
                    ..
                } => {
                    let bytes = if compressed_zstd {
                        oxssh_session::decompress_output(&payload, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .unwrap()
                    } else {
                        payload
                    };
                    raw_output.extend_from_slice(&bytes);
                }
                OxMessage::ScreenDiffFrame { .. } => {
                    panic!("default client must NEVER receive ScreenDiffFrame!");
                }
                OxMessage::ShellAssistPayload { .. } => {
                    panic!("default client must NEVER receive ShellAssistPayload!");
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("raw PTY session timed out");

    assert_eq!(exit_code, 0);
    let text = String::from_utf8_lossy(&raw_output);
    assert!(
        text.contains("PROBE_CHECK=CLEAN"),
        "server must not inject probe bytes when shell_assist=false; got: {text:?}"
    );
    assert!(
        raw_output.windows(raw_apc.len()).any(|w| w == raw_apc.as_slice()),
        "raw APC bytes must pass through 100% untouched when dormant"
    );

    client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 2: Opt-In Double-Sided ScreenDiff -> Decodes via ClientScreenDecoder
//         to Match PTY Output (Both Dynamic Control & Handshake Capability)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test2_opt_in_screen_diff_decodes_matching_pty_output() {
    let tmp = TempDirGuard::new("oxsshd-screendiff");
    let host_key = HostKeyPair::generate_ed25519("screendiff-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // 2a. Dynamic opt-in via `OxMessage::ScreenDiffControl { enabled: true, request_full_resync: true }`.
    let client = HandshakeRacer::connect(make_connect_params(port, "alice", user_key.clone()))
        .await
        .expect("connect")
        .into_ox_quic()
        .unwrap();

    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let (_sid, _sec, mut session) = client.open_session(None, false).await.unwrap();
    session
        .request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    // Request ScreenDiffControl BEFORE/DURING session launch (and re-trigger full resync live).
    session
        .send_screen_diff_control(true, true)
        .await
        .expect("send ScreenDiffControl");
    session
        .request_exec(
            "printf '\\033[2J\\033[1;1HSCREEN_DIFF_HEADER\\033[2;1HLINE_ALPHA=123\\033[3;1HLINE_BETA=456'; \
             read line; \
             printf '\\033[4;1HAFTER_INPUT=%s' \"$line\"; \
             sleep 0.15",
        )
        .await
        .unwrap();

    let mut decoder = ClientScreenDecoder::new(win);
    let mut saw_full_resync = false;
    let mut frame_count = 0usize;

    timeout(Duration::from_secs(8), async {
        loop {
            let Some(msg) = session.recv_message().await.expect("recv") else {
                panic!("session closed before initial screen converged");
            };
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                        .expect("decode ScreenDiffFrame")
                        .expect("is ScreenDiffFrame");
                    if chunk.full_resync {
                        saw_full_resync = true;
                    }
                    let _ansi = decoder
                        .decode_bytes(&chunk.payload)
                        .expect("ClientScreenDecoder decode_bytes");
                    frame_count += 1;
                    let screen = snapshot_all_text(decoder.snapshot());
                    if screen.contains("SCREEN_DIFF_HEADER")
                        && screen.contains("LINE_ALPHA=123")
                        && screen.contains("LINE_BETA=456")
                    {
                        break;
                    }
                }
                OxMessage::SessionData { .. } => {
                    panic!("must not emit raw SessionData once ScreenDiff is enabled");
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for initial ScreenDiffFrame convergence");

    assert!(saw_full_resync, "expected at least one full_resync frame");
    assert!(frame_count >= 1);

    // Trigger an explicit live full_resync AND send interactive input to verify incremental diff!
    session.send_screen_diff_control(true, true).await.unwrap();
    session
        .send_input(1, b"STEP_TWO_OK\n".to_vec())
        .await
        .unwrap();

    let mut saw_second_resync = false;
    let mut exit_code = -1;
    timeout(Duration::from_secs(8), async {
        while let Some(msg) = session.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                        .expect("decode ScreenDiffFrame")
                        .expect("is ScreenDiffFrame");
                    if chunk.full_resync {
                        saw_second_resync = true;
                    }
                    let _ = decoder
                        .decode_bytes(&chunk.payload)
                        .expect("ClientScreenDecoder decode_bytes");
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for post-input ScreenDiff update");

    assert_eq!(exit_code, 0);
    assert!(saw_second_resync, "live ScreenDiffControl(true, true) must send full_resync");
    let final_screen = snapshot_all_text(decoder.snapshot());
    assert!(
        final_screen.contains("AFTER_INPUT=STEP_TWO_OK"),
        "decoded screen must reflect interactive PTY output, got:\n{final_screen}"
    );
    client.close();

    // 2b. Capability-negotiated opt-in (`Capabilities.screen_diff = true`) across reconnect/resume!
    let mut cap_params = make_connect_params(port, "alice", user_key.clone());
    cap_params.capabilities.screen_diff = true;
    let client2 = HandshakeRacer::connect(cap_params)
        .await
        .expect("connect with screen_diff capability")
        .into_ox_quic()
        .unwrap();
    assert!(client2.capabilities().screen_diff);

    let (sid, sec, mut s1) = client2.open_session(Some("sd-persist".into()), true).await.unwrap();
    s1.request_pty("xterm-256color", win, Vec::new()).await.unwrap();
    s1.request_exec("printf '\\033[2J\\033[1;1HPERSIST_DIFF_BEFORE'; read x; printf '\\033[2;1HPERSIST_DIFF_AFTER=%s' \"$x\"; sleep 0.1")
        .await
        .unwrap();

    let mut dec2 = ClientScreenDecoder::new(win);
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = s1.recv_message().await.expect("recv") {
            if let OxMessage::ScreenDiffFrame { .. } = msg {
                let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                    .unwrap()
                    .unwrap();
                let _ = dec2.decode_bytes(&chunk.payload).unwrap();
                if snapshot_all_text(dec2.snapshot()).contains("PERSIST_DIFF_BEFORE") {
                    break;
                }
            }
        }
    })
    .await
    .expect("waiting for initial cap-negotiated ScreenDiff");

    drop(s1);
    client2.close();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Reconnect with `screen_diff = true` and resume: server MUST automatically push a full_resync!
    let mut cap_params2 = make_connect_params(port, "alice", user_key);
    cap_params2.capabilities.screen_diff = true;
    let client3 = HandshakeRacer::connect(cap_params2)
        .await
        .expect("reconnect with screen_diff capability")
        .into_ox_quic()
        .unwrap();

    let (_info, mut s2) = client3.resume_session(sid, sec, 0).await.expect("resume");
    let mut dec3 = ClientScreenDecoder::new(win);
    let mut resumed_full_resync = false;
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = s2.recv_message().await.expect("recv") {
            if let OxMessage::ScreenDiffFrame { .. } = msg {
                let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                    .unwrap()
                    .unwrap();
                if chunk.full_resync {
                    resumed_full_resync = true;
                }
                let _ = dec3.decode_bytes(&chunk.payload).unwrap();
                if snapshot_all_text(dec3.snapshot()).contains("PERSIST_DIFF_BEFORE") {
                    break;
                }
            }
        }
    })
    .await
    .expect("waiting for resumed ScreenDiff full_resync");
    assert!(
        resumed_full_resync,
        "resuming a PTY session with screen_diff=true must send full_resync"
    );

    s2.send_input(1, b"RESUMED_OK\n".to_vec()).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = s2.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                        .unwrap()
                        .unwrap();
                    let _ = dec3.decode_bytes(&chunk.payload).unwrap();
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("waiting for resumed session exit");
    assert!(snapshot_all_text(dec3.snapshot()).contains("PERSIST_DIFF_AFTER=RESUMED_OK"));

    client3.close();
    server.shutdown().await;
}

// ============================================================================
// Test 3: Opt-In ShellAssist + Untrusted Binary Rejection +
//         Dual Opt-In NestedTerminalPassthrough & Viewport Discovery
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test3_opt_in_shell_assist_hook_trust_gate_and_nested_dual_opt_in() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("oxsshd-shell-assist");
    let host_key = HostKeyPair::generate_ed25519("assist-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // Create a malicious user-owned executable named `bash` in a temp directory!
    // Even though its basename is allowlisted (`bash`), it is NOT root-owned and lives under /tmp,
    // so `verify_trusted_shell_binary` MUST reject it and NEVER execute it.
    let canary_path = tmp.path().join("UNTRUSTED_EXECUTED.canary");
    let fake_bash = tmp.path().join("bash");
    std::fs::write(
        &fake_bash,
        format!("#!/bin/sh\necho PWNED > '{}'\n", canary_path.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_bash, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 3a. ShellAssistConfig(enabled=true, nested_passthrough=false):
    //     - ShellHookHello delivers recent history via ShellAssistPayload,
    //     - Untrusted fake `bash` path is rejected and NEVER executed,
    //     - Nested ClientBeacon + NestedScreenDiff is BLOCKED because outer opted OUT of nested relay!
    let client = HandshakeRacer::connect(make_connect_params(port, "alice", user_key.clone()))
        .await
        .expect("connect")
        .into_ox_quic()
        .unwrap();

    let hook_frame = encode_apc_frame(&AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Bash,
        shell_binary_path: Some(fake_bash.display().to_string()),
        cwd: Some(tmp.path().display().to_string()),
        prompt_epoch: 7,
        recent_history: vec![
            "echo alpha".into(),
            "git status".into(),
            "cargo test".into(),
        ],
    })
    .unwrap();
    let blocked_beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 777,
        advertised_cols: 40,
        advertised_rows: 10,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let blocked_diff = encode_apc_frame(&encode_nested_screen_diff(
        0,
        NestedViewport::full(40, 10),
        1,
        true,
        b"SHOULD_NOT_RELAY",
    ))
    .unwrap();

    let mut payload_3a = Vec::new();
    payload_3a.extend_from_slice(b"CLEAN_BEFORE");
    payload_3a.extend_from_slice(&hook_frame);
    payload_3a.extend_from_slice(&blocked_beacon);
    payload_3a.extend_from_slice(&blocked_diff);
    payload_3a.extend_from_slice(b"CLEAN_AFTER\n");
    let f3a = tmp.path().join("stream_3a.bin");
    std::fs::write(&f3a, &payload_3a).unwrap();

    let ack_capture_3a = tmp.path().join("ack_3a.bin");
    let cmd_3a = format!(
        "stty -echo raw 2>/dev/null || true; \
         cat '{}'; \
         sleep 0.25; \
         dd bs=4096 count=1 iflag=nonblock of='{}' 2>/dev/null || true",
        f3a.display(),
        ack_capture_3a.display()
    );

    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let (_sid, _sec, mut sess_a) = client.open_session(None, false).await.unwrap();
    sess_a.request_pty("xterm-256color", win, Vec::new()).await.unwrap();
    sess_a
        .send_shell_assist_config(true, false, 500)
        .await
        .unwrap();
    sess_a.request_exec(&cmd_3a).await.unwrap();

    // Also fire a prefetch request while only the untrusted binary was advertised -> still NEVER runs it!
    sess_a
        .send_shell_assist_prefetch("git".into(), false, 10, 2)
        .await
        .unwrap();

    let mut clean_3a = Vec::new();
    let mut assist_msgs_3a = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = sess_a.recv_message().await.expect("recv") {
            match msg {
                OxMessage::SessionData {
                    compressed_zstd,
                    payload,
                    ..
                } => {
                    let bytes = if compressed_zstd {
                        oxssh_session::decompress_output(&payload, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .unwrap()
                    } else {
                        payload
                    };
                    clean_3a.extend_from_slice(&bytes);
                }
                OxMessage::ShellAssistPayload { .. } => {
                    let decoded = decode_shell_assist_payload(&msg)
                        .expect("decode payload")
                        .expect("is payload");
                    assist_msgs_3a.push(decoded);
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("3a timed out");

    // 1. Recent history from ShellHookHello delivered immediately upstream!
    assert!(
        assist_msgs_3a.iter().any(|m| matches!(
            m,
            AnsiExtMessage::HistorySync { epoch: 7, entries, incremental: true, .. }
                if entries == &vec!["echo alpha".to_owned(), "git status".to_owned(), "cargo test".to_owned()]
        )),
        "expected lightweight HistorySync from ShellHookHello, got: {assist_msgs_3a:?}"
    );
    // 2. APC frames stripped from clean terminal output.
    let clean_text = String::from_utf8_lossy(&clean_3a);
    assert!(clean_text.contains("CLEAN_BEFORE"));
    assert!(clean_text.contains("CLEAN_AFTER"));
    assert!(
        !clean_text.contains("OXSSH1;"),
        "APC frames must be stripped when ShellAssist is enabled"
    );
    // 3. Malicious temp `bash` was NEVER executed!
    assert!(
        !canary_path.exists(),
        "SECURITY VIOLATION: untrusted temp shell_binary_path was executed!"
    );
    // 4. NestedScreenDiff was BLOCKED because outer `nested_passthrough` == false!
    assert!(
        !assist_msgs_3a
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::NestedScreenDiff { .. })),
        "NestedScreenDiff must NOT relay when outer nested_passthrough=false"
    );
    // 5. Inner PTY received `ServerAck { outer_opt_in: false, request_grid_probe: false }`.
    let ack_bytes = std::fs::read(&ack_capture_3a).unwrap_or_default();
    let mut ack_parser = AnsiExtStreamParser::new(true);
    let (_, ack_msgs) = ack_parser.feed(&ack_bytes);
    assert!(
        ack_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ServerAck {
                session_nonce: 777,
                outer_opt_in: false,
                request_grid_probe: false,
                ..
            }
        )),
        "expected ServerAck(outer_opt_in=false) in inner PTY, got: {ack_msgs:?}"
    );

    // 3b. Dual Opt-In Nested Relay:
    //     First inner opts OUT -> blocked; then inner opts IN alongside outer opt-in ->
    //     ServerAck(request_grid_probe=true, is_tmux_suspected=true) -> GridProbe ->
    //     ViewportResolved via `snapshot_terminal()` + `detect_viewport_in_snapshot` ->
    //     HistorySync + CompletionCacheUpdate + NestedScreenDiff relayed upstream!
    let beacon_declined = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 100,
        advertised_cols: 40,
        advertised_rows: 10,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    })
    .unwrap();
    let declined_diff = encode_apc_frame(&encode_nested_screen_diff(
        0,
        NestedViewport::full(40, 10),
        1,
        true,
        b"INNER_OPTED_OUT",
    ))
    .unwrap();

    let beacon_accepted = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 202,
        advertised_cols: 40,
        advertised_rows: 10,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let grid_begin = encode_apc_frame(&AnsiExtMessage::GridProbeBegin {
        session_nonce: 202,
        probe_id: 0x1234_5678,
        cols: 40,
        rows: 10,
    })
    .unwrap();
    let grid_bytes = render_discovery_grid(0x1234_5678, 40, 10);
    let grid_end = encode_apc_frame(&AnsiExtMessage::GridProbeEnd {
        session_nonce: 202,
        probe_id: 0x1234_5678,
    })
    .unwrap();
    let relayed_hist = encode_apc_frame(&AnsiExtMessage::HistorySync {
        epoch: 9,
        total_available: 1,
        entries: vec!["nested-cmd".into()],
        incremental: false,
    })
    .unwrap();
    let relayed_comp = encode_apc_frame(&AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![CompletionCandidate::new("status")],
        exhausted: false,
    })
    .unwrap();
    let relayed_diff = encode_apc_frame(&encode_nested_screen_diff(
        0,
        NestedViewport::full(40, 10),
        42,
        false,
        b"NESTED_DIFF_OK",
    ))
    .unwrap();

    let f_decline = tmp.path().join("decline.bin");
    let mut decline_buf = Vec::new();
    decline_buf.extend_from_slice(&beacon_declined);
    decline_buf.extend_from_slice(&declined_diff);
    std::fs::write(&f_decline, &decline_buf).unwrap();

    let f_accept_1 = tmp.path().join("accept_1.bin");
    let mut a1_buf = Vec::new();
    a1_buf.extend_from_slice(&beacon_accepted);
    a1_buf.extend_from_slice(&grid_begin);
    a1_buf.extend_from_slice(&grid_bytes);
    a1_buf.extend_from_slice(&grid_end);
    std::fs::write(&f_accept_1, &a1_buf).unwrap();

    let f_accept_2 = tmp.path().join("accept_2.bin");
    let mut a2_buf = Vec::new();
    a2_buf.extend_from_slice(&relayed_hist);
    a2_buf.extend_from_slice(&relayed_comp);
    a2_buf.extend_from_slice(&relayed_diff);
    std::fs::write(&f_accept_2, &a2_buf).unwrap();

    let ack_capture_3b = tmp.path().join("ack_3b.bin");
    let cmd_3b = format!(
        "stty -echo raw 2>/dev/null || true; \
         cat '{}'; \
         sleep 0.1; \
         cat '{}'; \
         sleep 0.15; \
         cat '{}'; \
         sleep 0.15; \
         dd bs=8192 count=1 iflag=nonblock of='{}' 2>/dev/null || true",
        f_decline.display(),
        f_accept_1.display(),
        f_accept_2.display(),
        ack_capture_3b.display()
    );

    let (_sid, _sec, mut sess_b) = client.open_session(None, false).await.unwrap();
    sess_b.request_pty("xterm-256color", win, Vec::new()).await.unwrap();
    sess_b
        .send_shell_assist_config(true, true, 500)
        .await
        .unwrap();
    sess_b.request_exec(&cmd_3b).await.unwrap();

    let mut assist_msgs_3b = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = sess_b.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ShellAssistPayload { .. } => {
                    let decoded = decode_shell_assist_payload(&msg)
                        .expect("decode payload")
                        .expect("is payload");
                    assist_msgs_3b.push(decoded);
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("3b timed out");

    // Inner-declined diff (generation 1) MUST NOT have been relayed!
    assert!(
        !assist_msgs_3b
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::NestedScreenDiff { generation: 1, .. })),
        "NestedScreenDiff from inner with nested_passthrough_opt_in=false must be blocked"
    );

    // Dual-opted-in ViewportResolved MUST have been discovered via snapshot_terminal()!
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ViewportResolved {
                session_nonce: 202,
                viewport: NestedViewport {
                    col: 0,
                    row: 0,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                }
            }
        )),
        "expected ViewportResolved(0,0,40,10,full_screen=false) upstream, got: {assist_msgs_3b:?}"
    );

    // Dual-opted-in HistorySync, CompletionCacheUpdate, and NestedScreenDiff MUST relay upstream!
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::HistorySync { epoch: 9, entries, .. } if entries == &vec!["nested-cmd".to_owned()]
        )),
        "expected nested HistorySync upstream, got: {assist_msgs_3b:?}"
    );
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::CompletionCacheUpdate { prefix, candidates, .. }
                if prefix == "git " && candidates.iter().any(|c| c.text == "status")
        )),
        "expected nested CompletionCacheUpdate upstream, got: {assist_msgs_3b:?}"
    );
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::NestedScreenDiff {
                hop_depth: 1,
                generation: 42,
                viewport: NestedViewport {
                    col: 0,
                    row: 0,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                },
                ..
            }
        )),
        "expected composed NestedScreenDiff(hop_depth=1, generation=42) upstream, got: {assist_msgs_3b:?}"
    );

    // Inner PTY received ServerAck(is_tmux_suspected=true, request_grid_probe=true) AND ViewportResolved!
    let inner_bytes = std::fs::read(&ack_capture_3b).unwrap_or_default();
    let mut inner_parser = AnsiExtStreamParser::new(true);
    let (_, inner_msgs) = inner_parser.feed(&inner_bytes);
    assert!(
        inner_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ServerAck {
                session_nonce: 202,
                outer_opt_in: true,
                is_tmux_suspected: true,
                request_grid_probe: true,
                ..
            }
        )),
        "expected ServerAck(202, tmux=true, probe=true) in inner PTY, got: {inner_msgs:?}"
    );
    assert!(
        inner_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ViewportResolved {
                session_nonce: 202,
                viewport: NestedViewport {
                    col: 0,
                    row: 0,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                }
            }
        )),
        "expected ViewportResolved(202) sent back to inner PTY, got: {inner_msgs:?}"
    );

    client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 4: Forward-Secret 0-RTT Challenge Pool End-to-End Against RunningServer
//         (1-RTT Replenish -> 2-Spearhead 0-RTT Reconnect -> Replay Rejected!)
// ============================================================================

#[tokio::test]
async fn test4_forward_secret_zero_rtt_challenge_pool_spearhead_and_replay_rejection() {
    let tmp = TempDirGuard::new("oxsshd-fs-0rtt");
    let host_key = HostKeyPair::generate_ed25519("fs-0rtt-host").unwrap();
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.zero_rtt_sibling_window_ms = 600;
    cfg.zero_rtt_challenge_pool_size = 8;

    let server = RunningServer::start(make_server_options(
        cfg,
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server with forward-secret challenge pool");
    let port = server.local_addr().port();

    // 1. Initial 1-RTT connection + replenish single-use challenges into sealed ClientChallengeVault.
    let client1 = HandshakeRacer::connect(make_connect_params(port, "alice", user_key.clone()))
        .await
        .expect("1-RTT connect")
        .into_ox_quic()
        .unwrap();
    let server_x25519_pub = client1
        .server_x25519_pub()
        .expect("server must return server_x25519_pub");

    let client_vault_dir = tmp.path().join("client-vault");
    std::fs::create_dir_all(&client_vault_dir).unwrap();
    let mut vault =
        ClientChallengeVault::open_default(&client_vault_dir).expect("open client vault");
    let device_binding = vault.device_binding_for_host(&host_fp);

    let (replenish_fp, wire_challenges) = client1
        .request_zero_rtt_challenges(device_binding, 4)
        .await
        .expect("request_zero_rtt_challenges");
    assert_eq!(replenish_fp, host_fp);
    assert_eq!(wire_challenges.len(), 4);

    // Server pool MUST stay strictly RAM-only (never writes ephemeral keys to CoW SSD blocks/snapshots).
    let server_vault_file = tmp.path().join("data").join(SERVER_CHALLENGE_VAULT_FILENAME);
    assert!(
        !server_vault_file.exists(),
        "server challenge vault must stay RAM-only and NOT exist at {}",
        server_vault_file.display()
    );
    let stats_after_issue = server.challenge_pool().stats().await.unwrap();
    assert_eq!(stats_after_issue.unused_count, 4);
    assert_eq!(stats_after_issue.total_issued, 4);

    // Encrypt challenges to the client's Ed25519 public key inside the sealed vault!
    let client_ed25519_pub = user_key
        .public_key()
        .key_data()
        .ed25519()
        .expect("ed25519 pubkey")
        .0;
    let issued: Vec<IssuedChallenge> = wire_challenges.into_iter().map(Into::into).collect();
    vault
        .store_challenges_encrypted_ed25519(&host_fp, server_x25519_pub, issued, &client_ed25519_pub, 16)
        .expect("store encrypted challenges");
    assert_eq!(vault.unused_count(&host_fp), 4);

    client1.close();

    // 2. Pop ONE single-use challenge and seal 2 unlinkable parallel spearhead envelopes!
    let intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: None,
        pty: None,
    };
    let batch = vault
        .pop_and_seal_spearheads_with_key(&host_fp, "alice", &intent, 2, &user_key)
        .expect("pop_and_seal_spearheads_with_key")
        .expect("challenge available");
    assert_eq!(batch.envelopes.len(), 2);
    assert_eq!(batch.remaining_challenges, 3);
    assert_ne!(
        batch.envelopes[0], batch.envelopes[1],
        "parallel spearheads must be cryptographically unlinkable"
    );
    for env in &batch.envelopes {
        assert!(
            env.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES,
            "envelope {} B exceeds {MAX_ZERO_RTT_ENVELOPE_BYTES} B UDP budget",
            env.len()
        );
    }

    // Reconnect using PURE 2-spearhead forward-secret 0-RTT (all 1-RTT fallback auth disabled!).
    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;

    let mut p_0rtt = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_0rtt.connect_host = Some("127.0.0.1".to_owned());
    p_0rtt.transport_mode = TransportMode::Quic;
    p_0rtt.host_key_policy = HostKeyPolicy::AcceptNew;
    p_0rtt.handshake_id = Some(batch.handshake_id);
    p_0rtt.forward_secret_zero_rtt_envelopes = Some(batch.envelopes.clone());

    let client_0rtt = HandshakeRacer::connect(p_0rtt)
        .await
        .expect("2-spearhead forward-secret 0-RTT reconnect must succeed")
        .into_ox_quic()
        .unwrap();

    // Verify the 0-RTT authenticated connection can execute real commands!
    let (out, code) = ox_exec_collect(&client_0rtt, "printf 'fs-0rtt-ok'").await;
    assert_eq!(out, b"fs-0rtt-ok");
    assert_eq!(code, 0);
    client_0rtt.close();

    // 3. Immediate replay of the EXACT same spearhead envelopes MUST BE REJECTED!
    let mut p_replay = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_replay.connect_host = Some("127.0.0.1".to_owned());
    p_replay.transport_mode = TransportMode::Quic;
    p_replay.host_key_policy = HostKeyPolicy::AcceptNew;
    p_replay.handshake_id = Some(batch.handshake_id);
    p_replay.forward_secret_zero_rtt_envelopes = Some(batch.envelopes.clone());

    let replay_res = HandshakeRacer::connect(p_replay).await;
    assert!(
        replay_res.is_err(),
        "replaying already-used forward-secret 0-RTT spearheads MUST be rejected!"
    );

    // Wait past `sibling_window` (600ms + sweep) so the claimed challenge is permanently zeroized & burned!
    tokio::time::sleep(Duration::from_millis(950)).await;
    let stats_after_burn = server.challenge_pool().stats().await.unwrap();
    assert_eq!(stats_after_burn.unused_count, 3);
    assert_eq!(stats_after_burn.claimed_count, 0);
    assert!(
        stats_after_burn.total_burned >= 1,
        "claimed challenge must be burned after sibling_window"
    );

    // Replaying after burn MUST STILL BE REJECTED!
    let mut p_post_burn = ConnectParams::new("localhost", port, pure_0rtt_auth);
    p_post_burn.connect_host = Some("127.0.0.1".to_owned());
    p_post_burn.transport_mode = TransportMode::Quic;
    p_post_burn.host_key_policy = HostKeyPolicy::AcceptNew;
    p_post_burn.handshake_id = Some(batch.handshake_id);
    p_post_burn.forward_secret_zero_rtt_envelopes = Some(batch.envelopes);

    let post_burn_res = HandshakeRacer::connect(p_post_burn).await;
    assert!(
        post_burn_res.is_err(),
        "post-burn replay MUST be rejected!"
    );

    server.shutdown().await;
}
