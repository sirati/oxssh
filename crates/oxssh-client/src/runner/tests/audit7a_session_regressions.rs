//! Regression tests for Audit 7A findings #1, #4, and #5 in `oxssh-client`.

use std::net::{Ipv4Addr, SocketAddr};

use oxssh_core::{ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, PrivateKey};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, OxQuicClient,
    OxQuicServerConfig, OxServerAuth, OxServerEvent, UnifiedAuthConfig,
};

use super::audit_regressions::make_audit_opts;
use super::*;

async fn start_ox_server<F, Fut>(
    handler: F,
) -> (DualServer, tokio::task::JoinHandle<()>, ConnectParams)
where
    F: Fn(quinn::SendStream, quinn::RecvStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit7a-runner").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let mut ox_cfg =
        OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();
    let handler = Arc::new(handler);
    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen { mut send, mut recv, .. } = ev {
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x7a; 16]),
                            resume_secret: ResumeSecret([0x7b; 32]),
                        },
                    )
                    .await;
                    let _ = read_message(&mut recv).await;
                    h(send, recv).await;
                });
            }
        }
    });
    let mut params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key),
    );
    params.connect_host = Some("127.0.0.1".into());
    params.transport_mode = TransportMode::Quic;
    params.host_key_policy = HostKeyPolicy::AcceptNew;
    params.known_hosts = KnownHostsStore::default();
    (server, driver, params)
}

async fn connect_and_open(
    params: &ConnectParams,
    persist: bool,
) -> (OxQuicClient, SessionId, ResumeSecret, OxSessionStream) {
    let client = HandshakeRacer::connect(params.clone())
        .await
        .expect("connect")
        .into_ox_quic()
        .expect("ox_quic");
    let (sid, secret, mut stream) = client.open_session(None, persist).await.expect("open_session");
    stream.request_exec("audit7a").await.expect("request_exec");
    (client, sid, secret, stream)
}

async fn drive_persistent_case(
    params: &ConnectParams,
    stdin_chunks: Vec<StdinChunk>,
    close_stdin_sender: bool,
) -> (Result<OxIoOutcome>, bool) {
    let (client, sid, secret, stream) = connect_and_open(params, true).await;
    let mut opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    opts.allocate_pty = false;
    opts.command = Some("audit7a".into());
    opts.persist_session = true;
    let mut enhance = InteractiveEnhanceState::new(&opts, WindowSize::default());
    let forward_registry = ForwardRegistryActor::spawn(
        crate::forwards::ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );
    let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(32);
    let feeder = tokio::spawn(async move {
        for chunk in stdin_chunks {
            if stdin_tx.send(chunk).await.is_err() {
                break;
            }
        }
        if !close_stdin_sender {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let (mut stdin_rx, mut resize_rx) = (Some(stdin_rx_inner), None);
    let mut escape_proc = EscapeProcessor::new(EscapeChar::None);
    let (mut last_acked_offset, mut next_input_seq, mut stdin_eof_sent) = (0u64, 1u64, false);
    let (mut recent_inputs, mut current_handoff) = (RecentInputBuffer::default(), None);
    let (handoff_watch_tx, handoff_watch_rx) = watch::channel(None);
    let (mut bytes_sent, mut bytes_received) = (0u64, 0u64);
    let res = tokio::time::timeout(
        Duration::from_secs(10),
        drive_ox_session_once(
            &client, sid, &secret, params, &[], stream, &opts, &forward_registry, &mut enhance,
            &mut stdin_rx, None, &mut resize_rx, &mut escape_proc, &mut last_acked_offset,
            &mut next_input_seq, &mut stdin_eof_sent, &mut recent_inputs, &mut current_handoff,
            &handoff_watch_tx, handoff_watch_rx, &mut bytes_sent, &mut bytes_received,
        ),
    )
    .await
    .expect("drive_ox_session_once timeout");
    feeder.abort();
    let _ = forward_registry.shutdown().await;
    client.close();
    (res, stdin_eof_sent)
}

#[tokio::test]
async fn audit7a_1_idle_and_fin_first_persistent_sessions_reconnect_and_preserve_eof_state() {
    // 1a. Idle persistent session: peer sends STOP_SENDING(0) + FIN without ExitStatus.
    let (srv1, drv1, p1) = start_ox_server(|mut send, recv| async move {
        drop(recv);
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
    })
    .await;
    let (res1, eof1) = drive_persistent_case(&p1, Vec::new(), false).await;
    assert!(matches!(res1, Ok(OxIoOutcome::ReconnectNeeded { .. })), "idle peer stop+FIN must reconnect");
    assert!(!eof1, "idle peer stop must not leave stdin_eof_sent=true");
    drv1.abort();
    srv1.shutdown().await;

    // 1b. Active session where server FIN arrives ahead of STOP_SENDING(0).
    let (srv2, drv2, p2) = start_ox_server(|mut send, recv| async move {
        let _ = send.finish();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(recv);
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
    })
    .await;
    let (res2, eof2) = drive_persistent_case(&p2, vec![StdinChunk::Data(b"hi".to_vec())], false).await;
    assert!(matches!(res2, Ok(OxIoOutcome::ReconnectNeeded { .. })), "FIN ahead of STOP_SENDING must reconnect");
    assert!(!eof2, "active session without local EOF must keep stdin_eof_sent=false");

    // 1c. Genuine local EOF MUST stay stdin_eof_sent=true across ReconnectNeeded.
    let (res3, eof3) = drive_persistent_case(&p2, vec![StdinChunk::Eof], true).await;
    assert!(matches!(res3, Ok(OxIoOutcome::ReconnectNeeded { .. })));
    assert!(eof3, "genuine user EOF must stay true across reconnect");
    drv2.abort();
    srv2.shutdown().await;
}

#[tokio::test]
async fn audit7a_4_backpressured_input_does_not_timeout_with_short_write_timeout() {
    let (done_tx, mut done_rx) = mpsc::channel::<(usize, u64)>(1);
    let (srv, drv, params) = start_ox_server(move |mut send, mut recv| {
        let done_tx = done_tx.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(220)).await;
            let (mut total_bytes, mut last_seq) = (0usize, 0u64);
            while let Ok(msg) = read_message(&mut recv).await {
                if let OxMessage::SessionInput { seq, payload } = msg {
                    last_seq = seq;
                    total_bytes += payload.len();
                }
            }
            let _ = done_tx.send((total_bytes, last_seq)).await;
            let _ = send.finish();
        }
    })
    .await;
    let (client, _, _, stream) = connect_and_open(&params, false).await;
    let (writer, _reader) = stream.split();
    let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(16);
    let (write_tx, _stopped) = spawn_session_writer(
        writer, client.connection().clone(), event_tx, Duration::from_millis(50),
    );
    for seq in 1..=48u64 {
        write_tx
            .send(SessionWriteCmd::Input { seq, payload: vec![b'B'; 64 * 1024] })
            .await
            .unwrap();
    }
    write_tx.send(SessionWriteCmd::Finish).await.unwrap();
    let (bytes, last_seq) = tokio::time::timeout(Duration::from_secs(10), done_rx.recv())
        .await
        .expect("backpressured input timeout")
        .expect("server received all input");
    assert_eq!((bytes, last_seq), (48 * 64 * 1024, 48));
    assert!(event_rx.try_recv().is_err(), "flow-controlled Input must not emit WriteFailed");
    client.close();
    drv.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn audit7a_5_nonzero_stop_sending_fails_and_writer_closed_drain_never_drops_output() {
    let (srv, drv, params) = start_ox_server(|mut send, mut recv| async move {
        let _ = recv.stop(quinn::VarInt::from_u32(1));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = send.finish();
    })
    .await;
    for send_input in [false, true] {
        let (client, _, _, stream) = connect_and_open(&params, false).await;
        let (writer, _reader) = stream.split();
        let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(16);
        let (write_tx, stopped) = spawn_session_writer(
            writer, client.connection().clone(), event_tx, Duration::from_secs(5),
        );
        if send_input {
            let _ = write_tx
                .send(SessionWriteCmd::Input { seq: 1, payload: vec![b'X'; 4096] })
                .await;
        }
        let ev = tokio::time::timeout(Duration::from_secs(5), event_rx.recv())
            .await
            .expect("writer event timeout")
            .expect("writer event");
        assert!(
            matches!(ev, OxSessionEvent::WriteFailed(ref e) if OxSessionWriter::stopped_by_peer_code(e) == Some(quinn::VarInt::from_u32(1))),
            "non-zero STOP_SENDING(1) must emit WriteFailed (send_input={send_input})"
        );
        assert!(!stopped.load(Ordering::Acquire));
        client.close();
    }

    let (client, sid, _, stream) = connect_and_open(&params, false).await;
    drop(stream);
    let mut opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    opts.allocate_pty = false;
    opts.persist_session = false;
    let mut enhance = InteractiveEnhanceState::new(&opts, WindowSize::default());
    let forward_registry = ForwardRegistryActor::spawn(
        crate::forwards::ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );
    let (writer_tx, writer_rx) = mpsc::channel::<SessionWriteCmd>(4);
    drop(writer_rx);
    let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(8);
    let writer_stopped = AtomicBool::new(true);
    let mut escape_proc = EscapeProcessor::new(EscapeChar::None);
    let (mut last_acked, mut next_seq, mut stdin_eof) = (0u64, 1u64, false);
    let (mut recent, mut handoff) = (RecentInputBuffer::default(), None);
    let (handoff_tx, _handoff_rx) = watch::channel(None);
    let (mut tx_b, mut rx_b) = (0u64, 0u64);
    let mut state = LiveSessionIo {
        client: &client, session_id: sid, jump_specs: &[], opts: &opts,
        forward_registry: &forward_registry, enhance: &mut enhance, escape_ctrl: None,
        escape_proc: &mut escape_proc, last_acked_offset: &mut last_acked,
        next_input_seq: &mut next_seq, stdin_eof_sent: &mut stdin_eof,
        recent_inputs: &mut recent, current_handoff: &mut handoff,
        handoff_watch_tx: &handoff_tx, bytes_sent: &mut tx_b, bytes_received: &mut rx_b,
        writer_tx: &writer_tx, event_tx: &event_tx, pending_tab_gen: 0,
        pending_writes: VecDeque::new(), last_sent_ack: 0, flaky_rx: client.flaky_metrics(),
        pending_keyboard: VecDeque::new(), chaff_tx: None, last_logged_redundancy: 1,
        last_logged_high_loss: false, watch_auto_screen_diff: false,
        allow_tcp_qmux_failover: false, writer_stopped: &writer_stopped,
        writer_stopped_by_peer: false, peer_stopped_forced_eof: false,
    };
    event_tx.send(OxSessionEvent::WriterStoppedByPeer).await.unwrap();
    assert!(handle_writer_closed(&mut state, &mut event_rx).unwrap().is_none());
    assert!(state.writer_stopped_by_peer);
    let data = OxMessage::SessionData {
        offset: 0, is_stderr: false, compressed_zstd: false, payload: b"unread".to_vec(),
    };
    assert!(handle_session_message(&mut state, &mut event_rx, Ok(Some(data))).unwrap().is_none());
    assert_eq!(*state.bytes_received, 6);
    let exit = handle_session_message(&mut state, &mut event_rx, Ok(Some(OxMessage::ExitStatus { code: 7 }))).unwrap();
    assert!(matches!(exit, Some(OxIoOutcome::Exited(7))));

    let _ = forward_registry.shutdown().await;
    client.close();
    drv.abort();
    srv.shutdown().await;
}
