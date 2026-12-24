use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};

use oxssh_core::{ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, PrivateKey};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig,
    OxServerAuth, OxServerEvent, UnifiedAuthConfig,
};

use super::audit_regressions::make_audit_opts;
use super::*;

#[derive(Clone, Copy)]
enum PeerMode {
    CountAcksThenExit,
    DropRecvThenExit7,
    DropRecvThenFinWithoutExit,
}

async fn run_drive_once_scenario(
    persist_session: bool,
    mode: PeerMode,
) -> (Result<OxIoOutcome>, bool, usize) {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("runner-halfclose").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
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
    let acks_seen = Arc::new(AtomicUsize::new(0));
    let acks_srv = Arc::clone(&acks_seen);

    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send, mut recv, ..
            } = ev
            {
                let acks_c = Arc::clone(&acks_srv);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x77; 16]),
                            resume_secret: ResumeSecret([0x88; 32]),
                        },
                    )
                    .await;
                    let _ = read_message(&mut recv).await;
                    match mode {
                        PeerMode::CountAcksThenExit => {
                            let reader = tokio::spawn(async move {
                                while let Ok(msg) = read_message(&mut recv).await {
                                    if matches!(msg, OxMessage::SessionAck { .. }) {
                                        acks_c.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            });
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: vec![b'A'; 16 * 1024],
                                },
                            )
                            .await;
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                            let _ = send.finish();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                            reader.abort();
                        }
                        PeerMode::DropRecvThenExit7 => {
                            drop(recv);
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: b"tail".to_vec(),
                                },
                            )
                            .await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 7 }).await;
                            let _ = send.finish();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                        }
                        PeerMode::DropRecvThenFinWithoutExit => {
                            drop(recv);
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            let _ = send.finish();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                        }
                    }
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
    let client = HandshakeRacer::connect(params.clone())
        .await
        .expect("connect")
        .into_ox_quic()
        .expect("ox_quic");
    let (sid, secret, mut stream) = client
        .open_session(None, persist_session)
        .await
        .expect("open_session");
    stream.request_exec("test").await.expect("request_exec");

    let mut opts = make_audit_opts(
        ScreenDiffMode::No,
        PredictiveEchoConfigMode::No,
        false,
        false,
    );
    opts.allocate_pty = false;
    opts.command = Some("test".into());
    opts.persist_session = persist_session;
    let mut enhance = InteractiveEnhanceState::new(&opts, WindowSize::default());
    let forward_registry = ForwardRegistryActor::spawn(
        crate::forwards::ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );

    let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(64);
    let feeder = tokio::spawn(async move {
        for _ in 0..32 {
            if stdin_tx
                .send(StdinChunk::Data(vec![b'x'; 1024]))
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Keep sender alive (no local EOF!).
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let mut stdin_rx = Some(stdin_rx_inner);
    let mut resize_rx = None;
    let mut escape_proc = EscapeProcessor::new(EscapeChar::None);
    let mut last_acked_offset = 0u64;
    let mut next_input_seq = 1u64;
    let mut stdin_eof_sent = false;
    let mut recent_inputs = RecentInputBuffer::default();
    let mut current_handoff = None;
    let (handoff_watch_tx, handoff_watch_rx) = watch::channel(None);
    let mut bytes_sent = 0u64;
    let mut bytes_received = 0u64;

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        drive_ox_session_once(
            &client,
            sid,
            &secret,
            &params,
            &[],
            stream,
            &opts,
            &forward_registry,
            &mut enhance,
            &mut stdin_rx,
            None,
            &mut resize_rx,
            &mut escape_proc,
            &mut last_acked_offset,
            &mut next_input_seq,
            &mut stdin_eof_sent,
            &mut recent_inputs,
            &mut current_handoff,
            &handoff_watch_tx,
            handoff_watch_rx,
            &mut bytes_sent,
            &mut bytes_received,
        ),
    )
    .await
    .expect("drive_ox_session_once timeout");

    feeder.abort();
    let _ = forward_registry.shutdown().await;
    client.close();
    driver.abort();
    server.shutdown().await;
    (res, stdin_eof_sent, acks_seen.load(Ordering::Relaxed))
}

#[tokio::test]
async fn ephemeral_session_skips_acks_while_persistent_sends_acks() {
    let (res_eph, _, acks_eph) =
        run_drive_once_scenario(false, PeerMode::CountAcksThenExit).await;
    assert!(matches!(res_eph, Ok(OxIoOutcome::Exited(0))));
    assert_eq!(acks_eph, 0, "ephemeral session must never send SessionAck");

    let (res_per, _, acks_per) =
        run_drive_once_scenario(true, PeerMode::CountAcksThenExit).await;
    assert!(matches!(res_per, Ok(OxIoOutcome::Exited(0))));
    assert!(acks_per >= 1, "persistent session must still send SessionAck");
}

#[tokio::test]
async fn persistent_session_peer_stop_exits_on_exit_status_and_reconnects_on_fin_without_exit() {
    let (res_exit, _, _) = run_drive_once_scenario(true, PeerMode::DropRecvThenExit7).await;
    assert!(
        matches!(res_exit, Ok(OxIoOutcome::Exited(7))),
        "expected Exited(7) after WriterStoppedByPeer + ExitStatus(7)"
    );

    let (res_fin, stdin_eof_after, _) =
        run_drive_once_scenario(true, PeerMode::DropRecvThenFinWithoutExit).await;
    assert!(
        matches!(res_fin, Ok(OxIoOutcome::ReconnectNeeded { .. })),
        "expected ReconnectNeeded when persistent stream closes without ExitStatus after peer stop"
    );
    assert!(
        !stdin_eof_after,
        "peer-forced send-half stop must restore stdin_eof_sent=false before reconnect"
    );
}
