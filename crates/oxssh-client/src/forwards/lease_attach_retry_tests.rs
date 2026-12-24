//! Deterministic regression tests for `attach_initial` when a transport drop loses
//! `ChannelResponse { ok: true }` on `Connect`, `Listen`, and `Accepted`, as well as
//! fallback to a fresh lease ID when initial `generation == 0` never reached the server.

use super::*;
use oxssh_config::TcpCompanionMode;
use oxssh_core::{ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{Capabilities, FORWARD_LEASE_V1, ForwardLease, LeaseKind};
use oxssh_transport::oxssh_quic::LeaseOpen;
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, ExtensionNegotiateAnswer, HandshakeRacer,
    OxQuicServerConfig, OxServerAuth, OxServerEvent, UnifiedAuthConfig, unrestricted_permissions,
};
use std::collections::HashMap;
use tokio::time::timeout;

#[derive(Clone, Copy)]
enum DropBehavior {
    AcceptAndDropReply,
    DropBeforeStore,
}

async fn spawn_generation_enforcing_lease_server(
    behavior: DropBehavior,
    pre_registered_accepted: Option<(SessionId, ResumeSecret)>,
) -> (u16, DualServer, watch::Sender<bool>) {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("lease-retry.local").unwrap());
    let auth = OxServerAuth::authorized_keys(AuthorizedKeysVerifier::default())
        .with_password_verifier(Arc::new(|user, pass, _peer| {
            let ok = user == "alice" && pass.as_str() == "secret";
            Box::pin(async move { Ok(ok.then(unrestricted_permissions)) })
        }));
    let mut ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), auth);
    ox_cfg.capabilities = Capabilities::all();

    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = false;
    cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(cfg).await.expect("start DualServer");
    let port = server.local_addr().port();
    let (lease_tx, mut lease_rx) = mpsc::channel::<LeaseOpen>(64);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let lease_tx_ev = lease_tx.clone();
    let mut stop_ev = stop_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_ev.changed() => break,
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    match ev {
                        OxServerEvent::Authenticated { conn, .. } => {
                            conn.enable_forward_leases(lease_tx_ev.clone());
                        }
                        OxServerEvent::ExtensionNegotiate { reply, .. } => {
                            let _ = reply.send(ExtensionNegotiateAnswer {
                                supported: vec![FORWARD_LEASE_V1.to_owned()],
                                max_rx_ram_bytes: 0,
                                max_datagram_bytes: 0,
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        // Mirrors `oxssh-server/src/forwarding/leases.rs`: `old.req.generation < req.generation`.
        let mut stored: HashMap<SessionId, (ResumeSecret, u64, Option<u16>)> = HashMap::new();
        if let Some((id, secret)) = pre_registered_accepted {
            stored.insert(id, (secret, 0, None));
        }
        let mut dropped_once = false;
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                open = lease_rx.recv() => {
                    let Some(mut open) = open else { break };
                    let req = open.request;
                    if !dropped_once {
                        dropped_once = true;
                        if matches!(behavior, DropBehavior::AcceptAndDropReply) {
                            if let Some((sec, cur_gen, _)) = stored.get_mut(&req.id) {
                                if *sec == req.secret && *cur_gen < req.generation {
                                    *cur_gen = req.generation;
                                }
                            } else if req.generation == 0 {
                                let port = matches!(req.kind, LeaseKind::Listen { .. })
                                    .then_some(43210);
                                stored.insert(req.id, (req.secret.clone(), 0, port));
                            }
                        }
                        drop(open.stream);
                        continue;
                    }
                    let outcome = if let Some((sec, cur_gen, bound_port)) = stored.get_mut(&req.id) {
                        if *sec == req.secret && *cur_gen < req.generation {
                            *cur_gen = req.generation;
                            Ok(*bound_port)
                        } else {
                            Err("forward unavailable")
                        }
                    } else if req.generation == 0 && req.kind != LeaseKind::Accepted {
                        let bound_port =
                            matches!(req.kind, LeaseKind::Listen { .. }).then_some(43211);
                        stored.insert(req.id, (req.secret.clone(), 0, bound_port));
                        Ok(bound_port)
                    } else {
                        Err("forward unavailable")
                    };
                    tokio::spawn(async move {
                        let msg = match outcome {
                            Ok(bound_port) => OxMessage::ChannelResponse {
                                ok: true,
                                bound_port,
                                message: String::new(),
                            },
                            Err(m) => OxMessage::ChannelResponse {
                                ok: false,
                                bound_port: None,
                                message: m.into(),
                            },
                        };
                        let _ = write_message(&mut open.stream, &msg).await;
                        if outcome.is_ok() {
                            let mut buf = [0u8; 64];
                            if let Ok(n) = open.stream.read(&mut buf).await
                                && n > 0
                            {
                                let _ = open.stream.write_all(&buf[..n]).await;
                            }
                        }
                    });
                }
            }
        }
    });

    (port, server, stop_tx)
}

async fn connect_client(port: u16) -> OxQuicClient {
    let mut auth = UnifiedAuthConfig::new("alice");
    auth.pubkey_auth = false;
    auth.try_agent = false;
    auth.identity_files.clear();
    auth.password_auth = true;
    auth.kbd_interactive_auth = false;
    auth.password_provider = Some(Arc::new(|_, _| {
        Box::pin(async { Some(zeroize::Zeroizing::new("secret".to_owned())) })
    }));
    let mut p = ConnectParams::new("localhost", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    HandshakeRacer::connect(p)
        .await
        .expect("connect test client")
        .into_ox_quic()
        .expect("OxQuic")
}

async fn run_retry_case(
    behavior: DropBehavior,
    pre_registered: Option<(SessionId, ResumeSecret)>,
    req: &mut ForwardLease,
    echo_payload: Option<&[u8]>,
) -> Option<u16> {
    let (port, server, stop_tx) =
        spawn_generation_enforcing_lease_server(behavior, pre_registered).await;
    let c1 = connect_client(port).await;
    let c2 = connect_client(port).await;
    let (links_tx, mut links_rx) =
        watch::channel(ForwardConnector::Transport(Box::new(ClientTransport::OxQuic(c1.clone()))));
    let (_shut_tx, mut shut_rx) = watch::channel(false);
    let swap = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        links_tx.send_replace(ForwardConnector::Transport(Box::new(ClientTransport::OxQuic(c2))));
        links_tx
    });
    let (mut wire, bound_port, _client) =
        timeout(Duration::from_secs(5), attach_initial(&mut links_rx, req, &mut shut_rx))
            .await
            .expect("attach_initial timed out")
            .expect("attach_initial must recover after dropped reply/request");
    if let Some(payload) = echo_payload {
        wire.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        wire.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
    }
    let _tx = swap.await.unwrap();
    c1.close();
    let _ = stop_tx.send(true);
    server.shutdown().await;
    bound_port
}

#[tokio::test]
async fn attach_initial_recovers_lost_channel_response_for_connect_listen_and_accepted() {
    let mut req = ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 9999 },
        kind: LeaseKind::Connect,
    };
    let orig_id = req.id;
    let port = run_retry_case(DropBehavior::AcceptAndDropReply, None, &mut req, Some(b"ping")).await;
    assert_eq!(req.id, orig_id);
    assert_eq!(req.generation, 1);
    assert_eq!(port, None);

    let mut req = ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 0 },
        kind: LeaseKind::Listen { mask: 0o0177, unlink: false },
    };
    let port = run_retry_case(DropBehavior::AcceptAndDropReply, None, &mut req, None).await;
    assert_eq!(req.generation, 1);
    assert_eq!(port, Some(43210));

    let acc_id = SessionId(rand::random());
    let acc_secret = ResumeSecret(rand::random());
    let mut req = ForwardLease {
        id: acc_id,
        secret: acc_secret.clone(),
        generation: 1,
        endpoint: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 8080 },
        kind: LeaseKind::Accepted,
    };
    run_retry_case(DropBehavior::AcceptAndDropReply, Some((acc_id, acc_secret)), &mut req, None)
        .await;
    assert_eq!(req.generation, 2);
}

#[tokio::test]
async fn attach_initial_mints_fresh_lease_when_initial_request_never_reached_server() {
    let mut req = ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint: ForwardEndpoint::Tcp { host: "127.0.0.1".into(), port: 9999 },
        kind: LeaseKind::Connect,
    };
    let orig_id = req.id;
    run_retry_case(DropBehavior::DropBeforeStore, None, &mut req, Some(b"pong")).await;
    assert_ne!(req.id, orig_id);
    assert_eq!(req.generation, 0);
}
