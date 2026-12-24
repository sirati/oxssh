use super::*;
use oxssh_proto::ForwardGrantReply;
use oxssh_transport::oxssh_quic::{ForwardGrantOp, ForwardGrantStreamRequest};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc;

#[tokio::test]
async fn concurrent_post_auth_forward_grant_bind_burst_caps_evaluations_at_five() {
    let key = gen_ed25519_key();
    let host_key = Arc::new(HostKeyPair::generate_ed25519("grant-burst.local").unwrap());
    let hub = OxMultipathHub::spawn_default();

    let evaluated = Arc::new(AtomicUsize::new(0));
    let evaluated_bg = Arc::clone(&evaluated);
    let (grant_tx, mut grant_rx) = mpsc::channel::<ForwardGrantStreamRequest>(64);
    hub.set_forward_grant_handler(grant_tx);
    tokio::spawn(async move {
        while let Some(req) = grant_rx.recv().await {
            if matches!(req.op, ForwardGrantOp::Bind { .. }) {
                evaluated_bg.fetch_add(1, Ordering::SeqCst);
                // Small delay widens the concurrency window so all 10 streams race simultaneously.
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let _ = req.reply.send(ForwardGrantReply {
                ok: false,
                grant_id: None,
                grant_secret: None,
                message: "invalid or expired forward grant".into(),
            });
        }
    });

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier_for_keys(&[&key])),
    )
    .with_multipath_hub(hub);
    ox_cfg.auth_failure_floor = Duration::from_millis(80);
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = false;
    cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::Authenticated { conn, .. } = ev {
                conn.disable_forward_leases();
            }
        }
    });

    let mut params = make_connect_params(server.local_addr().port(), "alice", key, TransportMode::Quic);
    params.tcp_companion = oxssh_config::TcpCompanionMode::No;
    let client = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();

    // Fire 10 concurrent invalid ForwardGrantBind streams on a single connection.
    let mut tasks = Vec::new();
    for i in 0..10u8 {
        let c = client.clone();
        tasks.push(tokio::spawn(async move {
            c.bind_forward_grant(SessionId([i; 16]), &ResumeSecret([0xCC; 32]))
                .await
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap().is_err(), "every invalid bind must fail");
    }

    tokio::time::timeout(Duration::from_secs(3), client.connection().closed())
        .await
        .expect("connection must close after hitting 5-failure post-auth grant cap");
    let count = evaluated.load(Ordering::SeqCst);
    assert!(
        count <= 5,
        "concurrent 10-stream burst must NEVER evaluate >5 attempts on backend (got {count})"
    );
    assert_eq!(count, 5, "first 5 attempts should reach backend before budget blocks the burst");

    server.shutdown().await;
}
