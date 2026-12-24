//! Unit and async integration tests for conditional initial `ForwardGrant` minting
//! and on-demand `~C` dynamic-forward minting.

use super::*;
use crate::forwards::{ForwardConnector, ForwardOptions, ForwardRegistryActor};
use oxssh_config::{ResolvedHostConfig, TcpCompanionMode, TunnelOption};
use oxssh_core::{ForwardEndpoint, ForwardSpec, ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{Capabilities, FORWARD_RESUME_V1, ForwardGrantReply};
use oxssh_transport::oxssh_quic::{ForwardGrantOp, ForwardGrantStreamRequest};
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, ExtensionNegotiateAnswer, HandshakeRacer,
    OxMultipathHub, OxQuicServerConfig, OxServerAuth, OxServerEvent, UnifiedAuthConfig,
    unrestricted_permissions,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

fn sample_local_forward() -> ForwardSpec {
    ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 9999,
        },
    }
}

fn sample_remote_forward() -> ForwardSpec {
    ForwardSpec::Remote {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 9999,
        },
    }
}

fn sample_dynamic_forward() -> ForwardSpec {
    ForwardSpec::DynamicSocks {
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
    }
}

fn plain_resolved() -> ResolvedHostConfig {
    oxssh_config::resolve_from_str("", "example.com").expect("resolve default host config")
}

#[tokio::test]
async fn should_mint_initial_forward_grant_truth_table() {
    let reg = ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, ForwardOptions::default());

    let plain = plain_resolved();
    assert!(!should_mint_initial_forward_grant(&plain, &reg, false));
    assert!(should_mint_initial_forward_grant(&plain, &reg, true));

    let mut with_local = plain_resolved();
    with_local.local_forwards.push(sample_local_forward());
    assert!(should_mint_initial_forward_grant(&with_local, &reg, false));

    let mut cleared = with_local.clone();
    cleared.clear_all_forwardings = true;
    assert!(!should_mint_initial_forward_grant(&cleared, &reg, false));

    let mut with_remote = plain_resolved();
    with_remote.remote_forwards.push(sample_remote_forward());
    assert!(should_mint_initial_forward_grant(&with_remote, &reg, false));

    let mut with_dyn = plain_resolved();
    with_dyn.dynamic_forwards.push(sample_dynamic_forward());
    assert!(should_mint_initial_forward_grant(&with_dyn, &reg, false));

    let mut with_tunnel = plain_resolved();
    with_tunnel.tunnel = TunnelOption::PointToPoint;
    assert!(should_mint_initial_forward_grant(&with_tunnel, &reg, false));

    let mut with_active_fwd = reg.clone();
    with_active_fwd.tunnel = Some("tun0".into());
    assert!(should_mint_initial_forward_grant(&plain, &with_active_fwd, false));

    let _ = reg.shutdown().await;
}

#[tokio::test]
async fn plain_connection_mints_zero_grants_while_forwards_control_master_and_dynamic_mint_on_demand()
{
    let user_key = HostKeyPair::generate_ed25519("grant-policy-user").unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let host_key = Arc::new(HostKeyPair::generate_ed25519("grant-policy.local").unwrap());

    let hub = OxMultipathHub::spawn_default();
    let (grant_tx, mut grant_rx) = mpsc::channel::<ForwardGrantStreamRequest>(32);
    hub.set_forward_grant_handler(grant_tx);

    let resume_sid = SessionId([0x51; 16]);
    let resume_sec = ResumeSecret([0x52; 32]);
    let sec_clone = resume_sec.clone();
    let auth = OxServerAuth::authorized_keys(verifier).with_resume_verifier(Arc::new(
        move |user, sid, secret, _, _| {
            let expected = sec_clone.clone();
            Box::pin(async move {
                Ok((user == "alice" && sid == resume_sid && secret == expected)
                    .then(unrestricted_permissions))
            })
        },
    ));
    let mut ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), auth).with_multipath_hub(hub);
    ox_cfg.capabilities = Capabilities::all();

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.tcp_enabled = false;
    srv_cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(srv_cfg).await.unwrap();
    let port = server.local_addr().port();

    let mint_count = Arc::new(AtomicUsize::new(0));
    let mint_count_bg = Arc::clone(&mint_count);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    match ev {
                        OxServerEvent::Authenticated { conn, .. } => {
                            conn.disable_forward_leases();
                        }
                        OxServerEvent::ExtensionNegotiate { extensions, reply, .. } => {
                            let supported = extensions
                                .into_iter()
                                .filter(|e| e == FORWARD_RESUME_V1)
                                .collect();
                            let _ = reply.send(ExtensionNegotiateAnswer {
                                supported,
                                max_rx_ram_bytes: 0,
                                max_datagram_bytes: 0,
                            });
                        }
                        _ => {}
                    }
                }
                req = grant_rx.recv() => {
                    let Some(req) = req else { break };
                    let reply = match req.op {
                        ForwardGrantOp::Mint => {
                            let n = mint_count_bg.fetch_add(1, Ordering::SeqCst) as u8 + 1;
                            ForwardGrantReply {
                                ok: true,
                                grant_id: Some(SessionId([n; 16])),
                                grant_secret: Some(ResumeSecret([n.wrapping_add(0x40); 32])),
                                message: String::new(),
                            }
                        }
                        _ => ForwardGrantReply {
                            ok: true,
                            grant_id: None,
                            grant_secret: None,
                            message: String::new(),
                        },
                    };
                    let _ = req.reply.send(reply);
                }
            }
        }
    });

    let mut params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key.private_key().clone()),
    );
    params.connect_host = Some("127.0.0.1".to_owned());
    params.transport_mode = TransportMode::Quic;
    params.tcp_companion = TcpCompanionMode::No;
    params.host_key_policy = HostKeyPolicy::AcceptNew;
    params.known_hosts = KnownHostsStore::default();
    params.connect_timeout = Duration::from_secs(5);

    // 1. Plain connection (zero forwards, no ControlMaster) -> 0 Mint RPCs!
    let c_plain = HandshakeRacer::connect(params.clone())
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let t_plain = ClientTransport::OxQuic(c_plain.clone());
    let reg_plain = ForwardRegistryActor::spawn(
        ForwardConnector::Transport(Box::new(t_plain.clone())),
        ForwardOptions::default(),
    );
    let plain_cfg = plain_resolved();
    maybe_mint_initial_forward_grant(&t_plain, &plain_cfg, &reg_plain, false).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 0);
    assert!(reg_plain.forward_grant().is_none());

    // 2. Dynamic `~C` forward on that live FullAccount session mints ONE grant on demand!
    reg_plain.add_forward(sample_local_forward()).await.unwrap();
    ensure_forward_grant_for_dynamic_forward(&reg_plain).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 1);
    let minted_once = reg_plain
        .forward_grant()
        .expect("dynamic ~C forward must mint ForwardGrant on demand");

    // Adding a second dynamic forward reuses the already-minted grant (no duplicate Mint RPC).
    reg_plain.add_forward(sample_dynamic_forward()).await.unwrap();
    ensure_forward_grant_for_dynamic_forward(&reg_plain).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 1);
    assert_eq!(reg_plain.forward_grant(), Some(minted_once));

    // 3. Initial connection with `-L` configured mints 1 ForwardGrant up front.
    let mut cfg_with_l = plain_resolved();
    cfg_with_l.local_forwards.push(sample_local_forward());
    let reg_l = ForwardRegistryActor::spawn(
        ForwardConnector::Transport(Box::new(t_plain.clone())),
        ForwardOptions::default(),
    );
    maybe_mint_initial_forward_grant(&t_plain, &cfg_with_l, &reg_l, false).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 2);
    assert!(reg_l.forward_grant().is_some());

    // 4. Initial connection with ControlMaster active mints 1 ForwardGrant even with 0 forwards.
    let reg_cm = ForwardRegistryActor::spawn(
        ForwardConnector::Transport(Box::new(t_plain.clone())),
        ForwardOptions::default(),
    );
    maybe_mint_initial_forward_grant(&t_plain, &plain_cfg, &reg_cm, true).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 3);
    assert!(reg_cm.forward_grant().is_some());

    // 5. SessionResume-scoped connection never attempts on-demand Mint.
    let mut resume_auth = UnifiedAuthConfig::new("alice");
    resume_auth.pubkey_auth = false;
    resume_auth.try_agent = false;
    resume_auth.identity_files.clear();
    resume_auth.password_auth = false;
    resume_auth.kbd_interactive_auth = false;
    resume_auth.session_resume = Some((resume_sid, resume_sec));
    let mut resume_params = ConnectParams::new("localhost", port, resume_auth);
    resume_params.connect_host = Some("127.0.0.1".to_owned());
    resume_params.transport_mode = TransportMode::Quic;
    resume_params.tcp_companion = TcpCompanionMode::No;
    resume_params.host_key_policy = HostKeyPolicy::AcceptNew;
    resume_params.known_hosts = KnownHostsStore::default();
    let c_res = HandshakeRacer::connect(resume_params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let reg_res = ForwardRegistryActor::spawn(
        ForwardConnector::Transport(Box::new(ClientTransport::OxQuic(c_res.clone()))),
        ForwardOptions::default(),
    );
    ensure_forward_grant_for_dynamic_forward(&reg_res).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 3);
    assert!(reg_res.forward_grant().is_none());

    for r in [reg_plain, reg_l, reg_cm, reg_res] {
        let _ = r.shutdown().await;
    }
    c_plain.close();
    c_res.close();
    let _ = stop_tx.send(true);
    server.shutdown().await;
}
