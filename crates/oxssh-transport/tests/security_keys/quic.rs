use crate::*;
use oxssh_core::{OxError, TransportMode};
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig, OxServerAuth,
    OxServerEvent, UnifiedAuthConfig,
};

pub(crate) async fn exchange(alg: Algorithm, id: Identity, proof: Proof, allow: bool) {
    let (key, public) = security_key(alg);
    let (blob, keys) = authorize(&public, id);
    let host = Arc::new(HostKeyPair::generate_ed25519("server").unwrap());
    let auth = OxServerAuth::authorized_keys(keys);
    let quic = OxQuicServerConfig::new(host.clone(), auth);
    let mut cfg = DualServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        host.clone(),
        Some(quic),
        None,
        None,
    );
    cfg.tcp_enabled = false;
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let port = server.local_addr().port();
    let (spec, signer) = setup_agent(key, &public, blob, proof);
    let mut auth = UnifiedAuthConfig::new("alice");
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;
    auth.try_agent = true;
    auth.agent = spec;
    let mut params = ConnectParams::new("localhost", port, auth);
    params.transport_mode = TransportMode::Quic;
    params.connect_host = Some("127.0.0.1".into());
    params.host_key_policy = HostKeyPolicy::Yes;
    params.known_hosts = KnownHostsStore::parse(&format!(
        "[localhost]:{port} {}",
        host.private_key().public_key().to_openssh().unwrap()
    ));
    let result = HandshakeRacer::connect(params).await;
    signer.await.unwrap();
    match result {
        Ok(conn) => {
            assert!(allow, "unexpected acceptance");
            let client = conn.into_ox_quic().unwrap();
            assert_eq!(client.username(), "alice");
            let Some(OxServerEvent::Authenticated { conn, .. }) = backends.ox_quic_rx.recv().await
            else {
                panic!("missing authentication event")
            };
            assert_eq!(conn.username, "alice");
        }
        Err(OxError::AuthFailed(reason)) => assert!(!allow, "unexpected rejection: {reason}"),
        Err(e) => panic!("unexpected transport error: {e}"),
    }
    server.shutdown().await;
    while let Ok(event) = backends.ox_quic_rx.try_recv() {
        assert!(!matches!(event, OxServerEvent::Authenticated { .. }));
    }
}
