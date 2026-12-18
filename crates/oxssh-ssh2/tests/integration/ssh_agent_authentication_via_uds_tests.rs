use super::*;

#[cfg(unix)]
#[tokio::test]
async fn ssh_agent_authentication_via_uds() {
    use russh::keys::agent::client::AgentClient;
    use russh::keys::agent::server::Agent;

    #[derive(Clone)]
    struct TestAgent;
    impl Agent for TestAgent {
        fn confirm(
            self,
            _: Arc<PrivateKey>,
        ) -> Box<dyn std::future::Future<Output = (Self, bool)> + Send + Unpin> {
            Box::new(futures::future::ready((self, true)))
        }
    }

    let dir = temp_test_dir("agent");
    let sock_path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let agent_task = tokio::spawn(async move {
        let incoming = Box::pin(futures::stream::unfold(listener, |l| async move {
            match l.accept().await {
                Ok((stream, _)) => Some((Ok::<_, std::io::Error>(stream), l)),
                Err(e) => Some((Err(e), l)),
            }
        }));
        let _ = russh::keys::agent::server::serve(incoming, TestAgent).await;
    });

    let user_key = gen_ed25519();
    let mut ac = AgentClient::connect_uds(&sock_path).await.unwrap();
    ac.add_identity(&user_key, &[]).await.unwrap();
    drop(ac);

    let host_pair = HostKeyPair::generate_ed25519("agent-host").unwrap();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));
    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    let mut auth = Ssh2AuthConfig::new("agentuser");
    auth.try_agent = true;
    auth.agent = AgentConnectSpec::Path(sock_path.clone());
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;

    let (client, summary) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .expect("ssh-agent auth");
    assert_eq!(summary.method, "publickey(agent)");
    let out = client.exec_capture("echo via-agent").await.unwrap();
    assert_eq!(out.stdout, b"via-agent\n");

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cancelling_authentication_drops_the_pending_signer() {
    struct Active(mpsc::UnboundedSender<()>);
    impl Drop for Active {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    let host = HostKeyPair::generate_ed25519("cancel-host").unwrap();
    let (addr, shutdown, _) = start_server(
        &host,
        Ssh2ServerAuth::authorized_keys(AuthorizedKeysVerifier::new()),
        false,
    )
    .await;
    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host.private_key());
    let client = Ssh2Client::connect_tcp(addr, cfg).await.unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut auth = Ssh2AuthConfig::new("cancel-user");
    auth.try_agent = true;
    auth.agent = AgentConnectSpec::Custom(Arc::new(move || {
        let tx = tx.clone();
        Box::pin(async move {
            tx.send(()).unwrap();
            let _active = Active(tx);
            std::future::pending().await
        })
    }));
    let request = tokio::spawn(async move { client.authenticate(&auth).await });
    let limit = Duration::from_secs(3);
    assert_eq!(
        tokio::time::timeout(limit, rx.recv()).await.unwrap(),
        Some(())
    );
    request.abort();
    assert_eq!(
        tokio::time::timeout(limit, rx.recv()).await.unwrap(),
        Some(())
    );
    let _ = shutdown.send(true);
}
