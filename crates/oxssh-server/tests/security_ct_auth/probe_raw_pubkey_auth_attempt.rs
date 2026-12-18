use super::*;

impl TempDirGuard {
    pub(super) fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(super) async fn probe_raw_pubkey_auth_attempt(
    addr: SocketAddr,
    host_fp: &str,
    username: &str,
    presented_key_str: &str,
    signing_key: Option<&PrivateKey>,
) -> (Duration, String) {
    let (_ep, conn) = connect_raw_ox_quic(addr, false).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut hid = [0u8; 16];
    rand::rng().fill_bytes(&mut hid);
    write_message(
        &mut send,
        &OxMessage::ClientHello {
            version: OXSSH_PROTO_VERSION,
            handshake_id: HandshakeId(hid),
            attempt_idx: 0,
            username: username.to_owned(),
            capabilities: Capabilities::client_default(),
            zero_rtt: None,
        },
    )
    .await
    .unwrap();
    let hello = read_message(&mut recv).await.unwrap();
    assert!(matches!(
        hello,
        OxMessage::ServerHello { accepted: true, .. }
    ));

    let exporter = export_oxssh_auth_secret(&conn).unwrap();
    let sig_blob = match signing_key {
        Some(sk) => sign_tls_binding(sk, &exporter, host_fp, username).unwrap(),
        None => vec![0xDE, 0xAD, 0xBE, 0xEF],
    };

    let started = Instant::now();
    write_message(
        &mut send,
        &OxMessage::AuthRequest {
            username: username.to_owned(),
            method: AuthMethodPayload::PublicKey {
                public_key_openssh: presented_key_str.to_owned(),
                certificate_openssh: None,
                signature_blob: sig_blob,
            },
        },
    )
    .await
    .unwrap();
    let resp = read_message(&mut recv).await.unwrap();
    let elapsed = started.elapsed();
    conn.close(0u32.into(), b"done");

    match resp {
        OxMessage::AuthResult {
            ok: false,
            key_accepted_probe: false,
            message,
            ..
        } => (elapsed, message),
        other => panic!("expected rejected AuthResult, got {other:?}"),
    }
}
