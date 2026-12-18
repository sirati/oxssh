use super::*;

async fn send_pkt<W: AsyncWrite + Unpin>(w: &mut W, pkt_type: u8, body: &[u8]) {
    write_packet(w, pkt_type, body).await.expect("write_packet");
}

async fn recv_pkt<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
    read_packet(r)
        .await
        .expect("read_packet")
        .expect("expected SFTP reply packet")
}

fn test_config(root: &Path) -> SftpConfig {
    let config = SftpConfig::new(root);
    #[cfg(target_os = "linux")]
    let config = config.with_root_jail(root);
    config
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

async fn sidecar_pair() -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
) {
    use quinn::{ClientConfig, Endpoint, ServerConfig};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
    let ep = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut peer = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    peer.set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
    let connecting = peer.connect(ep.local_addr().unwrap(), "localhost").unwrap();
    let (client_side, server_side) =
        tokio::try_join!(connecting, async { ep.accept().await.unwrap().await }).unwrap();
    (ep, peer, client_side, server_side)
}

async fn exercise_sidecar(config: quinn_bulk::BulkConfig) {
    use quinn_bulk::BulkSidecarDriver;
    let (_ep, _peer, client_side, server_side) = sidecar_pair().await;
    let root = make_temp_dir("oxssh-sftp-sidecar");
    let server = InternalSftpServer::new(test_config(&root)).unwrap();
    let (app, local) = tokio::io::duplex(2 * 1024 * 1024);
    let (raw, remote) = tokio::io::duplex(64 * 1024);
    let (r, w) = tokio::io::split(remote);
    let (stdin, stdout) = tokio::io::split(local);
    let server_task = tokio::spawn(bulk::serve(
        server,
        r,
        w,
        BulkSidecarDriver::from_single(server_side.clone(), config.clone()),
    ));
    let client_task = tokio::spawn(bulk::pump(
        stdin,
        stdout,
        raw,
        BulkSidecarDriver::from_single(client_side.clone(), config),
    ));
    tokio::time::timeout(Duration::from_secs(30), exercise_pipelined_file(app, &root))
        .await
        .expect("sidecar timeout");
    client_task.await.unwrap().unwrap();
    server_task.await.unwrap().unwrap();
    // Both directions must use an object stream, not just inline fallback.
    assert!(client_side.stats().frame_tx.stream > 0);
    assert!(server_side.stats().frame_tx.stream > 0);
    let _ = std::fs::remove_dir_all(&root);
}

mod configured_jail_cannot_be_redirected_tests;
mod exercise_out_of_order_ranges;
mod sftp_tests;
mod sftp_v3_full_lifecycle_and_tests;
use exercise_out_of_order_ranges::*;
mod exercise_pipelined_file;
mod jail_pins_setstat_and_bulk_tests;
use exercise_pipelined_file::*;
mod sftp_bulk_extension_enforces_jail_tests;
