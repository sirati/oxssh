use super::*;
use crate::frame::random_session_token;
use crate::pool::{TcpLinkConnector, spawn_link_supervisors};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

fn build_quinn_configs() -> (quinn::ServerConfig, quinn::ClientConfig) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());

    let server_cfg =
        quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key_der.into()).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_cfg = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();

    (server_cfg, client_cfg)
}

mod accept_after_magic_and_client_tests;
mod end_to_end_quinn_quic_tests;
