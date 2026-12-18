//! End-to-end async integration tests for `oxssh-ssh3` over real Quinn ALPN `"h3"` endpoints.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::encoding::AsBigEndian as _;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use bytes::Bytes;
use oxssh_core::{ALPN_HTTP3, OxError, WindowSize};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientTlsOptions, HostKeyPair, HostKeyPolicy, KnownHostsStore,
    ServerTlsOptions, build_client_tls_config, build_server_tls_config,
};
use oxssh_ssh3::{
    Ssh3ChannelHeader, Ssh3ChannelMessage, Ssh3ChannelRequest, Ssh3ChannelType, Ssh3Client,
    Ssh3ClientAuth, Ssh3ClientConfig, Ssh3ExitInfo, Ssh3ServerConfig, Ssh3ServerEvent,
    Ssh3ServerHandler, Ssh3SessionEvent, default_ssh3_transport_config,
};
use ssh_key::Algorithm;
use ssh_key::getrandom::SysRng;
use ssh_key::private::{EcdsaKeypair, EcdsaPrivateKey, KeypairData, PrivateKey};
use ssh_key::public::EcdsaPublicKey;
use ssh_key::rand_core::UnwrapErr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

struct TestHarness {
    server_addr: SocketAddr,
    client_endpoint: quinn::Endpoint,
    _server_endpoint: quinn::Endpoint,
    events_rx: mpsc::Receiver<Ssh3ServerEvent>,
}

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

fn gen_p256_key() -> PrivateKey {
    let aws_p256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let raw_priv = aws_p256.private_key().as_be_bytes().unwrap();
    let mut priv256 = [0u8; 32];
    let slice = raw_priv.as_ref();
    priv256[32 - slice.len()..].copy_from_slice(slice);
    let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP256(p) => p,
        _ => unreachable!(),
    };
    PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
            public: pub256,
            private: EcdsaPrivateKey::from(priv256),
        }),
        "p256-test",
    )
    .unwrap()
}

fn verifier_for_keys(keys: &[&PrivateKey]) -> AuthorizedKeysVerifier {
    let lines: Vec<String> = keys
        .iter()
        .map(|k| k.public_key().to_openssh().unwrap())
        .collect();
    AuthorizedKeysVerifier::parse(&lines.join("\n"))
}

#[path = "e2e_ssh3/test_server.rs"]
mod test_server;
use test_server::*;
#[path = "e2e_ssh3/e2e_direct_tcp_and_direct_tests.rs"]
mod e2e_direct_tcp_and_direct_tests;
#[path = "e2e_ssh3/e2e_pty_interactive_session_window_tests.rs"]
mod e2e_pty_interactive_session_window_tests;
#[path = "e2e_ssh3/e2e_racer_handoff_rs256_permitopen_tests.rs"]
mod e2e_racer_handoff_rs256_permitopen_tests;
#[path = "e2e_ssh3/secret_url_path_mismatch_returns_tests.rs"]
mod secret_url_path_mismatch_returns_tests;
