#![forbid(unsafe_code)]
//! Software authenticator with a real agent protocol, SSH2 and QUIC transports and
//! authorized_keys policy. Only the FIDO interaction is simulated.

use std::{sync::Arc, time::Duration};

mod security_keys {
    pub mod quic;
    pub mod ssh2;
}

use oxssh_config::ServerConfig;
use oxssh_crypto::{
    authorized_keys::AuthorizedKeysVerifier,
    keys::HostKeyPair,
    known_hosts::{HostKeyPolicy, KnownHostsStore},
    signing::{CertificateRequest, sign_certificate},
};
use oxssh_ssh2::{
    AgentConnectSpec, AuthOutcome, BoxAgentStream, Ssh2Client, Ssh2ClientConfig, Ssh2Server,
    Ssh2ServerAuth, Ssh2ServerConfig, Ssh2ServerEvent,
};
use ssh_key::{
    Algorithm, EcdsaCurve, PrivateKey, PublicKey, Signature, SigningKey,
    certificate::CertType,
    encoding::{Decode, Decoder, Encode},
    getrandom::SysRng,
    public::{EcdsaPublicKey, KeyData, SkEcdsaSha2NistP256, SkEd25519},
    rand_core::UnwrapErr,
    sha2::{Digest, Sha256},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpListener,
};

const APP: &str = "ssh:oxssh-test";
const TOUCH: u8 = 1;
const VERIFY: u8 = 4;
const BOTH: u8 = TOUCH | VERIFY;

fn security_key(algorithm: Algorithm) -> (PrivateKey, PublicKey) {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), algorithm).unwrap();
    let data = match key.public_key().key_data() {
        KeyData::Ed25519(pk) => KeyData::SkEd25519(SkEd25519::new(*pk, APP)),
        KeyData::Ecdsa(EcdsaPublicKey::NistP256(pk)) => {
            KeyData::SkEcdsaSha2NistP256(SkEcdsaSha2NistP256::new(*pk, APP))
        }
        _ => unreachable!(),
    };
    (key, PublicKey::new(data, ""))
}

#[derive(Debug, Clone, Copy)]
enum Proof {
    Valid(u8),
    ForgedFlags,
    WrongMessage,
}

fn assertion(key: &impl SigningKey, alg: Algorithm, proof: Proof, message: &[u8]) -> Signature {
    // OpenSSH PROTOCOL.u2f. The application hash, flags and counter are
    // authenticated alongside the SHA-256 digest of the SSH signing request.
    let flags = match proof {
        Proof::Valid(flags) => flags,
        Proof::ForgedFlags => TOUCH,
        Proof::WrongMessage => BOTH,
    };
    let counter = 7u32.to_be_bytes();
    let mut signed = Sha256::digest(APP).to_vec();
    signed.push(flags);
    signed.extend(counter);
    signed.extend(Sha256::digest(message));
    if matches!(proof, Proof::WrongMessage) {
        *signed.last_mut().unwrap() ^= 1;
    }
    let mut data = key.try_sign(&signed).unwrap().as_bytes().to_vec();
    data.push(if matches!(proof, Proof::ForgedFlags) {
        BOTH
    } else {
        flags
    });
    data.extend(counter);
    Signature::new(alg, data).unwrap()
}

async fn agent(
    mut socket: DuplexStream,
    identity: Vec<u8>,
    key: PrivateKey,
    alg: Algorithm,
    proof: Proof,
) {
    loop {
        // EOF before a sign request is a failure, even in denial tests.
        let len = socket.read_u32().await.unwrap() as usize;
        assert!((1..=128 * 1024).contains(&len));
        let mut frame = vec![0; len];
        socket.read_exact(&mut frame).await.unwrap();
        let mut request = Decoder::new(&frame[1..]).unwrap();
        let mut response = Vec::new();
        match frame[0] {
            27 => response.push(6), // session-bind extension
            11 => {
                response.push(12);
                1u32.encode(&mut response).unwrap();
                identity.encode(&mut response).unwrap();
                "test security key".encode(&mut response).unwrap();
            }
            13 => {
                assert_eq!(Vec::<u8>::decode(&mut request).unwrap(), identity);
                let message = Vec::<u8>::decode(&mut request).unwrap();
                assert_eq!(u32::decode(&mut request).unwrap(), 0);
                assert!(request.is_finished());
                let sig = assertion(&key, alg.clone(), proof, &message);
                response.push(14);
                sig.encode_vec().unwrap().encode(&mut response).unwrap();
            }
            tag => panic!("unexpected agent request {tag}"),
        }
        socket
            .write_u32(response.len().try_into().unwrap())
            .await
            .unwrap();
        socket.write_all(&response).await.unwrap();
        if frame[0] == 13 {
            return;
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Identity {
    Raw(&'static str),
    Certificate(&'static str),
}

fn authorize(public: &PublicKey, id: Identity) -> (Vec<u8>, AuthorizedKeysVerifier) {
    match id {
        Identity::Raw(options) => {
            let line = format!("{options} {}", public.to_openssh().unwrap());
            let keys = AuthorizedKeysVerifier::parse(line.trim());
            (public.to_bytes().unwrap(), keys)
        }
        Identity::Certificate(option) => {
            let ca = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
            let cert = sign_certificate(
                &ca,
                public,
                &CertificateRequest {
                    kind: CertType::User,
                    key_id: "security-key",
                    serial: 1,
                    valid_after: 1,
                    valid_before: 4_000_000_000,
                    principals: &["alice"],
                    critical_options: if option == "verify-required" {
                        &[("verify-required", "")]
                    } else {
                        &[]
                    },
                    extensions: if option == "no-touch-required" {
                        &[("no-touch-required", "")]
                    } else {
                        &[]
                    },
                },
            )
            .unwrap();
            let keys = AuthorizedKeysVerifier::new()
                .with_trusted_user_cas(vec![ca.public_key().clone()])
                .unwrap();
            (cert.to_bytes().unwrap(), keys)
        }
    }
}

fn setup_agent(
    key: PrivateKey,
    public: &PublicKey,
    blob: Vec<u8>,
    proof: Proof,
) -> (AgentConnectSpec, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let alg = public.algorithm();
    let signer = tokio::spawn(async move {
        let remote = rx.recv().await.expect("agent never connected");
        agent(remote, blob, key, alg, proof).await;
    });
    let spec = AgentConnectSpec::Custom(Arc::new(move || {
        let (local, remote) = tokio::io::duplex(128 * 1024);
        tx.send(remote).expect("agent task exited");
        Box::pin(async move { Ok(Box::new(local) as BoxAgentStream) })
    }));
    (spec, signer)
}
async fn matrix(algorithm: Algorithm, quic: bool) {
    use Identity::{Certificate, Raw};
    use Proof::{ForgedFlags, Valid, WrongMessage};
    let no_touch = Raw("no-touch-required");
    let verify = Raw("verify-required");
    for (id, global, proof, allow) in [
        (Raw(""), None, Valid(TOUCH), true),
        (Raw(""), None, Valid(0), false),
        (Raw(""), None, Valid(VERIFY), false),
        (no_touch, None, Valid(0), true),
        (no_touch, Some("touch-required"), Valid(0), false),
        (no_touch, Some("verify-required"), Valid(VERIFY), true),
        (no_touch, Some("verify-required"), Valid(0), false),
        (
            Raw("no-touch-required,verify-required"),
            None,
            Valid(VERIFY),
            true,
        ),
        (
            Raw("no-touch-required,verify-required"),
            None,
            Valid(0),
            false,
        ),
        (verify, None, Valid(TOUCH), false),
        (verify, None, Valid(BOTH), true),
        (verify, None, ForgedFlags, false),
        (Raw(""), None, WrongMessage, false),
        (Certificate(""), None, Valid(TOUCH), true),
        (Certificate(""), None, Valid(0), false),
        (Certificate("no-touch-required"), None, Valid(0), true),
        (Certificate("verify-required"), None, Valid(TOUCH), false),
        (Certificate("verify-required"), None, Valid(BOTH), true),
        (Certificate("verify-required"), None, ForgedFlags, false),
        (
            Certificate("no-touch-required"),
            Some("touch-required"),
            Valid(0),
            false,
        ),
    ] {
        if quic && global.is_some() {
            continue;
        }
        eprintln!("{algorithm} {id:?} {global:?} {proof:?}, expect {allow}");
        tokio::time::timeout(Duration::from_secs(10), async {
            if quic {
                security_keys::quic::exchange(algorithm.clone(), id, proof, allow).await;
            } else {
                security_keys::ssh2::exchange(algorithm.clone(), id, global, proof, allow).await;
            }
        })
        .await
        .expect("security-key exchange stalled");
    }
}

const P256: Algorithm = Algorithm::Ecdsa {
    curve: EcdsaCurve::NistP256,
};

#[tokio::test]
async fn ssh2_sk_ed25519() {
    matrix(Algorithm::Ed25519, false).await;
}

#[tokio::test]
async fn ssh2_sk_ecdsa() {
    matrix(P256, false).await;
}

#[tokio::test]
async fn quic_sk_ed25519() {
    matrix(Algorithm::Ed25519, true).await;
}

#[tokio::test]
async fn quic_sk_ecdsa() {
    matrix(P256, true).await;
}
