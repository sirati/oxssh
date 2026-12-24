//! The network child can ask for an exec only under a parent-verified login.
//! Never trust a child-supplied environment, identity or forced command.
use super::*;
use std::time::Instant;

const MAX_LOGINS: usize = 4096;
const IDLE: Duration = Duration::from_secs(3600);

// A second, parent-owned freshness check is required even if the child has
// already deduplicated the network packet. Record only verified logins.
#[derive(Clone, Copy)]
enum Proof {
    EarlyTls(HandshakeId, u8, u64, [u8; 32]),
    Tls([u8; 32]),
    Interactive,
}

#[derive(Clone)]
pub(super) struct Login {
    proof: Proof,
    generation: std::sync::Weak<ServerConfig>,
    account: UserAccountSummary,
    presented_key: Option<String>,
    user: String,
    pub(super) peer: SocketAddr,
    permissions: AuthorizedPermissions,
}

mod keyboard;
pub(super) enum Action {
    TakePrompt(ResumeSecret, oneshot::Sender<Option<keyboard::Pending>>),
    SavePrompt(ResumeSecret, keyboard::Pending, oneshot::Sender<Result<()>>),
    Issue(Box<Login>, oneshot::Sender<Result<ResumeSecret>>),
    Reserve(
        ResumeSecret,
        oneshot::Sender<Result<(SessionId, ResumeSecret)>>,
    ),
    Claim(
        ResumeSecret,
        SessionId,
        ResumeSecret,
        oneshot::Sender<Result<Login>>,
    ),
    Release(ResumeSecret),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_checks_signed_time_and_rejects_replayed_attempts_and_exporters() {
        let mut early = oxssh_proto::ReplayDedupTable::with_defaults();
        let mut tls = std::collections::HashSet::new();
        let id = HandshakeId([1; 16]);
        let window = oxssh_core::ZERO_RTT_REPLAY_WINDOW_MS;
        let now = 100_000;
        let k1 = [0x11; 32];
        let k2 = [0x22; 32];
        let k3 = [0x33; 32];
        let k4 = [0x44; 32];
        for invalid in [0, now - window - 1, now + window + 1] {
            assert!(!Proof::EarlyTls(id, 0, invalid, k1).claim(&mut early, &mut tls, now));
        }
        // Positive and negative client clock skew inside +/-ZERO_RTT_REPLAY_WINDOW_MS are accepted.
        assert!(Proof::EarlyTls(HandshakeId([2; 16]), 0, now + 5_000, k3).claim(
            &mut early, &mut tls, now
        ));
        assert!(Proof::EarlyTls(HandshakeId([3; 16]), 0, now - 5_000, k4).claim(
            &mut early, &mut tls, now
        ));
        assert!(Proof::EarlyTls(id, 0, now, k1).claim(&mut early, &mut tls, now));
        assert!(!Proof::EarlyTls(id, 1, now, k2).claim(&mut early, &mut tls, now));
        assert!(!Proof::EarlyTls(id, 0, now, k2).claim(&mut early, &mut tls, now));
        assert!(!Proof::EarlyTls(HandshakeId([9; 16]), 0, now, k1).claim(&mut early, &mut tls, now));
        assert!(Proof::Tls([2; 32]).claim(&mut early, &mut tls, now));
        assert!(!Proof::Tls([2; 32]).claim(&mut early, &mut tls, now + 100_000));
    }

    #[test]
    fn signature_name_classifies_certificates_in_public_key_and_zero_rtt_fresh() {
        use ssh_key::{Algorithm, PrivateKey, certificate::Builder, getrandom::SysRng, rand_core::UnwrapErr};

        let mut rng = UnwrapErr(SysRng);
        let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let user = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let mut cert_builder = Builder::new_with_random_nonce(
            &mut rng,
            user.public_key().key_data().clone(),
            1000,
            2000,
        )
        .unwrap();
        cert_builder.valid_principal("alice").unwrap();
        let cert = cert_builder.sign(&ca).unwrap();

        let bare_openssh = user.public_key().to_openssh().unwrap();
        let cert_openssh = cert.to_openssh().unwrap();
        let sig = oxssh_crypto::sign_tls_binding(&user, &[7u8; 32], "SHA256:test", "alice").unwrap();

        let bare_pk = PrivsepAuthMethod::PublicKey {
            public_key_openssh: bare_openssh.clone(),
            certificate_openssh: None,
            signature_blob: sig.clone(),
            exporter_secret: [7u8; 32],
        };
        assert_eq!(signature_name(&bare_pk).as_deref(), Some("ssh-ed25519"));

        let cert_in_pk = PrivsepAuthMethod::PublicKey {
            public_key_openssh: cert_openssh.clone(),
            certificate_openssh: None,
            signature_blob: sig.clone(),
            exporter_secret: [7u8; 32],
        };
        assert_eq!(
            signature_name(&cert_in_pk).as_deref(),
            Some("ssh-ed25519-cert-v01@openssh.com")
        );

        let cert_in_field = PrivsepAuthMethod::PublicKey {
            public_key_openssh: bare_openssh.clone(),
            certificate_openssh: Some(cert_openssh.clone()),
            signature_blob: sig.clone(),
            exporter_secret: [7u8; 32],
        };
        assert_eq!(
            signature_name(&cert_in_field).as_deref(),
            Some("ssh-ed25519-cert-v01@openssh.com")
        );

        let bare_0rtt = PrivsepAuthMethod::ZeroRttFresh {
            public_key_openssh: bare_openssh,
            signature_blob: sig.clone(),
            handshake_id: HandshakeId([1; 16]),
            attempt_idx: 0,
            timestamp_ms: 1000,
            client_nonce: [2; 16],
            auth_secret: [7u8; 32],
        };
        assert_eq!(signature_name(&bare_0rtt).as_deref(), Some("ssh-ed25519"));

        let cert_0rtt = PrivsepAuthMethod::ZeroRttFresh {
            public_key_openssh: cert_openssh,
            signature_blob: sig,
            handshake_id: HandshakeId([1; 16]),
            attempt_idx: 0,
            timestamp_ms: 1000,
            client_nonce: [2; 16],
            auth_secret: [7u8; 32],
        };
        assert_eq!(
            signature_name(&cert_0rtt).as_deref(),
            Some("ssh-ed25519-cert-v01@openssh.com")
        );
    }
}

mod proof;
mod registry;
pub(super) use registry::*;
mod dispatch;
pub(super) use dispatch::*;
