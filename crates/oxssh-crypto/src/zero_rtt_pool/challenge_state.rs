use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) enum ChallengeState {
    Unused,
    Claimed {
        handshake_id: HandshakeId,
        /// 256-bit replay bitmask covering the full `attempt_idx = 0..=255` range.
        seen_attempts_mask: [u64; 4],
        claimed_at: Instant,
    },
}

pub(super) enum ChallengeScope {
    GeneralLogin {
        client_ssh_pubkey_openssh: String,
        client_ssh_pubkey: PublicKey,
        ssh_pubkey_fingerprint: String,
    },
    SessionReconnect {
        session_id: SessionId,
        resume_secret_digest: Zeroizing<[u8; 32]>,
    },
}

pub(super) struct StoredChallenge {
    pub(super) challenge_id: [u8; 16],
    pub(super) challenge_secret: Zeroizing<[u8; 32]>,
    pub(super) server_eph_x25519_priv: Zeroizing<[u8; 32]>,
    pub(super) username: String,
    pub(super) scope: ChallengeScope,
    pub(super) client_device_binding: Zeroizing<[u8; 32]>,
    pub(super) issued_seq: u64,
    pub(super) state: ChallengeState,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PersistedChallengeRecord {
    pub(super) challenge_id: [u8; 16],
    pub(super) challenge_secret: [u8; 32],
    pub(super) server_eph_x25519_priv: [u8; 32],
    pub(super) username: String,
    pub(super) client_ssh_pubkey_openssh: String,
    pub(super) ssh_pubkey_fingerprint: String,
    pub(super) client_device_binding: [u8; 32],
    pub(super) issued_seq: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PersistedServerVault {
    pub(super) version: u8,
    pub(super) host_key_fingerprint: String,
    pub(super) next_seq: u64,
    pub(super) records: Vec<PersistedChallengeRecord>,
}

pub(super) enum ServerPoolCmd {
    Issue {
        username: String,
        client_ssh_pubkey_openssh: String,
        client_device_binding: [u8; 32],
        count: usize,
        reply: oneshot::Sender<Result<Vec<IssuedChallenge>>>,
    },
    IssueSession {
        username: String,
        session_id: SessionId,
        resume_secret_digest: Zeroizing<[u8; 32]>,
        client_device_binding: [u8; 32],
        count: usize,
        reply: oneshot::Sender<Result<Vec<IssuedChallenge>>>,
    },
    Verify {
        envelope_bytes: Vec<u8>,
        tls_auth_secret: Option<[u8; 32]>,
        reply: oneshot::Sender<Result<ChallengeVerifyOutcome>>,
    },
    RevokeUser {
        username: String,
        reply: oneshot::Sender<Result<usize>>,
    },
    RevokeSession {
        session_id: SessionId,
        reply: oneshot::Sender<usize>,
    },
    Stats {
        reply: oneshot::Sender<ChallengePoolStats>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}
