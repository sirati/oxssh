use super::*;

impl Proof {
    pub(super) fn from_method(method: &PrivsepAuthMethod) -> Self {
        match method {
            PrivsepAuthMethod::ZeroRttFresh {
                handshake_id,
                attempt_idx,
                timestamp_ms,
                auth_secret,
                ..
            } => Self::EarlyTls(
                *handshake_id,
                *attempt_idx,
                *timestamp_ms,
                Sha256::digest(auth_secret).into(),
            ),
            PrivsepAuthMethod::PublicKey {
                exporter_secret, ..
            } => Self::Tls(Sha256::digest(exporter_secret).into()),
            _ => Self::Interactive,
        }
    }

    pub(super) fn claim(
        self,
        early: &mut oxssh_proto::ReplayDedupTable,
        tls: &mut std::collections::HashSet<[u8; 32]>,
        now_ms: u64,
    ) -> bool {
        match self {
            Self::EarlyTls(id, attempt, timestamp, key) => {
                tls.len() < oxssh_proto::MAX_REPLAY_CACHE_ENTRIES
                    && !tls.contains(&key)
                    && early.check_and_record(id, attempt, timestamp, now_ms)
                        == oxssh_proto::DedupOutcome::AcceptFirst
                    && tls.insert(key)
            }
            // TLS proofs have no signed expiry. Never evict a valid entry
            // while this network child can still present its old transcript.
            Self::Tls(key) => tls.len() < oxssh_proto::MAX_REPLAY_CACHE_ENTRIES && tls.insert(key),
            Self::Interactive => true,
        }
    }
}
