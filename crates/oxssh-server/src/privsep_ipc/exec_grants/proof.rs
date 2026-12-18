use super::*;

impl Proof {
    pub(super) fn from_method(method: &PrivsepAuthMethod) -> Self {
        match method {
            PrivsepAuthMethod::ZeroRttFresh {
                handshake_id,
                attempt_idx,
                timestamp_ms,
                ..
            } => Self::Early(*handshake_id, *attempt_idx, *timestamp_ms),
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
        started_ms: u64,
        now_ms: u64,
    ) -> bool {
        match self {
            Self::Early(id, attempt, timestamp) => {
                timestamp > started_ms
                    && timestamp <= now_ms
                    && early.check_and_record(id, attempt, timestamp, now_ms)
                        == oxssh_proto::DedupOutcome::AcceptFirst
            }
            // TLS proofs have no signed expiry. Never evict a valid entry
            // while this network child can still present its old transcript.
            Self::Tls(key) => tls.len() < oxssh_proto::MAX_REPLAY_CACHE_ENTRIES && tls.insert(key),
            Self::Interactive => true,
        }
    }
}
