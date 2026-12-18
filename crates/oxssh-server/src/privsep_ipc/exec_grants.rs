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
    Early(HandshakeId, u8, u64),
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
        let now = 100_000;
        for invalid in [now - 11, now - 10, now + 1] {
            assert!(!Proof::Early(id, 0, invalid).claim(&mut early, &mut tls, now - 10, now));
        }
        assert!(!Proof::Early(id, 0, 0).claim(&mut early, &mut tls, now - 10, now));
        assert!(Proof::Early(id, 0, now).claim(&mut early, &mut tls, now - 10, now));
        assert!(!Proof::Early(id, 1, now).claim(&mut early, &mut tls, now - 10, now));
        assert!(!Proof::Early(id, 0, now).claim(&mut early, &mut tls, now - 10, now));
        assert!(Proof::Tls([2; 32]).claim(&mut early, &mut tls, now - 10, now));
        assert!(!Proof::Tls([2; 32]).claim(&mut early, &mut tls, now - 10, now + 100_000));
    }
}

mod proof;
mod registry;
pub(super) use registry::*;
mod dispatch;
pub(super) use dispatch::*;
