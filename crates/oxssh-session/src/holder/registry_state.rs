use super::*;

#[derive(Clone)]
pub(super) enum RegistryEntry {
    Local {
        handle: SessionHolderHandle,
        owner: Option<String>,
        name: Option<String>,
    },
    RemoteIpc {
        session_id: SessionId,
        socket_path: PathBuf,
        owner: Option<String>,
        name: Option<String>,
    },
}

pub(super) enum RegistryCmd {
    Register {
        entry: RegistryEntry,
        reply: oneshot::Sender<()>,
    },
    RegisterMany {
        entries: Vec<RegistryEntry>,
        reply: oneshot::Sender<usize>,
    },
    Lookup {
        session_id: SessionId,
        reply: oneshot::Sender<Option<RegistryEntry>>,
    },
    LookupByName {
        name: String,
        reply: oneshot::Sender<Option<RegistryEntry>>,
    },
    Snapshot {
        reply: oneshot::Sender<Vec<RegistryEntry>>,
    },
    Remove {
        session_id: SessionId,
        required_owner: Option<String>,
        reply: oneshot::Sender<Option<RegistryEntry>>,
    },
    Prune {
        session_ids: Vec<SessionId>,
    },
    Count {
        reply: oneshot::Sender<usize>,
    },
}

/// Single-owner lock-free registry actor managing live in-process sessions AND
/// surviving external session-holder IPC endpoints discovered after a daemon restart.
pub struct SessionRegistryActor {
    pub(super) sessions: HashMap<SessionId, RegistryEntry>,
}

/// Cloneable, zero-lock handle to [`SessionRegistryActor`].
#[derive(Clone)]
pub struct SessionRegistryHandle {
    pub(super) tx: mpsc::Sender<RegistryCmd>,
}
