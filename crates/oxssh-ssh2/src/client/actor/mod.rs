use super::*;

mod agent_keys;
mod client_policy;
use client_policy::ClientPolicy;
mod dispatch;
mod identity_files;
mod methods;
mod sequence;

use identity_files::*;

pub(super) enum ClientCmd {
    AuthenticateNone {
        user: String,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticatePassword {
        user: String,
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticatePrivateKey {
        user: String,
        credentials: Box<(PrivateKey, Option<Certificate>)>,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticateAgent {
        user: String,
        spec: AgentConnectSpec,
        filter_keys: Option<Vec<PublicKey>>,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticateKbdInteractive {
        user: String,
        submethods: Option<String>,
        callback: KbdInteractiveCallback,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticateSequence {
        config: Box<Ssh2AuthConfig>,
        reply: oneshot::Sender<Result<AuthSummary>>,
    },
    OpenSession {
        reply: oneshot::Sender<Result<Channel<client::Msg>>>,
    },
    OpenDirectTcpip {
        target_host: String,
        target_port: u16,
        origin_host: String,
        origin_port: u16,
        reply: oneshot::Sender<Result<Channel<client::Msg>>>,
    },
    OpenDirectStreamLocal {
        socket_path: String,
        reply: oneshot::Sender<Result<Channel<client::Msg>>>,
    },
    TcpipForward {
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<Result<u16>>,
    },
    CancelTcpipForward {
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<Result<()>>,
    },
    StreamLocalForward {
        socket_path: String,
        reply: oneshot::Sender<Result<()>>,
    },
    CancelStreamLocalForward {
        socket_path: String,
        reply: oneshot::Sender<Result<()>>,
    },
    SendKeepalive {
        want_reply: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SendPing {
        reply: oneshot::Sender<Result<()>>,
    },
    RekeySoon {
        reply: oneshot::Sender<Result<()>>,
    },
    Disconnect {
        reason: Disconnect,
        description: String,
        reply: Option<oneshot::Sender<Result<()>>>,
    },
}

enum HandleOwner {
    Unauthenticated(client::Handle<OxClientHandler>),
    Authenticated(Arc<client::Handle<OxClientHandler>>),
    Closed,
}

impl HandleOwner {
    fn as_unauthenticated_mut(&mut self) -> Result<&mut client::Handle<OxClientHandler>> {
        match self {
            Self::Unauthenticated(h) => Ok(h),
            Self::Authenticated(_) => Err(OxError::Protocol(
                "SSH2 client is already authenticated".into(),
            )),
            Self::Closed => Err(OxError::ActorClosed("SSH2 client is disconnected".into())),
        }
    }

    fn promote_authenticated(&mut self) {
        let taken = std::mem::replace(self, Self::Closed);
        *self = match taken {
            Self::Unauthenticated(h) => Self::Authenticated(Arc::new(h)),
            Self::Authenticated(a) => Self::Authenticated(a),
            Self::Closed => Self::Closed,
        };
    }

    fn get_arc_handle(&mut self) -> Result<Arc<client::Handle<OxClientHandler>>> {
        if matches!(self, Self::Unauthenticated(_)) {
            self.promote_authenticated();
        }
        match self {
            Self::Authenticated(a) => Ok(Arc::clone(a)),
            _ => Err(OxError::ActorClosed("SSH2 client is disconnected".into())),
        }
    }
}

pub(super) struct ClientActor {
    handle: HandleOwner,
    target_host: String,
    cached_rsa_hash: Option<Option<HashAlg>>,
    min_rsa_bits: u32,
    auth_policy: ClientPolicy,
    auth_summary_tx: watch::Sender<Option<AuthSummary>>,
}

impl ClientActor {
    pub(super) fn spawn(
        handle: client::Handle<OxClientHandler>,
        target_host: String,
        auth_summary_tx: watch::Sender<Option<AuthSummary>>,
        store: &KnownHostsStore,
    ) -> mpsc::Sender<ClientCmd> {
        let (tx, rx) = mpsc::channel(128);
        let actor = Self {
            handle: HandleOwner::Unauthenticated(handle),
            target_host,
            cached_rsa_hash: None,
            min_rsa_bits: store.required_rsa_size(),
            auth_policy: ClientPolicy::new(store.ssh2_algorithms()),
            auth_summary_tx,
        };
        tokio::spawn(actor.run(rx));
        tx
    }
}
struct AgentBatchResult {
    outcome: AuthOutcome,
    matched_fingerprint: Option<String>,
    rejected_raw_keys: Vec<KeyData>,
    rejected_certs: Vec<Certificate>,
}
fn format_method_kinds(methods: &[MethodKind]) -> String {
    methods
        .iter()
        .map(|m| match m {
            MethodKind::None => "none",
            MethodKind::Password => "password",
            MethodKind::PublicKey => "publickey",
            MethodKind::HostBased => "hostbased",
            MethodKind::KeyboardInteractive => "keyboard-interactive",
            MethodKind::GssapiWithMic => "gssapi-with-mic",
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn describe_agent_spec(spec: &AgentConnectSpec) -> String {
    match spec {
        AgentConnectSpec::Env => {
            std::env::var("SSH_AUTH_SOCK").unwrap_or_else(|_| "SSH_AUTH_SOCK (unset)".into())
        }
        AgentConnectSpec::Path(p) => p.display().to_string(),
        AgentConnectSpec::Custom(_) => "<custom agent>".into(),
    }
}

fn method_allowed(allowed: &Option<Vec<MethodKind>>, kind: MethodKind) -> bool {
    allowed.as_ref().is_none_or(|m| m.contains(&kind))
}
