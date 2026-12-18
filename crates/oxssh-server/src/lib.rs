//! `oxssh-server` (`oxsshd`): OpenSSH-grade, lock-free, privilege-separated dual-stack
//! QUIC (`oxssh/1`) + SSH3 (`h3`) + SSHv2 (`SSH-2.0`) + `QMUX` server library and binary.
//!
//! # Architectural Guarantees
//! - `#![forbid(unsafe_code)]`: zero unsafe code anywhere in this crate.
//! - Zero locks: never uses `Mutex` or `RwLock` anywhere; all shared mutable state lives
//!   inside single-owner Tokio actor tasks communicating via `mpsc`, `oneshot`, and `watch`.

#![forbid(unsafe_code)]

use oxssh_session::sftp::bulk as sftp_bulk;

mod algorithms;
pub mod auth;
pub mod backend;
pub mod cli;
pub mod completions;
pub mod forwarding;
pub mod holder_direct;
pub mod pam;
pub mod pam_exec;
pub mod privsep_ipc;
mod rich;
pub mod sftp_worker;
pub mod shell_assist;

pub use auth::{
    AsyncPasswordVerifier, AuthorizedKeysBundle, ServerAuthOverrides, SyncPasswordVerifier,
    UserAccountSummary, lookup_user_group_names, resolve_authorized_keys_bundle,
    resolve_authorized_keys_sync, resolve_authorized_keys_verifier, resolve_effective_policy,
    resolve_user_account, verify_password, verify_password_sync, verify_shadow_crypt_hash,
};
pub use backend::{
    OxServerRuntime, RunningServer, RunningServerOptions, build_internal_sftp_server,
    run_privsep_net_child,
};
pub use cli::{
    CompletionShell, OxsshdCli, apply_cli_option, load_and_apply_config, load_host_keys,
    resolve_data_dir, resolve_sessions_dir, run_dump_effective_mode, run_test_mode,
};
pub use completions::{
    OXSSHD_CONFIG_OPTIONS, OXSSHD_PUBLIC_OPTIONS, SERVER_COMPLETION_SHELLS, ServerArgKind,
    ServerOptionSpec, generate_server_completions,
};
pub use forwarding::{ConnectionForwardState, ForwardingPolicy};
pub use privsep_ipc::{
    EffectivePolicyBundle, HostPublicInfo, InProcessPrivsepConfig, PrivsepAuthChallenge,
    PrivsepAuthHandle, PrivsepAuthMethod, PrivsepFrame, PrivsepParentServer, PrivsepRequest,
    PrivsepResponse, SessionHolderLaunchSpec, SessionHolderReady, SignedHostTranscript,
    SpawnCommandSpec, SpawnPtySpec, SpawnSessionRequest, SpawnedSessionInfo, VerifyAuthOutcome,
    WireAuthorizedPermissions, build_privsep_host_bound_tls_cert, build_privsep_server_tls_config,
    close_child_extra_fds, drop_to_privsep_user, read_framed, run_session_holder_subprocess,
    spawn_detached_holder_subprocess, write_framed,
};
pub use shell_assist::{
    DEFAULT_IDLE_PROBE_DELAY, SHELL_ASSIST_MIN_COMPRESS_BYTES, ShellAssistController,
    ShellAssistOutputs, ShellAssistSessionConfig, decode_shell_assist_payload,
    encode_shell_assist_payload,
};
