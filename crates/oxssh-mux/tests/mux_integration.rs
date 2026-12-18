//! Comprehensive zero-lock async integration tests for `oxssh-mux`.

#![forbid(unsafe_code)]

use oxssh_core::{ForwardEndpoint, ForwardSpec, WindowSize};
use oxssh_mux::{
    BackendCmd, BackendSessionIo, ChannelMuxBackend, ControlClient, ControlMasterActor,
    ControlMasterConfig, ControlPersist, MasterExitReason, MuxServerFrame, OpenSessionRequest,
    PtySpec, SessionInputEvent, SessionOutputEvent, resolve_control_path,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempSocketDir {
    dir: PathBuf,
}

#[derive(Debug, Clone, Default)]
struct MockBackendStats {
    sessions_opened: usize,
    forwards_added: usize,
    forwards_cancelled: usize,
    shutdown_called: bool,
}

#[path = "mux_integration/mock_backend.rs"]
mod mock_backend;
#[path = "mux_integration/temp_socket_dir.rs"]
mod temp_socket_dir;
use mock_backend::*;
#[path = "mux_integration/concurrent_multiplexed_slave_sessions_tests.rs"]
mod concurrent_multiplexed_slave_sessions_tests;
#[path = "mux_integration/stop_waits_for_inflight_session_tests.rs"]
mod stop_waits_for_inflight_session_tests;
#[path = "mux_integration/subsystem_and_app_transport_sock_tests.rs"]
mod subsystem_and_app_transport_sock_tests;
#[cfg(unix)]
#[path = "mux_integration/unix_tests.rs"]
mod unix_tests;
