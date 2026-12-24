use super::*;

pub(super) enum StdinChunk {
    Data(Vec<u8>),
    Eof,
    TtyRevoked,
}

pub(super) const STDIN_PENDING_QUEUE_MAX: usize = 256;

/// Lock-free coordination between the dedicated OS stdin thread (`oxssh-stdin`) and the
/// async session loop so `~C` / `~^Z` pause emergency `~.` scanning cleanly.
pub(super) struct StdinEscapeControl {
    pub(super) paused: AtomicBool,
    pub(super) reset_line_start: AtomicBool,
}

/// RAII guard that pauses OS-thread emergency `~.` scanning while `~C` or `~^Z` owns stdin,
/// and resets line-start state automatically on drop.
pub(super) struct EscapePauseGuard<'a> {
    pub(super) ctrl: &'a StdinEscapeControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OxApcSkipState {
    None,
    Prefix(u8),
    Body,
    BodyEsc,
}

/// Minimal byte-exact OpenSSH start-of-line `<newline><esc>.` scanner executed directly in the
/// dedicated OS stdin reader thread so `Enter ~.` NEVER waits on Tokio scheduling, `select!`,
/// network writes, reconnect timeouts, or `mpsc` backpressure.
#[derive(Debug, Clone, Copy)]
pub(super) struct EmergencyDisconnectScanner {
    pub(super) esc: u8,
    pub(super) at_line_start: bool,
    pub(super) pending_esc: bool,
    pub(super) ox_apc_state: OxApcSkipState,
}

/// Handle returned by [`spawn_stdin_reader`]: normal stdin chunks plus an out-of-band,
/// non-blockable `user_disconnect_rx` signal fired directly by the OS stdin reader thread on `~.`.
pub(super) struct StdinReaderHandle {
    pub(super) rx: mpsc::Receiver<StdinChunk>,
    pub(super) user_disconnect_rx: watch::Receiver<bool>,
    pub(super) escape_ctrl: Arc<StdinEscapeControl>,
}

pub(super) enum DisconnectRace<T> {
    Completed(T),
    UserDisconnect,
}

/// Unified session exit status returned from the inner future wrapped by [`race_with_user_disconnect`].
pub(super) enum SessionExitOutcome {
    Exited {
        code: i32,
        tx_total: u64,
        rx_total: u64,
    },
    UserDisconnect {
        already_printed: bool,
    },
    LocalDetached,
}
