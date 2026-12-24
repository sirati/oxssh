use super::*;

const OXSSH_APC_PREFIX: &[u8] = b"\x1b_OXSSH1;";

impl EmergencyDisconnectScanner {
    pub(super) fn new(esc: u8) -> Self {
        Self {
            esc,
            at_line_start: true,
            pending_esc: false,
            ox_apc_state: OxApcSkipState::None,
        }
    }

    pub(super) fn reset_line_start(&mut self) {
        self.at_line_start = true;
        self.pending_esc = false;
        self.ox_apc_state = OxApcSkipState::None;
    }

    fn feed_normal_byte(&mut self, b: u8) -> bool {
        if self.pending_esc {
            self.pending_esc = false;
            if b == b'.' {
                self.at_line_start = true;
                return true;
            }
            if matches!(
                b,
                b'C' | b'#' | 0x1a | b'D' | b'P' | b'H' | b'S' | b'0' | b'?'
            ) {
                self.at_line_start = true;
            } else if b == self.esc {
                // `~~` forwards one literal escape char and leaves line-start state (`~~.`
                // must pass through to nested SSH sessions without disconnecting the outer hop).
                self.at_line_start = false;
            } else {
                self.at_line_start = matches!(b, b'\r' | b'\n');
            }
            return false;
        }
        if self.at_line_start && b == self.esc {
            self.pending_esc = true;
        } else {
            self.at_line_start = matches!(b, b'\r' | b'\n');
        }
        false
    }

    /// Feed raw stdin bytes. Returns `true` the instant a valid start-of-line `<esc>.` is seen.
    ///
    /// Transparently skips `\x1b_OXSSH1;...\x1b\\` control frames while preserving `at_line_start`
    /// and `pending_esc` so server-injected APC replies never break `Enter ~.` or trigger false
    /// mid-line disconnects.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            match self.ox_apc_state {
                OxApcSkipState::None => {
                    if b == 0x1b && self.esc != 0x1b {
                        self.ox_apc_state = OxApcSkipState::Prefix(1);
                    } else if self.feed_normal_byte(b) {
                        return true;
                    }
                }
                OxApcSkipState::Prefix(idx) => {
                    let i = usize::from(idx);
                    if i < OXSSH_APC_PREFIX.len() && b == OXSSH_APC_PREFIX[i] {
                        if i + 1 == OXSSH_APC_PREFIX.len() {
                            self.ox_apc_state = OxApcSkipState::Body;
                        } else {
                            self.ox_apc_state = OxApcSkipState::Prefix(idx + 1);
                        }
                    } else {
                        self.ox_apc_state = OxApcSkipState::None;
                        for &prev in &OXSSH_APC_PREFIX[..i] {
                            if self.feed_normal_byte(prev) {
                                return true;
                            }
                        }
                        if b == 0x1b && self.esc != 0x1b {
                            self.ox_apc_state = OxApcSkipState::Prefix(1);
                        } else if self.feed_normal_byte(b) {
                            return true;
                        }
                    }
                }
                OxApcSkipState::Body => {
                    if b == 0x1b {
                        self.ox_apc_state = OxApcSkipState::BodyEsc;
                    } else if matches!(b, b'\r' | b'\n' | 0x18 | 0x1a) {
                        self.ox_apc_state = OxApcSkipState::None;
                        if self.feed_normal_byte(b) {
                            return true;
                        }
                    }
                }
                OxApcSkipState::BodyEsc => {
                    if b == b'\\' {
                        // Complete `\x1b_OXSSH1;...\x1b\\` skipped with line-start state intact!
                        self.ox_apc_state = OxApcSkipState::None;
                    } else if b == 0x1b {
                        self.ox_apc_state = OxApcSkipState::Prefix(1);
                    } else {
                        self.ox_apc_state = OxApcSkipState::None;
                        if self.feed_normal_byte(0x1b) || self.feed_normal_byte(b) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
}

/// Race any session future against the OS-thread emergency `Enter ~.` signal using direct
/// `poll_fn` (zero `tokio::select!` starvation risk). The emergency signal is always polled first
/// and immediately drops `fut` the instant `user_disconnect_rx` becomes `true`.
pub(super) async fn race_with_user_disconnect<F, T>(
    mut disconnect_rx: watch::Receiver<bool>,
    fut: F,
) -> DisconnectRace<T>
where
    F: std::future::Future<Output = T>,
{
    if *disconnect_rx.borrow() {
        return DisconnectRace::UserDisconnect;
    }
    let disconnect_fut = async move {
        loop {
            if *disconnect_rx.borrow_and_update() {
                return;
            }
            if disconnect_rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::pin!(disconnect_fut);
    tokio::pin!(fut);
    std::future::poll_fn(|cx| {
        if disconnect_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DisconnectRace::UserDisconnect);
        }
        match fut.as_mut().poll(cx) {
            Poll::Ready(val) => Poll::Ready(DisconnectRace::Completed(val)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}
