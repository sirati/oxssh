use super::*;

impl EmergencyDisconnectScanner {
    pub(super) fn new(esc: u8) -> Self {
        Self {
            esc,
            at_line_start: true,
            pending_esc: false,
        }
    }

    pub(super) fn reset_line_start(&mut self) {
        self.at_line_start = true;
        self.pending_esc = false;
    }

    /// Feed raw stdin bytes. Returns `true` the instant a valid start-of-line `<esc>.` is seen.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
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
                continue;
            }
            if self.at_line_start && b == self.esc {
                self.pending_esc = true;
            } else {
                self.at_line_start = matches!(b, b'\r' | b'\n');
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
