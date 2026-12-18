use super::*;

impl PtyControl {
    /// Resize the PTY and notify the child process (`SIGWINCH` on Unix).
    pub async fn resize(&self, size: WindowSize) -> Result<()> {
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::Resize { size, reply }).await?
    }

    /// Deliver an SSH signal name (e.g. `"INT"`, `"TERM"`, `"HUP"`, `"KILL"`,
    /// or `"SIGTERM"`) to the child process group.
    pub async fn send_signal(&self, signal: &str) -> Result<()> {
        let signal = signal.to_owned();
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::Signal {
            signal,
            reply,
        })
        .await?
    }

    /// Return a `oneshot::Receiver<i32>` that resolves with the child process's
    /// exit code once it terminates.
    pub fn wait_exit(&self) -> oneshot::Receiver<i32> {
        let (tx, rx) = oneshot::channel();
        if let Some(code) = *self.exit_watch_rx.borrow() {
            let _ = tx.send(code);
            return rx;
        }
        let mut watch_rx = self.exit_watch_rx.clone();
        tokio::spawn(async move {
            if let Some(code) = *watch_rx.borrow_and_update() {
                let _ = tx.send(code);
                return;
            }
            while watch_rx.changed().await.is_ok() {
                if let Some(code) = *watch_rx.borrow_and_update() {
                    let _ = tx.send(code);
                    return;
                }
            }
            let _ = tx.send(-1);
        });
        rx
    }

    /// Inspect the PTY's current foreground process group leader (executable path,
    /// current working directory, and namespace equality with this daemon).
    pub async fn foreground_process_info(&self) -> Option<ForegroundProcessInfo> {
        actor::ask(&self.ctrl_tx, |reply| {
            PtyControlCmd::ForegroundProcessInfo { reply }
        })
        .await
        .ok()
        .flatten()
    }

    /// Gracefully shut down the PTY child process (`SIGHUP` -> grace period ->
    /// `SIGKILL` on Unix; process termination on Windows).
    pub async fn shutdown(&self) -> Result<()> {
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::Shutdown { reply }).await?
    }

    /// Return the child process ID if known.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Return the slave TTY device path on Unix (e.g. `/dev/pts/N`).
    pub fn tty_name(&self) -> Option<&Path> {
        self.tty_name.as_deref()
    }
}
