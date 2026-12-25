use super::*;

const QMUX_PROBING: u8 = 0;
const QMUX_CONFIRMED: u8 = 1;
const QMUX_REJECTED: u8 = 2;

/// Linearizable probe lifecycle state shared between `ProbeGatedTcpMuxConnector`,
/// `QmuxProbeRead`, and QUIC-over-QMUX dialers so a confirmed pool can never be rejected.
pub(super) struct QmuxProbeState {
    state: AtomicU8,
    rejected_tx: watch::Sender<bool>,
}

impl QmuxProbeState {
    pub(super) fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let (rejected_tx, rejected_rx) = watch::channel(false);
        (
            Arc::new(Self {
                state: AtomicU8::new(QMUX_PROBING),
                rejected_tx,
            }),
            rejected_rx,
        )
    }

    pub(super) fn is_confirmed(&self) -> bool {
        self.state.load(Ordering::Acquire) == QMUX_CONFIRMED
    }

    pub(super) fn is_rejected(&self) -> bool {
        self.state.load(Ordering::Acquire) == QMUX_REJECTED
    }

    pub(super) fn subscribe_rejected(&self) -> watch::Receiver<bool> {
        self.rejected_tx.subscribe()
    }

    pub(super) fn try_reject(&self) {
        if self
            .state
            .compare_exchange(
                QMUX_PROBING,
                QMUX_REJECTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.rejected_tx.send_replace(true);
        }
    }

    pub(super) fn confirm(&self) {
        self.state.store(QMUX_CONFIRMED, Ordering::Release);
        self.rejected_tx.send_replace(false);
    }

    pub(super) async fn wait_rejected(&self, rx: &mut watch::Receiver<bool>) {
        loop {
            if self.is_rejected() {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn simulate_stale_reject_notify(&self) {
        self.rejected_tx.send_replace(true);
    }
}

fn is_definitive_connect_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::PermissionDenied
    )
}

fn is_definitive_hello_error(err: &OxError) -> bool {
    matches!(
        err,
        OxError::Io(io_err)
            if matches!(
                io_err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
            )
    )
}

impl ProbeGatedTcpMuxConnector {
    fn is_unconfirmed_slot0(&self, slot_idx: usize) -> bool {
        slot_idx == 0 && !self.probe_state.is_confirmed()
    }
}

impl LinkConnector for ProbeGatedTcpMuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let mut rejected_rx = self.probe_state.subscribe_rejected();
        if self.probe_state.is_rejected() {
            return Err(OxError::Protocol("QMUX rejected by peer".into()));
        }

        if slot_idx > 0 {
            let mut expand_rx = self.expand_links_rx.clone();
            while !*expand_rx.borrow() {
                tokio::select! {
                    biased;
                    () = self.probe_state.wait_rejected(&mut rejected_rx) => {
                        return Err(OxError::Protocol("QMUX rejected by peer".into()));
                    }
                    res = expand_rx.changed() => {
                        if res.is_err() {
                            return Err(OxError::Protocol("QMUX probe cancelled".into()));
                        }
                    }
                }
            }
            if self.probe_state.is_rejected() {
                return Err(OxError::Protocol("QMUX rejected by peer".into()));
            }
        }

        let permit = tokio::select! {
            biased;
            () = self.probe_state.wait_rejected(&mut rejected_rx) => {
                return Err(OxError::Protocol("QMUX rejected by peer".into()));
            }
            res = self.connect_sem.acquire() => {
                res.map_err(|_| OxError::Protocol("QMUX connect gate closed".into()))?
            }
        };

        let stream =
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(self.addr)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    if slot_idx == 0 && is_definitive_connect_error(&e) {
                        self.probe_state.try_reject();
                    }
                    return Err(OxError::Io(e));
                }
                Err(_) => {
                    if slot_idx == 0 {
                        self.probe_state.try_reject();
                    }
                    return Err(OxError::Timeout(format!(
                        "QMUX TCP connect to {} timed out",
                        self.addr
                    )));
                }
            };
        let _ = stream.set_nodelay(true);
        let (rd, mut wr) = stream.into_split();
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        if let Err(err) = write_hello(&mut wr, &hello).await {
            if slot_idx == 0 && is_definitive_hello_error(&err) {
                self.probe_state.try_reject();
            }
            return Err(err);
        }
        drop(permit);

        if self.is_unconfirmed_slot0(slot_idx) {
            Ok((
                Box::new(QmuxProbeRead::new(
                    Box::new(rd),
                    Arc::clone(&self.probe_state),
                )),
                Box::new(wr),
            ))
        } else {
            Ok((Box::new(rd), Box::new(wr)))
        }
    }
}
