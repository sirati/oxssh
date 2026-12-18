//! A single short-poll reaper per daemon. Avoid a new thread per failed
//! login and never leave a hung PAM module or a zombie on resource failure.
use std::process::Child;
use std::sync::{
    OnceLock,
    mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel},
};
use std::time::{Duration, Instant};

const CAPACITY: usize = 256;
static REAPER: OnceLock<Option<SyncSender<Child>>> = OnceLock::new();

pub(super) fn enqueue(child: Child) {
    let tx = REAPER.get_or_init(|| {
        let (tx, rx) = sync_channel(CAPACITY);
        std::thread::Builder::new()
            .name("pam-reaper".into())
            .spawn(move || run(rx))
            .ok()
            .map(|_| tx)
    });
    if let Some(tx) = tx {
        if let Err(TrySendError::Full(child) | TrySendError::Disconnected(child)) =
            tx.try_send(child)
        {
            stop(child);
        }
    } else {
        stop(child);
    }
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn run(rx: Receiver<Child>) {
    let mut pending: Vec<(Instant, Child)> = Vec::new();
    loop {
        let now = Instant::now();
        pending.retain_mut(|(deadline, child)| match child.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) if now < *deadline => true,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                false
            }
        });
        let next = if pending.is_empty() {
            rx.recv().ok()
        } else {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Disconnected) => None,
                Err(RecvTimeoutError::Timeout) => continue,
            }
        };
        match next {
            Some(c) if pending.len() >= CAPACITY => stop(c),
            Some(c) => pending.push((Instant::now() + super::TIMEOUT, c)),
            None => break,
        }
    }
    for (_, child) in pending {
        stop(child);
    }
}
