//! Process-local forwarding inventory. Only display metadata crosses local IPC.
//! Management IDs are independent of transport credentials and session IDs.
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU8, Ordering},
};
use tokio::sync::{mpsc, oneshot};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
mod category;
#[cfg(unix)]
pub use unix::{install, query};

#[cfg(not(unix))]
pub fn install() {}

#[cfg(not(unix))]
pub async fn query(_: &[String]) -> std::io::Result<()> {
    Err(std::io::Error::other(
        "local forwarding inventory requires Unix peer credentials",
    ))
}

const ACTIVE: u8 = 0;
const DETACHED: u8 = 1;
const STOPPED: u8 = 2;
static REGISTRY: OnceLock<mpsc::Sender<Record>> = OnceLock::new();

#[cfg_attr(not(unix), allow(dead_code))]
struct Record {
    uid: u32,
    id: u64,
    detail: String,
    state: Arc<AtomicU8>,
    stop: oneshot::Sender<()>,
}

/// The endpoint owner holds this guard for exactly the socket's lifetime.
pub struct Registration {
    state: Arc<AtomicU8>,
    stop: Option<oneshot::Receiver<()>>,
}

impl Registration {
    pub fn track(uid: u32, detail: String, detached: bool) -> Self {
        let state = Arc::new(AtomicU8::new(if detached { DETACHED } else { ACTIVE }));
        let stop = REGISTRY.get().and_then(|registry| {
            let (stop, rx) = oneshot::channel();
            let record = Record {
                uid,
                id: rand::random(),
                detail,
                state: state.clone(),
                stop,
            };
            if registry.try_send(record).is_err() {
                tracing::warn!("local forwarding inventory full or unavailable");
                return None;
            }
            Some(rx)
        });
        Self { state, stop }
    }

    pub fn activity(&self) -> impl Fn(bool) + Send + use<> {
        let state = self.state.clone();
        move |detached| {
            let next = if detached { DETACHED } else { ACTIVE };
            let previous = if detached { ACTIVE } else { DETACHED };
            let _ = state.compare_exchange(previous, next, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    pub fn set_detached(&self, detached: bool) {
        self.activity()(detached);
    }

    pub fn is_stopped(&self) -> bool {
        self.state.load(Ordering::Acquire) == STOPPED
    }

    pub async fn cancelled(&mut self) {
        if let Some(rx) = &mut self.stop
            && rx.await.is_ok()
        {
            return;
        }
        std::future::pending().await
    }
}
