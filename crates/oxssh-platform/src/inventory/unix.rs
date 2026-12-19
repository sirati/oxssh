use super::category::{PREVIEW, PRUNE_ID};
use super::*;
use crate::privsep::{current_euid, peer_uid};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

const PREFIX: &str = ".oxssh-fwd-v1-";
const MAX: usize = 8 * 1024 * 1024;
const WAIT: Duration = Duration::from_secs(2);
const MAGIC: &[u8; 8] = b"OXFWD01\0";

pub struct Guard(PathBuf, u64, u64);
impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(m) = self.0.symlink_metadata()
            && (m.dev(), m.ino()) == (self.1, self.2)
        {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// Keep this guard alive until the main command exits.
pub fn install() -> Option<Guard> {
    match bind() {
        Ok(g) => Some(g),
        Err(e) => {
            tracing::warn!(error=%e,"local forwarding inventory unavailable");
            None
        }
    }
}

fn bind() -> io::Result<Guard> {
    let dir = std::fs::metadata("/tmp")?;
    if dir.uid() != 0 || (dir.mode() & 0o022 != 0 && dir.mode() & 0o1000 == 0) {
        return Err(io::Error::other("untrusted temporary directory"));
    }
    let uid = current_euid();
    let pid = std::process::id();
    let instance = rand::random::<u64>();
    let path = Path::new("/tmp").join(format!("{PREFIX}{uid}-{pid}-{instance:016x}"));
    let listener = UnixListener::bind(&path)?;
    let m = path.symlink_metadata()?;
    let guard = Guard(path, m.dev(), m.ino());
    // A root daemon serves multiple accounts. Each request is scoped to the
    // kernel peer UID, including for callers with UID zero.
    std::fs::set_permissions(
        &guard.0,
        std::fs::Permissions::from_mode(if uid == 0 { 0o666 } else { 0o600 }),
    )?;
    let (tx, mut rx) = mpsc::channel(4096);
    REGISTRY
        .set(tx)
        .map_err(|_| io::Error::other("already installed"))?;
    tokio::spawn(async move {
        let mut records = Vec::<Record>::new();
        let (requests, mut inbox) = mpsc::channel::<(u32, u8, u64, oneshot::Sender<String>)>(64);
        let limit = Arc::new(tokio::sync::Semaphore::new(64));
        let mut gc = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                Some(record) = rx.recv() => records.push(record),
                _ = gc.tick() => records.retain(|r| !r.stop.is_closed()),
                Some((caller, op, id, response)) = inbox.recv() => {
                    let _ = response.send(dispatch(&mut records, caller, op, id, instance, pid));
                }
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let Ok(caller) = peer_uid(&stream) else { continue; };
                    if uid != 0 && caller != uid { continue; }
                    let Ok(permit) = limit.clone().try_acquire_owned() else { continue; };
                    let requests = requests.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(WAIT, handle(stream, caller, requests)).await;
                    });
                }
            }
        }
    });
    Ok(guard)
}

fn dispatch(
    records: &mut Vec<Record>,
    caller: u32,
    op: u8,
    id: u64,
    instance: u64,
    pid: u32,
) -> String {
    let mut out = String::new();
    let stop = matches!(op, 1 | PRUNE_ID);
    let removed = records.extract_if(.., |r| {
        if r.stop.is_closed() {
            return true;
        }
        if r.uid != caller || (stop && r.id != id) {
            return false;
        }
        let status = r.state.load(Ordering::Acquire);
        if status == STOPPED
            || (matches!(op, PREVIEW | PRUNE_ID) && status != DETACHED)
            || (op == PREVIEW && !category::matches(id, &r.detail, r.service))
        {
            return false;
        }
        // If a detached stream reattached after the snapshot, leave it alone.
        if stop
            && r.state
                .compare_exchange(status, STOPPED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        let state = if stop {
            "stopping"
        } else if status == DETACHED {
            "disconnected"
        } else {
            "active"
        };
        let detail: String = r
            .detail
            .chars()
            .filter(|c| !c.is_control())
            .take(4096)
            .collect();
        let service = if r.service == Service::Other {
            String::new()
        } else {
            format!(" [{}]", r.service.label())
        };
        out.push_str(&format!(
            "{instance:016x}-{:016x} {pid} {state} {detail}{service}\n",
            r.id
        ));
        stop
    });
    for record in removed {
        let _ = record.stop.send(());
    }
    out
}

async fn handle(
    mut stream: UnixStream,
    caller: u32,
    requests: mpsc::Sender<(u32, u8, u64, oneshot::Sender<String>)>,
) -> io::Result<()> {
    let mut magic = [0; 8];
    stream.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        return Ok(());
    }
    let op = stream.read_u8().await?;
    let id = stream.read_u64().await?;
    if !(matches!(op, 0 | 1 | PRUNE_ID) || op == PREVIEW && category::valid(id)) {
        return Ok(());
    }
    let (tx, rx) = oneshot::channel();
    if requests.send((caller, op, id, tx)).await.is_err() {
        return Ok(());
    }
    if let Ok(out) = rx.await {
        stream.write_all(MAGIC).await?;
        stream.write_all(out.as_bytes()).await?;
    }
    Ok(())
}

mod query;
pub use query::query;
