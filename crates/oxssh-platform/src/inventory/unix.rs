use super::category::PRUNE;
use super::*;
use crate::privsep::{current_euid, peer_uid};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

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
    let removed = records.extract_if(.., |r| {
        if r.stop.is_closed() {
            return true;
        }
        if r.uid != caller || (op == 1 && r.id != id) {
            return false;
        }
        let status = r.state.load(Ordering::Acquire);
        if status == STOPPED
            || (op == PRUNE && (status != DETACHED || !category::matches(id, &r.detail)))
        {
            return false;
        }
        // If a detached stream reattached after the snapshot, leave it alone.
        if op != 0
            && r.state
                .compare_exchange(status, STOPPED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        let state = if op != 0 {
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
        out.push_str(&format!(
            "{instance:016x}-{:016x} {pid} {state} {detail}\n",
            r.id
        ));
        op != 0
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
    if !(matches!(op, 0 | 1) || op == PRUNE && category::valid(id)) {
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

fn parse_id(text: &str) -> io::Result<(u64, u64)> {
    let bad = || io::Error::other("expected the complete ID from oxssh --forwards");
    let (a, b) = text.split_once('-').ok_or_else(bad)?;
    if a.len() != 16 || b.len() != 16 {
        return Err(bad());
    }
    Ok((
        u64::from_str_radix(a, 16).map_err(|_| bad())?,
        u64::from_str_radix(b, 16).map_err(|_| bad())?,
    ))
}

async fn rpc(path: PathBuf, owner: u32, op: u8, id: u64) -> io::Result<String> {
    let mut stream = UnixStream::connect(&path).await?;
    if peer_uid(&stream).ok() != Some(owner) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.write_all(MAGIC).await?;
    stream.write_u8(op).await?;
    stream.write_u64(id).await?;
    let mut magic = [0; 8];
    stream.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut result = String::new();
    stream
        .take(MAX as u64 + 1)
        .read_to_string(&mut result)
        .await?;
    if result.len() > MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    result.retain(|c| c == '\n' || !c.is_control());
    Ok(result)
}

pub async fn query(args: &[String]) -> io::Result<()> {
    let (op, target, id) = match args {
        [] => (0, None, 0),
        [s] if s == "list" => (0, None, 0),
        [s, categories @ ..] if s == "prune" => (PRUNE, None, category::parse(categories)?),
        [s, key] if s == "stop" => {
            let (owner, id) = parse_id(key)?;
            (1, Some(owner), id)
        }
        _ => {
            return Err(io::Error::other(
                "usage: oxssh --forwards [list | stop ID | prune CATEGORY... | prune all]",
            ));
        }
    };
    let uid = current_euid();
    let mut rows = Vec::new();
    let mut failures = 0;
    for entry in std::fs::read_dir("/tmp")?.flatten() {
        let name = entry.file_name();
        let Some(key) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        let mut fields = key.split('-');
        let (Some(owner), Some(pid), Some(instance), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(owner), Ok(_), Ok(instance)) = (
            owner.parse::<u32>(),
            pid.parse::<u32>(),
            u64::from_str_radix(instance, 16),
        ) else {
            continue;
        };
        if (owner != 0 && owner != uid) || target.is_some_and(|t| t != instance) {
            continue;
        }
        let Ok(m) = entry.path().symlink_metadata() else {
            continue;
        };
        if !m.file_type().is_socket() || m.uid() != owner {
            continue;
        }
        match tokio::time::timeout(WAIT, rpc(entry.path(), owner, op, id)).await {
            Ok(Ok(reply)) => rows.extend(reply.lines().map(str::to_owned)),
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) => {}
            _ => failures += 1,
        }
    }
    rows.sort();
    if !rows.is_empty() {
        println!("ID                                PID STATE DIRECTION KIND ENDPOINT");
        for row in rows {
            println!("{row}");
        }
    } else if op == 1 {
        return Err(io::Error::other("forward not found for this user"));
    } else if failures == 0 {
        println!(
            "{}",
            if op == PRUNE {
                "No disconnected forwards."
            } else {
                "No forwards."
            }
        );
    }
    if failures > 0 {
        return Err(io::Error::other(format!(
            "{failures} forwarding registries unavailable"
        )));
    }
    Ok(())
}
