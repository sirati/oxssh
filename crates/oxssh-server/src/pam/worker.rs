//! Bounded request/response transport on a private Unix socket. Passwords
//! are separate length-prefixed byte strings, never process arguments or JSON.
use super::{PamSession, Step, denied};
use oxssh_core::Result;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown};
use std::os::{
    fd::{AsFd, OwnedFd},
    unix::net::UnixStream,
};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

mod reaper;
#[cfg(test)]
mod tests;
use zeroize::Zeroizing;

const MAX_FRAME: usize = 512 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
struct Begin {
    user: String,
    peer: IpAddr,
    authenticate: bool,
    tty: Option<String>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Prompts(Vec<(String, bool)>),
    Accepted,
    Opened(Vec<(String, String)>),
}

fn send<T: Serialize>(s: &mut UnixStream, value: &T) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| denied())?);
    if bytes.len() > MAX_FRAME {
        return Err(denied());
    }
    s.write_all(&(bytes.len() as u32).to_be_bytes())?;
    s.write_all(&bytes)?;
    Ok(())
}

fn receive<T: DeserializeOwned>(s: &mut UnixStream) -> Result<T> {
    let mut size = [0; 4];
    s.read_exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if len > MAX_FRAME {
        return Err(denied());
    }
    let mut buf = Zeroizing::new(vec![0; len]);
    s.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|_| denied())
}

pub(super) struct Worker {
    stream: UnixStream,
    child: Option<Child>,
}

impl Worker {
    pub fn spawn(user: &str, peer: IpAddr, authenticate: bool, tty: Option<&str>) -> Result<Self> {
        if user.len() > 256 || tty.is_some_and(|t| t.len() > 512) {
            return Err(denied());
        }
        let (stream, child_side) = UnixStream::pair()?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        // Never start a worker found on PATH or in a user-writable directory.
        let child = Command::new("/proc/self/exe")
            .arg("--pam-worker")
            .env_clear()
            .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin")
            .stdin(Stdio::from(OwnedFd::from(child_side)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut worker = Self {
            stream,
            child: Some(child),
        };
        send(
            &mut worker.stream,
            &Begin {
                user: user.to_owned(),
                peer,
                authenticate,
                tty: tty.map(str::to_owned),
            },
        )?;
        Ok(worker)
    }

    pub fn receive_step(&mut self) -> Result<Step> {
        match receive(&mut self.stream).map_err(|_| denied())? {
            Reply::Prompts(p) if (1..=32).contains(&p.len()) => Ok(Step::Prompts(p)),
            Reply::Accepted => Ok(Step::Accepted),
            _ => Err(denied()),
        }
    }

    pub fn answers(&mut self, answers: &[String]) -> Result<()> {
        if answers
            .iter()
            .any(|answer| answer.len() > 511 || answer.contains('\0'))
        {
            return Err(denied());
        }
        for answer in answers {
            self.stream
                .write_all(&(answer.len() as u16).to_be_bytes())?;
            self.stream.write_all(answer.as_bytes())?;
        }
        Ok(())
    }

    pub fn open(mut self, tty: Option<&str>) -> Result<PamSession> {
        send(&mut self.stream, &tty)?;
        let Reply::Opened(env) = receive(&mut self.stream).map_err(|_| denied())? else {
            return Err(denied());
        };
        Ok(PamSession { _worker: self, env })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        reaper::enqueue(child);
    }
}

fn read_answer(s: &mut UnixStream) -> Result<Zeroizing<String>> {
    let mut size = [0; 2];
    s.read_exact(&mut size)?;
    let len = u16::from_be_bytes(size) as usize;
    if len > 511 {
        return Err(denied());
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    s.read_exact(&mut bytes)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| denied())?;
    if text.contains('\0') {
        return Err(denied());
    }
    Ok(Zeroizing::new(text.to_owned()))
}

pub(super) fn serve() -> Result<()> {
    let mut stream = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    stream.peer_addr()?;
    oxssh_platform::set_fd_cloexec(0, true)?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let request: Begin = receive(&mut stream)?;
    let mut io = stream.try_clone()?;
    let mut rounds = 0;
    let mut tx = oxssh_platform::pam::Transaction::authorize(
        &request.user,
        request.peer,
        request.tty.as_deref(),
        request.authenticate,
        Box::new(move |prompts| {
            rounds += 1;
            if rounds > 32 {
                return Err(denied());
            }
            let count = prompts.len();
            send(&mut io, &Reply::Prompts(prompts))?;
            (0..count).map(|_| read_answer(&mut io)).collect()
        }),
    )?;
    send(&mut stream, &Reply::Accepted)?;
    let Ok(tty) = receive::<Option<String>>(&mut stream) else {
        return Ok(());
    };
    tx.open(tty.as_deref())?;
    stream.set_read_timeout(None)?;
    send(&mut stream, &Reply::Opened(tx.environment()?))?;
    // Parent disconnection closes the session and deletes credentials.
    let mut buf = [0u8; 1];
    let _ = stream.read(&mut buf);
    drop(tx);
    Ok(())
}
