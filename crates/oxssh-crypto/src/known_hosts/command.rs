//! KnownHostsCommand is a local executable with an argument vector. Substituted
//! host/key values are never parsed again as quoting or shell syntax.
use super::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_OUTPUT: usize = 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(5);

pub(super) fn lookup(
    args: &[String],
    host: &str,
    port: u16,
    key: Option<&PublicKey>,
) -> Result<Vec<KnownHostEntry>> {
    let (program, args) = args
        .split_first()
        .ok_or_else(|| OxError::Config("missing KnownHostsCommand program".into()))?;
    let host_token = format_known_host_pattern(host, port);
    if host_token.starts_with('-')
        || !host_token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"[]:._%-".contains(&c))
    {
        return Err(OxError::Config("unsafe KnownHostsCommand target".into()));
    }
    let raw = key
        .map(|pk| pk.to_bytes())
        .transpose()
        .map_err(|_| OxError::Crypto("could not encode host key".into()))?;
    let blob = raw.map(|data| BASE64_STANDARD.encode(data));
    let algorithm = key.map(|pk| match pk.key_data().certificate() {
        Some(cert) => cert.algorithm().to_certificate_type(),
        None => pk.algorithm().to_string(),
    });
    let fp = key.map(ssh_fingerprint_sha256);
    let mut cmd = Command::new(program);
    for arg in args {
        let mut chars = arg.chars();
        let mut value = String::new();
        while let Some(c) = chars.next() {
            if c != '%' {
                value.push(c);
                continue;
            }
            value.push_str(match chars.next() {
                Some('%') => "%",
                Some('H') => &host_token,
                Some('I') => {
                    if key.is_some() {
                        "HOSTNAME"
                    } else {
                        "ORDER"
                    }
                }
                Some('K') => blob.as_deref().unwrap_or("(NONE)"),
                Some('t') => algorithm.as_deref().unwrap_or("(NONE)"),
                Some('f') => fp.as_deref().unwrap_or("(NONE)"),
                _ => return Err(OxError::Config("invalid KnownHostsCommand token".into())),
            });
        }
        cmd.arg(value);
    }
    let bytes =
        capture(&mut cmd).map_err(|e| OxError::Config(format!("KnownHostsCommand failed: {e}")))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| OxError::Config("KnownHostsCommand returned invalid UTF-8".into()))?;
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(|s| {
            parse_known_hosts_line(s)
                .map_err(|_| OxError::Config("invalid KnownHostsCommand output".into()))
        })
        .collect()
}

fn capture(cmd: &mut Command) -> std::io::Result<Vec<u8>> {
    use std::io::Error;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + DEADLINE;
    let result = (|| {
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::other("missing helper stdout"))?;
        let bytes = read_output(stdout, deadline)?;
        if bytes.len() > MAX_OUTPUT {
            return Err(Error::other("output exceeds 1 MiB"));
        }
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(Error::other(format!("helper exited with {status}")));
                }
                return Ok(bytes);
            }
            if Instant::now() >= deadline {
                return Err(Error::other("helper timed out"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if result.is_err() {
        // An unreaped child still owns its PID. Never signal a process
        // group once try_wait has reaped the leader and released the ID.
        #[cfg(unix)]
        if matches!(child.try_wait(), Ok(None)) {
            let _ = rustix::process::kill_process_group(
                rustix::process::Pid::from_child(&child),
                rustix::process::Signal::KILL,
            );
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(unix)]
fn read_output(
    mut stdout: std::process::ChildStdout,
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use std::io::{Error, ErrorKind};
    fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    while Instant::now() < deadline {
        match stdout.read(&mut buf) {
            Ok(0) => return Ok(bytes),
            Ok(n) if n + bytes.len() <= MAX_OUTPUT => bytes.extend_from_slice(&buf[..n]),
            Ok(_) => return Err(Error::other("output exceeds 1 MiB")),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e),
        }
    }
    Err(Error::other("output timed out"))
}

#[cfg(not(unix))]
fn read_output(stdout: std::process::ChildStdout, deadline: Instant) -> std::io::Result<Vec<u8>> {
    use std::{io::Error, sync::mpsc::sync_channel};
    let (tx, rx) = sync_channel(1);
    std::thread::Builder::new()
        .name("known-hosts-output".into())
        .spawn(move || {
            let mut raw = Vec::new();
            let read = stdout
                .take(MAX_OUTPUT as u64 + 1)
                .read_to_end(&mut raw)
                .map(|_| raw);
            let _ = tx.send(read);
        })?;
    let bytes = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| Error::other("output timed out"))??;
    Ok(bytes)
}
