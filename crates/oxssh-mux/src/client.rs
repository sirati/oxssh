//! `ControlClient` for interacting with an existing `ControlMasterActor` over
//! its IPC socket/pipe, plus OpenSSH-compatible `ControlPath` token expansion.
//!
//! Zero locks and `#![forbid(unsafe_code)]`.

use crate::ipc::{self, IpcClientReadHalf, IpcClientWriteHalf};
use crate::protocol::{
    ActiveForwardInfo, MuxClientFrame, MuxRequest, MuxResponse, MuxServerFrame, PtySpec,
    read_response, read_server_frame_opt, write_client_frame, write_request,
};
use oxssh_core::{ForwardSpec, OxError, Result, WindowSize};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// Status returned by `ControlClient::check()` (`-O check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterCheckInfo {
    pub master_pid: u32,
    pub active_sessions: usize,
    pub forwards: usize,
    pub supports_subsystems: bool,
}

/// Request options for opening a multiplexed session via `ControlClient::open_session()`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenSessionRequest {
    /// `None` requests an interactive login shell; `Some(cmd)` runs a remote command.
    pub command: Option<String>,
    /// Optional PTY allocation parameters.
    pub pty: Option<PtySpec>,
    /// Environment variables (`(key, value)`) to forward to the session.
    pub env: Vec<(String, String)>,
    /// Whether to request SSH agent forwarding for this session.
    pub forward_agent: bool,
    /// Optional SSH subsystem name (e.g. `"sftp"`).
    pub subsystem: Option<String>,
    /// Optional local Unix socket path for `OxAppTransport v1` rich sideband attachment.
    pub app_transport_sock: Option<String>,
    pub sftp_bulk: bool,
    pub sftp_bulk_auto: bool,
}

impl OpenSessionRequest {
    pub fn shell() -> Self {
        Self::default()
    }

    pub fn exec(command: impl Into<String>) -> Self {
        Self {
            command: Some(command.into()),
            ..Self::default()
        }
    }

    pub fn subsystem(name: impl Into<String>) -> Self {
        Self {
            subsystem: Some(name.into()),
            ..Self::default()
        }
    }

    pub fn with_pty(mut self, pty: PtySpec) -> Self {
        self.pty = Some(pty);
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn with_forward_agent(mut self, enabled: bool) -> Self {
        self.forward_agent = enabled;
        self
    }

    pub fn with_subsystem(mut self, subsystem: impl Into<String>) -> Self {
        self.subsystem = Some(subsystem.into());
        self
    }

    pub fn with_app_transport_sock(mut self, sock_path: impl Into<String>) -> Self {
        self.app_transport_sock = Some(sock_path.into());
        self
    }
}

/// Client for issuing `-O` control commands and attaching multiplexed sessions
/// to a running `ControlMasterActor`.
#[derive(Debug, Clone)]
pub struct ControlClient {
    control_path: PathBuf,
}

impl ControlClient {
    /// Create a `ControlClient` targeting the given resolved `ControlPath`.
    pub fn new(control_path: impl Into<PathBuf>) -> Self {
        Self {
            control_path: control_path.into(),
        }
    }

    pub fn control_path(&self) -> &Path {
        &self.control_path
    }

    async fn rpc(&self, req: &MuxRequest) -> Result<MuxResponse> {
        let mut stream = ipc::connect(&self.control_path).await?;
        write_request(&mut stream, req).await?;
        read_response(&mut stream).await
    }

    /// Execute `-O check`: verify the master is running and return PID + active counts.
    pub async fn check(&self) -> Result<MasterCheckInfo> {
        match self.rpc(&MuxRequest::Check).await? {
            MuxResponse::Alive {
                master_pid,
                active_sessions,
                forwards,
                supports_subsystems,
            } => Ok(MasterCheckInfo {
                master_pid,
                active_sessions,
                forwards,
                supports_subsystems,
            }),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to Check: {other:?}"
            ))),
        }
    }

    /// Execute `-O exit`: immediately terminate the master and all active sessions.
    pub async fn exit(&self) -> Result<()> {
        match self.rpc(&MuxRequest::Exit).await? {
            MuxResponse::Ack => Ok(()),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to Exit: {other:?}"
            ))),
        }
    }

    /// Execute `-O stop`: stop accepting new clients; exit once active sessions finish.
    pub async fn stop(&self) -> Result<()> {
        match self.rpc(&MuxRequest::Stop).await? {
            MuxResponse::Ack => Ok(()),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to Stop: {other:?}"
            ))),
        }
    }

    /// Execute `-O forward` (or `~C -L/-R/-D`): establish a new forward on the master.
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardInfo> {
        match self.rpc(&MuxRequest::AddForward(spec.clone())).await? {
            MuxResponse::ForwardAdded { id, bound_addr } => Ok(ActiveForwardInfo {
                id,
                spec,
                bound_addr,
            }),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to AddForward: {other:?}"
            ))),
        }
    }

    /// Execute `-O cancel` (or `~C -KL/-KR/-KD`): cancel an active forward on the master.
    pub async fn cancel_forward(&self, spec: ForwardSpec) -> Result<()> {
        match self.rpc(&MuxRequest::CancelForward(spec)).await? {
            MuxResponse::ForwardCancelled => Ok(()),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to CancelForward: {other:?}"
            ))),
        }
    }

    /// Execute `~#`: list all active forwards managed by the master.
    pub async fn list_forwards(&self) -> Result<Vec<ActiveForwardInfo>> {
        match self.rpc(&MuxRequest::ListForwards).await? {
            MuxResponse::ForwardsList(list) => Ok(list),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to ListForwards: {other:?}"
            ))),
        }
    }

    /// Open a multiplexed interactive shell or command session over a dedicated
    /// IPC stream to the master.
    pub async fn open_session(&self, req: OpenSessionRequest) -> Result<MuxSessionStream> {
        let mut stream = ipc::connect(&self.control_path).await?;
        let wire_req = MuxRequest::OpenSession {
            command: req.command,
            pty: req.pty,
            env: req.env,
            forward_agent: req.forward_agent,
            subsystem: req.subsystem,
            app_transport_sock: req.app_transport_sock,
            sftp_bulk: req.sftp_bulk,
            sftp_bulk_auto: req.sftp_bulk_auto,
        };
        write_request(&mut stream, &wire_req).await?;

        match read_response(&mut stream).await? {
            MuxResponse::SessionOpened {
                session_id,
                rich_accepted,
            } => {
                let (read_half, write_half) = ipc::split_client_stream(stream);
                Ok(MuxSessionStream {
                    session_id,
                    rich_accepted,
                    writer: MuxSessionWriter { write_half },
                    reader: MuxSessionReader { read_half },
                })
            }
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to OpenSession: {other:?}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Multiplexed slave session stream (lock-free, splittable)
// ---------------------------------------------------------------------------

/// Bidirectional multiplexed session stream attached to a `ControlMasterActor`.
///
/// Call [`Self::split`] to obtain independent writer and reader halves for
/// concurrent full-duplex I/O without any locks.
pub struct MuxSessionStream {
    session_id: u64,
    rich_accepted: bool,
    writer: MuxSessionWriter,
    reader: MuxSessionReader,
}

impl MuxSessionStream {
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Whether the master accepted and attached the requested `app_transport_sock`.
    pub fn rich_accepted(&self) -> bool {
        self.rich_accepted
    }

    /// Split into independent write (stdin/resize/signal) and read (stdout/stderr/exit) halves.
    pub fn split(self) -> (MuxSessionWriter, MuxSessionReader) {
        (self.writer, self.reader)
    }

    pub async fn send_stdin(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        self.writer.send_stdin(data).await
    }

    pub async fn send_stdin_eof(&mut self) -> Result<()> {
        self.writer.send_stdin_eof().await
    }

    pub async fn resize(&mut self, size: WindowSize) -> Result<()> {
        self.writer.resize(size).await
    }

    pub async fn send_signal(&mut self, signal: impl Into<String>) -> Result<()> {
        self.writer.send_signal(signal).await
    }

    pub async fn close(&mut self) -> Result<()> {
        self.writer.close().await
    }

    pub async fn recv(&mut self) -> Result<Option<MuxServerFrame>> {
        self.reader.recv().await
    }
}

/// Write half of a multiplexed slave session (`stdin`, `resize`, `signal`, `close`).
pub struct MuxSessionWriter {
    write_half: IpcClientWriteHalf,
}

impl MuxSessionWriter {
    pub async fn send_stdin(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Stdin(data.into())).await
    }

    pub async fn send_stdin_eof(&mut self) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::StdinEof).await
    }

    pub async fn resize(&mut self, size: WindowSize) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Resize(size)).await
    }

    pub async fn send_signal(&mut self, signal: impl Into<String>) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Signal(signal.into())).await
    }

    pub async fn close(&mut self) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Close).await?;
        self.write_half.shutdown().await?;
        Ok(())
    }
}

/// Read half of a multiplexed slave session (`stdout`, `stderr`, `exit_status`, `eof`).
pub struct MuxSessionReader {
    read_half: IpcClientReadHalf,
}

impl MuxSessionReader {
    pub async fn recv(&mut self) -> Result<Option<MuxServerFrame>> {
        read_server_frame_opt(&mut self.read_half).await
    }
}

// ---------------------------------------------------------------------------
// OpenSSH-compatible ControlPath token expansion
// ---------------------------------------------------------------------------

/// Full token set for expanding OpenSSH `ControlPath` templates.
#[derive(Debug, Clone)]
pub struct ControlPathParams<'a> {
    /// Target remote hostname (`%h`).
    pub host: &'a str,
    /// Original remote hostname as provided on the CLI (`%n`).
    pub original_host: &'a str,
    /// Target remote port (`%p`).
    pub port: u16,
    /// Remote username (`%r`).
    pub user: &'a str,
    /// Local username (`%u`).
    pub local_user: &'a str,
    /// Optional local hostname (`%l`). Defaults to `$HOSTNAME` or `"localhost"`.
    pub local_host: Option<&'a str>,
}

/// Resolve an OpenSSH `ControlPath` template supporting `%h`, `%n`, `%p`, `%r`,
/// `%u`, `%C`, `%l`, `%%`, and leading `~/`.
///
/// `%C` expands to a deterministic 40-character lowercase hex digest (first 20
/// bytes of SHA-256 over `(local_user, host, port, user)`), matching OpenSSH's
/// fixed-length connection hash so Unix domain socket paths stay below the
/// 104/108-byte `sun_path` limit.
pub fn resolve_control_path(
    template: &str,
    host: &str,
    port: u16,
    user: &str,
    local_user: &str,
) -> PathBuf {
    resolve_control_path_full(
        template,
        &ControlPathParams {
            host,
            original_host: host,
            port,
            user,
            local_user,
            local_host: None,
        },
    )
}

/// Extended variant of [`resolve_control_path`] allowing distinct `%h` (resolved
/// hostname), `%n` (original CLI host alias), and `%l` (local hostname).
pub fn resolve_control_path_full(template: &str, params: &ControlPathParams<'_>) -> PathBuf {
    let mut expanded = String::with_capacity(template.len() + 32);
    let mut chars = template.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => expanded.push('%'),
            Some('h') => expanded.push_str(params.host),
            Some('n') => expanded.push_str(params.original_host),
            Some('p') => expanded.push_str(&params.port.to_string()),
            Some('r') => expanded.push_str(params.user),
            Some('u') => expanded.push_str(params.local_user),
            Some('l') => {
                if let Some(lh) = params.local_host {
                    expanded.push_str(lh);
                } else if let Ok(env_host) = std::env::var("HOSTNAME") {
                    expanded.push_str(&env_host);
                } else {
                    expanded.push_str("localhost");
                }
            }
            Some('C') => {
                let hash = connection_hash_hex(
                    params.local_user,
                    params.host,
                    params.port,
                    params.user,
                );
                expanded.push_str(&hash);
            }
            Some(other) => {
                expanded.push('%');
                expanded.push(other);
            }
            None => expanded.push('%'),
        }
    }

    expand_tilde(&expanded)
}

fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
        return PathBuf::from(path);
    }
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix(r"~\"))
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    if let Some(home) = std::env::var_os("USERPROFILE")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    oxssh_core::paths::ssh_dir().parent().map(Path::to_path_buf)
}

/// Deterministic 40-char lowercase hex hash (first 20 bytes of SHA-256) for `%C`.
fn connection_hash_hex(local_user: &str, host: &str, port: u16, remote_user: &str) -> String {
    let mut input =
        Vec::with_capacity(local_user.len() + host.len() + remote_user.len() + 16);
    input.extend_from_slice(local_user.as_bytes());
    input.push(0);
    input.extend_from_slice(host.as_bytes());
    input.push(0);
    input.extend_from_slice(port.to_string().as_bytes());
    input.push(0);
    input.extend_from_slice(remote_user.as_bytes());

    let digest = sha256(&input);
    encode_hex_lower(&digest[..20])
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Pure safe FIPS 180-4 SHA-256 used for `%C` hashing without adding extra crate dependencies.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (word, bytes) in w.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            encode_hex_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            encode_hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            encode_hex_lower(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn resolve_control_path_expands_all_tokens() {
        let p = resolve_control_path(
            "/tmp/oxssh-%u-%r@%h:%p-%n-%%",
            "prod.example.com",
            2222,
            "deploy",
            "alice",
        );
        assert_eq!(
            p,
            PathBuf::from("/tmp/oxssh-alice-deploy@prod.example.com:2222-prod.example.com-%")
        );

        let hashed = resolve_control_path(
            "/tmp/cm-%C",
            "prod.example.com",
            2222,
            "deploy",
            "alice",
        );
        let name = hashed.file_name().unwrap().to_str().unwrap();
        let digest = name.strip_prefix("cm-").unwrap();
        assert_eq!(digest.len(), 40);
        assert!(digest.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

        // Deterministic across identical calls and distinct for different tuples.
        let hashed_same = resolve_control_path(
            "/tmp/cm-%C",
            "prod.example.com",
            2222,
            "deploy",
            "alice",
        );
        let hashed_diff_port = resolve_control_path(
            "/tmp/cm-%C",
            "prod.example.com",
            22,
            "deploy",
            "alice",
        );
        assert_eq!(hashed, hashed_same);
        assert_ne!(hashed, hashed_diff_port);
    }

    #[test]
    fn resolve_control_path_full_distinguishes_host_and_original_host() {
        let p = resolve_control_path_full(
            "/run/oxssh/%n-%h-%p-%r-%u-%l",
            &ControlPathParams {
                host: "10.0.0.42",
                original_host: "bastion",
                port: 2200,
                user: "root",
                local_user: "bob",
                local_host: Some("workstation"),
            },
        );
        assert_eq!(
            p,
            PathBuf::from("/run/oxssh/bastion-10.0.0.42-2200-root-bob-workstation")
        );
    }
}
