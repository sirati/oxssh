use super::*;

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

pub(super) fn spawn_proxy_command(cmd: &str) -> Result<ProxyCommandStream> {
    #[cfg(unix)]
    let mut command = {
        let mut c = tokio::process::Command::new("/bin/sh");
        c.args(["-c", cmd]);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = tokio::process::Command::new("cmd.exe");
        c.args(["/C", cmd]);
        c
    };

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(OxError::Io)?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Transport("ProxyCommand stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Transport("ProxyCommand stdout unavailable".into()))?;

    Ok(ProxyCommandStream {
        stdin,
        stdout,
        _child: child,
    })
}

pub(super) fn spawn_local_command(cmd: &str) {
    #[cfg(unix)]
    let _ = std::process::Command::new("/bin/sh")
        .args(["-c", cmd])
        .status();
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd.exe")
        .args(["/C", cmd])
        .status();
}

/// Signal the `-f` background launcher (if present) that auth/forwards succeeded and detach.
pub(super) fn notify_bg_ready_and_detach(fork_after_auth: bool) {
    if !fork_after_auth {
        return;
    }
    if let Ok(ready_path) = std::env::var(BG_READY_PATH_ENV)
        && !ready_path.is_empty()
        && let Ok(mut file) = std::fs::File::create_new(ready_path)
    {
        let _ = file.write_all(b"OK\n");
    }
    let _ = detach_daemon_session();
}

pub(super) fn decide_allocate_pty(
    request_tty: RequestTty,
    stdin_is_tty: bool,
    has_command: bool,
    session_type: SessionType,
    stdin_null: bool,
) -> bool {
    if session_type != SessionType::Default || stdin_null {
        return false;
    }
    match request_tty {
        RequestTty::No => false,
        RequestTty::Force => true,
        RequestTty::Yes => {
            if !stdin_is_tty {
                eprintln!("Pseudo-terminal will not be allocated because stdin is not a terminal.");
                false
            } else {
                true
            }
        }
        RequestTty::Auto => stdin_is_tty && !has_command,
    }
}

pub(super) fn build_chaff_config(setting: ObscureKeystrokeTiming) -> Option<ChaffConfig> {
    match setting {
        ObscureKeystrokeTiming::No => None,
        ObscureKeystrokeTiming::Yes => Some(ChaffConfig {
            enabled: true,
            interval: DEFAULT_CHAFF_INTERVAL,
            ..ChaffConfig::default()
        }),
        ObscureKeystrokeTiming::IntervalMs(ms) => Some(ChaffConfig {
            enabled: true,
            interval: Duration::from_millis(u64::from(ms.max(1))),
            ..ChaffConfig::default()
        }),
    }
}

pub(super) fn map_control_persist(p: ConfigControlPersist) -> MuxControlPersist {
    match p {
        ConfigControlPersist::No => MuxControlPersist::No,
        ConfigControlPersist::Yes => MuxControlPersist::Yes,
        ConfigControlPersist::Seconds(s) => MuxControlPersist::Seconds(s),
    }
}

pub(super) fn collect_forwarded_env(resolved: &ResolvedHostConfig) -> Vec<(String, String)> {
    let mut env_map: HashMap<String, String> = HashMap::new();
    if !resolved.send_env.is_empty() {
        for (k, v) in std::env::vars() {
            if resolved
                .send_env
                .iter()
                .any(|pat| match_wildcard(&k, pat, false))
            {
                env_map.insert(k, v);
            }
        }
    }
    for (k, v) in &resolved.set_env {
        env_map.insert(k.clone(), v.clone());
    }
    let mut out: Vec<(String, String)> = env_map.into_iter().collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub(super) fn filter_addrs_by_family(
    addrs: Vec<SocketAddr>,
    family: AddressFamily,
) -> Vec<SocketAddr> {
    match family {
        AddressFamily::Any => addrs,
        AddressFamily::Inet => addrs.into_iter().filter(|a| a.is_ipv4()).collect(),
        AddressFamily::Inet6 => addrs.into_iter().filter(|a| a.is_ipv6()).collect(),
    }
}

pub(super) fn write_local_stdout(data: &[u8]) -> Result<()> {
    let mut out = io::stdout();
    out.write_all(data)?;
    out.flush()?;
    Ok(())
}

pub(super) fn format_setup_error(err: &OxError) -> String {
    match err {
        OxError::Io(io_err) => io_err.to_string(),
        other => other.to_string(),
    }
}

pub(super) fn emit_pre_session_error(msg: &str) {
    if diag::current_level() != diag::DiagLevel::Quiet {
        diag::emit_error(msg);
    }
}

pub(super) fn write_local_stderr(data: &[u8]) -> Result<()> {
    let mut err = io::stderr();
    err.write_all(data)?;
    err.flush()?;
    Ok(())
}

// These session-local notices must not affect persistent replay offsets.
// Allow one bounded printable line and supply all terminal escapes locally.
pub(super) fn format_login_notice(message: &str) -> Vec<u8> {
    let line: String = message
        .chars()
        .take(512)
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    format!("\x1b[31m{line}\x1b[0m\r\n").into_bytes()
}

/// Format a server-broadcast [`SystemNoticeEvent`] cleanly for raw-mode stderr display,
/// sanitizing stray terminal control bytes while preserving newlines as CRLF.
pub fn format_system_notice(host: &str, notice: &SystemNoticeEvent) -> String {
    let mut clean = String::with_capacity(notice.message.len() + 8);
    for ch in notice.message.chars() {
        match ch {
            '\r' => {}
            '\n' => clean.push_str("\r\n"),
            '\t' => clean.push('\t'),
            c if c.is_control() => {}
            c => clean.push(c),
        }
    }
    format!(
        "\r\nBroadcast message from {host} ({}): {clean}\r\n",
        notice.kind
    )
}

pub(super) async fn recv_opt<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx.as_mut() {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

pub(super) fn signal_exit_code(signal: &str) -> i32 {
    let norm = signal
        .trim()
        .strip_prefix("SIG")
        .unwrap_or(signal.trim())
        .to_ascii_uppercase();
    let num = match norm.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "ABRT" => 6,
        "FPE" => 8,
        "KILL" => 9,
        "SEGV" => 11,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        _ => 15,
    };
    128 + num
}

pub(super) fn russh_sig_name(sig: &oxssh_ssh2::Sig) -> String {
    match sig {
        oxssh_ssh2::Sig::ABRT => "ABRT".to_owned(),
        oxssh_ssh2::Sig::ALRM => "ALRM".to_owned(),
        oxssh_ssh2::Sig::FPE => "FPE".to_owned(),
        oxssh_ssh2::Sig::HUP => "HUP".to_owned(),
        oxssh_ssh2::Sig::ILL => "ILL".to_owned(),
        oxssh_ssh2::Sig::INT => "INT".to_owned(),
        oxssh_ssh2::Sig::KILL => "KILL".to_owned(),
        oxssh_ssh2::Sig::PIPE => "PIPE".to_owned(),
        oxssh_ssh2::Sig::QUIT => "QUIT".to_owned(),
        oxssh_ssh2::Sig::SEGV => "SEGV".to_owned(),
        oxssh_ssh2::Sig::TERM => "TERM".to_owned(),
        oxssh_ssh2::Sig::USR1 => "USR1".to_owned(),
        oxssh_ssh2::Sig::Custom(name) => name.clone(),
    }
}
