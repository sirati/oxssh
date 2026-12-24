use super::*;

pub(super) fn apply_nested_relay_action(
    action: NestedRelayAction,
    socket_conn_id: Option<u64>,
    suppress_pty_replies: bool,
    out: &mut ShellAssistOutputs,
) {
    if let Some(conn_id) = socket_conn_id {
        for reply in action.reply_to_inner {
            out.nested_socket_replies.push((conn_id, reply));
        }
    } else if !suppress_pty_replies {
        for reply in action.reply_to_inner {
            match encode_apc_frame(&reply) {
                Ok(frame) => out.pty_writes.push(frame),
                Err(err) => warn!(error = %err, "failed encoding nested APC reply"),
            }
        }
    }
    out.upstream_messages.extend(action.forward_upstream);
}

/// Returns `true` when the PTY's live foreground process is `tmux` or `screen`, in which case
/// raw APC replies MUST NEVER be injected into PTY stdin.
pub(super) async fn fg_is_tmux_or_screen(att: &SessionAttachment) -> bool {
    let Ok(Some(fg)) = att.foreground_process_info().await else {
        return false;
    };
    let Some(name) = fg.exe.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.eq_ignore_ascii_case("tmux")
        || name.starts_with("tmux:")
        || name.eq_ignore_ascii_case("screen")
        || name.starts_with("screen-")
}

pub(super) fn clamp_u16(v: u32) -> u16 {
    v.min(u32::from(u16::MAX)) as u16
}

/// Build a [`TerminalMirror`] initialized with the visible character grid and cursor of `snap`.
pub(super) fn mirror_from_snapshot(snap: &ScreenSnapshot) -> TerminalMirror {
    let mut mirror = TerminalMirror::new(WindowSize {
        cols: u32::from(snap.cols),
        rows: u32::from(snap.rows),
        pixel_width: 0,
        pixel_height: 0,
    });
    seed_mirror_from_snapshot(&mut mirror, snap);
    mirror
}

/// Synchronize `mirror` with the visible characters and cursor position of `snap`.
pub(super) fn seed_mirror_from_snapshot(mirror: &mut TerminalMirror, snap: &ScreenSnapshot) {
    mirror.resize(WindowSize {
        cols: u32::from(snap.cols),
        rows: u32::from(snap.rows),
        pixel_width: 0,
        pixel_height: 0,
    });
    let mut seq = String::with_capacity(usize::from(snap.cols) * usize::from(snap.rows) + 64);
    seq.push_str("\x1b[0m\x1b[2J\x1b[?7l");
    for r in 0..snap.rows {
        let _ = write!(seq, "\x1b[{};1H", r + 1);
        if let Some(cells) = snap.row_cells(r) {
            for cell in cells {
                if !cell.wide_spacer {
                    seq.push(cell.ch);
                }
            }
        }
    }
    seq.push_str("\x1b[?7h");
    if snap.cursor.visible {
        seq.push_str("\x1b[?25h");
    } else {
        seq.push_str("\x1b[?25l");
    }
    let _ = write!(seq, "\x1b[{};{}H", snap.cursor.row + 1, snap.cursor.col + 1);
    mirror.feed(seq.as_bytes());
}

/// Best-effort read of `HISTFILE` from `/proc/{pid}/environ` on Linux so direct host shells
/// using a custom history file path load their exact history file.
#[cfg(target_os = "linux")]
pub(super) fn read_process_histfile(pid: u32) -> Option<PathBuf> {
    use std::io::Read;
    let file = std::fs::File::open(format!("/proc/{pid}/environ")).ok()?;
    let mut buf = Vec::new();
    file.take(64 * 1024).read_to_end(&mut buf).ok()?;
    for entry in buf.split(|&b| b == 0) {
        if let Some(val) = entry.strip_prefix(b"HISTFILE=")
            && !val.is_empty()
            && val != b"/dev/null"
            && let Ok(s) = std::str::from_utf8(val)
        {
            return Some(PathBuf::from(s));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_process_histfile(_pid: u32) -> Option<PathBuf> {
    None
}

pub(super) fn spawn_trusted_history_task(
    cmd: TrustedShellCommand,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
    prompt_epoch: u64,
    limit: usize,
    tx: mpsc::Sender<AsyncAssistEvent>,
) {
    tokio::spawn(async move {
        let Ok(output) = run_trusted_helper_command(cmd, user_home_dir, user_uid, user_gid).await
        else {
            return;
        };
        let entries = parse_hook_history_output(&output, limit);
        if !entries.is_empty() {
            let _ = tx
                .send(AsyncAssistEvent::FullHistory {
                    epoch: prompt_epoch,
                    entries,
                })
                .await;
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_trusted_completion_task(
    cmd: TrustedShellCommand,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
    prefix: String,
    level: u8,
    is_path_query: bool,
    max_candidates: usize,
    tx: mpsc::Sender<AsyncAssistEvent>,
) {
    tokio::spawn(async move {
        let output = run_trusted_helper_command(cmd, user_home_dir, user_uid, user_gid)
            .await
            .unwrap_or_default();
        let mut candidates: Vec<CompletionCandidate> =
            parse_hook_completion_output(&output, max_candidates);
        let is_filepath =
            !prefix.is_empty() && (is_path_query || looks_like_filepath_list(&candidates));
        if is_filepath {
            for c in &mut candidates {
                c.is_filepath = true;
            }
        }
        candidates.truncate(max_candidates);
        let _ = tx
            .send(AsyncAssistEvent::Wire(
                AnsiExtMessage::CompletionCacheUpdate {
                    prefix,
                    level: if is_filepath { 1 } else { level },
                    is_filepath,
                    candidates,
                    exhausted: is_filepath || level >= MAX_SUBCOMMAND_DEPTH,
                },
            ))
            .await;
    });
}

pub(super) async fn run_trusted_helper_command(
    trusted: TrustedShellCommand,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
) -> Result<String> {
    let mut cmd = Command::new(&trusted.program);
    cmd.args(&trusted.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("HISTFILE", "/dev/null")
        .env("HISTFILESIZE", "0")
        .env("SAVEHIST", "0")
        .kill_on_drop(true);
    if let Some(home) = user_home_dir {
        cmd.env("HOME", home);
    }
    #[cfg(target_os = "linux")]
    {
        let target_uid = user_uid.unwrap_or_else(oxssh_platform::current_euid);
        let mut runtime_env = Vec::new();
        oxssh_session::apply_linux_user_runtime_env(&mut runtime_env, target_uid);
        for (k, v) in runtime_env {
            cmd.env(k, v);
        }
    }

    // If running as root for an unprivileged user, drop UID/GID using safe std `CommandExt`.
    #[cfg(unix)]
    if oxssh_platform::current_euid() == 0
        && let (Some(uid), Some(gid)) = (user_uid, user_gid)
        && uid != 0
    {
        cmd.gid(gid).uid(uid);
    }
    #[cfg(not(unix))]
    let _ = (user_uid, user_gid);

    let mut child = cmd.spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("trusted helper stdout missing")))?;

    let read_fut = async {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stdout.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let remain = TRUSTED_HELPER_MAX_STDOUT.saturating_sub(out.len());
            if remain == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n.min(remain)]);
        }
        let _ = child.wait().await;
        Ok::<Vec<u8>, std::io::Error>(out)
    };

    let bytes = tokio::time::timeout(TRUSTED_HELPER_TIMEOUT, read_fut)
        .await
        .map_err(|_| OxError::Timeout("trusted shell helper timed out".into()))??;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
