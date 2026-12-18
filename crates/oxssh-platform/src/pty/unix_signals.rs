use std::io;

use oxssh_core::{OxError, Result};
use portable_pty::MasterPty;

pub(super) fn parse_signal_name(name: &str) -> Result<libc::c_int> {
    let upper = name.trim().to_ascii_uppercase();
    let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
    let signo = match bare {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "ILL" => libc::SIGILL,
        "ABRT" => libc::SIGABRT,
        "FPE" => libc::SIGFPE,
        "KILL" => libc::SIGKILL,
        "SEGV" => libc::SIGSEGV,
        "PIPE" => libc::SIGPIPE,
        "ALRM" => libc::SIGALRM,
        "TERM" => libc::SIGTERM,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        "CONT" => libc::SIGCONT,
        "STOP" => libc::SIGSTOP,
        "TSTP" => libc::SIGTSTP,
        "WINCH" => libc::SIGWINCH,
        _ => {
            return Err(OxError::Protocol(format!(
                "unknown SSH signal name: {name}"
            )));
        }
    };
    Ok(signo)
}

// kill(0, ...) and kill(-1, ...) have special, broad delivery semantics.
fn child_pid(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|&p| p > 1)
}

#[test]
fn rejects_special_and_unrepresentable_signal_targets() {
    for pid in [0, 1, u32::MAX] {
        assert_eq!(child_pid(pid), None);
    }
    assert_eq!(child_pid(42), Some(42));
}

#[allow(unsafe_code)]
pub(super) fn send_signal(
    master: &dyn MasterPty,
    pid: Option<u32>,
    signo: libc::c_int,
) -> Result<()> {
    let target_pgid = master
        .process_group_leader()
        .filter(|&p| p > 1)
        .or_else(|| pid.and_then(child_pid))
        .ok_or_else(|| OxError::Io(io::Error::other("PTY child has no known PID/PGID")))?;

    // Signal the foreground process group first (`-pgid`).
    // SAFETY: `kill(-pgid, signo)` sends a POSIX signal to the process group.
    let rc = unsafe { libc::kill(-target_pgid, signo) };
    if rc == 0 {
        return Ok(());
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH)
        && let Some(child_pid) = pid.and_then(child_pid)
    {
        // Fallback to signaling the child PID directly if it hasn't formed
        // a foreground group yet.
        // SAFETY: `kill(child_pid, signo)` signals the child process.
        if unsafe { libc::kill(child_pid, signo) } == 0 {
            return Ok(());
        }
        let fallback_err = io::Error::last_os_error();
        if fallback_err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(OxError::Io(fallback_err));
    }

    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(OxError::Io(err))
}

#[allow(unsafe_code)]
pub(super) fn signal_process_groups(master: &dyn MasterPty, pid: Option<u32>, signo: libc::c_int) {
    if let Some(fg_pgid) = master.process_group_leader()
        && fg_pgid > 1
    {
        // SAFETY: Best-effort signal delivery to the PTY foreground process group.
        unsafe {
            libc::kill(-fg_pgid, signo);
        }
    }
    if let Some(p) = pid.and_then(child_pid) {
        // SAFETY: Signal only the child's session group and the child.
        unsafe {
            libc::kill(-p, signo);
            libc::kill(p, signo);
        }
    }
}
