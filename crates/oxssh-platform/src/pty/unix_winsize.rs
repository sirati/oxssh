use oxssh_core::WindowSize;

#[allow(unsafe_code)]
pub(super) fn query_local_winsize() -> Option<WindowSize> {
    for fd in [libc::STDOUT_FILENO, libc::STDIN_FILENO, libc::STDERR_FILENO] {
        // SAFETY: `libc::winsize` is a C POD struct valid when zeroed.
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        #[allow(clippy::cast_lossless)]
        // SAFETY: `TIOCGWINSZ` writes a `libc::winsize` struct to `&mut ws`.
        let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) };
        if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return Some(WindowSize {
                cols: u32::from(ws.ws_col),
                rows: u32::from(ws.ws_row),
                pixel_width: u32::from(ws.ws_xpixel),
                pixel_height: u32::from(ws.ws_ypixel),
            });
        }
    }
    None
}

#[allow(unsafe_code)]
pub(super) fn poll_stdin_readable(
    timeout: std::time::Duration,
) -> std::io::Result<Option<super::StdinPollOutcome>> {
    // If fd 0 is our controlling terminal and another process group holds
    // the foreground (e.g. under `timeout`, `make`, or a background job),
    // calling `read(0)` would deliver `SIGTTIN` and stop the process. Wait
    // passively until we are foregrounded or the caller shuts down.
    // SAFETY: `isatty`, `tcgetpgrp`, and `getpgrp` are thread-safe libc queries.
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    if is_tty {
        // SAFETY: `tcgetpgrp` and `getpgrp` take no pointers and return pid_t.
        let fg_pgid = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
        let my_pgid = unsafe { libc::getpgrp() };
        if fg_pgid > 0 && fg_pgid != my_pgid {
            std::thread::sleep(timeout.min(std::time::Duration::from_millis(50)));
            return Ok(None);
        }
    }

    let mut pfd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: `pfd` is a valid single-element `pollfd` struct for the duration of the call.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(err);
    }
    if rc == 0 {
        return Ok(None);
    }
    if (pfd.revents & libc::POLLNVAL) != 0 {
        return Ok(Some(super::StdinPollOutcome::Hangup));
    }
    if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
        // Re-check foreground ownership before handing off to `read(0)` on a TTY.
        if is_tty {
            // SAFETY: `tcgetpgrp` and `getpgrp` are read-only process queries.
            let fg_pgid = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
            let my_pgid = unsafe { libc::getpgrp() };
            if fg_pgid > 0 && fg_pgid != my_pgid {
                std::thread::sleep(timeout.min(std::time::Duration::from_millis(50)));
                return Ok(None);
            }
        }
        return Ok(Some(super::StdinPollOutcome::Readable));
    }
    Ok(None)
}
