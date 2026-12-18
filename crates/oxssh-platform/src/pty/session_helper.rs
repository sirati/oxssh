//! Linux-only launch primitives for the isolated PAM session process.
use super::*;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{fs::OpenOptionsExt, net::UnixStream, process::CommandExt};
use std::process::Command;

const CONTROL: i32 = 3;

/// Install a private parent/worker channel *only* after fork. The parent
/// always keeps CLOEXEC, including during simultaneous user command launches.
#[allow(unsafe_code)]
pub fn configure_control(cmd: &mut Command, socket: UnixStream) -> io::Result<()> {
    if socket.as_raw_fd() < 3 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: socket is owned by the closure. Only async-signal-safe syscalls
    // are used after fork and the original descriptor is close-on-exec.
    unsafe {
        cmd.pre_exec(move || {
            let fd = socket.as_raw_fd();
            if fd != CONTROL && libc::dup2(fd, CONTROL) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(CONTROL, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// Call once in the helper at process entry before constructing Tokio.
/// Verify that the socket was created by our actual parent at the same UID.
#[allow(unsafe_code)]
pub fn worker_control() -> io::Result<UnixStream> {
    crate::privsep::close_extra_fds(&[0, 1, 2, CONTROL]);
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: getsockopt receives a live, writable ucred with matching size.
    // F_DUPFD_CLOEXEC returns an exclusively owned fd on success.
    unsafe {
        if libc::getsockopt(
            CONTROL,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        ) != 0
            || len as usize != std::mem::size_of_val(&cred)
            || cred.uid != libc::geteuid()
            || cred.pid != libc::getppid()
            || libc::getuid() != libc::geteuid()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let fd = libc::fcntl(CONTROL, libc::F_DUPFD_CLOEXEC, 4);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = UnixStream::from(OwnedFd::from_raw_fd(fd));
        libc::close(CONTROL);
        socket.peer_addr()?;
        Ok(socket)
    }
}

/// Spawn only a trusted login supervisor. The PTY belongs to the account.
/// The caller must pass no client-supplied environment into the supervisor.
#[allow(unsafe_code)]
pub fn spawn_with_pty(
    mut cmd: Command,
    identity: &UserIdentity,
    size: WindowSize,
) -> Result<AsyncPty> {
    let pair = native_pty_system()
        .openpty(to_pty_size(size))
        .map_err(|e| io::Error::other(format!("openpty failed: {e}")))?;
    let path = pair
        .master
        .tty_name()
        .ok_or_else(|| io::Error::other("missing PAM tty"))?;
    if crate::current_euid() == 0 {
        unix_spawn::configure_pty_slave_permissions(&path, identity.uid, identity.gid)?;
    }
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(&path)?;
    cmd.stdin(slave.try_clone()?)
        .stdout(slave.try_clone()?)
        .stderr(slave);
    // SAFETY: setsid and TIOCSCTTY operate on this child and its stdin only.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    drop(pair.slave);
    process::drive_child(pair.master, Box::new(child), Some(path))
}

/// Initialize target supplementary groups before PAM applies its own changes.
/// Never call from the daemon. Only the single-threaded supervisor may use this.
#[allow(unsafe_code)]
pub fn initialize_groups(identity: &UserIdentity) -> io::Result<()> {
    if crate::current_euid() == 0 {
        let groups = identity.drop_groups();
        // SAFETY: groups contains exactly the number of gids passed here.
        if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Preserve supplementary groups already selected by PAM. Apply the primary
/// credentials, verify them and arm parent-death cleanup AFTER the UID change.
#[allow(unsafe_code)]
pub fn configure_login_child(
    cmd: &mut Command,
    id: &UserIdentity,
    cwd: Option<&Path>,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let cwd = cwd
        .map(|p| std::ffi::CString::new(p.as_os_str().as_bytes()))
        .transpose()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    // Capture open PAM descriptors in the single-threaded supervisor so the
    // exec child cannot inherit them. The supervisor still owns them on close.
    let mut close = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        if let Ok(fd) = name.to_string_lossy().parse::<i32>()
            && fd > 2
        {
            close.push(fd);
        }
    }

    let (uid, gid) = (id.uid, id.gid);
    let supervisor = std::process::id();
    // SAFETY: the closure runs after fork. All calls use scalar arguments;
    // no heap allocation or locks are taken before exec.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &close {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    && io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
                {
                    return Err(io::Error::last_os_error());
                }
            }
            if uid == u32::MAX || gid == u32::MAX {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            if libc::geteuid() == 0
                && (libc::setresgid(gid, gid, gid) < 0 || libc::setresuid(uid, uid, uid) < 0)
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getuid() != uid
                || libc::geteuid() != uid
                || libc::getgid() != gid
                || libc::getegid() != gid
            {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            if let Some(dir) = &cwd
                && libc::chdir(dir.as_ptr()) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != supervisor {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    Ok(())
}

/// Catch signals sent to a session group while the supervisor waits. exec
/// resets caught handlers for the actual command, which receives the same
/// signal. The supervisor must remain alive to run pam_close_session.
#[allow(unsafe_code)]
pub fn catch_group_signals() -> io::Result<()> {
    extern "C" fn ignore(_: libc::c_int) {}
    for sig in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
        // SAFETY: this is a single-threaded supervisor. The signal handler
        // has C ABI, returns immediately and touches no memory.
        if unsafe { libc::signal(sig, ignore as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The daemon creates one group per piped supervisor before exec. The child
/// is still owned and unreaped, so its PID cannot have been reused.
#[allow(unsafe_code)]
pub fn stop_group(child: &tokio::process::Child) -> io::Result<()> {
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .filter(|id| *id > 1)
        .ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: getpgid only reads metadata, and the negative PID targets
    // this child's verified group, excluding the special values 0 and -1.
    if unsafe { libc::getpgid(pid) } != pid {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if unsafe { libc::kill(-pid, libc::SIGTERM) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
