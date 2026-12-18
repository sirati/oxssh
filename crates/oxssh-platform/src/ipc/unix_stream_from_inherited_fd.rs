use super::*;

/// Set or clear `FD_CLOEXEC` on an open Unix file descriptor.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn set_fd_cloexec(fd: i32, cloexec: bool) -> Result<()> {
    if fd < 0 {
        return Err(OxError::Config(format!("invalid file descriptor {fd}")));
    }
    // SAFETY: `fcntl(F_GETFD)` / `fcntl(F_SETFD)` only queries and updates
    // descriptor flags on the validated non-negative fd without transferring
    // ownership or dereferencing raw pointers.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    let new_flags = if cloexec {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, new_flags) };
    if rc < 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Duplicate a connected Unix stream supplied by the invoking application.
/// The CLI descriptor number is untrusted. Never take ownership of an FD
/// that could belong to the Tokio runtime or another Rust object.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn unix_stream_from_inherited_fd(fd: i32) -> Result<LocalIpcStream> {
    use std::os::fd::{AsRawFd, FromRawFd};

    if fd < 3 {
        return Err(OxError::Config(
            "inherited IPC socket fd must be >= 3".into(),
        ));
    }
    set_fd_cloexec(fd, true)?;
    // SAFETY: F_DUPFD_CLOEXEC creates a new, exclusively owned descriptor.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    // SAFETY: Only this duplicate is owned and closed by this function.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) };
    let fd = owned.as_raw_fd();
    // SAFETY: getpeername writes at most the supplied storage length.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::getpeername(fd, (&raw mut addr).cast(), &mut len) } != 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    if i32::from(addr.ss_family) != libc::AF_UNIX {
        return Err(OxError::Config(
            "application IPC requires a Unix socket".into(),
        ));
    }
    let mut sock_type: libc::c_int = 0;
    let mut opt_len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_TYPE)` writes at most `sizeof(c_int)` into `sock_type`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
            &mut opt_len,
        )
    };
    if rc != 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    if sock_type != libc::SOCK_STREAM {
        return Err(OxError::Config(format!(
            "inherited socket fd {fd} is not SOCK_STREAM"
        )));
    }

    let std_stream = std::os::unix::net::UnixStream::from(owned);
    std_stream.set_nonblocking(true)?;
    let tokio_stream = tokio::net::UnixStream::from_std(std_stream)?;
    Ok(LocalIpcStream::from_unix_stream(tokio_stream))
}
