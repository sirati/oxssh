use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use tokio::io::Interest;

pub(super) const PREBOUND_WIRE_VERSION: u8 = 1;
pub(super) const MAX_PREBOUND_FDS: usize = 256;
pub(super) const READY_BYTE: u8 = b'R';
pub(super) const FD_MARKER_BYTE: u8 = b'F';
pub(super) const ACK_BYTE: u8 = b'A';

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
))]
const fn send_cmsg_flags() -> SendFlags {
    SendFlags::NOSIGNAL
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
)))]
const fn send_cmsg_flags() -> SendFlags {
    SendFlags::empty()
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
))]
const fn recv_cmsg_flags() -> RecvFlags {
    RecvFlags::CMSG_CLOEXEC
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
)))]
const fn recv_cmsg_flags() -> RecvFlags {
    RecvFlags::empty()
}

pub(super) async fn send_fd_once(
    stream: &tokio::net::UnixStream,
    fd: BorrowedFd<'_>,
) -> io::Result<()> {
    stream
        .async_io(Interest::WRITABLE, || {
            let iov = [io::IoSlice::new(&[FD_MARKER_BYTE])];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut cmsg_buf = SendAncillaryBuffer::new(&mut space);
            let fds = [fd];
            if !cmsg_buf.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(io::Error::other("SCM_RIGHTS ancillary buffer full"));
            }
            let sent = loop {
                match sendmsg(stream.as_fd(), &iov, &mut cmsg_buf, send_cmsg_flags()) {
                    Ok(n) => break n,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(err) => return Err(io::Error::from(err)),
                }
            };
            if sent == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendmsg wrote 0 bytes while sending pre-bound socket FD",
                ));
            }
            Ok(())
        })
        .await
}

pub(super) async fn recv_fd_once(stream: &tokio::net::UnixStream) -> io::Result<OwnedFd> {
    stream
        .async_io(Interest::READABLE, || {
            let mut byte = [0u8; 1];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let (msg, mut cmsg_buf) = loop {
                let mut iov = [io::IoSliceMut::new(&mut byte)];
                let mut cmsg_buf = RecvAncillaryBuffer::new(&mut space);
                match recvmsg(stream.as_fd(), &mut iov, &mut cmsg_buf, recv_cmsg_flags()) {
                    Ok(msg) => break (msg, cmsg_buf),
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(err) => return Err(io::Error::from(err)),
                }
            };
            if msg.bytes == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while receiving pre-bound socket FD",
                ));
            }
            if msg.flags.contains(ReturnFlags::CTRUNC) {
                return Err(io::Error::other(
                    "ancillary control buffer truncated while receiving pre-bound socket FD",
                ));
            }
            if byte[0] != FD_MARKER_BYTE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected marker byte while receiving pre-bound socket FD",
                ));
            }
            let mut received = Vec::new();
            for cmsg in cmsg_buf.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = cmsg {
                    received.extend(fds);
                }
            }
            if received.len() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "expected exactly 1 pre-bound socket FD, received {}",
                        received.len()
                    ),
                ));
            }
            let fd = received.pop().unwrap();
            // Explicitly enforce FD_CLOEXEC on every Unix platform (macOS lacks MSG_CMSG_CLOEXEC).
            fcntl_setfd(&fd, FdFlags::CLOEXEC).map_err(io::Error::from)?;
            Ok(fd)
        })
        .await
}
