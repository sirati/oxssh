use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};

use oxssh_core::{OxError, Result};
use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::unix_cmsg::{
    ACK_BYTE, MAX_PREBOUND_FDS, PREBOUND_WIRE_VERSION, READY_BYTE, recv_fd_once, send_fd_once,
};
use super::{PreboundAddress, PreboundListeners, PreboundSocketKind};
use crate::privsep_ipc::{read_framed, write_framed};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PreboundTransferEntry {
    group_index: usize,
    configured_addr: SocketAddr,
    bound_addr: SocketAddr,
    kind: PreboundSocketKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PreboundTransferManifest {
    version: u8,
    groups: usize,
    entries: Vec<PreboundTransferEntry>,
}

/// Transfer `listeners` over a connected privsep `UnixStream` using lockstep `SCM_RIGHTS`
/// messages, then drop the sender's copies so only the receiver holds the bound descriptors.
pub async fn send_prebound_listeners(
    stream: &mut tokio::net::UnixStream,
    listeners: PreboundListeners,
) -> Result<()> {
    let groups = listeners.addresses.len();
    let mut entries = Vec::new();
    let mut fds: Vec<OwnedFd> = Vec::new();

    for (group_index, addr) in listeners.addresses.into_iter().enumerate() {
        if addr.tcp_listener.is_none() && addr.udp_socket.is_none() {
            return Err(OxError::Config(format!(
                "pre-bound listener group {group_index} ({}) has neither TCP nor UDP socket",
                addr.configured_addr
            )));
        }
        if let Some(tcp) = addr.tcp_listener {
            let bound_addr = tcp.local_addr().unwrap_or(addr.bound_addr);
            entries.push(PreboundTransferEntry {
                group_index,
                configured_addr: addr.configured_addr,
                bound_addr,
                kind: PreboundSocketKind::Tcp,
            });
            fds.push(OwnedFd::from(tcp));
        }
        if let Some(udp) = addr.udp_socket {
            let bound_addr = udp.local_addr().unwrap_or(addr.bound_addr);
            entries.push(PreboundTransferEntry {
                group_index,
                configured_addr: addr.configured_addr,
                bound_addr,
                kind: PreboundSocketKind::Udp,
            });
            fds.push(OwnedFd::from(udp));
        }
    }

    if groups > MAX_PREBOUND_FDS || fds.len() > MAX_PREBOUND_FDS {
        return Err(OxError::Config(format!(
            "pre-bound listener count ({}) exceeds limit ({MAX_PREBOUND_FDS})",
            fds.len()
        )));
    }

    let manifest = PreboundTransferManifest {
        version: PREBOUND_WIRE_VERSION,
        groups,
        entries,
    };
    write_framed(stream, &manifest).await?;

    let mut ready = [0u8; 1];
    stream.read_exact(&mut ready).await?;
    if ready[0] != READY_BYTE {
        return Err(OxError::Protocol(
            "unexpected ready acknowledgement during pre-bound socket transfer".into(),
        ));
    }

    for fd in &fds {
        send_fd_once(stream, fd.as_fd()).await?;
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await?;
        if ack[0] != ACK_BYTE {
            return Err(OxError::Protocol(
                "unexpected FD acknowledgement during pre-bound socket transfer".into(),
            ));
        }
    }

    drop(fds);
    Ok(())
}

/// Receive pre-bound listener sockets over a connected privsep `UnixStream` via `SCM_RIGHTS`,
/// validating socket types, local addresses, `FD_CLOEXEC`, and non-blocking mode.
pub async fn recv_prebound_listeners(
    stream: &mut tokio::net::UnixStream,
) -> Result<PreboundListeners> {
    let manifest: PreboundTransferManifest = read_framed(stream)
        .await?
        .ok_or_else(|| OxError::Protocol("missing pre-bound listener manifest".into()))?;
    if manifest.version != PREBOUND_WIRE_VERSION {
        return Err(OxError::Protocol(format!(
            "unsupported pre-bound listener manifest version {}",
            manifest.version
        )));
    }
    if manifest.groups > MAX_PREBOUND_FDS || manifest.entries.len() > MAX_PREBOUND_FDS {
        return Err(OxError::Protocol(
            "pre-bound listener manifest exceeds maximum descriptor limit".into(),
        ));
    }
    let mut group_meta: Vec<Option<(SocketAddr, SocketAddr)>> = vec![None; manifest.groups];
    for entry in &manifest.entries {
        let Some(meta) = group_meta.get_mut(entry.group_index) else {
            return Err(OxError::Protocol(
                "pre-bound listener manifest contains out-of-range group index".into(),
            ));
        };
        match *meta {
            None => *meta = Some((entry.configured_addr, entry.bound_addr)),
            Some((cfg_addr, bound_addr)) => {
                if cfg_addr != entry.configured_addr {
                    return Err(OxError::Protocol(
                        "mismatched configured_addr within pre-bound listener group".into(),
                    ));
                }
                if bound_addr != entry.bound_addr {
                    return Err(OxError::Protocol(
                        "mismatched bound_addr within pre-bound listener group".into(),
                    ));
                }
            }
        }
    }
    if group_meta.iter().any(Option::is_none) {
        return Err(OxError::Protocol(
            "pre-bound listener manifest contained an empty address group".into(),
        ));
    }

    stream.write_all(&[READY_BYTE]).await?;
    stream.flush().await?;

    let mut groups: Vec<Option<PreboundAddress>> = (0..manifest.groups).map(|_| None).collect();
    for entry in manifest.entries {
        let fd = recv_fd_once(stream).await?;
        let sock = socket2::Socket::from(fd);
        let sock_type = sock.r#type()?;
        sock.set_nonblocking(true)?;

        let slot = groups[entry.group_index].get_or_insert_with(|| PreboundAddress {
            configured_addr: entry.configured_addr,
            bound_addr: entry.bound_addr,
            tcp_listener: None,
            udp_socket: None,
        });
        if slot.configured_addr != entry.configured_addr {
            return Err(OxError::Protocol(
                "mismatched configured_addr within pre-bound listener group".into(),
            ));
        }
        if slot.bound_addr != entry.bound_addr {
            return Err(OxError::Protocol(
                "mismatched bound_addr within pre-bound listener group".into(),
            ));
        }

        match entry.kind {
            PreboundSocketKind::Udp => {
                if sock_type != socket2::Type::DGRAM {
                    return Err(OxError::Protocol(
                        "expected SOCK_DGRAM for pre-bound UDP listener".into(),
                    ));
                }
                if slot.udp_socket.is_some() {
                    return Err(OxError::Protocol(
                        "duplicate UDP socket in pre-bound listener group".into(),
                    ));
                }
                let std_udp: std::net::UdpSocket = sock.into();
                let actual_addr = std_udp.local_addr()?;
                if actual_addr != entry.bound_addr {
                    return Err(OxError::Protocol(format!(
                        "pre-bound UDP socket address mismatch: expected {}, got {actual_addr}",
                        entry.bound_addr
                    )));
                }
                slot.udp_socket = Some(std_udp);
            }
            PreboundSocketKind::Tcp => {
                if sock_type != socket2::Type::STREAM {
                    return Err(OxError::Protocol(
                        "expected SOCK_STREAM for pre-bound TCP listener".into(),
                    ));
                }
                if slot.tcp_listener.is_some() {
                    return Err(OxError::Protocol(
                        "duplicate TCP listener in pre-bound listener group".into(),
                    ));
                }
                let std_tcp: std::net::TcpListener = sock.into();
                let actual_addr = std_tcp.local_addr()?;
                if actual_addr != entry.bound_addr {
                    return Err(OxError::Protocol(format!(
                        "pre-bound TCP listener address mismatch: expected {}, got {actual_addr}",
                        entry.bound_addr
                    )));
                }
                slot.tcp_listener = Some(std_tcp);
            }
        }

        stream.write_all(&[ACK_BYTE]).await?;
        stream.flush().await?;
    }

    let mut addresses = Vec::with_capacity(manifest.groups);
    for slot in groups {
        let Some(addr) = slot else {
            return Err(OxError::Protocol(
                "pre-bound listener manifest contained an empty address group".into(),
            ));
        };
        addresses.push(addr);
    }

    Ok(PreboundListeners { addresses })
}

/// Adopt the bidirectional privsep IPC `UnixStream` inherited on `stdin` (FD 0) by
/// `--privsep-net-child`, then atomically rebind FD 0 to `/dev/null` so the adopted
/// stream holds the sole child reference to the IPC socket.
pub fn adopt_privsep_ipc_stream_from_stdin() -> Result<tokio::net::UnixStream> {
    let owned = io::stdin().as_fd().try_clone_to_owned()?;
    let sock = socket2::Socket::from(owned);
    if !sock.peer_addr()?.is_unix() {
        return Err(OxError::Protocol(
            "privsep IPC stdin descriptor is not a connected Unix domain socket".into(),
        ));
    }
    if sock.r#type()? != socket2::Type::STREAM {
        return Err(OxError::Protocol(
            "privsep IPC stdin descriptor is not SOCK_STREAM".into(),
        ));
    }
    let devnull = rustix::fs::open("/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
        .map_err(io::Error::from)?;
    loop {
        match rustix::stdio::dup2_stdin(&devnull) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err).into()),
        }
    }
    drop(devnull);
    sock.set_nonblocking(true)?;
    let owned: OwnedFd = sock.into();
    let std_stream = std::os::unix::net::UnixStream::from(owned);
    Ok(tokio::net::UnixStream::from_std(std_stream)?)
}
