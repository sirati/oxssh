//! Cross-platform asynchronous TUN/TAP network tunnel device (`AsyncTunnel`)
//! built on `tun-rs` (`async_tokio`).
//!
//! Zero locks are used anywhere in this module.

use std::io;

use oxssh_core::{OxError, Result, TunnelMode};

#[cfg(any(
    target_os = "windows",
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "illumos",
))]
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

/// Default packet read buffer capacity (supports jumbo frames & max IPv4/IPv6
/// datagrams without truncation).
const TUNNEL_READ_BUF_BYTES: usize = 65_536;

/// Cross-platform asynchronous TUN (Layer 3) or TAP (Layer 2) device.
pub struct AsyncTunnel {
    #[cfg(any(
        target_os = "windows",
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "illumos",
    ))]
    device: AsyncDevice,
    mode: TunnelMode,
    name: String,
    mtu: u16,
    read_buf: Vec<u8>,
}

#[cfg(test)]
mod tests;

mod async_tunnel;
pub use async_tunnel::*;
