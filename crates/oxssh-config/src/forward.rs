//! Parsing and formatting of OpenSSH and OxSSH forwarding specifications
//! (`-L`, `-R`, `-D`, `-W`, `LocalForward`, `RemoteForward`, `DynamicForward`,
//! `UdpLocalForward`, `UdpRemoteForward`, and `-w` tunnel specs).
//!
//! Supports TCP, UDP (`udp:`, `udp://`, `udp/`), Unix domain sockets, IPv6
//! bracketed hosts, wildcard binds (`*`, empty `:port`), and reverse dynamic
//! SOCKS (`-R [bind_address:]port`).

use crate::pattern::split_config_tokens;
use oxssh_core::{ForwardEndpoint, ForwardSpec, OxError, Result};
use std::path::PathBuf;

/// CLI forwarding flag selector for [`parse_forward_flag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardFlag {
    /// `-L` local port/socket forward.
    Local,
    /// `-R` remote port/socket forward or reverse dynamic SOCKS.
    Remote,
    /// `-D` dynamic SOCKS5 forward.
    Dynamic,
    /// `-W` stdio forward.
    Stdio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportProto {
    Tcp,
    Udp,
}

#[cfg(test)]
mod tests;

mod arguments;
pub use arguments::*;
mod parse_colon_forward_spec;
use parse_colon_forward_spec::*;
mod split_colon_fields;
use split_colon_fields::*;
