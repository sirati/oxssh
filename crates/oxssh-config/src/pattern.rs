//! OpenSSH glob pattern matching, CIDR address matching, duration parsing,
//! and quote-aware configuration line tokenization.

use oxssh_core::{OxError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parsed IPv4 or IPv6 CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CidrBlock {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

#[cfg(test)]
mod tests;

mod cidr_block;
pub use cidr_block::*;
mod parse_ssh_duration;
pub use parse_ssh_duration::*;
