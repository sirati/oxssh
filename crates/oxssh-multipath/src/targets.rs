//! Multi-target host alias parsing, parallel dual-stack IPv4+IPv6 DNS resolution,
//! deterministic dual-stack interleaving, and parallel non-blocking target dialing.
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use oxssh_core::{OxError, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{debug, warn};

/// Default per-target DNS resolution timeout so a broken hostname never blocks sibling targets.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum concurrent DNS resolution lookups in flight.
pub const DEFAULT_MAX_DNS_CONCURRENCY: usize = 16;

/// Default maximum concurrent parallel dial attempts.
pub const DEFAULT_MAX_DIAL_CONCURRENCY: usize = 32;

/// IP address family of a resolved socket target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AddrFamily {
    V4,
    V6,
}

/// Filter controlling which IP families are permitted in a [`DialPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AddressFamilyFilter {
    /// Resolve and dial both IPv4 and IPv6 simultaneously (default).
    #[default]
    Any,
    /// Restrict resolution and dialing to IPv4 targets only (`-4`).
    V4Only,
    /// Restrict resolution and dialing to IPv6 targets only (`-6`).
    V6Only,
}

/// A single unresolved dial target belonging to a host alias (hostname or IP + optional port/label).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetSpec {
    pub host: String,
    pub port: Option<u16>,
    pub label: Option<String>,
}

/// A concrete resolved socket address produced by [`DialPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub spec_index: usize,
    pub host: String,
    pub addr: SocketAddr,
    pub family: AddrFamily,
}

/// Diagnostic record for a target that failed DNS resolution while sibling targets succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetResolutionFailure {
    pub spec_index: usize,
    pub host: String,
    pub reason: String,
}

/// Resolved dual-stack multi-target dial plan supporting simultaneous parallel dialing.
#[derive(Debug, Clone)]
pub struct DialPlan {
    pub targets: Vec<ResolvedTarget>,
    pub family_filter: AddressFamilyFilter,
    pub failed_targets: Vec<TargetResolutionFailure>,
}

type DnsLookupTaskOutput = (usize, String, Result<Vec<SocketAddr>>);

#[cfg(test)]
mod tests;

impl AddrFamily {
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub const fn from_socket_addr(addr: SocketAddr) -> Self {
        Self::from_ip(addr.ip())
    }
}

impl From<IpAddr> for AddrFamily {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl From<SocketAddr> for AddrFamily {
    fn from(addr: SocketAddr) -> Self {
        Self::from_socket_addr(addr)
    }
}

impl fmt::Display for AddrFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => f.write_str("ipv4"),
            Self::V6 => f.write_str("ipv6"),
        }
    }
}

impl AddressFamilyFilter {
    pub const fn allows(self, family: AddrFamily) -> bool {
        match self {
            Self::Any => true,
            Self::V4Only => matches!(family, AddrFamily::V4),
            Self::V6Only => matches!(family, AddrFamily::V6),
        }
    }
}

impl TargetSpec {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: None,
            label: None,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Returns the explicit port if configured, otherwise `default_port`.
    pub fn effective_port(&self, default_port: u16) -> u16 {
        self.port.unwrap_or(default_port)
    }
}

impl ResolvedTarget {
    pub fn new(spec_index: usize, host: impl Into<String>, addr: SocketAddr) -> Self {
        Self {
            spec_index,
            host: host.into(),
            addr,
            family: AddrFamily::from_socket_addr(addr),
        }
    }
}

mod parse_target_spec;
pub use parse_target_spec::*;
mod collect_dns_result;
mod dial_plan;
pub use collect_dns_result::*;
