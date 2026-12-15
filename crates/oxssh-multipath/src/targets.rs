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

impl AddressFamilyFilter {
    pub const fn allows(self, family: AddrFamily) -> bool {
        match self {
            Self::Any => true,
            Self::V4Only => matches!(family, AddrFamily::V4),
            Self::V6Only => matches!(family, AddrFamily::V6),
        }
    }
}

/// A single unresolved dial target belonging to a host alias (hostname or IP + optional port/label).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetSpec {
    pub host: String,
    pub port: Option<u16>,
    pub label: Option<String>,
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

/// A concrete resolved socket address produced by [`DialPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub spec_index: usize,
    pub host: String,
    pub addr: SocketAddr,
    pub family: AddrFamily,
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

/// Diagnostic record for a target that failed DNS resolution while sibling targets succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetResolutionFailure {
    pub spec_index: usize,
    pub host: String,
    pub reason: String,
}

/// Parse a single target specification:
/// - Plain hostname: `tsneo.tailnet.ts.net`
/// - Hostname with port: `tsneo.local:2323`
/// - IPv4 address: `100.110.132.92` or `100.110.132.92:2323`
/// - Bare IPv6 address: `fd7a:115c:a1e0::1`
/// - Bracketed IPv6 (or host) with optional port: `[fd7a:115c:a1e0::1]:2323`, `[::1]`
pub fn parse_target_spec(raw: &str, default_port: u16) -> Result<TargetSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty target specification".into()));
    }

    let default_port_opt = if default_port == 0 {
        None
    } else {
        Some(default_port)
    };

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(OxError::Config(format!(
                "unclosed '[' in target specification '{trimmed}'"
            )));
        };
        let host_part = &rest[..close_idx];
        validate_host_part(host_part, true)?;
        let suffix = &rest[close_idx + 1..];
        let port = if suffix.is_empty() {
            default_port_opt
        } else if let Some(port_str) = suffix.strip_prefix(':') {
            Some(parse_nonzero_port(port_str, trimmed)?)
        } else {
            return Err(OxError::Config(format!(
                "unexpected trailing characters after ']' in target '{trimmed}'"
            )));
        };
        return Ok(TargetSpec {
            host: host_part.to_string(),
            port,
            label: None,
        });
    }

    // Bare IPv4 or bare IPv6 (e.g. `100.110.132.92` or `fd7a:115c:a1e0::1`).
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(TargetSpec {
            host: trimmed.to_string(),
            port: default_port_opt,
            label: None,
        });
    }

    // IPv4:port (SocketAddr::parse handles `100.110.132.92:2323`).
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(OxError::Config(format!(
                "port must be non-zero in target '{trimmed}'"
            )));
        }
        return Ok(TargetSpec {
            host: sock.ip().to_string(),
            port: Some(sock.port()),
            label: None,
        });
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        let (host_part, port_str) = trimmed
            .split_once(':')
            .ok_or_else(|| OxError::Config(format!("invalid target '{trimmed}'")))?;
        validate_host_part(host_part, false)?;
        let port = parse_nonzero_port(port_str, trimmed)?;
        return Ok(TargetSpec {
            host: host_part.to_string(),
            port: Some(port),
            label: None,
        });
    }

    if colon_count > 1 {
        return Err(OxError::Config(format!(
            "invalid IPv6 target '{trimmed}' (use '[ipv6]:port' when specifying a port)"
        )));
    }

    validate_host_part(trimmed, false)?;
    Ok(TargetSpec {
        host: trimmed.to_string(),
        port: default_port_opt,
        label: None,
    })
}

fn parse_nonzero_port(port_str: &str, full: &str) -> Result<u16> {
    let port = port_str.parse::<u16>().map_err(|_| {
        OxError::Config(format!(
            "invalid port '{port_str}' in target specification '{full}'"
        ))
    })?;
    if port == 0 {
        return Err(OxError::Config(format!(
            "port must be 1..=65535 in target specification '{full}'"
        )));
    }
    Ok(port)
}

fn validate_host_part(host: &str, allow_colons: bool) -> Result<()> {
    if host.is_empty() {
        return Err(OxError::Config("empty host in target specification".into()));
    }
    if host.len() > 255 {
        return Err(OxError::Config(format!(
            "host name too long ({} bytes)",
            host.len()
        )));
    }
    if host.contains('[') || host.contains(']') {
        return Err(OxError::Config(format!(
            "unexpected bracket character in host '{host}'"
        )));
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(OxError::Config(format!(
            "invalid whitespace or control character in host '{host}'"
        )));
    }
    if !allow_colons && host.contains(':') {
        return Err(OxError::Config(format!(
            "unexpected ':' in host '{host}'"
        )));
    }
    // If bracketed with colons, verify it is a valid IPv6 literal (with optional %zone).
    if allow_colons && host.contains(':') {
        let ipv6_core = host.split('%').next().unwrap_or(host);
        if ipv6_core.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OxError::Config(format!(
                "invalid bracketed IPv6 address '{host}'"
            )));
        }
    }
    Ok(())
}

/// Parse a comma- and/or whitespace-separated list of targets into [`TargetSpec`] entries.
pub fn parse_target_list(raw: &str, default_port: u16) -> Result<Vec<TargetSpec>> {
    let mut specs = Vec::new();
    for token in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|tok| !tok.is_empty())
    {
        specs.push(parse_target_spec(token, default_port)?);
    }
    if specs.is_empty() {
        return Err(OxError::Config("empty target list".into()));
    }
    Ok(specs)
}

/// Deduplicate identical [`SocketAddr`] entries and deterministically interleave
/// IPv6 and IPv4 targets across all `spec_index` targets so dual-stack parallel
/// dialing always attempts both IPv6 and IPv4 across every alias target simultaneously.
pub fn interleave_dual_stack(resolved: Vec<ResolvedTarget>) -> Vec<ResolvedTarget> {
    let mut seen_addrs: HashSet<SocketAddr> = HashSet::with_capacity(resolved.len());
    let mut v6_by_spec: BTreeMap<usize, VecDeque<ResolvedTarget>> = BTreeMap::new();
    let mut v4_by_spec: BTreeMap<usize, VecDeque<ResolvedTarget>> = BTreeMap::new();

    for target in resolved {
        if !seen_addrs.insert(target.addr) {
            continue;
        }
        match target.family {
            AddrFamily::V6 => {
                v6_by_spec
                    .entry(target.spec_index)
                    .or_default()
                    .push_back(target);
            }
            AddrFamily::V4 => {
                v4_by_spec
                    .entry(target.spec_index)
                    .or_default()
                    .push_back(target);
            }
        }
    }

    let mut v6_rr = round_robin_across_specs(v6_by_spec);
    let mut v4_rr = round_robin_across_specs(v4_by_spec);

    let mut out = Vec::with_capacity(v6_rr.len() + v4_rr.len());
    while !v6_rr.is_empty() || !v4_rr.is_empty() {
        if let Some(t) = v6_rr.pop_front() {
            out.push(t);
        }
        if let Some(t) = v4_rr.pop_front() {
            out.push(t);
        }
    }
    out
}

fn round_robin_across_specs(
    mut buckets: BTreeMap<usize, VecDeque<ResolvedTarget>>,
) -> VecDeque<ResolvedTarget> {
    let mut result = VecDeque::new();
    let mut keys: Vec<usize> = buckets.keys().copied().collect();
    while !keys.is_empty() {
        let mut next_keys = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(queue) = buckets.get_mut(&key) {
                if let Some(item) = queue.pop_front() {
                    result.push_back(item);
                }
                if !queue.is_empty() {
                    next_keys.push(key);
                }
            }
        }
        keys = next_keys;
    }
    result
}

/// Resolved dual-stack multi-target dial plan supporting simultaneous parallel dialing.
#[derive(Debug, Clone)]
pub struct DialPlan {
    pub targets: Vec<ResolvedTarget>,
    pub family_filter: AddressFamilyFilter,
    pub failed_targets: Vec<TargetResolutionFailure>,
}

impl DialPlan {
    /// Construct a `DialPlan` directly from pre-resolved targets (applies family filter + dual-stack interleaving).
    pub fn from_resolved(
        resolved: Vec<ResolvedTarget>,
        family_filter: AddressFamilyFilter,
    ) -> Self {
        let filtered: Vec<ResolvedTarget> = resolved
            .into_iter()
            .filter(|t| family_filter.allows(t.family))
            .collect();
        Self {
            targets: interleave_dual_stack(filtered),
            family_filter,
            failed_targets: Vec::new(),
        }
    }

    /// Resolve ALL target specifications in parallel across IPv4 and IPv6 using bounded
    /// concurrency and a per-target DNS timeout, returning deduplicated dual-stack interleaved targets.
    pub async fn resolve_all_targets(
        targets: &[TargetSpec],
        default_port: u16,
        family_filter: AddressFamilyFilter,
    ) -> Result<Vec<ResolvedTarget>> {
        let plan = Self::resolve_with_options(
            targets,
            default_port,
            family_filter,
            DEFAULT_DNS_TIMEOUT,
            DEFAULT_MAX_DNS_CONCURRENCY,
        )
        .await?;
        Ok(plan.targets)
    }

    /// Resolve ALL targets in parallel with explicit per-target DNS timeout and concurrency cap.
    pub async fn resolve_with_options(
        targets: &[TargetSpec],
        default_port: u16,
        family_filter: AddressFamilyFilter,
        per_target_timeout: Duration,
        max_concurrency: usize,
    ) -> Result<Self> {
        if targets.is_empty() {
            return Err(OxError::Config(
                "cannot build DialPlan from empty target list".into(),
            ));
        }

        let concurrency = max_concurrency.max(1);
        let mut resolved = Vec::new();
        let mut failed_targets = Vec::new();
        let mut dns_tasks: JoinSet<(usize, String, Result<Vec<SocketAddr>>)> = JoinSet::new();

        for (spec_index, spec) in targets.iter().enumerate() {
            let port = spec.effective_port(default_port);
            if port == 0 {
                failed_targets.push(TargetResolutionFailure {
                    spec_index,
                    host: spec.host.clone(),
                    reason: "resolved port is 0".into(),
                });
                continue;
            }

            // Fast path: IP literal requires zero DNS round trips.
            if let Ok(ip) = spec.host.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, port);
                let family = AddrFamily::from_ip(ip);
                if family_filter.allows(family) {
                    resolved.push(ResolvedTarget {
                        spec_index,
                        host: spec.host.clone(),
                        addr,
                        family,
                    });
                } else {
                    debug!(
                        spec_index,
                        host = %spec.host,
                        %family,
                        ?family_filter,
                        "skipping IP literal excluded by address family filter"
                    );
                }
                continue;
            }

            // Enforce bounded DNS concurrency without any locks by draining a completed task.
            if dns_tasks.len() >= concurrency {
                collect_dns_result(
                    dns_tasks.join_next().await,
                    family_filter,
                    &mut resolved,
                    &mut failed_targets,
                );
            }

            let host = spec.host.clone();
            dns_tasks.spawn(async move {
                let outcome = match tokio::time::timeout(
                    per_target_timeout,
                    tokio::net::lookup_host((host.as_str(), port)),
                )
                .await
                {
                    Ok(Ok(iter)) => Ok(iter.collect::<Vec<SocketAddr>>()),
                    Ok(Err(e)) => Err(OxError::Io(e)),
                    Err(_) => Err(OxError::Timeout(format!(
                        "DNS lookup for '{host}:{port}' timed out after {}ms",
                        per_target_timeout.as_millis()
                    ))),
                };
                (spec_index, host, outcome)
            });
        }

        while let Some(res) = dns_tasks.join_next().await {
            collect_dns_result(Some(res), family_filter, &mut resolved, &mut failed_targets);
        }

        let interleaved = interleave_dual_stack(resolved);
        if interleaved.is_empty() {
            let reasons = failed_targets
                .iter()
                .map(|f| format!("{}: {}", f.host, f.reason))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(OxError::Transport(if reasons.is_empty() {
                format!(
                    "no targets matched address family filter {:?}",
                    family_filter
                )
            } else {
                format!("all target resolutions failed: {reasons}")
            }));
        }

        Ok(Self {
            targets: interleaved,
            family_filter,
            failed_targets,
        })
    }

    pub fn targets(&self) -> &[ResolvedTarget] {
        &self.targets
    }

    pub fn has_v4(&self) -> bool {
        self.targets.iter().any(|t| t.family == AddrFamily::V4)
    }

    pub fn has_v6(&self) -> bool {
        self.targets.iter().any(|t| t.family == AddrFamily::V6)
    }

    pub fn is_dual_stack(&self) -> bool {
        self.has_v4() && self.has_v6()
    }

    /// Dial ALL resolved IPv4 and IPv6 targets simultaneously (bounded by `max_concurrent`),
    /// streaming each completed path over an `mpsc::Receiver` as soon as it responds.
    ///
    /// Sibling dial attempts are NOT cancelled when the first path connects so every
    /// healthy responding path can join the same multipath group.
    pub fn dial_parallel_stream<T, F, Fut>(
        &self,
        max_concurrent: usize,
        per_attempt_timeout: Duration,
        dial_fn: F,
    ) -> mpsc::Receiver<(ResolvedTarget, Result<T>)>
    where
        T: Send + 'static,
        F: Fn(ResolvedTarget) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        let targets = self.targets.clone();
        let cap = targets.len().clamp(1, 256);
        let (tx, rx) = mpsc::channel(cap);
        let concurrency = max_concurrent.max(1);

        tokio::spawn(async move {
            let mut join_set: JoinSet<(ResolvedTarget, Result<T>)> = JoinSet::new();
            let mut idx = 0usize;

            while idx < targets.len() || !join_set.is_empty() {
                while idx < targets.len() && join_set.len() < concurrency {
                    let target = targets[idx].clone();
                    idx += 1;
                    let fut = dial_fn(target.clone());
                    join_set.spawn(async move {
                        let outcome = match tokio::time::timeout(per_attempt_timeout, fut).await {
                            Ok(res) => res,
                            Err(_) => Err(OxError::Timeout(format!(
                                "dial to {} ({}) timed out after {}ms",
                                target.addr,
                                target.host,
                                per_attempt_timeout.as_millis()
                            ))),
                        };
                        (target, outcome)
                    });
                }

                if let Some(joined) = join_set.join_next().await {
                    match joined {
                        Ok(item) => {
                            if tx.send(item).await.is_err() {
                                join_set.abort_all();
                                return;
                            }
                        }
                        Err(join_err) => {
                            warn!(error = %join_err, "parallel dial worker panicked or cancelled");
                        }
                    }
                }
            }
        });

        rx
    }

    /// Dial ALL targets concurrently and collect every `(ResolvedTarget, Result<T>)` outcome.
    pub async fn dial_parallel_all<T, F, Fut>(
        &self,
        max_concurrent: usize,
        per_attempt_timeout: Duration,
        dial_fn: F,
    ) -> Vec<(ResolvedTarget, Result<T>)>
    where
        T: Send + 'static,
        F: Fn(ResolvedTarget) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        let mut rx = self.dial_parallel_stream(max_concurrent, per_attempt_timeout, dial_fn);
        let mut results = Vec::with_capacity(self.targets.len());
        while let Some(item) = rx.recv().await {
            results.push(item);
        }
        results
    }
}

type DnsLookupTaskOutput = (usize, String, Result<Vec<SocketAddr>>);

fn collect_dns_result(
    joined: Option<std::result::Result<DnsLookupTaskOutput, tokio::task::JoinError>>,
    family_filter: AddressFamilyFilter,
    resolved: &mut Vec<ResolvedTarget>,
    failed_targets: &mut Vec<TargetResolutionFailure>,
) {
    let Some(res) = joined else {
        return;
    };
    match res {
        Ok((spec_index, host, Ok(addrs))) => {
            let mut matched_any = false;
            for addr in addrs {
                let family = AddrFamily::from_socket_addr(addr);
                if family_filter.allows(family) {
                    matched_any = true;
                    resolved.push(ResolvedTarget {
                        spec_index,
                        host: host.clone(),
                        addr,
                        family,
                    });
                }
            }
            if !matched_any {
                failed_targets.push(TargetResolutionFailure {
                    spec_index,
                    host,
                    reason: format!("no DNS records matched filter {family_filter:?}"),
                });
            }
        }
        Ok((spec_index, host, Err(err))) => {
            warn!(spec_index, %host, error = %err, "target DNS resolution failed; continuing with siblings");
            failed_targets.push(TargetResolutionFailure {
                spec_index,
                host,
                reason: err.to_string(),
            });
        }
        Err(join_err) => {
            warn!(error = %join_err, "DNS resolution worker failed");
        }
    }
}

/// Convenience free function delegating to [`DialPlan::resolve_all_targets`].
pub async fn resolve_all_targets(
    targets: &[TargetSpec],
    default_port: u16,
    family_filter: AddressFamilyFilter,
) -> Result<Vec<ResolvedTarget>> {
    DialPlan::resolve_all_targets(targets, default_port, family_filter).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    #[test]
    fn parses_all_target_spec_formats() {
        let plain = parse_target_spec("tsneo.tailnet.ts.net", 22).unwrap();
        assert_eq!(plain.host, "tsneo.tailnet.ts.net");
        assert_eq!(plain.port, Some(22));

        let host_port = parse_target_spec("tsneo.local:2323", 22).unwrap();
        assert_eq!(host_port.host, "tsneo.local");
        assert_eq!(host_port.port, Some(2323));

        let v4 = parse_target_spec("100.110.132.92", 22).unwrap();
        assert_eq!(v4.host, "100.110.132.92");
        assert_eq!(v4.port, Some(22));

        let v4_port = parse_target_spec("100.110.132.92:2323", 22).unwrap();
        assert_eq!(v4_port.host, "100.110.132.92");
        assert_eq!(v4_port.port, Some(2323));

        let v6_bare = parse_target_spec("fd7a:115c:a1e0::1", 22).unwrap();
        assert_eq!(v6_bare.host, "fd7a:115c:a1e0::1");
        assert_eq!(v6_bare.port, Some(22));

        let v6_bracket_port = parse_target_spec("[fd7a:115c:a1e0::1]:2323", 22).unwrap();
        assert_eq!(v6_bracket_port.host, "fd7a:115c:a1e0::1");
        assert_eq!(v6_bracket_port.port, Some(2323));

        let v6_bracket_no_port = parse_target_spec("[::1]", 2222).unwrap();
        assert_eq!(v6_bracket_no_port.host, "::1");
        assert_eq!(v6_bracket_no_port.port, Some(2222));
    }

    #[test]
    fn rejects_invalid_target_specs() {
        assert!(parse_target_spec("", 22).is_err());
        assert!(parse_target_spec("   ", 22).is_err());
        assert!(parse_target_spec("host:0", 22).is_err());
        assert!(parse_target_spec("100.110.132.92:0", 22).is_err());
        assert!(parse_target_spec("host:notaport", 22).is_err());
        assert!(parse_target_spec("[fd7a::1", 22).is_err());
        assert!(parse_target_spec("[fd7a::1]junk", 22).is_err());
        assert!(parse_target_spec("not:valid:ipv6:22", 22).is_err());
        assert!(parse_target_spec("[not:an:ipv6]:22", 22).is_err());
    }

    #[test]
    fn parses_comma_and_whitespace_separated_target_lists() {
        let specs =
            parse_target_list("100.110.132.92, [fd7a::1]:2323, tsneo.local:2222\t::1\nhost.a", 22)
                .unwrap();
        assert_eq!(specs.len(), 5);
        assert_eq!(specs[0].host, "100.110.132.92");
        assert_eq!(specs[0].port, Some(22));
        assert_eq!(specs[1].host, "fd7a::1");
        assert_eq!(specs[1].port, Some(2323));
        assert_eq!(specs[2].host, "tsneo.local");
        assert_eq!(specs[2].port, Some(2222));
        assert_eq!(specs[3].host, "::1");
        assert_eq!(specs[3].port, Some(22));
        assert_eq!(specs[4].host, "host.a");
        assert_eq!(specs[4].port, Some(22));

        assert!(parse_target_list(" , \n \t ", 22).is_err());
    }

    #[test]
    fn interleaves_dual_stack_and_deduplicates_across_targets() {
        let v6_a1 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1), 22));
        let v6_a2 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 2), 22));
        let v4_a1 = SocketAddr::from((Ipv4Addr::new(100, 110, 132, 92), 22));
        let v6_b1 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 3), 2323));
        let v4_b1 = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 2323));
        let v4_c1 = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 5), 2222));

        let raw = vec![
            ResolvedTarget::new(0, "a", v6_a1),
            ResolvedTarget::new(0, "a", v6_a2),
            ResolvedTarget::new(0, "a", v4_a1),
            // Duplicate of v4_a1 on spec 1 must be deduplicated!
            ResolvedTarget::new(1, "b", v4_a1),
            ResolvedTarget::new(1, "b", v6_b1),
            ResolvedTarget::new(1, "b", v4_b1),
            ResolvedTarget::new(2, "c", v4_c1),
        ];

        let interleaved = interleave_dual_stack(raw);
        let addrs: Vec<SocketAddr> = interleaved.iter().map(|t| t.addr).collect();
        assert_eq!(addrs.len(), 6);
        // Must interleave V6/V4 AND rotate across specs:
        // V6 RR: [v6_a1, v6_b1, v6_a2]
        // V4 RR: [v4_a1, v4_b1, v4_c1]
        // Alternated: [v6_a1, v4_a1, v6_b1, v4_b1, v6_a2, v4_c1]
        assert_eq!(addrs, vec![v6_a1, v4_a1, v6_b1, v4_b1, v6_a2, v4_c1]);
    }

    #[tokio::test]
    async fn resolves_ip_literals_dual_stack_and_filters_family() {
        let specs = parse_target_list("127.0.0.1:2222, [::1]:2222, 127.0.0.1:2222", 22).unwrap();

        let all = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::Any)
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].family, AddrFamily::V6);
        assert_eq!(all[1].family, AddrFamily::V4);

        let v4_only = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::V4Only)
            .await
            .unwrap();
        assert_eq!(v4_only.len(), 1);
        assert_eq!(v4_only[0].family, AddrFamily::V4);

        let v6_only = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::V6Only)
            .await
            .unwrap();
        assert_eq!(v6_only.len(), 1);
        assert_eq!(v6_only[0].family, AddrFamily::V6);
    }

    #[tokio::test]
    async fn parallel_dial_dials_v6_and_v4_simultaneously_without_serial_fallback() {
        let specs = parse_target_list("[::1]:2222, 127.0.0.1:2222", 22).unwrap();
        let resolved = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::Any)
            .await
            .unwrap();
        let plan = DialPlan::from_resolved(resolved, AddressFamilyFilter::Any);
        assert!(plan.is_dual_stack());

        let start = Instant::now();
        // Simulate IPv6 hanging (120ms timeout) while IPv4 answers in 10ms!
        let mut rx = plan.dial_parallel_stream(
            8,
            Duration::from_millis(120),
            |target| async move {
                match target.family {
                    AddrFamily::V6 => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        Ok("v6")
                    }
                    AddrFamily::V4 => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok("v4")
                    }
                }
            },
        );

        let (first_target, first_res) = rx.recv().await.unwrap();
        let elapsed_first = start.elapsed();
        assert_eq!(first_target.family, AddrFamily::V4);
        assert_eq!(first_res.unwrap(), "v4");
        // Must have arrived long before the 120ms IPv6 timeout (proving true simultaneous dialing)!
        assert!(
            elapsed_first < Duration::from_millis(80),
            "IPv4 took {elapsed_first:?} — should not wait serially for IPv6"
        );

        let (second_target, second_res) = rx.recv().await.unwrap();
        assert_eq!(second_target.family, AddrFamily::V6);
        assert!(matches!(second_res, Err(OxError::Timeout(_))));
    }

    #[tokio::test]
    async fn broken_dns_target_does_not_block_sibling_ip_targets() {
        let specs =
            parse_target_list("nonexistent.oxssh-test.invalid:22, 127.0.0.1:2222, [::1]:2222", 22)
                .unwrap();
        let plan = DialPlan::resolve_with_options(
            &specs,
            22,
            AddressFamilyFilter::Any,
            Duration::from_millis(400),
            4,
        )
        .await
        .unwrap();

        assert_eq!(plan.targets.len(), 2);
        assert!(plan.is_dual_stack());
        assert_eq!(plan.failed_targets.len(), 1);
        assert_eq!(plan.failed_targets[0].host, "nonexistent.oxssh-test.invalid");
    }
}
