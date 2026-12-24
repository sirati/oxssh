use super::*;

impl fmt::Display for RedundancyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

/// Opt-in double-sided virtual terminal screen diff mode (`ScreenDiff`).
/// Defaults strictly to `No` on the client; server always supports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ScreenDiffMode {
    #[default]
    No,
    Auto,
    Yes,
}

impl fmt::Display for ScreenDiffMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Auto => f.write_str("auto"),
            Self::Yes => f.write_str("yes"),
        }
    }
}

/// Opt-in client speculative local echo prediction mode (`PredictiveEcho`).
/// Defaults strictly to `No` on the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PredictiveEchoConfigMode {
    #[default]
    No,
    Auto,
    Yes,
}

impl fmt::Display for PredictiveEchoConfigMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Auto => f.write_str("auto"),
            Self::Yes => f.write_str("yes"),
        }
    }
}

/// Multipath split-tunneling & dual-stack / multi-target bonding policy (`Multipath`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MultipathMode {
    /// Race IPv4 + IPv6 + all configured targets; bond responding sibling paths; prefer fastest
    /// when one dominates and split proportionally (e.g. 50/50) when paths are balanced.
    #[default]
    Auto,
    /// Single winning path only (still races IPv4 + IPv6 + targets, closes losers).
    Off,
    /// Bond sibling paths for instant failover, route traffic strictly on fastest healthy path.
    FastestOnly,
    /// Split traffic evenly across all healthy bonded paths.
    EqualSplit,
}

impl fmt::Display for MultipathMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Off => f.write_str("no"),
            Self::FastestOnly => f.write_str("fastest"),
            Self::EqualSplit => f.write_str("split"),
        }
    }
}

/// Dual UDP + TCP (`QMUX`) companion & automatic UDP-blocked failover mode (`TcpCompanion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TcpCompanionMode {
    /// Open zero TCP `QMUX` connections when UDP QUIC connects cleanly; fall back to TCP
    /// `QMUX` only when initial UDP fails or UDP stalls mid-session (~2s), scaling up parallel
    /// TCP links only while failover is active.
    #[default]
    Auto,
    /// Open a single warm standby TCP `QMUX` connection (zero user frames while UDP is
    /// healthy) and scale up extra parallel TCP links only when ~2s UDP failover triggers.
    Yes,
    /// Disable TCP `QMUX` companion path and `Auto` TCP `QMUX` fallback.
    No,
}

impl fmt::Display for TcpCompanionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Yes => f.write_str("yes"),
            Self::No => f.write_str("no"),
        }
    }
}
