use super::*;

impl Default for EscapeChar {
    fn default() -> Self {
        Self::Char(b'~')
    }
}

impl fmt::Display for EscapeChar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Char(b) if *b < 0x20 => write!(f, "^{}", (*b + 64) as char),
            Self::Char(b) => write!(f, "{}", *b as char),
        }
    }
}

/// `AddressFamily` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AddressFamily {
    #[default]
    Any,
    Inet,
    Inet6,
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Any => "any",
            Self::Inet => "inet",
            Self::Inet6 => "inet6",
        })
    }
}

/// `PubkeyAuthentication` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PubkeyAuthentication {
    No,
    #[default]
    Yes,
    Unbound,
    HostBound,
}

impl fmt::Display for PubkeyAuthentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Unbound => "unbound",
            Self::HostBound => "host-bound",
        })
    }
}

/// `Tunnel` client option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TunnelOption {
    #[default]
    No,
    Yes,
    PointToPoint,
    Ethernet,
}

impl fmt::Display for TunnelOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::PointToPoint => "point-to-point",
            Self::Ethernet => "ethernet",
        })
    }
}
