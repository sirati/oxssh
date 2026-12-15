//! Domain value types shared across transport, protocol, config, client, and server.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

/// Globally unique 128-bit identifier for a raced handshake (shared across the 2 UDP attempts + TCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HandshakeId(pub [u8; 16]);

impl fmt::Display for HandshakeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Globally unique 128-bit identifier for a persistent server-side session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub [u8; 16]);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// 256-bit resume secret authorizing session reattachment without full re-auth.
#[derive(Clone, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ResumeSecret(pub [u8; 32]);

impl PartialEq for ResumeSecret {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (&x, &y) in self.0.iter().zip(other.0.iter()) {
            diff |= x ^ y;
        }
        std::hint::black_box(diff) == 0
    }
}

impl fmt::Debug for ResumeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResumeSecret([REDACTED])")
    }
}

/// QUIC stream scheduling priority so interactive keystrokes always preempt bulk traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StreamPriority {
    Control = 30,
    Shell = 20,
    Agent = 15,
    Forward = 10,
    Tunnel = 8,
    X11 = 5,
    Bulk = -10,
}

impl StreamPriority {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// True if packets on this stream are RTT-sensitive and benefit from adaptive duplication under loss.
    pub const fn is_rtt_sensitive(self) -> bool {
        matches!(
            self,
            Self::Control | Self::Shell | Self::Agent | Self::Forward | Self::X11
        )
    }
}

/// Transport protocol selected or preferred for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TransportMode {
    /// Race 2x UDP QUIC (`["oxssh/1", "h3"]`) + 1x TCP SSHv2 simultaneously.
    #[default]
    Auto,
    /// Force native OxSSH QUIC (`oxssh/1`).
    Quic,
    /// Force SSH3 over HTTP/3 (`h3`).
    Ssh3,
    /// Force standard TCP SSHv2.
    Ssh2Tcp,
    /// Force QUIC over 20-link in-process `udpmux` TCP bundle.
    QuicOverUdpMux,
}

/// Terminal window dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSize {
    pub cols: u32,
    pub rows: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
}

impl Default for WindowSize {
    fn default() -> Self {
        Self {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        }
    }
}

/// Endpoint for port or socket forwarding (TCP, UDP, or Unix domain socket / named pipe).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForwardEndpoint {
    Tcp { host: String, port: u16 },
    Udp { host: String, port: u16 },
    Unix(PathBuf),
}

/// Complete forwarding specification (`-L`, `-R`, `-D`, `-W`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForwardSpec {
    Local {
        bind: ForwardEndpoint,
        target: ForwardEndpoint,
    },
    Remote {
        bind: ForwardEndpoint,
        target: ForwardEndpoint,
    },
    DynamicSocks {
        bind_host: String,
        bind_port: u16,
    },
    ReverseDynamicSocks {
        bind_host: String,
        bind_port: u16,
    },
    Stdio {
        target_host: String,
        target_port: u16,
    },
}

/// TUN/TAP device forwarding mode (`-w`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelMode {
    PointToPoint,
    Ethernet,
}

/// TUN/TAP specification (`-w local:remote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSpec {
    pub mode: TunnelMode,
    pub local_unit: Option<u32>,
    pub remote_unit: Option<u32>,
}

/// IP-level peer bucket used by DDoS/penalty tracking (IPv4 /32, IPv6 /64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerBucket {
    V4([u8; 4]),
    V6Prefix64([u8; 8]),
}

impl From<IpAddr> for PeerBucket {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Self::V4(v4.octets())
                } else {
                    let oct = v6.octets();
                    Self::V6Prefix64([
                        oct[0], oct[1], oct[2], oct[3], oct[4], oct[5], oct[6], oct[7],
                    ])
                }
            }
        }
    }
}

/// Live network flakiness & adaptive redundancy telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FlakyMetrics {
    pub raw_loss_rate: f64,
    pub quic_loss_rate: f64,
    pub srtt_ms: f64,
    pub redundancy_factor: u8,
    pub packets_sent: u64,
    pub duplicates_sent: u64,
    pub duplicates_dropped_rx: u64,
}

impl Default for FlakyMetrics {
    fn default() -> Self {
        Self {
            raw_loss_rate: 0.0,
            quic_loss_rate: 0.0,
            srtt_ms: 0.0,
            redundancy_factor: 1,
            packets_sent: 0,
            duplicates_sent: 0,
            duplicates_dropped_rx: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn resume_secret_constant_time_eq_redacted_debug_and_zeroize() {
        assert_zeroize_on_drop::<ResumeSecret>();

        let a = ResumeSecret([0xA5; 32]);
        let b = ResumeSecret([0xA5; 32]);
        assert_eq!(a, b);
        assert_eq!(format!("{a:?}"), "ResumeSecret([REDACTED])");

        let mut diff_first = [0xA5; 32];
        diff_first[0] ^= 0x01;
        assert_ne!(a, ResumeSecret(diff_first));

        let mut diff_last = [0xA5; 32];
        diff_last[31] ^= 0x80;
        assert_ne!(a, ResumeSecret(diff_last));

        let mut wiped = ResumeSecret([0xFF; 32]);
        wiped.zeroize();
        assert_eq!(wiped.0, [0u8; 32]);
    }
}
