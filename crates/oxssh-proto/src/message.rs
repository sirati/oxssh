//! Native `oxssh/1` wire messages covering authentication, persistent sessions,
//! interactive terminals, TCP/UDP/Unix/Agent/X11/TUN forwarding, ProxyJump UDP
//! relay, SFTP/subsystems, and adaptive flakiness telemetry.

use oxssh_core::{HandshakeId, ResumeSecret, SessionId, TunnelMode, WindowSize};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

use crate::zero_rtt::ZeroRttEnvelope;

/// Single-use forward-secret 0-RTT challenge issued by the server after full authentication.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedChallengeWire {
    pub challenge_id: [u8; 16],
    pub challenge_secret: [u8; 32],
    pub server_eph_x25519_pub: [u8; 32],
}

#[cfg(test)]
mod extension_wire_tests;

mod capabilities;
pub use capabilities::*;
mod system_notice_event;
pub use system_notice_event::*;
mod ox_message;
pub use ox_message::*;
mod ox_message_methods;
pub use ox_message_methods::*;
