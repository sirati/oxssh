//! OpenSSH `ObscureKeystrokeTiming`-style fixed-clock keystroke pacemaker and trailing chaff
//! scheduler.
//!
//! Defends interactive sessions against inter-keystroke timing and packet-size side-channel
//! analysis:
//! - Quantizes interactive input onto a fixed clock cadence (default 20 ms).
//! - Normalizes frame size so real keystrokes and dummy chaff packets share a uniform wire budget.
//! - After typing stops, continues emitting dummy chaff frames at the same fixed cadence for a
//!   randomized trailing window (default 1–2 seconds), then returns to idle with zero overhead.
//! - 100% lock-free pure async implementation (single-owner state machine / Tokio task).

use std::collections::VecDeque;
use std::time::Duration;

use oxssh_proto::OxMessage;
use rand::Rng;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};

/// Default pacemaker tick interval (matches OpenSSH `ObscureKeystrokeTiming` 20 ms).
pub const DEFAULT_CHAFF_INTERVAL: Duration = Duration::from_millis(20);

/// Default minimum trailing chaff duration after typing stops (1 s).
pub const DEFAULT_TRAILING_MIN: Duration = Duration::from_millis(1_000);

/// Default maximum trailing chaff duration after typing stops (2 s).
pub const DEFAULT_TRAILING_MAX: Duration = Duration::from_millis(2_000);

/// Default uniform payload size (bytes) for interactive frames and chaff frames.
pub const DEFAULT_UNIFORM_FRAME_BYTES: usize = 64;

/// Configuration for [`KeystrokeChaffScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChaffConfig {
    /// Enable fixed-clock timing obfuscation and chaff emission. When `false`, input passes
    /// through immediately with zero padding and zero chaff.
    pub enabled: bool,
    /// Fixed pacemaker cadence (default 20 ms).
    pub interval: Duration,
    /// Minimum trailing chaff duration after the last keystroke is emitted (default 1 s).
    pub trailing_min: Duration,
    /// Maximum trailing chaff duration after the last keystroke is emitted (default 2 s).
    pub trailing_max: Duration,
    /// Uniform target size (in bytes) for padded interactive data frames and chaff frames.
    pub uniform_frame_bytes: usize,
}

/// Output frame emitted on each active pacemaker tick by [`KeystrokeChaffScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChaffFrame {
    /// Real user keystroke bytes paired with trailing pad length to maintain uniform frame size.
    Data {
        payload: Vec<u8>,
        padding_len: usize,
    },
    /// Pure dummy chaff packet emitted during idle gaps and the post-typing trailing window.
    Chaff { padding: Vec<u8> },
}

#[derive(Debug, Clone, Copy)]
enum SchedulerState {
    Idle,
    Active {
        next_tick: Instant,
        stop_chaff_at: Option<Instant>,
    },
}

/// Lock-free async pacemaker emitting uniform-size interactive frames and 1–2 s trailing chaff.
///
/// Can be driven directly via [`Self::next_frame`] inside a caller's `tokio::select!` loop, or
/// spawned as a single-owner Tokio actor task via [`Self::spawn`].
pub struct KeystrokeChaffScheduler {
    config: ChaffConfig,
    input_rx: mpsc::Receiver<Vec<u8>>,
    input_closed: bool,
    pending_chunks: VecDeque<Vec<u8>>,
    state: SchedulerState,
}

#[cfg(test)]
mod tests;

impl Default for ChaffConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval: DEFAULT_CHAFF_INTERVAL,
            trailing_min: DEFAULT_TRAILING_MIN,
            trailing_max: DEFAULT_TRAILING_MAX,
            uniform_frame_bytes: DEFAULT_UNIFORM_FRAME_BYTES,
        }
    }
}

impl ChaffConfig {
    fn normalized(mut self) -> Self {
        if self.interval.is_zero() {
            self.interval = Duration::from_millis(1);
        }
        if self.trailing_max < self.trailing_min {
            self.trailing_max = self.trailing_min;
        }
        if self.uniform_frame_bytes == 0 {
            self.uniform_frame_bytes = 1;
        }
        self
    }
}

impl ChaffFrame {
    /// Total uniform payload budget (`payload.len() + padding_len` for `Data`, `padding.len()`
    /// for `Chaff`).
    pub fn wire_payload_len(&self) -> usize {
        match self {
            Self::Data {
                payload,
                padding_len,
            } => payload.len() + *padding_len,
            Self::Chaff { padding } => padding.len(),
        }
    }

    /// True if this frame is pure dummy chaff (no user data).
    pub fn is_chaff(&self) -> bool {
        matches!(self, Self::Chaff { .. })
    }

    /// Convert a `Chaff` frame into a native wire [`OxMessage::KeystrokeChaff`].
    pub fn into_chaff_message(self) -> Option<OxMessage> {
        match self {
            Self::Chaff { padding } => Some(OxMessage::KeystrokeChaff { padding }),
            Self::Data { .. } => None,
        }
    }
}

mod keystroke_chaff_scheduler;
