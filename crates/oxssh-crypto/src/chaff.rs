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

impl KeystrokeChaffScheduler {
    /// Construct a scheduler consuming raw keystroke chunks from `input_rx`.
    pub fn new(config: ChaffConfig, input_rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            config: config.normalized(),
            input_rx,
            input_closed: false,
            pending_chunks: VecDeque::new(),
            state: SchedulerState::Idle,
        }
    }

    /// Spawn a dedicated single-owner Tokio actor task driving this scheduler.
    ///
    /// Returns `(keystroke_tx, frame_rx)`. Dropping `keystroke_tx` shuts the task down cleanly
    /// once all buffered real input chunks have been flushed.
    pub fn spawn(
        config: ChaffConfig,
        channel_capacity: usize,
    ) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<ChaffFrame>) {
        let cap = channel_capacity.max(1);
        let (in_tx, in_rx) = mpsc::channel(cap);
        let (out_tx, out_rx) = mpsc::channel(cap);

        let mut scheduler = Self::new(config, in_rx);
        tokio::spawn(async move {
            while let Some(frame) = scheduler.next_frame().await {
                if out_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });

        (in_tx, out_rx)
    }

    /// Return the active configuration.
    pub fn config(&self) -> ChaffConfig {
        self.config
    }

    /// Await the next scheduled [`ChaffFrame`], or `None` once the input channel is closed and
    /// all queued user bytes have been emitted.
    pub async fn next_frame(&mut self) -> Option<ChaffFrame> {
        loop {
            match self.state {
                SchedulerState::Idle => {
                    if self.input_closed {
                        return None;
                    }
                    let Some(bytes) = self.input_rx.recv().await else {
                        self.input_closed = true;
                        return None;
                    };
                    if bytes.is_empty() {
                        continue;
                    }
                    if !self.config.enabled {
                        return Some(ChaffFrame::Data {
                            payload: bytes,
                            padding_len: 0,
                        });
                    }
                    self.enqueue_bytes(&bytes);
                    self.state = SchedulerState::Active {
                        next_tick: Instant::now() + self.config.interval,
                        stop_chaff_at: None,
                    };
                }
                SchedulerState::Active {
                    next_tick,
                    stop_chaff_at,
                } => {
                    tokio::select! {
                        maybe_bytes = self.input_rx.recv(), if !self.input_closed => {
                            match maybe_bytes {
                                Some(bytes) if !bytes.is_empty() => {
                                    self.enqueue_bytes(&bytes);
                                    // Cancel trailing chaff deadline while user is still typing.
                                    self.state = SchedulerState::Active {
                                        next_tick,
                                        stop_chaff_at: None,
                                    };
                                }
                                Some(_) => {}
                                None => {
                                    self.input_closed = true;
                                    if self.pending_chunks.is_empty() {
                                        self.state = SchedulerState::Idle;
                                        return None;
                                    }
                                }
                            }
                        }
                        () = sleep_until(next_tick) => {
                            let now = Instant::now();
                            let mut next = next_tick + self.config.interval;
                            if next < now {
                                next = now + self.config.interval;
                            }

                            if let Some(chunk) = self.pending_chunks.pop_front() {
                                let padding_len = self
                                    .config
                                    .uniform_frame_bytes
                                    .saturating_sub(chunk.len());

                                let new_stop = if self.pending_chunks.is_empty() && !self.input_closed {
                                    Some(now + self.random_trailing_duration())
                                } else {
                                    None
                                };

                                self.state = SchedulerState::Active {
                                    next_tick: next,
                                    stop_chaff_at: new_stop,
                                };

                                return Some(ChaffFrame::Data {
                                    payload: chunk,
                                    padding_len,
                                });
                            }

                            if self.input_closed {
                                self.state = SchedulerState::Idle;
                                return None;
                            }

                            let deadline = stop_chaff_at.unwrap_or_else(|| now + self.random_trailing_duration());
                            if now >= deadline {
                                self.state = SchedulerState::Idle;
                                continue;
                            }

                            self.state = SchedulerState::Active {
                                next_tick: next,
                                stop_chaff_at: Some(deadline),
                            };
                            return Some(ChaffFrame::Chaff {
                                padding: vec![0u8; self.config.uniform_frame_bytes],
                            });
                        }
                    }
                }
            }
        }
    }

    fn enqueue_bytes(&mut self, bytes: &[u8]) {
        let max_chunk = self.config.uniform_frame_bytes;
        for slice in bytes.chunks(max_chunk) {
            self.pending_chunks.push_back(slice.to_vec());
        }
    }

    fn random_trailing_duration(&self) -> Duration {
        let min_ms = self.config.trailing_min.as_millis() as u64;
        let max_ms = self.config.trailing_max.as_millis() as u64;
        if max_ms <= min_ms {
            return self.config.trailing_min;
        }
        let chosen_ms = rand::rng().random_range(min_ms..=max_ms);
        Duration::from_millis(chosen_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_openssh_keystroke_timing_defaults() {
        let cfg = ChaffConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.interval, Duration::from_millis(20));
        assert_eq!(cfg.trailing_min, Duration::from_millis(1_000));
        assert_eq!(cfg.trailing_max, Duration::from_millis(2_000));
        assert_eq!(cfg.uniform_frame_bytes, 64);
    }

    #[tokio::test]
    async fn emits_uniform_data_and_trailing_chaff_then_returns_idle() {
        let cfg = ChaffConfig {
            enabled: true,
            interval: Duration::from_millis(15),
            trailing_min: Duration::from_millis(75),
            trailing_max: Duration::from_millis(120),
            uniform_frame_bytes: 64,
        };
        let (tx, rx) = mpsc::channel(32);
        let mut sched = KeystrokeChaffScheduler::new(cfg, rx);

        let t0 = Instant::now();
        tx.send(b"a".to_vec()).await.unwrap();

        // First frame must arrive on the fixed pacemaker tick with uniform size 64.
        let frame1 = sched.next_frame().await.unwrap();
        assert!(Instant::now() - t0 >= Duration::from_millis(10));
        assert_eq!(frame1.wire_payload_len(), 64);
        assert_eq!(
            frame1,
            ChaffFrame::Data {
                payload: b"a".to_vec(),
                padding_len: 63,
            }
        );

        // Drain trailing chaff frames until scheduler transitions back to Idle.
        let mut chaff_count = 0usize;
        loop {
            match tokio::time::timeout(Duration::from_millis(80), sched.next_frame()).await {
                Ok(Some(frame)) => {
                    assert!(frame.is_chaff());
                    assert_eq!(frame.wire_payload_len(), 64);
                    chaff_count += 1;
                }
                Ok(None) => panic!("unexpected EOF while sender is alive"),
                Err(_) => {
                    // Timeout proves scheduler returned to Idle after trailing window.
                    break;
                }
            }
        }

        // At 15ms interval, 75ms..=120ms corresponds to ~4..=10 chaff packets.
        assert!(
            (3..=12).contains(&chaff_count),
            "expected trailing chaff burst (~5-8 ticks), got {chaff_count}"
        );

        // Sending another keystroke wakes the scheduler cleanly.
        tx.send(b"z".to_vec()).await.unwrap();
        let wake_frame = sched.next_frame().await.unwrap();
        assert_eq!(
            wake_frame,
            ChaffFrame::Data {
                payload: b"z".to_vec(),
                padding_len: 63,
            }
        );

        // Closing sender shuts scheduler down promptly after flushing pending data.
        drop(tx);
        assert!(sched.next_frame().await.is_none());
    }

    #[tokio::test]
    async fn disabled_mode_passes_through_immediately() {
        let cfg = ChaffConfig {
            enabled: false,
            ..ChaffConfig::default()
        };
        let (tx, mut rx) = KeystrokeChaffScheduler::spawn(cfg, 8);
        let t0 = Instant::now();
        tx.send(b"hello".to_vec()).await.unwrap();
        let frame = rx.recv().await.unwrap();
        assert!(Instant::now() - t0 < Duration::from_millis(50));
        assert_eq!(
            frame,
            ChaffFrame::Data {
                payload: b"hello".to_vec(),
                padding_len: 0,
            }
        );
        drop(tx);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn large_paste_is_chunked_into_uniform_frames() {
        let cfg = ChaffConfig {
            enabled: true,
            interval: Duration::from_millis(10),
            trailing_min: Duration::from_millis(20),
            trailing_max: Duration::from_millis(20),
            uniform_frame_bytes: 16,
        };
        let (tx, mut rx) = KeystrokeChaffScheduler::spawn(cfg, 16);
        tx.send(vec![b'x'; 40]).await.unwrap();
        drop(tx);

        let mut collected = Vec::new();
        while let Some(frame) = rx.recv().await {
            assert_eq!(frame.wire_payload_len(), 16);
            if let ChaffFrame::Data { payload, .. } = frame {
                collected.extend_from_slice(&payload);
            }
        }
        assert_eq!(collected, vec![b'x'; 40]);
    }

    #[tokio::test]
    async fn typing_during_trailing_chaff_extends_window_seamlessly() {
        let cfg = ChaffConfig {
            enabled: true,
            interval: Duration::from_millis(15),
            trailing_min: Duration::from_millis(60),
            trailing_max: Duration::from_millis(60),
            uniform_frame_bytes: 32,
        };
        let (tx, rx) = mpsc::channel(16);
        let mut sched = KeystrokeChaffScheduler::new(cfg, rx);

        tx.send(b"1".to_vec()).await.unwrap();
        let f1 = sched.next_frame().await.unwrap();
        assert_eq!(
            f1,
            ChaffFrame::Data {
                payload: b"1".to_vec(),
                padding_len: 31
            }
        );

        // Receive one trailing chaff frame, then send another keystroke before trailing window ends.
        let chaff = sched.next_frame().await.unwrap();
        assert!(chaff.is_chaff());
        assert!(chaff.clone().into_chaff_message().is_some());

        tx.send(b"2".to_vec()).await.unwrap();
        let f2 = sched.next_frame().await.unwrap();
        assert_eq!(
            f2,
            ChaffFrame::Data {
                payload: b"2".to_vec(),
                padding_len: 31
            }
        );

        drop(tx);
        assert!(sched.next_frame().await.is_none());
    }
}
