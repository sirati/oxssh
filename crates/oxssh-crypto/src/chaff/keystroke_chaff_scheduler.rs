use super::*;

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

    pub(super) fn enqueue_bytes(&mut self, bytes: &[u8]) {
        let max_chunk = self.config.uniform_frame_bytes;
        for slice in bytes.chunks(max_chunk) {
            self.pending_chunks.push_back(slice.to_vec());
        }
    }

    pub(super) fn random_trailing_duration(&self) -> Duration {
        let min_ms = self.config.trailing_min.as_millis() as u64;
        let max_ms = self.config.trailing_max.as_millis() as u64;
        if max_ms <= min_ms {
            return self.config.trailing_min;
        }
        let chosen_ms = rand::rng().random_range(min_ms..=max_ms);
        Duration::from_millis(chosen_ms)
    }
}
