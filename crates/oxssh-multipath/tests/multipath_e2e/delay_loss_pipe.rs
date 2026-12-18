use super::*;

/// Pipelined propagation delay + deterministic packet loss + instant kill task (zero locks).
pub(super) fn spawn_delay_loss_pipe(
    mut rx: mpsc::Receiver<StripeFrame>,
    tx: mpsc::Sender<StripeFrame>,
    cfg: SimLinkConfig,
    mut kill_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut rng = DeterministicRng::new(cfg.seed);
        let mut pipeline: VecDeque<(Instant, StripeFrame)> = VecDeque::new();
        let mut rx_open = true;

        loop {
            if *kill_rx.borrow() {
                // Link killed: drop all in-flight frames immediately and close endpoints!
                pipeline.clear();
                drop(rx);
                drop(tx);
                return;
            }

            if !rx_open && pipeline.is_empty() {
                return;
            }

            if let Some(&(deadline, _)) = pipeline.front() {
                tokio::select! {
                    biased;

                    _ = kill_rx.changed() => {
                        if *kill_rx.borrow() {
                            pipeline.clear();
                            drop(rx);
                            drop(tx);
                            return;
                        }
                    }

                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        if let Some((_, frame)) = pipeline.pop_front()
                            && tx.send(frame).await.is_err()
                        {
                            return;
                        }
                    }

                    maybe_frame = rx.recv(), if rx_open => {
                        match maybe_frame {
                            Some(frame) => {
                                if cfg.loss_rate > 0.0 && rng.next_f64() < cfg.loss_rate {
                                    continue;
                                }
                                if cfg.one_way_delay.is_zero() {
                                    if tx.send(frame).await.is_err() {
                                        return;
                                    }
                                } else {
                                    pipeline.push_back((Instant::now() + cfg.one_way_delay, frame));
                                }
                            }
                            None => {
                                rx_open = false;
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;

                    _ = kill_rx.changed() => {
                        if *kill_rx.borrow() {
                            drop(rx);
                            drop(tx);
                            return;
                        }
                    }

                    maybe_frame = rx.recv(), if rx_open => {
                        match maybe_frame {
                            Some(frame) => {
                                if cfg.loss_rate > 0.0 && rng.next_f64() < cfg.loss_rate {
                                    continue;
                                }
                                if cfg.one_way_delay.is_zero() {
                                    if tx.send(frame).await.is_err() {
                                        return;
                                    }
                                } else {
                                    pipeline.push_back((Instant::now() + cfg.one_way_delay, frame));
                                }
                            }
                            None => {
                                rx_open = false;
                            }
                        }
                    }
                }
            }
        }
    });
}
