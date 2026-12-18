use super::*;

impl SupervisorGroup {
    /// Signal all supervisors to exit without waiting.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Signal all supervisors to exit and wait for every task to finish.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        for handle in self.handles.drain(..) {
            let _ = handle.await;
        }
    }
}

impl Drop for SupervisorGroup {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// Spawn `num_links` independent link supervisor tasks with default exponential
/// backoff (200ms -> 5s) that reconnect dead links transparently without disturbing
/// other live slots.
pub fn spawn_link_supervisors<C: LinkConnector>(
    handle: MuxPoolHandle,
    connector: Arc<C>,
    num_links: usize,
) -> SupervisorGroup {
    spawn_link_supervisors_with_config(handle, connector, num_links, SupervisorConfig::default())
}

/// Spawn `num_links` independent link supervisor tasks with custom [`SupervisorConfig`].
pub fn spawn_link_supervisors_with_config<C: LinkConnector>(
    handle: MuxPoolHandle,
    connector: Arc<C>,
    num_links: usize,
    config: SupervisorConfig,
) -> SupervisorGroup {
    let (stop_tx, _) = watch::channel(false);
    let gate = config
        .max_concurrent_connects
        .filter(|&n| n > 0)
        .map(|n| Arc::new(Semaphore::new(n)));

    let mut handles = Vec::with_capacity(num_links);
    for slot_idx in 0..num_links {
        let h = handle.clone();
        let conn = connector.clone();
        let cfg = config.clone();
        let stop_rx = stop_tx.subscribe();
        let gate_clone = gate.clone();
        handles.push(tokio::spawn(supervise_slot(
            slot_idx, h, conn, cfg, gate_clone, stop_rx,
        )));
    }

    SupervisorGroup { stop_tx, handles }
}

pub(super) async fn supervise_slot<C: LinkConnector>(
    slot_idx: usize,
    handle: MuxPoolHandle,
    connector: Arc<C>,
    config: SupervisorConfig,
    gate: Option<Arc<Semaphore>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let backoff_min = config.backoff_min.max(Duration::from_millis(1));
    let backoff_max = config.backoff_max.max(backoff_min);
    let mut backoff = backoff_min;

    loop {
        if *stop_rx.borrow() || handle.is_closed() {
            break;
        }

        let _permit = if let Some(ref sem) = gate {
            let acquired = tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = sem.acquire() => res,
            };
            match acquired {
                Ok(p) => Some(p),
                Err(_) => break,
            }
        } else {
            None
        };

        let connect_res = tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = connector.connect_slot(slot_idx) => res,
        };

        drop(_permit);

        match connect_res {
            Ok((reader, writer)) => {
                let connected_at = Instant::now();
                match handle.install_link(slot_idx, reader, writer).await {
                    Ok(down_rx) => {
                        debug!(slot = slot_idx, "mux link connected");
                        tokio::select! {
                            biased;
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = down_rx => {
                                debug!(slot = slot_idx, "mux link went down; scheduling reconnect");
                            }
                        }
                        if *stop_rx.borrow() || handle.is_closed() {
                            break;
                        }
                        if connected_at.elapsed() >= config.stable_reset_after {
                            backoff = backoff_min;
                        }
                    }
                    Err(_) => {
                        // Pool has shut down.
                        break;
                    }
                }
            }
            Err(e) => {
                debug!(slot = slot_idx, error = %e, ?backoff, "mux link connect failed");
            }
        }

        // Sleep for `backoff`, exiting immediately if stopped.
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(backoff) => {}
        }

        backoff = backoff.saturating_mul(2).min(backoff_max);
    }
}
