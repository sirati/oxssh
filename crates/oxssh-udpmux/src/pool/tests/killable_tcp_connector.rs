use super::*;

impl LinkConnector for KillableTcpConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let my_gen = self.connect_counts[slot_idx].fetch_add(1, Ordering::SeqCst) + 1;
        let (rd, wr) = self.inner.connect_slot(slot_idx).await?;
        let kill_rx_r = self.kill_txs[slot_idx].subscribe();
        let kill_rx_w = self.kill_txs[slot_idx].subscribe();
        Ok((
            Box::new(KillableHalf {
                inner: rd,
                my_gen,
                kill_rx: kill_rx_r,
            }),
            Box::new(KillableHalf {
                inner: wr,
                my_gen,
                kill_rx: kill_rx_w,
            }),
        ))
    }
}
