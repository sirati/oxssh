use super::*;

impl LinkConnector for ProbeGatedTcpMuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let mut rejected_rx = self.qmux_rejected_tx.subscribe();
        if *rejected_rx.borrow() {
            return Err(OxError::Protocol("QMUX rejected by peer".into()));
        }

        if slot_idx > 0 {
            let mut confirmed_rx = self.probe_confirmed_rx.clone();
            while !*confirmed_rx.borrow() {
                tokio::select! {
                    biased;
                    res = rejected_rx.changed() => {
                        if res.is_err() || *rejected_rx.borrow() {
                            return Err(OxError::Protocol("QMUX rejected by peer".into()));
                        }
                    }
                    res = confirmed_rx.changed() => {
                        if res.is_err() {
                            return Err(OxError::Protocol("QMUX probe cancelled".into()));
                        }
                    }
                }
            }
        }

        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(self.addr))
            .await
            .map_err(|_| OxError::Timeout(format!("QMUX TCP connect to {} timed out", self.addr)))?
            .map_err(OxError::Io)?;
        let _ = stream.set_nodelay(true);
        let (rd, mut wr) = stream.into_split();
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut wr, &hello).await?;

        if slot_idx == 0 {
            Ok((
                Box::new(QmuxProbeRead::new(
                    Box::new(rd),
                    self.qmux_rejected_tx.clone(),
                )),
                Box::new(wr),
            ))
        } else {
            Ok((Box::new(rd), Box::new(wr)))
        }
    }
}
