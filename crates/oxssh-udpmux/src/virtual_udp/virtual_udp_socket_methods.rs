use super::*;

impl AsyncUdpSocket for VirtualUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PoolWritablePoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let seg = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len());
        match seg {
            Some(seg_size) => {
                for chunk in transmit.contents.chunks(seg_size) {
                    self.send_single_datagram(chunk)?;
                }
            }
            None => {
                self.send_single_datagram(transmit.contents)?;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(count) => {
                    let mut valid = 0usize;
                    for i in 0..count {
                        // Reject any stray local packet not sent by our private loopback bridge.
                        if meta[i].addr != self.bridge_peer_addr {
                            continue;
                        }
                        if valid != i {
                            let len = meta[i].len;
                            let (left, right) = bufs.split_at_mut(i);
                            if len <= left[valid].len() && len <= right[0].len() {
                                left[valid][..len].copy_from_slice(&right[0][..len]);
                                meta[valid] = meta[i];
                            } else {
                                continue;
                            }
                        }
                        meta[valid].addr = self.remote_peer;
                        meta[valid].dst_ip = Some(self.local_addr.ip());
                        valid += 1;
                    }
                    if valid > 0 {
                        return Poll::Ready(Ok(valid));
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        // Keep each QUIC Transmit as a single datagram for clean per-frame TCP muxing.
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        // Returning `true` disables loopback PMTUD inflation so Quinn remains near
        // the safe 1200-byte initial MTU that fits in single TCP segments.
        true
    }
}
