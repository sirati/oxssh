use super::*;

impl BannerSniffingRead {
    pub(super) fn new(inner: BoxRead, ssh2_banner_tx: watch::Sender<bool>) -> Self {
        Self {
            inner,
            checked: false,
            buf: [0u8; 4],
            filled: 0,
            replay_pos: 0,
            ssh2_banner_tx,
        }
    }
}

impl AsyncRead for BannerSniffingRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.checked {
            while this.filled < 4 {
                let filled = this.filled;
                let mut tmp = ReadBuf::new(&mut this.buf[filled..4]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            this.checked = true;
                            break;
                        }
                        this.filled += n;
                    }
                }
            }
            this.checked = true;
            if this.filled == 4 && &this.buf == TCP_MAGIC_SSH2 {
                this.ssh2_banner_tx.send_replace(true);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer responded with SSH2 banner instead of QMUX",
                )));
            }
        }

        if this.replay_pos < this.filled {
            let avail = this.filled - this.replay_pos;
            let to_copy = avail.min(out.remaining());
            out.put_slice(&this.buf[this.replay_pos..this.replay_pos + to_copy]);
            this.replay_pos += to_copy;
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

/// Bridge an [`Ssh3TcpStream`] (`SSH3_CHANNEL_DATA` framed) onto a lock-free `DuplexStream`
/// suitable for `Ssh2Client::connect_stream`.
pub(super) fn bridge_ssh3_tcp_to_duplex(stream: Ssh3TcpStream) -> tokio::io::DuplexStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (local, remote) = tokio::io::duplex(64 * 1024);
    let (mut remote_rd, mut remote_wr) = tokio::io::split(remote);
    let (mut ssh3_wr, mut ssh3_rd) = stream.split();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = ssh3_wr.finish();
                    break;
                }
                Ok(n) => {
                    if ssh3_wr
                        .send(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            match ssh3_rd.recv().await {
                Ok(Some(chunk)) => {
                    if remote_wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = remote_wr.shutdown().await;
                    break;
                }
            }
        }
    });

    local
}

impl LinkConnector for QmuxBannerSniffingConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let (rd, wr) = self.inner.connect_slot(slot_idx).await?;
        Ok((
            Box::new(BannerSniffingRead::new(rd, self.ssh2_banner_tx.clone())),
            wr,
        ))
    }
}
