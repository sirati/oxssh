//! A byte stream independent of the lifetime of an authenticated QUIC connection.
//! Only socket writes advance the receive offset. Dropping an attachment (even
//! halfway through a frame) therefore cannot lose or duplicate application bytes.
use bytes::{Buf, BufMut, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const WINDOW: usize = 4 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
const FIN: u64 = 1 << 63;
const EOF: u32 = u32::MAX;
const RESET: u32 = u32::MAX - 1;

// A dropped QUIC stream can be an interrupted attachment. A framed reset
// explicitly reports that the application endpoint itself is gone.
async fn reset<W: AsyncWrite + Unpin>(writer: &mut W, partial: &[u8]) -> io::Result<()> {
    writer.write_all(partial).await?;
    writer.write_u32(RESET).await?;
    writer.shutdown().await
}

#[derive(Default)]
pub struct ReplayStream {
    /// Bytes read locally but not yet confirmed by the other socket.
    pending: BytesMut,
    base: u64,
    received: u64,
    read_eof: bool,
    write_eof: bool,
    fin_acked: bool,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid forwarding offset or frame",
    )
}

impl ReplayStream {
    fn watermark(&self) -> u64 {
        self.received | if self.write_eof { FIN } else { 0 }
    }

    fn acknowledge(&mut self, ack: u64, sent: u64, fin_sent: bool) -> io::Result<()> {
        let offset = ack & !FIN;
        let done = ack & FIN != 0;
        if offset < self.base
            || offset > sent
            || (self.fin_acked && !done)
            || (done && (!fin_sent || offset != sent))
        {
            return Err(invalid());
        }
        self.pending.advance((offset - self.base) as usize);
        self.base = offset;
        self.fin_acked = done;
        Ok(())
    }

    /// A clean shutdown ends the flow. Only a transport error calls for
    /// reattaching a replacement stream with the same socket and replay state.
    pub async fn attach<S: AsyncRead + AsyncWrite + Unpin, W: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        socket: &mut S,
        wire: &mut W,
    ) -> io::Result<()> {
        let (mut reader, mut writer) = tokio::io::split(wire);
        writer.write_u64(self.watermark()).await?;
        let initial = reader.read_u64().await?;
        self.acknowledge(
            initial,
            self.base + self.pending.len() as u64,
            self.read_eof,
        )?;
        let mut sent = self.base;
        let mut fin_sent = self.fin_acked;
        let mut ack = self.watermark();
        let mut outbound = BytesMut::new();
        let mut inbound = BytesMut::new();
        let mut delivery = BytesMut::new();
        let mut peer_fin = self.write_eof;
        let (mut source, mut sink) = tokio::io::split(socket);
        let mut local = vec![0; CHUNK];
        let mut remote = vec![0; CHUNK];

        loop {
            while inbound.len() >= 4 {
                let len = u32::from_be_bytes(inbound[..4].try_into().unwrap());
                match len {
                    0 if inbound.len() < 12 => break,
                    0 => {
                        inbound.advance(4);
                        self.acknowledge(inbound.get_u64(), sent, fin_sent)?;
                    }
                    RESET => return Ok(()),
                    _ if peer_fin => return Err(invalid()),
                    EOF => {
                        peer_fin = true;
                        inbound.advance(4);
                    }
                    _ => {
                        let len = len as usize;
                        if len > CHUNK || delivery.len() + len > WINDOW {
                            return Err(invalid());
                        }
                        if inbound.len() < 4 + len {
                            break;
                        }
                        inbound.advance(4);
                        delivery.extend_from_slice(&inbound.split_to(len));
                    }
                }
            }

            if outbound.is_empty() {
                if ack != self.watermark() {
                    ack = self.watermark();
                    outbound.put_u32(0);
                    outbound.put_u64(ack);
                }
                let index = (sent - self.base) as usize;
                if index < self.pending.len() {
                    let n = CHUNK.min(self.pending.len() - index);
                    outbound.put_u32(n as u32);
                    outbound.extend_from_slice(&self.pending[index..index + n]);
                    sent += n as u64;
                } else if self.read_eof && !fin_sent {
                    outbound.put_u32(EOF);
                    fin_sent = true;
                }
            }
            if self.fin_acked && self.write_eof && outbound.is_empty() {
                writer.shutdown().await?;
                return Ok(());
            }
            let capacity = CHUNK.min(WINDOW - self.pending.len());
            tokio::select! {
                n = reader.read(&mut remote) => {
                    let n = n?;
                    if n == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
                    inbound.extend_from_slice(&remote[..n]);
                }
                n = writer.write(&outbound), if !outbound.is_empty() => {
                    let n = n?;
                    if n == 0 { return Err(io::ErrorKind::WriteZero.into()); }
                    outbound.advance(n);
                }
                n = source.read(&mut local[..capacity]), if capacity > 0 && !self.read_eof => {
                    match n {
                        Err(_) => return reset(&mut writer,&outbound).await,
                        Ok(0) => self.read_eof = true,
                        Ok(n) => self.pending.extend_from_slice(&local[..n]),
                    }
                }
                result = async {
                    if delivery.is_empty() { sink.shutdown().await.map(|_| None) }
                    else { sink.write(&delivery).await.map(Some) }
                }, if !delivery.is_empty() || (peer_fin && !self.write_eof) => {
                    match result {
                        Err(_) | Ok(Some(0)) => return reset(&mut writer,&outbound).await,
                        Ok(None) => self.write_eof = true,
                        Ok(Some(n)) => {
                            delivery.advance(n);
                            self.received += n as u64;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn rejects_regressing_future_or_premature_fin_acknowledgements() {
        let mut state = ReplayStream {
            pending: BytesMut::from(&b"abcdefgh"[..]),
            ..Default::default()
        };
        state.acknowledge(3, 5, false).unwrap();
        for bad in [2, 6, FIN | 5] {
            assert!(state.acknowledge(bad, 5, false).is_err());
            assert_eq!(&state.pending[..], b"defgh");
        }
        assert!(state.acknowledge(FIN | 7, 8, true).is_err());
        state.acknowledge(FIN | 8, 8, true).unwrap();
        assert!(state.pending.is_empty());
        assert!(state.acknowledge(8, 8, true).is_err());
    }

    #[tokio::test]
    async fn partially_delivered_frame_is_replayed_only_from_committed_offset() {
        let (mut socket, mut app) = duplex(3);
        let mut state = ReplayStream::default();
        let (mut wire, mut peer) = duplex(128);
        peer.write_u64(0).await.unwrap();
        peer.write_u32(6).await.unwrap();
        peer.write_all(b"abcdef").await.unwrap();
        let mut prefix = [0; 3];
        tokio::select! {
            _=state.attach(&mut socket,&mut wire)=>panic!("premature completion"),
            result=app.read_exact(&mut prefix)=>{result.unwrap();}
        }
        assert_eq!(&prefix, b"abc");
        let (mut wire, mut peer) = duplex(128);
        let resume = async {
            peer.write_u64(0).await.unwrap();
            let offset = peer.read_u64().await.unwrap();
            assert_eq!(offset, 3);
            peer.write_u32(3).await.unwrap();
            peer.write_all(b"def").await.unwrap();
            peer.write_u32(EOF).await.unwrap();
            let mut suffix = Vec::new();
            app.read_to_end(&mut suffix).await.unwrap();
            assert_eq!(&suffix, b"def");
        };
        tokio::select! {
            _=state.attach(&mut socket,&mut wire)=>panic!("premature completion"),
            _=resume=>{}
        }
    }
}
