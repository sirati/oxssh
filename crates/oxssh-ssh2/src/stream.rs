//! Lock-free stream adapters for SSHv2 transport demultiplexing and
//! zero-lock `Channel` splitting into `oxssh_udpmux::{BoxRead, BoxWrite}`.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use oxssh_core::OxError;
use oxssh_udpmux::{BoxRead, BoxWrite};
use russh::{Channel, ChannelId, ChannelMsg, ChannelReadHalf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Stream adapter that replays an already-peeked byte prefix (such as the
/// 4-byte `"SSH-"` magic consumed by `oxsshd`'s dual TCP demultiplexer) before
/// delegating subsequent reads to the inner stream.
///
/// Writes, flushes, and shutdowns pass straight through to `inner`.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Construct a stream that yields `prefix` first, then reads from `inner`.
    pub fn new(prefix: impl Into<Bytes>, inner: S) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }

    /// Remaining unread prefix bytes.
    pub fn remaining_prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Borrow the underlying stream.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Mutably borrow the underlying stream.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consume this adapter and return the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let to_copy = buf.remaining().min(self.prefix.len());
            if to_copy > 0 {
                let chunk = self.prefix.split_to(to_copy);
                buf.put_slice(&chunk);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type WaitFuture = Pin<Box<dyn Future<Output = (ChannelReadHalf, Option<ChannelMsg>)> + Send>>;

enum ReadHalfState {
    Idle(Option<ChannelReadHalf>),
    Waiting(WaitFuture),
    Eof,
}

/// Lock-free `AsyncRead + Unpin + Send + 'static` wrapper over `russh::ChannelReadHalf`
/// that optionally holds a lifetime guard (e.g., keeping a per-slot SSH2 TCP connection alive).
pub struct OwnedChannelRead<G = ()> {
    state: ReadHalfState,
    buf: Bytes,
    _guard: G,
}

impl<G> OwnedChannelRead<G> {
    pub fn new(read_half: ChannelReadHalf, guard: G) -> Self {
        Self {
            state: ReadHalfState::Idle(Some(read_half)),
            buf: Bytes::new(),
            _guard: guard,
        }
    }
}

impl<G: Unpin> AsyncRead for OwnedChannelRead<G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.buf.is_empty() {
            let n = buf.remaining().min(self.buf.len());
            let chunk = self.buf.split_to(n);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut self.state {
                ReadHalfState::Eof => return Poll::Ready(Ok(())),
                ReadHalfState::Idle(slot) => {
                    let Some(mut rh) = slot.take() else {
                        self.state = ReadHalfState::Eof;
                        return Poll::Ready(Ok(()));
                    };
                    self.state = ReadHalfState::Waiting(Box::pin(async move {
                        let msg = rh.wait().await;
                        (rh, msg)
                    }));
                }
                ReadHalfState::Waiting(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((rh, Some(ChannelMsg::Data { mut data }))) => {
                        self.state = ReadHalfState::Idle(Some(rh));
                        if data.is_empty() {
                            continue;
                        }
                        let n = buf.remaining().min(data.len());
                        let chunk = data.split_to(n);
                        buf.put_slice(&chunk);
                        if !data.is_empty() {
                            self.buf = data;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready((_, None))
                    | Poll::Ready((_, Some(ChannelMsg::Eof | ChannelMsg::Close))) => {
                        self.state = ReadHalfState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready((rh, Some(_other))) => {
                        // Ignore non-data control messages (window updates, etc.).
                        self.state = ReadHalfState::Idle(Some(rh));
                    }
                },
            }
        }
    }
}

/// Lock-free `AsyncWrite + Unpin + Send + 'static` wrapper pairing a channel
/// writer with a lifetime guard.
pub struct GuardedAsyncWrite<W, G = ()> {
    inner: W,
    _guard: G,
}

impl<W, G> GuardedAsyncWrite<W, G> {
    pub fn new(inner: W, guard: G) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
}

impl<W: AsyncWrite + Unpin, G: Unpin> AsyncWrite for GuardedAsyncWrite<W, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Split a `russh::Channel` into lock-free `(BoxRead, BoxWrite)` halves compatible
/// with `oxssh-udpmux`, attaching `guard` to both halves without introducing any mutex.
pub fn split_channel_boxed<S, G>(channel: Channel<S>, guard: G) -> (BoxRead, BoxWrite)
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
    G: Clone + Send + Unpin + 'static,
{
    let (read_half, write_half) = channel.split();
    let writer = write_half.make_writer();
    let rd = OwnedChannelRead::new(read_half, guard.clone());
    let wr = GuardedAsyncWrite::new(writer, guard);
    (Box::new(rd), Box::new(wr))
}

/// Convert a `russh::Error` into OxSSH's unified [`OxError`].
pub fn map_russh_error(err: russh::Error) -> OxError {
    match err {
        russh::Error::IO(e) => OxError::Io(e),
        russh::Error::UnknownKey => OxError::HostKeyMismatch("unknown server host key".into()),
        russh::Error::KeyChanged { line } => {
            OxError::HostKeyMismatch(format!("server host key changed at line {line}"))
        }
        russh::Error::WrongServerSig => {
            OxError::HostKeyMismatch("invalid server host key signature".into())
        }
        russh::Error::NotAuthenticated => OxError::AuthFailed("not authenticated".into()),
        russh::Error::NoAuthMethod => OxError::AuthFailed("no authentication method".into()),
        russh::Error::UnsupportedAuthMethod => {
            OxError::AuthFailed("unsupported authentication method".into())
        }
        russh::Error::ConnectionTimeout => OxError::Timeout("SSH connection timed out".into()),
        russh::Error::KeepaliveTimeout => OxError::Timeout("SSH keepalive timed out".into()),
        russh::Error::InactivityTimeout => OxError::Timeout("SSH inactivity timeout".into()),
        russh::Error::Elapsed(e) => OxError::Timeout(format!("SSH operation timed out: {e}")),
        russh::Error::Disconnect => OxError::Transport("SSH peer disconnected".into()),
        russh::Error::HUP => OxError::Transport("SSH connection closed by peer".into()),
        russh::Error::SendError => OxError::Transport("SSH session event loop closed".into()),
        russh::Error::RecvError => OxError::Transport("SSH channel closed".into()),
        russh::Error::ChannelOpenFailure(reason) => OxError::Transport(format!(
            "SSH channel open failed ({}): {}",
            reason.code(),
            reason.description()
        )),
        russh::Error::InvalidConfig(msg) => OxError::Config(msg),
        russh::Error::Keys(e) => OxError::Crypto(format!("SSH key error: {e}")),
        russh::Error::SshKey(e) => OxError::Crypto(format!("SSH key error: {e}")),
        russh::Error::Signature(e) => OxError::Crypto(format!("SSH signature error: {e}")),
        russh::Error::RequestDenied => OxError::PermissionDenied("SSH request denied".into()),
        other => OxError::Protocol(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn prefixed_stream_replays_prefix_then_inner() {
        let (mut tx, rx) = tokio::io::duplex(128);
        tx.write_all(b"2.0-OpenSSH_10.6\r\n").await.unwrap();
        tx.shutdown().await.unwrap();

        let mut prefixed = PrefixedStream::new(Bytes::from_static(b"SSH-"), rx);
        assert_eq!(prefixed.remaining_prefix(), b"SSH-");

        // Read in small chunks to verify partial prefix splitting works cleanly.
        let mut head = [0u8; 2];
        prefixed.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"SS");
        assert_eq!(prefixed.remaining_prefix(), b"H-");

        let mut rest = Vec::new();
        prefixed.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"H-2.0-OpenSSH_10.6\r\n");
    }

    #[tokio::test]
    async fn prefixed_stream_forwards_writes() {
        let (client, mut server) = tokio::io::duplex(128);
        let mut prefixed = PrefixedStream::new(Bytes::from_static(b"SSH-"), client);
        prefixed.write_all(b"SSH-2.0-OxSSH\r\n").await.unwrap();
        prefixed.flush().await.unwrap();

        let mut buf = [0u8; 15];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"SSH-2.0-OxSSH\r\n");
    }
}
