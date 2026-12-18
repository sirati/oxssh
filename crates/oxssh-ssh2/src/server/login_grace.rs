//! LoginGraceTime covers the initial identification string, key exchange,
//! verifier callbacks, and all partial-success rounds. It is not an idle timer.
use super::*;
use std::io;
use std::sync::atomic::AtomicBool;
use tokio::io::ReadBuf;
use tokio::time::{Instant, Sleep, sleep_until};

#[derive(Clone)]
pub(super) struct LoginGrace {
    deadline: Instant,
    authenticated: Arc<AtomicBool>,
}

impl LoginGrace {
    pub(super) fn finish(&self) -> bool {
        if Instant::now() >= self.deadline {
            return false;
        }
        self.authenticated.store(true, Ordering::Release);
        true
    }
}

pub(super) struct LoginStream<S> {
    stream: S,
    pending: Option<(LoginGrace, Pin<Box<Sleep>>)>,
}

pub(super) fn guard<S>(
    stream: S,
    accepted: Instant,
    seconds: u64,
) -> Result<(LoginStream<S>, Option<LoginGrace>)> {
    let grace = if seconds == 0 {
        None
    } else {
        let deadline = accepted
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| OxError::Config("LoginGraceTime out of range".into()))?;
        Some(LoginGrace {
            deadline,
            authenticated: Arc::new(AtomicBool::new(false)),
        })
    };
    let pending = grace.clone().map(|g| {
        let sleep = Box::pin(sleep_until(g.deadline));
        (g, sleep)
    });
    Ok((LoginStream { stream, pending }, grace))
}

impl<S> LoginStream<S> {
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some((grace, timer)) = &mut self.pending {
            if grace.authenticated.load(Ordering::Acquire) {
                self.pending = None;
            } else if Instant::now() >= grace.deadline || timer.as_mut().poll(cx).is_ready() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "LoginGraceTime expired",
                ));
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LoginStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LoginStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn expired_grace_rejects_late_logins_and_completed_grace_does_not_limit_sessions() {
        let start = Instant::now() - Duration::from_secs(2);
        let (mut stream, grace) = guard(tokio::io::empty(), start, 1).unwrap();
        assert!(!grace.unwrap().finish());
        let err = stream.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let (mut stream, grace) = guard(&b"x"[..], start, 0).unwrap();
        assert!(grace.is_none());
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        let (mut stream, grace) = guard(&b"x"[..], Instant::now(), 60).unwrap();
        assert!(grace.unwrap().finish());
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        assert!(stream.pending.is_none());
    }
}
