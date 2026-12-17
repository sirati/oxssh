//! Authentication must never read a command's piped stdin or display untrusted
//! terminal control sequences. Only one racing transport may own a prompt.
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

const MAX_REPLY: usize = 4096;
static PROMPT_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
use std::os::unix::net::UnixStream;

pub(crate) struct Prompt {
    #[cfg(unix)]
    cancel: Option<UnixStream>,
}

impl Prompt {
    pub(crate) fn acquire() -> Option<Self> {
        PROMPT_ACTIVE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self {
                #[cfg(unix)]
                cancel: None,
            })
    }

    pub(crate) async fn run<T: Send + 'static>(
        ask: impl FnOnce(&Prompt) -> Option<T> + Send + 'static,
    ) -> Option<T> {
        // Only the future owns the sender. Dropping it wakes poll even when
        // the terminal has an incomplete canonical line and no readable bytes.
        #[cfg(unix)]
        let (sender, receiver) = UnixStream::pair().ok()?;
        let result = tokio::task::spawn_blocking(move || {
            let prompt = Self::acquire()?;
            #[cfg(unix)]
            let prompt = {
                let mut prompt = prompt;
                prompt.cancel = Some(receiver);
                prompt.check_cancelled().ok()?;
                prompt
            };
            ask(&prompt)
        })
        .await;
        #[cfg(unix)]
        drop(sender);
        result.ok().flatten()
    }

    pub(crate) fn yes_no(&self, message: &str) -> Option<bool> {
        Some(self.line(message)?.trim().eq_ignore_ascii_case("yes"))
    }

    pub(crate) fn line(&self, message: &str) -> Option<String> {
        self.reply(message, false)
            .map(|mut answer| std::mem::take(&mut *answer))
    }

    pub(crate) fn secret(&self, message: &str) -> Option<Zeroizing<String>> {
        self.reply(message, true)
    }

    #[cfg(not(unix))]
    fn reply(&self, message: &str, secret: bool) -> Option<Zeroizing<String>> {
        use std::io::IsTerminal;
        let mut input = io::stdin();
        if !input.is_terminal() {
            return None;
        }
        let restore = secret && !crossterm::terminal::is_raw_mode_enabled().ok()?;
        if restore {
            crossterm::terminal::enable_raw_mode().ok()?;
        }
        let _guard = RestoreTerminal(restore);
        write_prompt_and_read(&mut input, message, secret)
    }
}

fn write_prompt_and_read(
    input: &mut impl Read,
    message: &str,
    secret: bool,
) -> Option<Zeroizing<String>> {
    let mut out = io::stderr();
    out.write_all(message.as_bytes()).ok()?;
    out.flush().ok()?;
    let answer = read_reply(input, secret);
    if secret {
        let _ = out.write_all(b"\r\n");
    }
    answer
}

impl Drop for Prompt {
    fn drop(&mut self) {
        PROMPT_ACTIVE.store(false, Ordering::Release);
    }
}

#[cfg(not(unix))]
struct RestoreTerminal(bool);

#[cfg(not(unix))]
impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::termios::{self, OptionalActions, QueueSelector, Termios};
    use std::fs::{File, OpenOptions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    impl Prompt {
        pub(super) fn reply(&self, message: &str, secret: bool) -> Option<Zeroizing<String>> {
            self.check_cancelled().ok()?;
            // Reopen the tty instead of duplicating stdin: O_NONBLOCK must
            // never affect the command's file description or Rust's StdinLock.
            let name = termios::ttyname(io::stdin(), Vec::new()).ok();
            let path = name
                .as_ref()
                .map(|n| std::ffi::OsStr::from_bytes(n.as_bytes()))
                .unwrap_or_else(|| std::ffi::OsStr::new("/dev/tty"));
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)
                .ok()?;
            let mut input = Terminal::new(file, self.cancel.as_ref(), secret).ok()?;
            write_prompt_and_read(&mut input, message, secret)
        }

        pub(super) fn check_cancelled(&self) -> io::Result<()> {
            if let Some(cancel) = &self.cancel {
                let mut fds = [PollFd::new(cancel, PollFlags::IN)];
                if poll(&mut fds, Some(&Timespec::default()))? != 0 {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
            }
            Ok(())
        }
    }

    pub(super) struct Terminal<'a> {
        file: File,
        cancel: Option<&'a UnixStream>,
        restore: Option<Termios>,
    }

    impl<'a> Terminal<'a> {
        pub(super) fn new(
            file: File,
            cancel: Option<&'a UnixStream>,
            secret: bool,
        ) -> io::Result<Self> {
            let saved = termios::tcgetattr(&file)?;
            if secret {
                let mut raw = saved.clone();
                raw.make_raw();
                termios::tcsetattr(&file, OptionalActions::Now, &raw)?;
            }
            Ok(Self {
                file,
                cancel,
                restore: secret.then_some(saved),
            })
        }
    }

    impl Read for Terminal<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let input = PollFd::new(&self.file, PollFlags::IN);
                if let Some(cancel) = self.cancel {
                    let mut fds = [input, PollFd::new(cancel, PollFlags::IN)];
                    poll(&mut fds, None)?;
                    if !fds[1].revents().is_empty() {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                } else {
                    poll(&mut [input], None)?;
                }
                match self.file.read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    result => return result,
                }
            }
        }
    }

    impl Drop for Terminal<'_> {
        fn drop(&mut self) {
            // Discard both partial canonical lines and the tail of a paste
            // before echo is restored and another transport can acquire us.
            let _ = termios::tcflush(&self.file, QueueSelector::IFlush);
            if let Some(saved) = &self.restore {
                let _ = termios::tcsetattr(&self.file, OptionalActions::Now, saved);
            }
        }
    }
}

fn read_reply(input: &mut impl Read, raw: bool) -> Option<Zeroizing<String>> {
    let mut buf = Zeroizing::new([0u8; MAX_REPLY]);
    let mut len = 0;
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        input.read_exact(&mut *byte).ok()?;
        match byte[0] {
            b'\r' | b'\n' => break,
            0 | 3 | 4 => return None,
            8 | 127 if raw => {
                while len > 0 {
                    len -= 1;
                    if buf[len] & 0xc0 != 0x80 {
                        break;
                    }
                }
            }
            b => {
                *buf.get_mut(len)? = b;
                len += 1;
            }
        }
    }
    Some(Zeroizing::new(
        std::str::from_utf8(&buf[..len]).ok()?.to_owned(),
    ))
}

pub(crate) fn visible(value: &str) -> String {
    value.chars().map(|c| {
        if c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            '\u{fffd}'
        } else { c }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_preserve_utf8_and_reject_partial_or_cancelled_input() {
        assert_eq!(
            &**read_reply(&mut "秘🦀\u{7f}密\n".as_bytes(), true).unwrap(),
            "秘密"
        );
        assert!(read_reply(&mut &b"yes"[..], false).is_none());
        assert!(read_reply(&mut &b"partial\x03\r"[..], true).is_none());
        assert!(read_reply(&mut &b"\xff\n"[..], true).is_none());
        assert!(read_reply(&mut &[b'a'; MAX_REPLY + 1][..], true).is_none());
    }

    #[test]
    fn peer_text_cannot_move_cursor_or_reorder_a_fingerprint() {
        assert_eq!(visible("a\r\n\x1b\u{9b}\u{202e}b"), "a�����b");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancellation_releases_prompt_restores_tty_and_discards_partial_input() {
        use rustix::pty::{self, OpenptFlags};
        use rustix::termios::{LocalModes, tcgetattr};
        use std::fs::File;
        use tokio::time::{Duration, timeout};

        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let mut master = File::from(pty::openpt(flags).unwrap());
        pty::unlockpt(&master).unwrap();
        let slave = File::from(pty::ioctl_tiocgptpeer(&master, flags).unwrap());
        let original = tcgetattr(&slave).unwrap();
        for secret in [true, false] {
            let tty = slave.try_clone().unwrap();
            let (ready, started) = tokio::sync::oneshot::channel();
            let mut future = Box::pin(Prompt::run(move |prompt| {
                let mut input = unix::Terminal::new(tty, prompt.cancel.as_ref(), secret).unwrap();
                ready.send(()).unwrap();
                read_reply(&mut input, secret)
            }));
            tokio::select! {
                result = &mut future => panic!("unexpected early result: {}", result.is_some()),
                ready = started => ready.unwrap(),
            }
            assert!(Prompt::acquire().is_none());
            let mode = tcgetattr(&slave).unwrap().local_modes;
            assert_eq!(
                mode.contains(LocalModes::ECHO | LocalModes::ICANON),
                !secret
            );
            master.write_all(b"stale").unwrap();
            // Wait for the line discipline to receive the partial line.
            if !secret {
                let mut echoed = [0; 5];
                master.read_exact(&mut echoed).unwrap();
                assert_eq!(&echoed, b"stale");
            }
            drop(future);
            let owner = timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(prompt) = Prompt::acquire() {
                        break prompt;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancelled worker held the prompt");
            let restored = tcgetattr(&slave).unwrap();
            assert_eq!(restored.local_modes, original.local_modes);
            assert_eq!(restored.input_modes, original.input_modes);
            assert_eq!(restored.output_modes, original.output_modes);
            let mut next = unix::Terminal::new(slave.try_clone().unwrap(), None, true).unwrap();
            master.write_all("秘密\n".as_bytes()).unwrap();
            assert_eq!(&**read_reply(&mut next, true).unwrap(), "秘密");
            drop(next);
            drop(owner);
        }
    }
}
