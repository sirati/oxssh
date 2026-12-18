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
