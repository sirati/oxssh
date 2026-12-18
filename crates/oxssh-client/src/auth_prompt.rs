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
mod unix;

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
mod tests;
