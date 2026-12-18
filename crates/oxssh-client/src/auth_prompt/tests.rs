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
