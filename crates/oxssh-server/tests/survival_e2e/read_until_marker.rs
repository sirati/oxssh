use super::*;

impl TempDirGuard {
    pub(super) fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Read `SessionData` frames from `sess` until the accumulated UTF-8 lossy output contains
/// `needle`, updating `last_offset` monotonically and sending `SessionAck`.
pub(super) async fn read_until_marker(
    sess: &mut OxSessionStream,
    last_offset: &mut u64,
    needle: &str,
) -> String {
    let mut acc = Vec::new();
    timeout(Duration::from_secs(10), async {
        loop {
            if String::from_utf8_lossy(&acc).contains(needle) {
                break;
            }
            match sess.recv_message().await.expect("recv_message") {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    let end = offset.saturating_add(payload.len() as u64);
                    if end > *last_offset {
                        let skip = last_offset.saturating_sub(offset) as usize;
                        acc.extend_from_slice(&payload[skip.min(payload.len())..]);
                        *last_offset = end;
                    }
                }
                Some(OxMessage::ErrorNotice { code, message }) => {
                    panic!(
                        "unexpected ErrorNotice ({code}: {message}) while waiting for `{needle}`; got: {:?}",
                        String::from_utf8_lossy(&acc)
                    );
                }
                Some(OxMessage::ExitStatus { code }) => {
                    panic!(
                        "session exited unexpectedly with code {code} while waiting for `{needle}`; got: {:?}",
                        String::from_utf8_lossy(&acc)
                    );
                }
                Some(_) => {}
                None => {
                    panic!(
                        "session stream EOF while waiting for `{needle}`; got: {:?}",
                        String::from_utf8_lossy(&acc)
                    );
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for `{needle}`; collected: {:?}",
            String::from_utf8_lossy(&acc)
        )
    });
    let _ = sess.send_ack(*last_offset).await;
    String::from_utf8_lossy(&acc).into_owned()
}
