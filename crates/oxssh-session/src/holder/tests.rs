use super::*;
use tokio::time::timeout;

async fn read_until_contains(
    att: &mut SessionAttachment,
    needle: &str,
    acc: &mut Vec<u8>,
    last_end_offset: &mut u64,
) {
    let deadline = Duration::from_secs(5);
    timeout(deadline, async {
            while !String::from_utf8_lossy(acc).contains(needle) {
                match att.next_event().await {
                    Some(SessionEvent::Data(chunk)) => {
                        assert_eq!(
                            chunk.offset, *last_end_offset,
                            "session output offsets must be contiguous without gaps or duplicates"
                        );
                        *last_end_offset = chunk.offset + chunk.payload.len() as u64;
                        acc.extend_from_slice(&chunk.payload);
                    }
                    Some(other) => {
                        panic!(
                            "unexpected event {other:?} before seeing '{needle}'; collected so far: {:?}",
                            String::from_utf8_lossy(acc)
                        );
                    }
                    None => {
                        panic!(
                            "event stream ended before seeing '{needle}'; collected so far: {:?}",
                            String::from_utf8_lossy(acc)
                        );
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for expected session output");
}

mod nested_ipc_security_tests;
mod probe_suppressed_output_is_isolated_tests;
mod pty_opt_in_screen_diff_tests;
mod screen_diff_flush_timer_emits_tests;
mod session_holder_ipc_survives_simulated_tests;
mod session_holder_lifecycle_replay_and_tests;
mod session_holder_pty_resize_and_tests;
mod session_holder_ring_truncation_idle_tests;
