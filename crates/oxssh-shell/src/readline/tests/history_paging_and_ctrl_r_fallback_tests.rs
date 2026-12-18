use super::*;

#[test]
fn up_arrow_maintains_20_item_lookahead_buffer_and_prepends_older_history() {
    let mut rl = active_readline();
    let newest_30: Vec<String> = (70..100).map(|i| format!("cmd_{i:03}")).collect();
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 100,
        entries: newest_30,
        incremental: false,
    });
    assert_eq!(rl.history().len(), 30);

    // Press Up 9 times (index moves 29 -> 21): still > 20 older entries buffered, no page request yet.
    for _ in 0..9 {
        let act = rl.handle_input(b"\x1b[A");
        assert!(act.history_page_request.is_none());
    }
    assert_eq!(rl.line(), "cmd_091");

    // 10th Up press lands at index 20 (<= HISTORY_LOOKAHEAD_BUFFER): triggers proactive page request!
    let act = rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "cmd_090");
    assert_eq!(act.history_page_request, Some((30, HISTORY_PAGE_SIZE)));

    // Duplicate Up presses while page is in flight do NOT emit duplicate page requests.
    let act2 = rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "cmd_089");
    assert!(act2.history_page_request.is_none());

    // Server replies with the older 70 entries: prepended cleanly without disturbing current line!
    let older_70: Vec<String> = (0..70).map(|i| format!("cmd_{i:03}")).collect();
    rl.apply_server_message(&AnsiExtMessage::HistoryPage {
        total_available: 100,
        before_offset: 30,
        entries: older_70,
    });
    assert_eq!(rl.history().len(), 100);
    assert_eq!(rl.line(), "cmd_089");

    // Scrolling Up 89 more times reaches cmd_000 seamlessly!
    for _ in 0..89 {
        let a = rl.handle_input(b"\x1b[A");
        assert!(a.history_page_request.is_none());
    }
    assert_eq!(rl.line(), "cmd_000");
}

#[test]
fn ctrl_r_cache_miss_and_exhaustion_hand_off_to_remote_shell() {
    let mut rl = active_readline();
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 50,
        entries: vec!["git status".into(), "cargo test".into()],
        incremental: false,
    });

    // 1. Typing a query that misses local cache immediately hands off `Ctrl-U + Ctrl-R + query`.
    let miss = rl.handle_input(b"\x12docker");
    assert_eq!(miss.wire_bytes, b"\x15\x12docker");
    assert!(rl.search_state().is_none());
    // Subsequent keystrokes pass straight through to remote bash's reverse-i-search until Enter!
    let more = rl.handle_input(b" ps\r");
    assert!(!more.handled);
    assert_eq!(more.wire_bytes, b" ps\r");

    // After Enter, LocalReadline is active again.
    // 2. Matching locally works, and pressing Ctrl-R past the oldest local match hands off!
    let hit = rl.handle_input(b"\x12git");
    assert!(
        String::from_utf8_lossy(&hit.local_render).contains("(reverse-i-search)'git': git status")
    );
    assert!(hit.wire_bytes.is_empty());

    let exhausted = rl.handle_input(b"\x12");
    assert_eq!(exhausted.wire_bytes, b"\x15\x12git\x12");
    assert!(rl.search_state().is_none());
}
