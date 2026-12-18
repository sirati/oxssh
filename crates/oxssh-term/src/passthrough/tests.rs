use super::*;

#[test]
fn captures_all_queries_osc_dcs_apc_bel_and_custom_modes_across_byte_splits() {
    let mut ex = AnsiPassthroughExtractor::new();
    let stream = concat!(
        // Modeled grid/title/modes (should NOT leak into passthrough)
        "\x1b[2J\x1b[H\x1b[1;32mHello\x1b[m",
        "\x1b]0;WindowTitle\x07",
        "\x1b[?1000;1006;2004;2026h",
        "\x1b[?2026$p",                   // handled locally by server
        "\x1bP=1s\x1b\\\x1bP=2s\x1b\\",   // iTerm2 sync handled by FrameCoalescer
        "\x1b_OXSSH1;abc;12345678\x1b\\", // internal OxSSH APC
        // Passthrough sequences (MUST ALL survive byte-for-byte!)
        "\x07",                            // BEL
        "\x1b[c",                          // DA1
        "\x1b[>0c",                        // DA2
        "\x1b[=c",                         // DA3
        "\x1bZ",                           // DECID
        "\x1b[6n",                         // CPR
        "\x1b[?996n",                      // color-scheme DSR
        "\x1b[>q",                         // XTVERSION
        "\x1b[?2031$p",                    // DECRQM (non-2026!)
        "\x1b[?u",                         // Kitty keyboard query
        "\x1b[>4;2m",                      // modifyOtherKeys
        "\x1b[18t",                        // XTWINOPS
        "\x1b[?2;1;0S",                    // XTSMGRAPHICS
        "\x1b[?1006;1016;2031;2048h",      // mixed modeled (1006) + custom (1016,2031,2048)
        "\x1b[12l",                        // ANSI SRM mode
        "\x1b]11;?\x07",                   // OSC 11 bg color query
        "\x1b]52;c;aGVsbG8=\x1b\\",        // OSC 52 clipboard
        "\x1b]8;;https://example.com\x07", // OSC 8 hyperlink
        "\x1b]133;A\x07",                  // OSC 133 shell mark
        "\x1bPq#0;2;0;0;0#0!10~\x1b\\",    // DCS Sixel
        "\x1bP$qm\x1b\\",                  // DCS DECRQSS
        "\x1b_Ga=T,f=24;AAAA\x1b\\",       // APC Kitty graphics
        "\x1b^private-msg\x1b\\",          // PM
    );

    // Feed 1 byte at a time to stress-test chunk-boundary splitting!
    for b in stream.as_bytes() {
        ex.feed(std::slice::from_ref(b));
    }

    let out = ex.take_pending();
    let text = String::from_utf8_lossy(&out);

    // Must NOT contain modeled title, ?2026$p, iTerm2 sync, or internal OXSSH1 APC.
    assert!(!text.contains("WindowTitle"));
    assert!(!text.contains("?2026$p"));
    assert!(!text.contains("=1s"));
    assert!(!text.contains("OXSSH1;"));
    assert!(!text.contains("\x1b[?1006h"));
    assert!(!text.contains("\x1b[?1000h"));

    // Must contain EVERY SINGLE passthrough sequence intact!
    assert!(out.contains(&0x07));
    for expected in [
        "\x1b[c",
        "\x1b[>0c",
        "\x1b[=c",
        "\x1bZ",
        "\x1b[6n",
        "\x1b[?996n",
        "\x1b[>q",
        "\x1b[?2031$p",
        "\x1b[?u",
        "\x1b[>4;2m",
        "\x1b[18t",
        "\x1b[?2;1;0S",
        "\x1b[?1016h",
        "\x1b[?2031h",
        "\x1b[?2048h",
        "\x1b[12l",
        "\x1b]11;?\x07",
        "\x1b]52;c;aGVsbG8=\x1b\\",
        "\x1b]8;;https://example.com\x07",
        "\x1b]133;A\x07",
        "\x1bPq#0;2;0;0;0#0!10~\x1b\\",
        "\x1bP$qm\x1b\\",
        "\x1b_Ga=T,f=24;AAAA\x1b\\",
        "\x1b^private-msg\x1b\\",
    ] {
        assert!(
            text.contains(expected),
            "missing expected passthrough sequence {expected:?} in {text:?}"
        );
    }

    // Full resync must replay active custom modes & modifyOtherKeys!
    let resync = ex.render_resync_and_take_pending();
    let resync_text = String::from_utf8_lossy(&resync);
    assert!(resync_text.contains("\x1b[?1016h"));
    assert!(resync_text.contains("\x1b[?2031h"));
    assert!(resync_text.contains("\x1b[?2048h"));
    assert!(resync_text.contains("\x1b[>4;2m"));
}
