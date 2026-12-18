use super::*;

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[test]
fn remote_sizes_and_undrained_replies_are_bounded() {
    let (cols, rows) = clamp_window_size(size(u32::MAX, u32::MAX));
    assert_eq!(cols, MAX_SCREEN_AXIS);
    assert_eq!(usize::from(cols) * usize::from(rows), MAX_SCREEN_CELLS);
    let mut term = TerminalMirror::new(size(80, 24));
    for _ in 0..=MAX_PENDING_REPLIES {
        term.feed(b"\x1b[?2026$p");
    }
    assert_eq!(term.take_pending_pty_replies().len(), MAX_PENDING_REPLIES);
    term.feed(b"\x1b[?2026$p");
    assert_eq!(term.take_pending_pty_replies().len(), 1);
}

#[test]
fn terminal_mirror_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<TerminalMirror>();
}

#[test]
fn basic_text_colors_and_flags() {
    let mut term = TerminalMirror::new(size(40, 10));
    term.feed(b"\x1b[1;3;4;31;48;2;10;20;30mHi\x1b[0m \x1b[4:2;38;5;208m2x\x1b[4:3m~\x1b[0m");

    let snap = term.snapshot();
    let h = snap.cell(0, 0).expect("cell (0,0)");
    assert_eq!(h.ch, 'H');
    assert!(h.style.bold);
    assert!(h.style.italic);
    assert!(h.style.underline);
    assert_eq!(h.style.fg, TermColor::Named(1));
    assert_eq!(h.style.bg, TermColor::Rgb(10, 20, 30));

    let two = snap.cell(3, 0).expect("cell (3,0)");
    assert_eq!(two.ch, '2');
    assert!(two.style.double_underline);
    assert!(!two.style.underline);
    assert_eq!(two.style.fg, TermColor::Indexed(208));

    let tilde = snap.cell(5, 0).expect("cell (5,0)");
    assert_eq!(tilde.ch, '~');
    assert!(tilde.style.curly_underline);
    assert!(!tilde.style.double_underline);
}

#[test]
fn wide_cjk_chars_set_wide_and_spacer_flags() {
    let mut term = TerminalMirror::new(size(20, 5));
    term.feed("A中B".as_bytes());

    let snap = term.snapshot();
    assert_eq!(snap.cell(0, 0).unwrap().ch, 'A');
    assert!(!snap.cell(0, 0).unwrap().wide);

    let cjk = snap.cell(1, 0).unwrap();
    assert_eq!(cjk.ch, '中');
    assert!(cjk.wide);
    assert!(!cjk.wide_spacer);

    let spacer = snap.cell(2, 0).unwrap();
    assert_eq!(spacer.ch, ' ');
    assert!(!spacer.wide);
    assert!(spacer.wide_spacer);

    let b = snap.cell(3, 0).unwrap();
    assert_eq!(b.ch, 'B');
    assert!(!b.wide);
    assert!(!b.wide_spacer);
    assert_eq!(snap.cursor.col, 4);
}

#[test]
fn scrollback_lines_extracted_in_chronological_order() {
    let mut term = TerminalMirror::new(size(40, 4));
    for i in 1..=10 {
        term.feed(format!("line-{i}\r\n").as_bytes());
    }
    let scrollback = term.scrollback_lines(5);
    assert_eq!(scrollback.len(), 5);
    // After 10 lines + trailing CRLF on a 4-row screen:
    // rows 0..3 hold line-8, line-9, line-10, ""
    // scrollback holds line-1..=line-7, so last 5 are line-3..=line-7.
    assert_eq!(
        scrollback,
        vec!["line-3", "line-4", "line-5", "line-6", "line-7"]
    );
}

#[test]
fn alt_screen_title_and_bracketed_paste_tracking() {
    let mut term = TerminalMirror::new(size(40, 10));
    assert!(!term.is_alt_screen());
    term.feed(b"\x1b]2;oxssh-session\x07\x1b[?2004h\x1b[?1049h\x1b[6 q\x1b[?25l");

    let snap = term.snapshot();
    assert!(snap.alt_screen);
    assert!(snap.bracketed_paste);
    assert_eq!(snap.title.as_deref(), Some("oxssh-session"));
    assert!(!snap.cursor.visible);
    assert_eq!(snap.cursor.shape, CursorShape::Beam);

    term.feed(b"\x1b[?1049l\x1b[?2004l\x1b[?25h");
    let snap2 = term.snapshot();
    assert!(!snap2.alt_screen);
    assert!(!snap2.bracketed_paste);
    assert!(snap2.cursor.visible);
}
