use super::*;

#[test]
fn client_screen_decoder_and_workspace_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<ClientScreenDecoder>();
    assert_send::<MotionWorkspace>();
}

#[test]
fn invalid_grid_is_rejected_before_decoder_state_changes() {
    let mut decoder = ClientScreenDecoder::new(size(80, 24));
    for (cols, rows) in [(0, 24), (80, 0), (u16::MAX, 1), (2048, 2048)] {
        let frame = MotionDiffFrame {
            full_resync: true,
            cols,
            rows,
            is_alt_screen: false,
            block_copies: vec![],
            residual_ansi: vec![],
            passthrough_ansi: vec![],
        };
        assert_eq!(
            decoder.decode_bytes(&frame.encode()),
            Err(MotionCodecError::InvalidDimensions(cols, rows))
        );
        assert!(decoder.decode(&frame).is_empty());
        assert_eq!((decoder.snapshot().cols, decoder.snapshot().rows), (80, 24));
    }
}

#[test]
fn scrollback_expansion_keeps_only_recent_rows() {
    let mut snap = ScreenSnapshot::blank(2, 1);
    let mut saved = None;
    let mut applier = SnapshotAnsiApplier::new(&mut snap, &mut saved);
    for _ in 0..scrollback_limit(2) {
        applier.scroll_up_region(0, 1, 1);
    }
    applier.snap.cells[0].ch = 'x';
    applier.scroll_up_region(0, 1, 1);
    assert_eq!(applier.scrolled_out.len(), scrollback_limit(2));
    assert_eq!(applier.scrolled_out.back().unwrap()[0].ch, 'x');
}

#[test]
fn encode_decode_motion_frame_roundtrip_and_bounds_validation() {
    let frame = MotionDiffFrame {
        full_resync: false,
        cols: 100,
        rows: 30,
        is_alt_screen: true,
        block_copies: vec![
            BlockCopyOp {
                src_col: 50,
                src_row: 4,
                dst_col: 50,
                dst_row: 0,
                width: 50,
                height: 21,
            },
            BlockCopyOp {
                src_col: 5,
                src_row: 2,
                dst_col: 15,
                dst_row: 5,
                width: 24,
                height: 8,
            },
        ],
        residual_ansi: b"\x1b[1;51H\x1b[32m99.4%\x1b[m".to_vec(),
        passthrough_ansi: b"\x1b[c".to_vec(),
    };

    let wire = frame.encode();
    assert_eq!(wire.len(), frame.encoded_len());
    let decoded = MotionDiffFrame::decode(&wire).expect("valid motion frame");
    assert_eq!(decoded, frame);

    for end in 0..wire.len() {
        assert_eq!(
            MotionDiffFrame::decode(&wire[..end]),
            Err(MotionCodecError::Truncated)
        );
    }
    let mut trailing = wire;
    trailing.push(0);
    assert_eq!(
        MotionDiffFrame::decode(&trailing),
        Err(MotionCodecError::TrailingBytes(1))
    );
    let bad_frame = MotionDiffFrame {
        full_resync: false,
        cols: 40,
        rows: 10,
        is_alt_screen: false,
        block_copies: vec![BlockCopyOp {
            src_col: 35,
            src_row: 0,
            dst_col: 0,
            dst_row: 0,
            width: 10,
            height: 2,
        }],
        residual_ansi: Vec::new(),
        passthrough_ansi: Vec::new(),
    };
    assert!(matches!(
        MotionDiffFrame::decode(&bad_frame.encode()),
        Err(MotionCodecError::InvalidBlockCopy(_))
    ));
}
