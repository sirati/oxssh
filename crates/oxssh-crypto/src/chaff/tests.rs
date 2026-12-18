use super::*;

#[test]
fn default_config_matches_openssh_keystroke_timing_defaults() {
    let cfg = ChaffConfig::default();
    assert!(cfg.enabled);
    assert_eq!(cfg.interval, Duration::from_millis(20));
    assert_eq!(cfg.trailing_min, Duration::from_millis(1_000));
    assert_eq!(cfg.trailing_max, Duration::from_millis(2_000));
    assert_eq!(cfg.uniform_frame_bytes, 64);
}

#[tokio::test]
async fn emits_uniform_data_and_trailing_chaff_then_returns_idle() {
    let cfg = ChaffConfig {
        enabled: true,
        interval: Duration::from_millis(15),
        trailing_min: Duration::from_millis(75),
        trailing_max: Duration::from_millis(120),
        uniform_frame_bytes: 64,
    };
    let (tx, rx) = mpsc::channel(32);
    let mut sched = KeystrokeChaffScheduler::new(cfg, rx);

    let t0 = Instant::now();
    tx.send(b"a".to_vec()).await.unwrap();

    // First frame must arrive on the fixed pacemaker tick with uniform size 64.
    let frame1 = sched.next_frame().await.unwrap();
    assert!(Instant::now() - t0 >= Duration::from_millis(10));
    assert_eq!(frame1.wire_payload_len(), 64);
    assert_eq!(
        frame1,
        ChaffFrame::Data {
            payload: b"a".to_vec(),
            padding_len: 63,
        }
    );

    // Drain trailing chaff frames until scheduler transitions back to Idle.
    let mut chaff_count = 0usize;
    loop {
        match tokio::time::timeout(Duration::from_millis(80), sched.next_frame()).await {
            Ok(Some(frame)) => {
                assert!(frame.is_chaff());
                assert_eq!(frame.wire_payload_len(), 64);
                chaff_count += 1;
            }
            Ok(None) => panic!("unexpected EOF while sender is alive"),
            Err(_) => {
                // Timeout proves scheduler returned to Idle after trailing window.
                break;
            }
        }
    }

    // At 15ms interval, 75ms..=120ms corresponds to ~4..=10 chaff packets.
    assert!(
        (3..=12).contains(&chaff_count),
        "expected trailing chaff burst (~5-8 ticks), got {chaff_count}"
    );

    // Sending another keystroke wakes the scheduler cleanly.
    tx.send(b"z".to_vec()).await.unwrap();
    let wake_frame = sched.next_frame().await.unwrap();
    assert_eq!(
        wake_frame,
        ChaffFrame::Data {
            payload: b"z".to_vec(),
            padding_len: 63,
        }
    );

    // Closing sender shuts scheduler down promptly after flushing pending data.
    drop(tx);
    assert!(sched.next_frame().await.is_none());
}

#[tokio::test]
async fn disabled_mode_passes_through_immediately() {
    let cfg = ChaffConfig {
        enabled: false,
        ..ChaffConfig::default()
    };
    let (tx, mut rx) = KeystrokeChaffScheduler::spawn(cfg, 8);
    let t0 = Instant::now();
    tx.send(b"hello".to_vec()).await.unwrap();
    let frame = rx.recv().await.unwrap();
    assert!(Instant::now() - t0 < Duration::from_millis(50));
    assert_eq!(
        frame,
        ChaffFrame::Data {
            payload: b"hello".to_vec(),
            padding_len: 0,
        }
    );
    drop(tx);
    assert!(rx.recv().await.is_none());
}

#[tokio::test]
async fn large_paste_is_chunked_into_uniform_frames() {
    let cfg = ChaffConfig {
        enabled: true,
        interval: Duration::from_millis(10),
        trailing_min: Duration::from_millis(20),
        trailing_max: Duration::from_millis(20),
        uniform_frame_bytes: 16,
    };
    let (tx, mut rx) = KeystrokeChaffScheduler::spawn(cfg, 16);
    tx.send(vec![b'x'; 40]).await.unwrap();
    drop(tx);

    let mut collected = Vec::new();
    while let Some(frame) = rx.recv().await {
        assert_eq!(frame.wire_payload_len(), 16);
        if let ChaffFrame::Data { payload, .. } = frame {
            collected.extend_from_slice(&payload);
        }
    }
    assert_eq!(collected, vec![b'x'; 40]);
}

#[tokio::test]
async fn typing_during_trailing_chaff_extends_window_seamlessly() {
    let cfg = ChaffConfig {
        enabled: true,
        interval: Duration::from_millis(15),
        trailing_min: Duration::from_millis(60),
        trailing_max: Duration::from_millis(60),
        uniform_frame_bytes: 32,
    };
    let (tx, rx) = mpsc::channel(16);
    let mut sched = KeystrokeChaffScheduler::new(cfg, rx);

    tx.send(b"1".to_vec()).await.unwrap();
    let f1 = sched.next_frame().await.unwrap();
    assert_eq!(
        f1,
        ChaffFrame::Data {
            payload: b"1".to_vec(),
            padding_len: 31
        }
    );

    // Receive one trailing chaff frame, then send another keystroke before trailing window ends.
    let chaff = sched.next_frame().await.unwrap();
    assert!(chaff.is_chaff());
    assert!(chaff.clone().into_chaff_message().is_some());

    tx.send(b"2".to_vec()).await.unwrap();
    let f2 = sched.next_frame().await.unwrap();
    assert_eq!(
        f2,
        ChaffFrame::Data {
            payload: b"2".to_vec(),
            padding_len: 31
        }
    );

    drop(tx);
    assert!(sched.next_frame().await.is_none());
}
