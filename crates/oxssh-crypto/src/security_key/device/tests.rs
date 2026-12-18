use super::*;
use authenticator::ctap2::{
    attestation::{AuthenticatorData, AuthenticatorDataFlags},
    server::{AuthenticatorAttachment, RpIdHash},
};
use authenticator::{SignResult, errors::AuthenticatorError};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn dummy_assertion(counter: u32) -> Assertion {
    Assertion {
        credentials: None,
        auth_data: AuthenticatorData {
            rp_id_hash: RpIdHash([0xAB; 32]),
            flags: AuthenticatorDataFlags::USER_PRESENT | AuthenticatorDataFlags::USER_VERIFIED,
            counter,
            credential_data: None,
            extensions: Default::default(),
        },
        signature: vec![0x5A; 64],
        user: None,
    }
}

fn dummy_sign_result(counter: u32) -> SignResult {
    SignResult {
        assertion: dummy_assertion(counter),
        attachment: AuthenticatorAttachment::CrossPlatform,
        extensions: Default::default(),
    }
}

#[test]
fn cancelling_pin_prompt_disconnects_authenticator() {
    let (to_device, device) = mpsc::channel();
    let (tx, mut rx) = channel::channel(1);
    let worker = std::thread::spawn(move || {
        ask_pin(
            &tx,
            Some(3),
            to_device,
            Instant::now() + Duration::from_secs(10),
        )
    });
    let pending = rx.blocking_recv().unwrap();
    assert_eq!(pending.retries, Some(3));
    // Keep the pending response alive. Dropping the outer future alone must
    // release Mozilla's blocking recv(), without touching a real device.
    drop(rx);
    assert!(matches!(
        device.recv_timeout(Duration::from_secs(2)),
        Err(RecvTimeoutError::Disconnected)
    ));
    assert!(
        pending
            .submit
            .send(Zeroizing::new("unused".to_owned()))
            .is_err()
    );
    assert!(worker.join().unwrap().is_err());
}

#[test]
fn empty_or_oversized_pin_and_exhausted_retries_never_reach_device() {
    let (tx, mut rx) = channel::channel(1);
    let (send, device) = mpsc::channel();
    assert!(ask_pin(&tx, Some(0), send, Instant::now() + TIMEOUT).is_err());
    assert!(rx.try_recv().is_err());
    assert!(device.recv().is_err());
    for candidate in [String::new(), "x".repeat(64), "a\0b".into()] {
        let (send, device) = mpsc::channel();
        let worker_tx = tx.clone();
        let worker =
            std::thread::spawn(move || ask_pin(&worker_tx, None, send, Instant::now() + TIMEOUT));
        rx.blocking_recv()
            .unwrap()
            .submit
            .send(Zeroizing::new(candidate))
            .unwrap();
        assert!(worker.join().unwrap().is_err());
        assert!(device.recv().is_err());
    }
}

#[test]
fn dropping_caller_before_touch_terminates_wait() {
    let (tx, rx) = channel::channel(1);
    let (_events_tx, events) = mpsc::channel();
    let (_finish, result) = mpsc::channel();
    drop(rx);
    assert!(poll(tx, events, result, Instant::now() + TIMEOUT).is_err());
}

#[test]
fn poll_handles_presence_retry_and_late_result_after_events_close() {
    let (tx, mut rx) = channel::channel(1);
    let (events_tx, events) = mpsc::channel();
    let (finish, result) = mpsc::channel();
    let worker = std::thread::spawn(move || poll(tx, events, result, Instant::now() + TIMEOUT));

    events_tx.send(StatusUpdate::PresenceRequired).unwrap();
    events_tx
        .send(StatusUpdate::PinUvError(StatusPinUv::InvalidUv(Some(2))))
        .unwrap();

    let (pin1_tx, pin1_rx) = mpsc::channel();
    events_tx
        .send(StatusUpdate::PinUvError(StatusPinUv::PinRequired(pin1_tx)))
        .unwrap();
    let p1 = rx.blocking_recv().unwrap();
    assert_eq!(p1.retries, None);
    p1.submit.send(Zeroizing::new("1234".to_owned())).unwrap();
    assert_eq!(
        pin1_rx.recv().unwrap().for_pin_token(),
        Pin::new("1234").for_pin_token()
    );

    let (pin2_tx, pin2_rx) = mpsc::channel();
    events_tx
        .send(StatusUpdate::PinUvError(StatusPinUv::InvalidPin(
            pin2_tx,
            Some(2),
        )))
        .unwrap();
    let p2 = rx.blocking_recv().unwrap();
    assert_eq!(p2.retries, Some(2));
    p2.submit.send(Zeroizing::new("5678".to_owned())).unwrap();
    assert_eq!(
        pin2_rx.recv().unwrap().for_pin_token(),
        Pin::new("5678").for_pin_token()
    );

    // Closing the status channel before the callback fires must not abort early.
    drop(events_tx);
    finish.send(Ok(dummy_sign_result(99))).unwrap();

    let assertion = worker.join().unwrap().unwrap();
    assert_eq!(assertion.auth_data.counter, 99);
}

#[test]
fn poll_caps_pin_attempts_and_rejects_device_errors_or_unexpected_status() {
    // 4th PIN prompt must fail without forwarding a 4th request to the caller.
    let (tx, mut rx) = channel::channel(1);
    let (events_tx, events) = mpsc::channel();
    let (_finish, result) = mpsc::channel();
    let worker = std::thread::spawn(move || poll(tx, events, result, Instant::now() + TIMEOUT));
    for i in 0..3u8 {
        let (pin_tx, pin_rx) = mpsc::channel();
        events_tx
            .send(StatusUpdate::PinUvError(StatusPinUv::InvalidPin(
                pin_tx,
                Some(5 - i),
            )))
            .unwrap();
        rx.blocking_recv()
            .unwrap()
            .submit
            .send(Zeroizing::new("wrong".to_owned()))
            .unwrap();
        assert_eq!(
            pin_rx.recv().unwrap().for_pin_token(),
            Pin::new("wrong").for_pin_token()
        );
    }
    let (fourth_tx, fourth_rx) = mpsc::channel();
    events_tx
        .send(StatusUpdate::PinUvError(StatusPinUv::InvalidPin(
            fourth_tx,
            Some(2),
        )))
        .unwrap();
    assert!(worker.join().unwrap().is_err());
    assert!(fourth_rx.recv().is_err());

    // PinBlocked / device error / unexpected status must fail closed.
    let (sel_tx, _sel_rx) = mpsc::channel();
    for status in [
        StatusUpdate::PinUvError(StatusPinUv::PinBlocked),
        StatusUpdate::PinUvError(StatusPinUv::PinNotSet),
        StatusUpdate::SelectResultNotice(sel_tx, Vec::new()),
    ] {
        let (tx, _rx) = channel::channel(1);
        let (events_tx, events) = mpsc::channel();
        let (_finish, result) = mpsc::channel();
        events_tx.send(status).unwrap();
        assert!(poll(tx, events, result, Instant::now() + TIMEOUT).is_err());
    }
    let (tx, _rx) = channel::channel(1);
    let (_events_tx, events) = mpsc::channel();
    let (finish, result) = mpsc::channel();
    finish
        .send(Err(AuthenticatorError::CancelledByUser))
        .unwrap();
    assert!(poll(tx, events, result, Instant::now() + TIMEOUT).is_err());
}

#[tokio::test]
async fn drive_worker_handles_pin_callback_cancel_and_timeout() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = calls.clone();
    let cb: PinCallback = Arc::new(move |retries| {
        let count = calls_cb.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            assert_eq!(retries, if count == 0 { None } else { Some(2) });
            Some(Zeroizing::new(
                if count == 0 { "bad" } else { "good" }.into(),
            ))
        })
    });
    let got = drive_worker(Some(cb), Duration::from_secs(5), |tx| {
        let (events_tx, events) = mpsc::channel();
        let (finish, result) = mpsc::channel();
        std::thread::spawn(move || {
            let (p1, r1) = mpsc::channel();
            events_tx
                .send(StatusUpdate::PinUvError(StatusPinUv::PinRequired(p1)))
                .unwrap();
            assert_eq!(
                r1.recv().unwrap().for_pin_token(),
                Pin::new("bad").for_pin_token()
            );
            let (p2, r2) = mpsc::channel();
            events_tx
                .send(StatusUpdate::PinUvError(StatusPinUv::InvalidPin(
                    p2,
                    Some(2),
                )))
                .unwrap();
            assert_eq!(
                r2.recv().unwrap().for_pin_token(),
                Pin::new("good").for_pin_token()
            );
            finish.send(Ok(dummy_sign_result(7))).unwrap();
        });
        poll(tx, events, result, Instant::now() + Duration::from_secs(5))
    })
    .await
    .unwrap();
    assert_eq!(got.auth_data.counter, 7);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Absent PIN callback cancels immediately without blocking.
    let err = drive_worker(None, Duration::from_secs(5), |tx| {
        let (pin_tx, _pin_rx) = mpsc::channel();
        ask_pin(&tx, None, pin_tx, Instant::now() + Duration::from_secs(5))?;
        Ok(dummy_assertion(0))
    })
    .await
    .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    // Returning None from PIN callback cancels the operation.
    let cancel_cb: PinCallback = Arc::new(|_| Box::pin(async { None }));
    let err = drive_worker(Some(cancel_cb), Duration::from_secs(5), |tx| {
        let (pin_tx, _pin_rx) = mpsc::channel();
        ask_pin(
            &tx,
            Some(3),
            pin_tx,
            Instant::now() + Duration::from_secs(5),
        )?;
        Ok(dummy_assertion(0))
    })
    .await
    .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    // Timeout returns OxError::Timeout and releases ACCESS for subsequent calls.
    let err = drive_worker(None, Duration::from_millis(40), |tx| {
        let (_e_tx, events) = mpsc::channel();
        let (_f_tx, result) = mpsc::channel();
        poll(tx, events, result, Instant::now() + Duration::from_secs(5))
    })
    .await
    .unwrap_err();
    assert!(matches!(err, OxError::Timeout(_)));

    let ok = drive_worker(None, Duration::from_secs(5), |_tx| Ok(dummy_assertion(11)))
        .await
        .unwrap();
    assert_eq!(ok.auth_data.counter, 11);
}
