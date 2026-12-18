use super::*;
use crate::{ObjectCodec, ObjectDeliveryMode, SpoolConfig};
use RichRecord::*;

#[tokio::test]
async fn delivery_rejects_gaps_and_invalid_digest() {
    let mut delivery = Delivery::new(SpoolConfig::default()).unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    delivery
        .apply(
            ObjOpen {
                obj_id: 1,
                total_len: Some(1),
                mode: ObjectDeliveryMode::DeliverSeq,
                codec: ObjectCodec::Raw,
                prio: 0,
                deps: vec![],
                regen: false,
            },
            &tx,
        )
        .await
        .unwrap();
    assert!(
        delivery
            .apply(
                ObjData {
                    obj_id: 1,
                    offset: 1,
                    bytes: Bytes::from_static(b"x")
                },
                &tx
            )
            .await
            .is_err()
    );
    delivery
        .apply(
            ObjData {
                obj_id: 1,
                offset: 0,
                bytes: Bytes::from_static(b"x"),
            },
            &tx,
        )
        .await
        .unwrap();
    assert!(
        delivery
            .apply(
                ObjEnd {
                    obj_id: 1,
                    blake3: Some([0; 32])
                },
                &tx
            )
            .await
            .is_err()
    );
    drop(tx);
    while let Some(frame) = rx.recv().await {
        assert!(!matches!(frame.record, ObjComplete { .. }));
    }
}

#[test]
fn window_rejects_invalid_id_offset_and_length_before_write() {
    let mut sink = WindowSink {
        id: 1,
        data: vec![0; 4],
        complete: false,
    };
    assert!(sink.write_at(2, 0, b"bad").is_err());
    assert!(sink.write_at(1, u64::MAX, b"bad").is_err());
    assert!(sink.finish_object(1, [0; 32], 5).is_err());
    sink.write_at(1, 0, b"good").unwrap();
    sink.finish_object(1, [0; 32], 4).unwrap();
    assert!(sink.write_at(1, 0, b"bad").is_err());
    assert_eq!(sink.data, b"good");
}
