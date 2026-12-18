use super::*;
use RichRecord::*;

fn open(obj_id: u64, mode: ObjectDeliveryMode) -> RichRecord {
    ObjOpen {
        obj_id,
        total_len: Some(4),
        mode,
        codec: ObjectCodec::ZstdFrames {
            frame_size: 1024 * 1024,
        },
        prio: 0,
        deps: Vec::new(),
        regen: false,
    }
}

#[tokio::test]
async fn rich_splices_interleaved_objects_between_control_frames() {
    let (tx, rx) = mpsc::channel(16);
    let (app, mut app_rx) = mpsc::channel(8);
    let (feedback, mut feedback_rx) = mpsc::channel(8);
    let mut output = Vec::new();
    for r in [
        StreamData {
            bytes: Bytes::from_static(b"<"),
        },
        open(1, ObjectDeliveryMode::Splice),
        Splice {
            obj_id: 1,
            offset: 0,
            len: 4,
        },
        StreamData {
            bytes: Bytes::from_static(b"/"),
        },
        open(2, ObjectDeliveryMode::Splice),
        Splice {
            obj_id: 2,
            offset: 0,
            len: 4,
        },
        StreamData {
            bytes: Bytes::from_static(b">"),
        },
        ObjData {
            obj_id: 2,
            offset: 0,
            bytes: Bytes::from_static(b"last"),
        },
        ObjEnd {
            obj_id: 2,
            blake3: None,
        },
        ObjData {
            obj_id: 1,
            offset: 2,
            bytes: Bytes::from_static(b"st"),
        },
        ObjData {
            obj_id: 1,
            offset: 0,
            bytes: Bytes::from_static(b"1r"),
        },
        ObjEnd {
            obj_id: 1,
            blake3: None,
        },
    ] {
        tx.send(RichFrame::new(0, r)).await.unwrap();
    }
    drop(tx);
    feed_child(&mut output, rx, app, feedback).await.unwrap();
    assert_eq!(output, b"<1rst/last>");
    assert!(app_rx.recv().await.is_none());
    let mut credit = 0;
    while let Some(f) = feedback_rx.recv().await {
        if let Credit { add_bytes } = f.record {
            credit += add_bytes;
        }
    }
    assert_eq!(credit, 8);
}

#[tokio::test]
async fn rich_delivery_keeps_objects_out_of_child_stdin() {
    let (tx, rx) = mpsc::channel(8);
    let (app, mut app_rx) = mpsc::channel(8);
    let (feedback, _feedback_rx) = mpsc::channel(8);
    let mut output = Vec::new();
    for r in [
        StreamData {
            bytes: Bytes::from_static(b"meta"),
        },
        open(1, ObjectDeliveryMode::DeliverSeq),
        ObjData {
            obj_id: 1,
            offset: 0,
            bytes: Bytes::from_static(b"bulk"),
        },
        ObjEnd {
            obj_id: 1,
            blake3: None,
        },
    ] {
        tx.send(RichFrame::new(0, r)).await.unwrap();
    }
    drop(tx);
    feed_child(&mut output, rx, app, feedback).await.unwrap();
    assert_eq!(output, b"meta");
    assert!(matches!(
        app_rx.recv().await.unwrap().record,
        ObjIncoming { obj_id: 1, .. }
    ));
    assert!(
        matches!(app_rx.recv().await.unwrap().record,ObjData {obj_id:1,bytes,..} if bytes == b"bulk"[..])
    );
    assert!(matches!(
        app_rx.recv().await.unwrap().record,
        ObjComplete {
            obj_id: 1,
            total_len: 4,
            ..
        }
    ));
}
