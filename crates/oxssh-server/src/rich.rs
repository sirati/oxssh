//! Non-PTY rich exec. Keep the child stdin byte stream independent of the
//! optional same-user IPC socket used by a rich-aware child.
use anyhow::{Result, anyhow, ensure};
use bytes::Bytes;
use oxssh_platform::{LocalIpcListener, UserIdentity};
use oxssh_rich::{
    ObjectCodec, ObjectDeliveryMode, RichFrame, RichRecord, SpliceEngine, SpoolConfig,
    bridge::{self, Delivery},
};
use quinn_bulk::BulkSidecarDriver;
use std::path::PathBuf;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

pub(super) struct Endpoint {
    listener: LocalIpcListener,
    _directory: Directory,
}
impl Endpoint {
    pub fn new(env: &mut Vec<(String, String)>, user: Option<&UserIdentity>) -> Result<Self> {
        // Only the server can replace the socket or create directory entries.
        // The socket itself is 0600 and accept() also checks the connecting UID.
        let path = std::env::temp_dir().join(format!("oxr-{:032x}", rand::random::<u128>()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o711);
        }
        builder.create(&path)?;
        let directory = Directory(path);
        let socket = directory.0.join("s");
        let listener = LocalIpcListener::bind(&socket, user.map(|u| u.uid))?;
        #[cfg(unix)]
        if let Some(user) = user {
            use std::os::unix::fs::{PermissionsExt, chown};
            chown(&socket, Some(user.uid), Some(user.gid))?;
            std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o711))?;
        }
        env.retain(|(key, _)| {
            !matches!(
                key.as_str(),
                oxssh_rich::RICH_ENV_FD | oxssh_rich::RICH_ENV_SOCK
            )
        });
        env.push((
            oxssh_rich::RICH_ENV_SOCK.into(),
            socket.to_string_lossy().into_owned(),
        ));
        Ok(Self {
            listener,
            _directory: directory,
        })
    }

    async fn relay(
        mut self,
        mut incoming: mpsc::Receiver<RichFrame>,
        outgoing: mpsc::Sender<RichFrame>,
    ) -> Result<()> {
        let ipc = self.listener.accept().await?;
        #[cfg(unix)]
        let (mut reader, mut writer) = ipc.into_unix_stream().into_split();
        #[cfg(not(unix))]
        let (mut reader, mut writer) = tokio::io::split(ipc);
        let to_child = async {
            let mut seq = 0;
            while let Some(mut f) = incoming.recv().await {
                f.seq = seq;
                seq += 1;
                oxssh_rich::write_rich_frame(&mut writer, &f).await?;
            }
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let from_child = async {
            let mut delivery = Delivery::new(spool())?;
            while let Some(f) = oxssh_rich::read_rich_record(&mut reader).await? {
                delivery.apply(f.record, &outgoing).await?;
            }
            delivery.finish()?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(to_child, from_child)?;
        Ok(())
    }
}

fn spool() -> SpoolConfig {
    // Limit disk per session, including data for objects blocked by prior splices.
    SpoolConfig {
        max_object_bytes: 8 << 30,
        spool_quota_bytes: 8 << 30,
        ..Default::default()
    }
}

async fn feed_child(
    mut stdin: impl AsyncWrite + Unpin,
    mut incoming: mpsc::Receiver<RichFrame>,
    app: mpsc::Sender<RichFrame>,
    outgoing: mpsc::Sender<RichFrame>,
) -> Result<()> {
    use RichRecord::*;
    let mut splice = SpliceEngine::new(spool())?;
    let mut delivery = Delivery::new(spool())?;
    let mut queued_bytes = 0usize;
    while let Some(mut f) = incoming.recv().await {
        ensure!(f.flags == 0, "unexpected flags on rich input");
        let credit = if let ObjData { ref bytes, .. } = f.record {
            bytes.len() as u64
        } else {
            0
        };
        match &mut f.record {
            ObjOpen { mode, obj_id, .. } if *mode != ObjectDeliveryMode::Splice => {
                ensure!(
                    !splice.spool().contains(*obj_id),
                    "object id reused across delivery modes"
                );
                delivery.apply(f.record, &app).await?;
            }
            ObjData { obj_id, .. } | ObjEnd { obj_id, .. } | ObjAbort { obj_id, .. }
                if delivery.contains(*obj_id) =>
            {
                delivery.apply(f.record, &app).await?;
            }
            Credit { .. } | Commit { .. } => app.send(f).await?,
            ObjAbort { obj_id, reason } => {
                return Err(anyhow!("input object {obj_id} aborted: {reason}"));
            }
            _ => {
                match &mut f.record {
                    // The codec is a wire compression hint. The sidecar has
                    // already decompressed and verified logical bytes.
                    ObjOpen { obj_id, codec, .. } => {
                        ensure!(
                            !delivery.contains(*obj_id) && splice.spool_stats().object_count < 1024,
                            "too many or duplicate splice objects"
                        );
                        *codec = ObjectCodec::Raw;
                    }
                    StreamData { bytes } => {
                        queued_bytes += bytes.len();
                        ensure!(
                            queued_bytes <= 16 * 1024 * 1024,
                            "rich metadata budget exhausted"
                        );
                    }
                    _ => {}
                }
                ensure!(
                    splice.pending_queue_len() < 131072,
                    "rich splice queue exhausted"
                );
                let end = match &f.record {
                    ObjEnd { obj_id, .. } => Some(*obj_id),
                    _ => None,
                };
                splice.apply_record(f.record)?;
                loop {
                    let chunks = splice.drain_ready(256 * 1024)?;
                    if chunks.is_empty() {
                        break;
                    }
                    for chunk in chunks {
                        stdin.write_all(&chunk).await?;
                    }
                }
                if splice.pending_queue_len() == 0 {
                    queued_bytes = 0;
                }
                if let Some(obj_id) = end {
                    splice.prune_released();
                    outgoing
                        .send(RichFrame::new(
                            0,
                            ObjCommitted {
                                obj_id,
                                ok: true,
                                message: String::new(),
                            },
                        ))
                        .await?;
                }
            }
        }
        if credit > 0 {
            outgoing
                .send(RichFrame::new(0, Credit { add_bytes: credit }))
                .await?;
        }
    }
    delivery.finish()?;
    splice.finish_input();
    ensure!(
        splice.pending_queue_len() == 0 && splice.spool_stats().object_count == 0,
        "incomplete spliced input"
    );
    stdin.shutdown().await?;
    Ok(())
}

async fn pipe(
    mut reader: impl AsyncRead + Unpin,
    flags: u16,
    tx: mpsc::Sender<RichFrame>,
) -> Result<()> {
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        tx.send(bridge::stream(flags, Bytes::copy_from_slice(&buf[..n])))
            .await?;
    }
}

pub(super) async fn serve(
    endpoint: Endpoint,
    child: &mut tokio::process::Child,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    driver: BulkSidecarDriver,
) -> Result<()> {
    let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("missing stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("missing stderr"))?;
    let lane = bridge::Lane::new(false);
    let (to_child, from_wire) = mpsc::channel(16);
    let (to_app, app_rx) = mpsc::channel(16);
    let (to_wire, from_child) = mpsc::channel(16);

    let input = async {
        tokio::try_join!(
            async {
                Ok::<_, anyhow::Error>(bridge::receive(recv, &driver, &lane, to_child).await?)
            },
            feed_child(stdin, from_wire, to_app, to_wire.clone()),
            endpoint.relay(app_rx, to_wire.clone()),
        )?;
        Ok::<_, anyhow::Error>(())
    };
    let output = async {
        tokio::try_join!(
            pipe(stdout, 0, to_wire.clone()),
            pipe(stderr, bridge::STDERR, to_wire.clone())
        )?;
        let status = child.wait().await?;
        let code = status.code().unwrap_or(-1);
        to_wire
            .send(bridge::stream(
                bridge::EXIT,
                Bytes::copy_from_slice(&code.to_be_bytes()),
            ))
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    let transmit = bridge::transmit(send, &driver, &lane, from_child);
    let session = async {
        tokio::pin!(output);
        tokio::select! {
            result = input => {result?; output.await}
            result = &mut output => result,
        }
    };
    tokio::try_join!(session, async { Ok::<_, anyhow::Error>(transmit.await?) })?;
    Ok(())
}

#[cfg(test)]
mod tests {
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
}
