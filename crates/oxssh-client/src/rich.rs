//! Attach the invoking application's private IPC channel only for a negotiated,
//! noninteractive rich session. Ordinary sessions retain byte-for-byte stdin.
use bytes::Bytes;
use oxssh_core::{OxError, Result};
use oxssh_platform::LocalIpcStream;
use oxssh_rich::{RichRecord, bridge, write_rich_record};
use quinn_bulk::BulkSidecarDriver;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

fn inherited(fd: Option<i32>) -> Option<i32> {
    fd.or_else(|| std::env::var(oxssh_rich::RICH_ENV_FD).ok()?.parse().ok())
        .filter(|n| *n >= 3)
}

pub(crate) fn requested(fd: Option<i32>) -> bool {
    cfg!(unix)
        && std::env::var(oxssh_rich::RICH_ENV_DISABLE).as_deref() != Ok("0")
        && (inherited(fd).is_some()
            || std::env::var_os(oxssh_rich::RICH_ENV_SOCK).is_some_and(|s| !s.is_empty()))
}

pub(crate) async fn connect(fd: Option<i32>) -> Result<LocalIpcStream> {
    #[cfg(unix)]
    if let Some(fd) = inherited(fd) {
        return oxssh_platform::unix_stream_from_inherited_fd(fd);
    }
    #[cfg(not(unix))]
    let _ = fd;
    let path = std::env::var_os(oxssh_rich::RICH_ENV_SOCK)
        .ok_or_else(|| OxError::Config("missing application transport socket".into()))?;
    let ipc = LocalIpcStream::connect(std::path::Path::new(&path)).await?;
    #[cfg(unix)]
    ipc.verify_peer_uid(oxssh_platform::UserIdentity::current()?.uid)?;
    Ok(ipc)
}

pub(crate) async fn decline(fd: Option<i32>) {
    if requested(fd)
        && let Ok(mut ipc) = connect(fd).await
    {
        let _ = write_rich_record(
            &mut ipc,
            0,
            0,
            &RichRecord::Decline {
                reason: "rich transport unavailable for this session".into(),
            },
        )
        .await;
        let _ = ipc.shutdown().await;
    }
}

fn fail(e: oxssh_rich::RichError) -> OxError {
    OxError::Protocol(format!("rich transport: {e}"))
}

pub(crate) async fn run<F>(
    mut ipc: LocalIpcStream,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    driver: BulkSidecarDriver,
    mut output: impl FnMut(bool, Bytes) -> F,
) -> Result<i32>
where
    F: Future<Output = Result<()>>,
{
    let budget = driver.memory_budget();
    let tx_limit = bridge::CREDIT.min(budget.max_tx_bytes as u64);
    write_rich_record(
        &mut ipc,
        0,
        0,
        &RichRecord::Accept {
            version: oxssh_rich::APP_TRANSPORT_VERSION,
            features: vec!["splice".into(), "objects".into(), "fdpass".into()],
            max_tx_ram: tx_limit,
            max_rx_ram: bridge::CREDIT.min(budget.max_rx_bytes as u64),
            path_count: u16::try_from(driver.path_count()).unwrap_or(u16::MAX),
        },
    )
    .await
    .map_err(fail)?;
    write_rich_record(
        &mut ipc,
        1,
        0,
        &RichRecord::Credit {
            add_bytes: tx_limit,
        },
    )
    .await
    .map_err(fail)?;
    let lane = bridge::Lane::new(true);
    #[cfg(unix)]
    let (reader, mut writer) = ipc.into_unix_stream().into_split();
    #[cfg(not(unix))]
    let (reader, mut writer) = tokio::io::split(ipc);
    let (out_tx, out_rx) = mpsc::channel(16);
    let (in_tx, mut in_rx) = mpsc::channel::<oxssh_rich::RichFrame>(16);
    let upload = async {
        tokio::try_join!(
            bridge::read_ipc(reader, out_tx),
            bridge::transmit(send, &driver, &lane, out_rx)
        )
        .map_err(fail)?;
        Ok::<(), OxError>(())
    };
    let download = async {
        let route = async {
            let mut seq = 2;
            while let Some(frame) = in_rx.recv().await {
                match (frame.flags, frame.record) {
                    (bridge::EXIT, RichRecord::StreamData { bytes }) => {
                        let _ = writer.shutdown().await;
                        return Ok(i32::from_be_bytes(bytes.as_ref().try_into().map_err(
                            |_| OxError::Protocol("invalid rich exit status".into()),
                        )?));
                    }
                    (flag @ (0 | bridge::STDERR), RichRecord::StreamData { bytes }) => {
                        output(flag == bridge::STDERR, bytes).await?
                    }
                    (0, record) => {
                        write_rich_record(&mut writer, seq, 0, &record)
                            .await
                            .map_err(fail)?;
                        seq += 1;
                    }
                    _ => return Err(OxError::Protocol("unknown rich session flags".into())),
                }
            }
            Err(OxError::Protocol(
                "rich stream ended before exit status".into(),
            ))
        };
        tokio::pin!(route);
        tokio::select! {
            result = &mut route => result,
            result = bridge::receive(recv, &driver, &lane, in_tx) => {
                result.map_err(fail)?;
                route.await
            }
        }
    };
    tokio::pin!(download);
    tokio::select! {
        result = &mut download => result,
        result = upload => {
            result?;
            download.await
        }
    }
}
