//! Adapters for bulk sessions on an existing ControlMaster connection.
//! Keep the application sideband separate from stdout, stderr and the master
//! control socket so a blocked command pipe cannot stall transfer feedback.

use std::{path::Path, time::Duration};

use oxssh_core::{OxError, Result};
use oxssh_mux::{BackendSessionIo, SessionInputEvent, SessionOpenParams, SessionOutputEvent};
use oxssh_platform::{LocalIpcListener, LocalIpcStream};
use oxssh_transport::{OxQuicClient, OxSessionStream};
use quinn_bulk::BulkSidecarDriver;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// The master cannot use the slave's descriptor number. Bind a random, one-use
/// socket with peer credential checks on both ends and remove it upon accept.
pub(crate) fn rendezvous() -> Result<LocalIpcListener> {
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    #[cfg(unix)]
    let path = format!("/tmp/oxssh-rich-{nonce}");
    #[cfg(windows)]
    let path = format!(r"\\.\pipe\oxssh-rich-{nonce}");
    LocalIpcListener::bind(Path::new(&path), None)
}

async fn connect(path: &str) -> Result<LocalIpcStream> {
    let ipc = tokio::time::timeout(
        Duration::from_secs(2),
        LocalIpcStream::connect(Path::new(path)),
    )
    .await
    .map_err(|_| OxError::Timeout("control client rich socket".into()))??;
    #[cfg(unix)]
    ipc.verify_peer_uid(oxssh_platform::privsep::current_euid())?;
    Ok(ipc)
}

pub(crate) struct Bridge(tokio::task::JoinHandle<std::io::Result<()>>);

impl Bridge {
    // The control channel can deliver ExitStatus before the last sideband
    // bytes reach the application. Drain them without waiting for app EOF.
    pub(crate) async fn finish(mut self) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), &mut self.0)
            .await
            .map_err(|_| OxError::Timeout("rich mux response drain".into()))?
            .map_err(|e| OxError::Transport(e.to_string()))??;
        Ok(())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn bridge(mut listener: LocalIpcListener, fd: Option<i32>) -> Result<Bridge> {
    let master = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .map_err(|_| OxError::Timeout("master did not attach rich socket".into()))??;
    drop(listener);
    let app = crate::rich::connect(fd).await?;
    Ok(bridge_streams(app, master))
}

fn bridge_streams(app: LocalIpcStream, master: LocalIpcStream) -> Bridge {
    Bridge(tokio::spawn(async move {
        let (mut app_read, mut app_write) = tokio::io::split(app);
        let (mut master_read, mut master_write) = tokio::io::split(master);
        let upload = async {
            tokio::io::copy(&mut app_read, &mut master_write).await?;
            master_write.shutdown().await
        };
        let download = async {
            tokio::io::copy(&mut master_read, &mut app_write).await?;
            app_write.shutdown().await
        };
        tokio::pin!(download);
        tokio::select! {
            result = &mut download => result,
            result = upload => {
                result?;
                download.await
            }
        }
    }))
}

pub(crate) async fn open(
    ox: &OxQuicClient,
    params: &SessionOpenParams,
    ram_mb: u32,
    require_pq: bool,
) -> Result<(
    OxSessionStream,
    Option<BulkSidecarDriver>,
    Option<LocalIpcStream>,
)> {
    let rich = params.app_transport_sock.is_some()
        && params.command.is_some()
        && params.subsystem.is_none()
        && params.pty.is_none();
    let sftp = (params.sftp_bulk || params.sftp_bulk_auto)
        && params.subsystem.as_deref() == Some("sftp")
        && params.pty.is_none();
    let (mut name, mut driver) = if rich || sftp {
        crate::bulk_session::prepare(ox, rich, params.sftp_bulk_auto, ram_mb, require_pq, true)
            .await
            .unzip()
    } else {
        (None, None)
    };
    let mut ipc = None;
    if rich
        && driver.is_some()
        && let Some(path) = &params.app_transport_sock
    {
        ipc = connect(path).await.ok();
        if ipc.is_none() {
            // Still safe to fall back before opening the remote command.
            name = None;
            driver = None;
        }
    }
    let (_, _, stream) = ox.open_session(name, false).await?;
    Ok((stream, driver, ipc))
}

pub(crate) fn rich(
    ipc: LocalIpcStream,
    stream: OxSessionStream,
    driver: BulkSidecarDriver,
) -> BackendSessionIo {
    let (input_tx, mut input_rx) = mpsc::channel(16);
    let (output_tx, output_rx) = mpsc::channel(16);
    let (send, recv) = stream.into_raw_streams();
    tokio::spawn(async move {
        let run = crate::rich::run(ipc, send, recv, driver, |stderr, bytes| {
            let tx = output_tx.clone();
            async move {
                let frame = if stderr {
                    SessionOutputEvent::Stderr(bytes.to_vec())
                } else {
                    SessionOutputEvent::Stdout(bytes.to_vec())
                };
                tx.send(frame)
                    .await
                    .map_err(|_| OxError::ActorClosed("mux output".into()))
            }
        });
        tokio::select! {
            _ = output_tx.closed() => {}
            _ = async {
                // In rich mode the application owns stdin and its EOF.
                while let Some(event) = input_rx.recv().await {
                    if matches!(event, SessionInputEvent::Close) { break; }
                }
            } => {}
            result = run => {
                let event = match result {
                    Ok(code) => SessionOutputEvent::ExitStatus(code),
                    Err(err) => SessionOutputEvent::Error(err.to_string()),
                };
                let _ = output_tx.send(event).await;
            }
        }
    });
    BackendSessionIo::new(input_tx, output_rx).with_rich_accepted(true)
}

pub(crate) fn subsystem<S>(raw: S, driver: Option<BulkSidecarDriver>) -> BackendSessionIo
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (input_tx, mut input_rx) = mpsc::channel(16);
    let (output_tx, output_rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let (mut stdin, mut input) = tokio::io::duplex(256 * 1024);
        let (mut output, mut stdout) = tokio::io::duplex(256 * 1024);
        let pump = async move {
            if let Some(driver) = driver {
                return crate::sftp_bulk::pump(stdin, stdout, raw, driver).await;
            }
            let (mut read, mut write) = tokio::io::split(raw);
            let upload = async {
                tokio::io::copy(&mut stdin, &mut write).await?;
                write.shutdown().await
            };
            let download = tokio::io::copy(&mut read, &mut stdout);
            tokio::pin!(download);
            tokio::select! {
                result = upload => {
                    result?;
                    download.await?;
                }
                result = &mut download => { result?; }
            }
            Ok(())
        };
        let receive = async {
            let mut buf = vec![0; 64 * 1024];
            loop {
                let n = output.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let event = SessionOutputEvent::Stdout(buf[..n].to_vec());
                if output_tx.send(event).await.is_err() {
                    break;
                }
            }
            Ok::<(), OxError>(())
        };
        let transmit = async {
            while let Some(ev) = input_rx.recv().await {
                match ev {
                    SessionInputEvent::Stdin(data) => {
                        if input.write_all(&data).await.is_err() {
                            // Pump ended; let receive drain any buffered output.
                            return std::future::pending::<()>().await;
                        }
                    }
                    SessionInputEvent::StdinEof => {
                        let _ = input.shutdown().await;
                    }
                    SessionInputEvent::Close => break,
                    _ => {}
                }
            }
        };
        tokio::select! {
            _ = output_tx.closed() => {}
            _ = transmit => {}
            (pump_res, rx_res) = async { tokio::join!(pump, receive) } => {
                if let Err(e) = pump_res.and(rx_res) {
                    let _ = output_tx.send(SessionOutputEvent::Error(e.to_string())).await;
                }
            }
        }
    });
    BackendSessionIo::new(input_tx, output_rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn raw_subsystem_preserves_binary_and_post_eof_bytes() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut io = subsystem(client, None);
        let data = (0..=255u8).cycle().take(524_293).collect::<Vec<_>>();
        let echo = async {
            let mut uploaded = Vec::new();
            server.read_to_end(&mut uploaded).await.unwrap();
            assert_eq!(uploaded, data);
            server.write_all(&uploaded).await.unwrap();
            server.shutdown().await.unwrap();
        };
        let user = async {
            for chunk in data.chunks(8192) {
                io.input_tx
                    .send(SessionInputEvent::Stdin(chunk.to_vec()))
                    .await
                    .unwrap();
            }
            io.input_tx.send(SessionInputEvent::StdinEof).await.unwrap();
            let mut received = Vec::new();
            while let Some(event) = io.output_rx.recv().await {
                match event {
                    SessionOutputEvent::Stdout(bytes) => received.extend(bytes),
                    _ => panic!("unexpected mux output"),
                }
            }
            assert_eq!(received, data);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(echo, user);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn remote_fin_ends_subsystem_with_local_stdin_open() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut io = subsystem(client, None);
        server.shutdown().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), io.output_rx.recv())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_drains_master_after_app_half_close() {
        let (mut client, app) = tokio::net::UnixStream::pair().unwrap();
        let (mut server, master) = tokio::net::UnixStream::pair().unwrap();
        let bridge = bridge_streams(
            LocalIpcStream::from_unix_stream(app),
            LocalIpcStream::from_unix_stream(master),
        );
        let send = async {
            client.write_all(b"upload").await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, vec![111; 1048576]);
        };
        let receive = async {
            let mut data = Vec::new();
            server.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"upload");
            server.write_all(&vec![111; 1048576]).await.unwrap();
            server.shutdown().await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_, _, result) = tokio::join!(send, receive, bridge.finish());
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rendezvous_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let mut listener = rendezvous().unwrap();
        let path = listener.path().to_path_buf();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut master = connect(path.to_str().unwrap()).await.unwrap();
        let mut slave = listener.accept().await.unwrap();
        drop(listener);
        assert!(!path.exists());
        master.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        slave.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }
}
