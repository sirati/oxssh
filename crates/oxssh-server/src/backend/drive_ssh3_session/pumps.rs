//! Dedicated readers keep partial channel frames out of the session select loop.
use super::*;

pub(super) fn read_channel(
    mut reader: oxssh_ssh3::Ssh3ServerSessionReader,
) -> (JoinHandle<()>, mpsc::Receiver<Ssh3ChannelMessage>) {
    let (tx, rx) = mpsc::channel(128);
    let task = tokio::spawn(async move {
        while let Ok(Some(msg)) = reader.recv_message().await {
            if tx.send(msg).await.is_err() {
                break;
            }
        }
    });
    (task, rx)
}

pub(super) fn pipe_output(
    mut reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    tx: mpsc::Sender<(bool, Vec<u8>)>,
    stderr: bool,
) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 || tx.send((stderr, buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    });
}
