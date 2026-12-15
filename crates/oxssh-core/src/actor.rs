//! Zero-lock actor helpers built on Tokio `mpsc` and `oneshot` channels.

use tokio::sync::{mpsc, oneshot};

use crate::error::{OxError, Result};

/// Marker error returned when an actor task has shut down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorClosed;

/// A typed request sent to an actor with a `oneshot::Sender` reply channel.
pub struct Request<Cmd, Resp> {
    pub cmd: Cmd,
    pub reply: oneshot::Sender<Resp>,
}

impl<Cmd, Resp> Request<Cmd, Resp> {
    pub fn pair(cmd: Cmd) -> (Self, oneshot::Receiver<Resp>) {
        let (reply, rx) = oneshot::channel();
        (Self { cmd, reply }, rx)
    }

    pub fn respond(self, value: Resp) {
        let _ = self.reply.send(value);
    }
}

/// Send a request to an actor and await its reply without any locks.
pub async fn ask<Msg, Resp, F>(tx: &mpsc::Sender<Msg>, build: F) -> Result<Resp>
where
    F: FnOnce(oneshot::Sender<Resp>) -> Msg,
{
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(build(reply_tx))
        .await
        .map_err(|_| OxError::ActorClosed("actor command channel closed".into()))?;
    reply_rx
        .await
        .map_err(|_| OxError::ActorClosed("actor dropped reply channel".into()))
}
