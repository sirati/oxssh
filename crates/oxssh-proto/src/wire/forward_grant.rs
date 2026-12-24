//! Wire-compatible RAM-only forwarding grant frames (`oxssh/1` tags 79, 80, and 81).
//! Kept separate from the exhaustive `OxMessage` and `AuthMethodPayload` enums to
//! preserve strict backwards compatibility with older peers.

use super::*;
use oxssh_core::{ResumeSecret, SessionId};
use serde::Deserialize;

/// Post-auth extension advertising RAM-only forwarding grant mint/bind/resume support.
pub const FORWARD_RESUME_V1: &str = "forward-resume-v1@oxssh.dev";

pub(super) const FORWARD_GRANT_CTRL_TAG: u8 = 79;
pub(super) const FORWARD_GRANT_BIND_TAG: u8 = 80;
pub(super) const FORWARD_RESUME_AUTH_TAG: u8 = 81;

/// Control request sent on a dedicated bi-stream (tag 79) to mint or revoke a RAM-only
/// forwarding grant.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ForwardGrantCtrl {
    /// Mint a fresh RAM-only forwarding grant on a full account-authenticated connection.
    Mint,
    /// Revoke a previously minted RAM-only forwarding grant.
    Revoke {
        grant_id: SessionId,
        grant_secret: ResumeSecret,
    },
}

impl fmt::Debug for ForwardGrantCtrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mint => f.write_str("ForwardGrantCtrl::Mint"),
            Self::Revoke { grant_id, .. } => f
                .debug_struct("ForwardGrantCtrl::Revoke")
                .field("grant_id", grant_id)
                .finish(),
        }
    }
}

/// Reply returned by the server on the tag-79 `ForwardGrantCtrl` bi-stream.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardGrantReply {
    pub ok: bool,
    pub grant_id: Option<SessionId>,
    pub grant_secret: Option<ResumeSecret>,
    pub message: String,
}

impl fmt::Debug for ForwardGrantReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardGrantReply")
            .field("ok", &self.ok)
            .field("grant_id", &self.grant_id)
            .field("has_secret", &self.grant_secret.is_some())
            .field("message", &self.message)
            .finish()
    }
}

/// Request sent on a dedicated bi-stream (tag 80) on a `SessionResume`-scoped connection
/// to verify a RAM-only forwarding grant and restore forwarding authority on that same
/// QUIC connection while keeping `SessionOpen` and cross-session `SessionResume` forbidden.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardGrantBind {
    pub grant_id: SessionId,
    pub grant_secret: ResumeSecret,
}

impl fmt::Debug for ForwardGrantBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardGrantBind")
            .field("grant_id", &self.grant_id)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ForwardResumeWire {
    pub(super) username: String,
    pub(super) grant_id: SessionId,
    pub(super) grant_secret: ResumeSecret,
}

/// Write a [`ForwardGrantCtrl`] frame (wire tag 79) and flush.
pub async fn write_forward_grant_ctrl<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &ForwardGrantCtrl,
) -> Result<()> {
    write_tagged_frame(writer, FORWARD_GRANT_CTRL_TAG, req).await
}

/// Write a [`ForwardGrantReply`] frame (wire tag 79) and flush.
pub async fn write_forward_grant_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &ForwardGrantReply,
) -> Result<()> {
    write_tagged_frame(writer, FORWARD_GRANT_CTRL_TAG, reply).await
}

/// Read a [`ForwardGrantReply`] frame (wire tag 79).
pub async fn read_forward_grant_reply<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ForwardGrantReply> {
    let frame = read_frame_bytes(reader).await?;
    if frame[0] != FORWARD_GRANT_CTRL_TAG {
        return Err(OxError::Protocol(format!(
            "expected ForwardGrantReply tag {FORWARD_GRANT_CTRL_TAG}, got {}",
            frame[0]
        )));
    }
    decode_payload(&frame[1..])
}

/// Write a [`ForwardGrantBind`] frame (wire tag 80) and flush.
pub async fn write_forward_grant_bind<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bind: &ForwardGrantBind,
) -> Result<()> {
    write_tagged_frame(writer, FORWARD_GRANT_BIND_TAG, bind).await
}

/// Write a pre-auth `AuthFrame::ForwardResume` frame (wire tag 81) and flush.
pub async fn write_forward_resume_auth<W: AsyncWrite + Unpin>(
    writer: &mut W,
    username: &str,
    grant_id: SessionId,
    grant_secret: &ResumeSecret,
) -> Result<()> {
    let wire = ForwardResumeWire {
        username: username.to_owned(),
        grant_id,
        grant_secret: grant_secret.clone(),
    };
    write_tagged_frame(writer, FORWARD_RESUME_AUTH_TAG, &wire).await
}
