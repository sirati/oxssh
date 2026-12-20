//! Wire-compatible pre-auth method discovery frames (`oxssh/1` tags 77 and 78).
//! Kept separate from the exhaustive `OxMessage` enum to preserve patch SemVer
//! and strict backwards compatibility with older clients.
use super::*;
use serde::Deserialize;

const AUTH_METHODS_QUERY_TAG: u8 = 77;
const AUTH_METHODS_REPLY_TAG: u8 = 78;

/// Client query asking which authentication methods are enabled for `username` on `oxssh/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMethodsQuery {
    pub username: String,
}

/// Server reply listing the authentication method names allowed for the queried account/peer
/// (e.g. `["publickey"]`, `["publickey", "password"]`, or `[]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMethodsReply {
    pub methods: Vec<String>,
}

/// Control frame exchanged during the `oxssh/1` pre-authentication phase.
#[derive(Debug)]
#[non_exhaustive]
pub enum AuthFrame {
    Message(OxMessage),
    MethodsQuery(AuthMethodsQuery),
    MethodsReply(AuthMethodsReply),
}

async fn write_tagged_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    tag: u8,
    value: &T,
) -> Result<()> {
    let bytes = Zeroizing::new(encode_payload(value)?);
    let len = bytes.len() + 1;
    if len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    writer.write_u32(len as u32).await?;
    writer.write_u8(tag).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Decode a pre-auth control frame (`OxMessage`, `AuthMethodsQuery`, or `AuthMethodsReply`).
pub async fn read_auth_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<AuthFrame> {
    let frame = read_frame_bytes(reader).await?;
    match frame[0] {
        AUTH_METHODS_QUERY_TAG => decode_payload(&frame[1..]).map(AuthFrame::MethodsQuery),
        AUTH_METHODS_REPLY_TAG => decode_payload(&frame[1..]).map(AuthFrame::MethodsReply),
        _ => decode_payload(&frame).map(AuthFrame::Message),
    }
}

/// Write an [`AuthMethodsQuery`] frame (wire tag 77) and flush.
pub async fn write_auth_methods_query<W: AsyncWrite + Unpin>(
    writer: &mut W,
    query: &AuthMethodsQuery,
) -> Result<()> {
    write_tagged_frame(writer, AUTH_METHODS_QUERY_TAG, query).await
}

/// Write an [`AuthMethodsReply`] frame (wire tag 78) and flush.
pub async fn write_auth_methods_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &AuthMethodsReply,
) -> Result<()> {
    write_tagged_frame(writer, AUTH_METHODS_REPLY_TAG, reply).await
}
