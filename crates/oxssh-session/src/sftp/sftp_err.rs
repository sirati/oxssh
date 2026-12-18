use super::*;

// ---------------------------------------------------------------------------
// Wire framing helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SftpErr {
    pub code: u32,
    pub message: String,
}

impl SftpErr {
    pub(super) fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(super) fn eof() -> Self {
        Self::new(SSH_FX_EOF, "EOF")
    }

    pub(super) fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_PERMISSION_DENIED, msg)
    }

    pub(super) fn failure(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_FAILURE, msg)
    }

    pub(super) fn bad_message(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_BAD_MESSAGE, msg)
    }

    pub(super) fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_OP_UNSUPPORTED, msg)
    }

    pub(super) fn from_io(err: std::io::Error) -> Self {
        let code = match err.kind() {
            ErrorKind::NotFound => SSH_FX_NO_SUCH_FILE,
            ErrorKind::PermissionDenied => SSH_FX_PERMISSION_DENIED,
            _ => SSH_FX_FAILURE,
        };
        Self::new(code, err.to_string())
    }
}
