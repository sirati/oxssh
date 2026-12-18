use super::*;

impl ObjectFailure {
    pub(super) fn to_error(&self, obj_id: u64) -> RichError {
        match self {
            Self::Aborted(reason) => RichError::ObjectAborted {
                obj_id,
                reason: reason.clone(),
            },
            Self::DecompressionBomb {
                decompressed,
                compressed,
                max_bytes,
                max_ratio,
            } => RichError::DecompressionBomb {
                decompressed: *decompressed,
                compressed: *compressed,
                max_bytes: *max_bytes,
                max_ratio: *max_ratio,
            },
            Self::DecompressionFailed(msg) => RichError::DecompressionFailed(msg.clone()),
            Self::IntegrityMismatch { expected, actual } => RichError::IntegrityMismatch {
                obj_id,
                expected: *expected,
                actual: *actual,
            },
            Self::LengthMismatch { expected, actual } => RichError::LengthMismatch {
                obj_id,
                expected: *expected,
                actual: *actual,
            },
        }
    }

    pub(super) fn from_error(err: &RichError) -> Option<Self> {
        match err {
            RichError::ObjectAborted { reason, .. } => Some(Self::Aborted(reason.clone())),
            RichError::DecompressionBomb {
                decompressed,
                compressed,
                max_bytes,
                max_ratio,
            } => Some(Self::DecompressionBomb {
                decompressed: *decompressed,
                compressed: *compressed,
                max_bytes: *max_bytes,
                max_ratio: *max_ratio,
            }),
            RichError::DecompressionFailed(msg) => Some(Self::DecompressionFailed(msg.clone())),
            RichError::IntegrityMismatch {
                expected, actual, ..
            } => Some(Self::IntegrityMismatch {
                expected: *expected,
                actual: *actual,
            }),
            RichError::LengthMismatch {
                expected, actual, ..
            } => Some(Self::LengthMismatch {
                expected: *expected,
                actual: *actual,
            }),
            _ => None,
        }
    }
}
