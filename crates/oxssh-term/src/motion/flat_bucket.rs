use super::*;

impl Default for FlatBucket {
    fn default() -> Self {
        Self {
            epoch: 0,
            len: 0,
            overflowed: 0,
            tag: 0,
            coords: [0; SOTA_BUCKET_CAP],
        }
    }
}
