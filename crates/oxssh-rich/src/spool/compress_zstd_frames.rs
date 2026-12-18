use super::*;

impl Default for SpoolConfig {
    fn default() -> Self {
        Self {
            ram_budget_bytes: 16 * 1024 * 1024,
            spool_quota_bytes: 256 * 1024 * 1024,
            spool_parent_dir: None,
            max_object_bytes: 256 * 1024 * 1024,
            max_expansion_ratio: 1024,
            min_ratio_check_bytes: 128 * 1024,
            max_zstd_window_log: 22,
        }
    }
}

/// Compress `data` into independent concatenated Zstd frames of at most `frame_size`
/// uncompressed bytes each (suitable for [`ObjectCodec::ZstdFrames`]).
pub fn compress_zstd_frames(data: &[u8], frame_size: usize, level: i32) -> Result<Bytes> {
    if frame_size == 0 {
        return Err(RichError::InvalidField(
            "compress_zstd_frames frame_size must be > 0".into(),
        ));
    }
    if data.is_empty() {
        return Ok(Bytes::new());
    }
    let mut out = Vec::new();
    for chunk in data.chunks(frame_size) {
        let mut encoder = zstd::stream::write::Encoder::new(&mut out, level)
            .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
        encoder
            .set_pledged_src_size(Some(chunk.len() as u64))
            .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
        encoder.write_all(chunk)?;
        encoder.finish()?;
    }
    Ok(Bytes::from(out))
}
