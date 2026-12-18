use super::*;

/// Encode an [`AnsiExtMessage`] into an `oxssh/1` [`OxMessage::ShellAssistPayload`],
/// optionally applying bounded zstd compression when `enable_zstd` is `true`.
pub fn encode_shell_assist_payload(msg: &AnsiExtMessage, enable_zstd: bool) -> Result<OxMessage> {
    let json = serde_json::to_vec(msg).map_err(|e| {
        OxError::Protocol(format!("failed serializing ShellAssistPayload JSON: {e}"))
    })?;
    if json.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: json.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    let (compressed_zstd, payload) = if enable_zstd {
        maybe_compress_output(&json, SHELL_ASSIST_MIN_COMPRESS_BYTES)
    } else {
        (false, json)
    };
    Ok(OxMessage::ShellAssistPayload {
        compressed_zstd,
        payload,
    })
}

/// Decode an [`OxMessage::ShellAssistPayload`] (with bounded zstd decompression) back into
/// an [`AnsiExtMessage`]. Returns `Ok(None)` for unrelated [`OxMessage`] variants.
pub fn decode_shell_assist_payload(msg: &OxMessage) -> Result<Option<AnsiExtMessage>> {
    let OxMessage::ShellAssistPayload {
        compressed_zstd,
        payload,
    } = msg
    else {
        return Ok(None);
    };
    let raw = if *compressed_zstd {
        decompress_output(payload, MAX_ANSI_FRAME_BYTES)?
    } else {
        if payload.len() > MAX_ANSI_FRAME_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: payload.len(),
                max: MAX_ANSI_FRAME_BYTES,
            });
        }
        payload.clone()
    };
    let decoded: AnsiExtMessage = serde_json::from_slice(&raw).map_err(|e| {
        OxError::Protocol(format!("failed deserializing ShellAssistPayload JSON: {e}"))
    })?;
    Ok(Some(decoded))
}

impl Default for ShellAssistSessionConfig {
    fn default() -> Self {
        Self {
            is_pty: false,
            initial_size: WindowSize::default(),
            shell_assist_enabled: false,
            nested_passthrough_enabled: false,
            max_history: 1000,
            default_cwd: None,
            user_home_dir: None,
            user_uid: None,
            user_gid: None,
            enable_zstd: false,
            bandwidth_tier: BandwidthTier::Fast,
        }
    }
}
