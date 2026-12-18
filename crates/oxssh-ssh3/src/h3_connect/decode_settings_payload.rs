use super::*;

/// Returns `true` if `id` is an RFC 9114 reserved GREASE identifier (`0x1f * N + 0x21`).
pub const fn is_grease_id(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

// ============================================================================
// HTTP/3 SETTINGS & Control Stream Management
// ============================================================================

/// Local HTTP/3 SETTINGS advertised on our outbound control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalH3Settings {
    pub enable_connect_protocol: bool,
    pub h3_datagram: bool,
    pub max_field_section_size: u64,
}

impl Default for LocalH3Settings {
    fn default() -> Self {
        Self {
            enable_connect_protocol: true,
            h3_datagram: true,
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE as u64,
        }
    }
}

/// Parsed HTTP/3 SETTINGS received from the remote peer's control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerH3Settings {
    pub enable_connect_protocol: bool,
    pub h3_datagram: bool,
    pub qpack_max_table_capacity: u64,
    pub qpack_blocked_streams: u64,
    pub max_field_section_size: Option<u64>,
}

/// Encode the initial bytes of an HTTP/3 control unidirectional stream:
/// `[H3_STREAM_TYPE_CONTROL = 0x00][H3_FRAME_SETTINGS = 0x04][len][setting pairs...]`.
pub fn encode_control_stream_init(settings: &LocalH3Settings) -> Result<Bytes> {
    let mut payload = BytesMut::with_capacity(32);
    encode_varint(SETTINGS_QPACK_MAX_TABLE_CAPACITY, &mut payload)?;
    encode_varint(0, &mut payload)?;
    encode_varint(SETTINGS_QPACK_BLOCKED_STREAMS, &mut payload)?;
    encode_varint(0, &mut payload)?;
    encode_varint(SETTINGS_MAX_FIELD_SECTION_SIZE, &mut payload)?;
    encode_varint(settings.max_field_section_size, &mut payload)?;
    if settings.enable_connect_protocol {
        encode_varint(SETTINGS_ENABLE_CONNECT_PROTOCOL, &mut payload)?;
        encode_varint(1, &mut payload)?;
    }
    if settings.h3_datagram {
        encode_varint(SETTINGS_H3_DATAGRAM, &mut payload)?;
        encode_varint(1, &mut payload)?;
    }

    let mut out = BytesMut::with_capacity(payload.len() + 8);
    encode_varint(H3_STREAM_TYPE_CONTROL, &mut out)?;
    encode_varint(H3_FRAME_SETTINGS, &mut out)?;
    encode_varint(payload.len() as u64, &mut out)?;
    out.extend_from_slice(&payload);
    Ok(out.freeze())
}

/// Decode an HTTP/3 SETTINGS frame payload into [`PeerH3Settings`].
pub fn decode_settings_payload(mut payload: &[u8]) -> Result<PeerH3Settings> {
    let mut settings = PeerH3Settings::default();
    while !payload.is_empty() {
        let id = crate::wire::decode_varint(&mut payload)?;
        let val = crate::wire::decode_varint(&mut payload)?;
        match id {
            SETTINGS_QPACK_MAX_TABLE_CAPACITY => settings.qpack_max_table_capacity = val,
            SETTINGS_QPACK_BLOCKED_STREAMS => settings.qpack_blocked_streams = val,
            SETTINGS_MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = Some(val),
            SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                if val > 1 {
                    return Err(OxError::Protocol(format!(
                        "invalid SETTINGS_ENABLE_CONNECT_PROTOCOL value: {val}"
                    )));
                }
                settings.enable_connect_protocol = val == 1;
            }
            SETTINGS_H3_DATAGRAM | SETTINGS_H3_DATAGRAM_DRAFT => {
                if val > 1 {
                    return Err(OxError::Protocol(format!(
                        "invalid SETTINGS_H3_DATAGRAM value: {val}"
                    )));
                }
                if val == 1 {
                    settings.h3_datagram = true;
                }
            }
            // RFC 9114 Section 7.2.4: unknown / GREASE settings MUST be ignored.
            _ => {}
        }
    }
    Ok(settings)
}

impl H3ControlHandle {
    /// Signal the background control stream tasks to terminate gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for H3ControlHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
