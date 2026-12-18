use super::*;

/// Encode a D-Bus `org.freedesktop.login1.Manager` boolean signal (such as
/// `PrepareForShutdown(true)` or `PrepareForSleep(false)`) in either endianness.
pub fn encode_dbus_login1_bool_signal(
    serial: u32,
    member: &str,
    active: bool,
    little_endian: bool,
) -> Vec<u8> {
    let flag: u32 = u32::from(active);
    let body = if little_endian {
        flag.to_le_bytes()
    } else {
        flag.to_be_bytes()
    };
    encode_dbus_message(
        4, // SIGNAL
        serial,
        &[
            (1, "o", "/org/freedesktop/login1"),
            (2, "s", "org.freedesktop.login1.Manager"),
            (3, "s", member),
            (8, "g", "b"),
        ],
        &body,
        little_endian,
    )
}

/// Parse a raw D-Bus wire message and convert `org.freedesktop.login1.Manager`
/// `PrepareForShutdown` / `PrepareForSleep` signals into [`SystemNoticeEvent`].
///
/// Returns `None` for non-signal messages, unrelated interfaces/members,
/// `PrepareForShutdown(false)`, or malformed frames.
pub fn parse_dbus_login1_signal(raw: &[u8]) -> Option<SystemNoticeEvent> {
    if raw.len() < 16 {
        return None;
    }
    let little_endian = match raw[0] {
        b'l' => true,
        b'B' => false,
        _ => return None,
    };
    let msg_type = raw[1];
    let proto_version = raw[3];
    if proto_version != 1 || msg_type != 4 {
        // Only D-Bus v1 SIGNAL messages (type 4).
        return None;
    }

    let body_len = read_u32_endian(raw, 4, little_endian)? as usize;
    let fields_len = read_u32_endian(raw, 12, little_endian)? as usize;
    if fields_len > DBUS_MAX_FIELDS_BYTES || body_len > DBUS_MAX_BODY_BYTES {
        return None;
    }

    let fields_end = 16usize.checked_add(fields_len)?;
    let body_start = align_up(fields_end, 8);
    let total_len = body_start.checked_add(body_len)?;
    if raw.len() < total_len {
        return None;
    }

    let mut interface: Option<&str> = None;
    let mut member: Option<&str> = None;
    let mut body_sig: Option<&str> = None;

    let mut pos = 16usize;
    while pos < fields_end {
        pos = align_up(pos, 8);
        if pos >= fields_end {
            break;
        }
        let code = raw[pos];
        pos += 1;
        if pos >= fields_end {
            return None;
        }
        let sig_len = raw[pos] as usize;
        pos += 1;
        let sig_end = pos.checked_add(sig_len)?;
        if sig_end >= fields_end || raw[sig_end] != 0 {
            return None;
        }
        let sig = std::str::from_utf8(&raw[pos..sig_end]).ok()?;
        pos = sig_end + 1;

        match sig {
            "s" | "o" => {
                pos = align_up(pos, 4);
                let slen = read_u32_endian(raw, pos, little_endian)? as usize;
                pos = pos.checked_add(4)?;
                let send = pos.checked_add(slen)?;
                if send >= fields_end || raw[send] != 0 {
                    return None;
                }
                let val = std::str::from_utf8(&raw[pos..send]).ok()?;
                pos = send + 1;
                match code {
                    2 => interface = Some(val),
                    3 => member = Some(val),
                    _ => {}
                }
            }
            "g" => {
                if pos >= fields_end {
                    return None;
                }
                let glen = raw[pos] as usize;
                pos += 1;
                let gend = pos.checked_add(glen)?;
                if gend >= fields_end || raw[gend] != 0 {
                    return None;
                }
                let val = std::str::from_utf8(&raw[pos..gend]).ok()?;
                pos = gend + 1;
                if code == 8 {
                    body_sig = Some(val);
                }
            }
            "u" | "i" | "h" | "b" => {
                pos = align_up(pos, 4);
                pos = pos.checked_add(4)?;
            }
            "y" => {
                pos = pos.checked_add(1)?;
            }
            "n" | "q" => {
                pos = align_up(pos, 2);
                pos = pos.checked_add(2)?;
            }
            "x" | "t" | "d" => {
                pos = align_up(pos, 8);
                pos = pos.checked_add(8)?;
            }
            _ => break,
        }
    }

    if interface != Some("org.freedesktop.login1.Manager") {
        return None;
    }

    // Expect boolean (`b`) body encoded as 4-byte unsigned integer (0 or 1).
    if body_sig.is_some_and(|s| s != "b") || body_len < 4 {
        return None;
    }
    let active = read_u32_endian(raw, body_start, little_endian)? != 0;

    match member? {
        "PrepareForShutdown" if active => Some(SystemNoticeEvent::new(
            SystemNoticeKind::Shutdown,
            "The system is going down for shutdown/reboot NOW!",
        )),
        "PrepareForSleep" if active => Some(SystemNoticeEvent::new(
            SystemNoticeKind::Sleep,
            "The system is going to sleep / hibernate NOW!",
        )),
        "PrepareForSleep" => Some(SystemNoticeEvent::new(
            SystemNoticeKind::Resume,
            "The system has resumed from sleep / hibernate.",
        )),
        _ => None,
    }
}

/// Format the D-Bus SASL `AUTH EXTERNAL` initial line for a numeric Unix UID.
pub fn format_dbus_auth_external(uid: u32) -> Vec<u8> {
    let hex_uid = hex::encode(uid.to_string().as_bytes());
    format!("\0AUTH EXTERNAL {hex_uid}\r\n").into_bytes()
}
