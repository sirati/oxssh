use super::*;

pub(super) fn load_all_saved_sessions() -> Vec<SavedSessionRecord> {
    let path = saved_sessions_file_path();
    let bytes = match crate::private_state::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let Ok(bytes) = crate::private_state::read(&legacy_saved_sessions_file_path()) else {
                return Vec::new();
            };
            bytes
        }
        Err(_) => return Vec::new(),
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub(super) fn write_all_saved_sessions(records: &[SavedSessionRecord]) {
    let path = saved_sessions_file_path();
    if let Some(parent) = path.parent()
        && oxssh_platform::privsep::create_private_dir(parent).is_ok()
        && let Ok(bytes) = serde_json::to_vec(records)
    {
        let _ = crate::private_state::write(&path, &Zeroizing::new(bytes));
    }
}

pub(super) fn save_session_record(rec: &SavedSessionRecord) {
    let mut records = load_all_saved_sessions();
    records.retain(|r| {
        !(r.host == rec.host && r.quic_port == rec.quic_port && r.session_id == rec.session_id)
    });
    records.push(rec.clone());
    // Keep file bounded to most recent 128 sessions.
    if records.len() > 128 {
        let excess = records.len() - 128;
        records.drain(..excess);
    }
    write_all_saved_sessions(&records);
}

pub(super) fn remove_saved_session(host: &str, quic_port: u16, session_id: SessionId) {
    let mut records = load_all_saved_sessions();
    let before = records.len();
    records.retain(|r| !(r.host == host && r.quic_port == quic_port && r.session_id == session_id));
    if records.len() != before {
        write_all_saved_sessions(&records);
    }
}

pub(super) fn load_saved_session(
    host: &str,
    quic_port: u16,
    user: &str,
    query: &str,
) -> Option<SavedSessionRecord> {
    select_saved_session(load_all_saved_sessions(), host, quic_port, user, query)
}

pub(super) fn select_saved_session(
    records: Vec<SavedSessionRecord>,
    host: &str,
    quic_port: u16,
    user: &str,
    query: &str,
) -> Option<SavedSessionRecord> {
    let matching_host: Vec<SavedSessionRecord> = records
        .into_iter()
        .filter(|r| {
            r.host == host
                && r.quic_port == quic_port
                && r.host_key_fingerprint.is_some()
                && match r.remote_user.as_deref() {
                    Some(owner) => owner == user,
                    // Before account binding, only select by the full random ID.
                    None => parse_session_id_hex(query) == Some(r.session_id),
                }
        })
        .collect();

    if query.eq_ignore_ascii_case("auto") {
        return matching_host.into_iter().last();
    }
    if let Some(wanted_id) = parse_session_id_hex(query) {
        return matching_host
            .into_iter()
            .find(|r| r.session_id == wanted_id);
    }
    matching_host
        .into_iter()
        .rev()
        .find(|r| r.name.as_deref() == Some(query) || r.session_id.to_string().starts_with(query))
}

pub(super) fn resolve_session_id_by_name_or_hex(
    query: &str,
    sessions: &[SessionSummary],
) -> Result<SessionId> {
    if let Some(id) = parse_session_id_hex(query) {
        return Ok(id);
    }
    let matches: Vec<&SessionSummary> = sessions
        .iter()
        .filter(|s| s.name.as_deref() == Some(query) || s.session_id.to_string().starts_with(query))
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.session_id),
        [] => Err(OxError::SessionNotFound(format!(
            "no remote session matching '{query}'"
        ))),
        _ => Err(OxError::Config(format!(
            "session selector '{query}' is ambiguous ({} matches)",
            matches.len()
        ))),
    }
}

pub(super) fn format_session_table(sessions: &[SessionSummary]) -> String {
    if sessions.is_empty() {
        return "No active or detached sessions on remote host.\n".to_owned();
    }
    let mut out = String::from(
        "SESSION ID                        NAME            STATE     IDLE(s)  COMMAND\n",
    );
    for s in sessions {
        let name = s.name.as_deref().unwrap_or("-");
        let state = if s.attached { "attached" } else { "detached" };
        out.push_str(&format!(
            "{}  {:<14}  {:<8}  {:>7}  {}\n",
            s.session_id,
            visible(name),
            state,
            s.idle_secs,
            visible(&s.command)
        ));
    }
    out
}

// ============================================================================
// Interactive Prompt Callbacks (Host Key, Password, Passphrase, KbdInteractive)
// ============================================================================

pub(super) fn make_quic_host_key_prompt() -> HostKeyPromptCallback {
    std::sync::Arc::new(|info| {
        prompt_yes_no(&format!(
            "The authenticity of host '[{}]:{}' can't be established.\n\
             {} key fingerprint is {}.\n\
             Are you sure you want to continue connecting (yes/no)? ",
            visible(&info.host),
            info.port,
            visible(&info.key_type),
            visible(&info.fingerprint_sha256)
        ))
    })
}

pub(super) fn make_ssh2_host_key_prompt() -> HostKeyPromptFn {
    std::sync::Arc::new(|info| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                prompt.yes_no(&format!(
                    "The authenticity of host '[{}]:{}' can't be established.\n\
                     {} key fingerprint is {}.\n\
                     Are you sure you want to continue connecting (yes/no)? ",
                    visible(&info.host),
                    info.port,
                    visible(&info.key_type),
                    visible(&info.fingerprint_sha256)
                ))
            })
            .await
            .unwrap_or(false)
        })
    })
}

pub(super) fn make_password_callback(default_host: String) -> PasswordCallback {
    std::sync::Arc::new(move |user, host| {
        let display_host = if host.is_empty() {
            default_host.clone()
        } else {
            host
        };
        Box::pin(async move {
            Prompt::run(move |prompt| {
                prompt.secret(&format!(
                    "{}@{}'s password: ",
                    visible(&user),
                    visible(&display_host)
                ))
            })
            .await
        })
    })
}

pub(super) fn make_passphrase_callback() -> PassphraseCallback {
    std::sync::Arc::new(|path| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                prompt.secret(&format!(
                    "Enter passphrase for key '{}': ",
                    visible(&path.to_string_lossy())
                ))
            })
            .await
        })
    })
}

pub(super) fn make_kbd_interactive_callback() -> KbdInteractiveCallback {
    std::sync::Arc::new(|challenge| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                if !challenge.name.is_empty() {
                    eprintln!("{}", visible(&challenge.name));
                }
                if !challenge.instructions.is_empty() {
                    eprintln!("{}", visible(&challenge.instructions));
                }
                let mut responses = Zeroizing::new(Vec::with_capacity(challenge.prompts.len()));
                for p in &challenge.prompts {
                    if p.echo {
                        let resp = prompt.line(&visible(&p.prompt))?;
                        responses.push(resp);
                    } else {
                        let mut resp = prompt.secret(&visible(&p.prompt))?;
                        responses.push(std::mem::take(&mut *resp));
                    }
                }
                Some(std::mem::take(&mut *responses))
            })
            .await
        })
    })
}

pub(super) fn prompt_yes_no(msg: &str) -> bool {
    Prompt::acquire()
        .and_then(|prompt| prompt.yes_no(msg))
        .unwrap_or(false)
}
