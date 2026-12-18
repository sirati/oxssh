use super::*;

/// Generate a complete shell completion script for `oxsshd` for the requested shell.
#[must_use]
pub fn generate_server_completions(shell: CompletionShell) -> String {
    match shell {
        CompletionShell::Bash => generate_bash_completions(),
        CompletionShell::Zsh => generate_zsh_completions(),
        CompletionShell::Fish => generate_fish_completions(),
    }
}

pub(super) fn generate_bash_completions() -> String {
    let mut out = String::with_capacity(8 * 1024);

    let mut short_flags = Vec::new();
    let mut long_flags = Vec::new();
    for spec in OXSSHD_PUBLIC_OPTIONS {
        if let Some(ch) = spec.short {
            short_flags.push(format!("-{ch}"));
        }
        if let Some(long) = spec.long {
            long_flags.push(format!("--{long}"));
        }
    }

    let mut opt_key_pairs = String::new();
    let mut bool_keys = Vec::new();
    let mut file_keys = Vec::new();
    let mut file_or_none_keys = Vec::new();
    let mut dir_or_none_keys = Vec::new();
    let mut enum_cases = String::new();

    for spec in OXSSHD_CONFIG_OPTIONS {
        let lc = spec.name.to_ascii_lowercase();
        let _ = writeln!(opt_key_pairs, "        '{lc}:{}'", spec.name);
        match spec.value_kind {
            ConfigValueKind::Bool => bool_keys.push(lc),
            ConfigValueKind::File => file_keys.push(lc),
            ConfigValueKind::FileOrNone => file_or_none_keys.push(lc),
            ConfigValueKind::DirOrNone => dir_or_none_keys.push(lc),
            ConfigValueKind::Enum(vals) => {
                let _ = writeln!(
                    enum_cases,
                    "        {lc}) _oxsshd_reply_words \"$val\" \"$reply_prefix\" {} ;;",
                    vals.join(" ")
                );
            }
            _ => {}
        }
    }

    let _ = write!(
        out,
        include_str!("bash.tmpl"),
        enum_cases = enum_cases,
        opt_key_pairs = opt_key_pairs,
        bool_keys = bool_keys.join("|"),
        file_keys = file_keys.join("|"),
        file_or_none_keys = file_or_none_keys.join("|"),
        dir_or_none_keys = dir_or_none_keys.join("|"),
        shells = SERVER_COMPLETION_SHELLS.join(" "),
        short_flags = short_flags.join(" "),
        long_flags = long_flags.join(" "),
    );

    out
}

pub(super) fn zsh_escape_desc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace(':', "\\:")
}

pub(super) fn generate_zsh_completions() -> String {
    let mut out = String::with_capacity(8 * 1024);

    let mut opt_descriptions = String::new();
    let mut bool_keys = Vec::new();
    let mut file_keys = Vec::new();
    let mut file_or_none_keys = Vec::new();
    let mut dir_or_none_keys = Vec::new();
    let mut enum_cases = String::new();

    for spec in OXSSHD_CONFIG_OPTIONS {
        let _ = writeln!(
            opt_descriptions,
            "        '{}:{}'",
            spec.name,
            zsh_escape_desc(spec.description)
        );
        let lc = spec.name.to_ascii_lowercase();
        match spec.value_kind {
            ConfigValueKind::Bool => bool_keys.push(lc),
            ConfigValueKind::File => file_keys.push(lc),
            ConfigValueKind::FileOrNone => file_or_none_keys.push(lc),
            ConfigValueKind::DirOrNone => dir_or_none_keys.push(lc),
            ConfigValueKind::Enum(vals) => {
                let _ = writeln!(
                    enum_cases,
                    "            {lc}) compadd -- {} ;;",
                    vals.join(" ")
                );
            }
            _ => {}
        }
    }

    let mut arg_specs = String::new();
    for spec in OXSSHD_PUBLIC_OPTIONS {
        let rep = if spec.repeatable { "*" } else { "" };
        let desc = zsh_escape_desc(spec.description);
        let action = match spec.arg_kind {
            ServerArgKind::None => String::new(),
            ServerArgKind::FreeText(ph) => format!(":{}:", zsh_escape_desc(ph)),
            ServerArgKind::Enum(vals) => format!(":value:({})", vals.join(" ")),
            ServerArgKind::File => ":file:_files".to_owned(),
            ServerArgKind::Dir => ":directory:_files -/".to_owned(),
            ServerArgKind::ConfigOption => ":option:_oxsshd_config_option".to_owned(),
        };
        let takes_arg = !matches!(spec.arg_kind, ServerArgKind::None);
        match (spec.short, spec.long) {
            (Some(ch), Some(long)) => {
                let s_suffix = if takes_arg { "+" } else { "" };
                let l_suffix = if takes_arg { "=" } else { "" };
                let _ = writeln!(
                    arg_specs,
                    "        '(-{ch} --{long})'{{-{ch}{s_suffix},--{long}{l_suffix}}}'[{desc}]{action}' \\"
                );
            }
            (Some(ch), None) => {
                let s_suffix = if takes_arg { "+" } else { "" };
                let _ = writeln!(
                    arg_specs,
                    "        '{rep}-{ch}{s_suffix}[{desc}]{action}' \\"
                );
            }
            (None, Some(long)) => {
                let l_suffix = if takes_arg { "=" } else { "" };
                let _ = writeln!(
                    arg_specs,
                    "        '{rep}--{long}{l_suffix}[{desc}]{action}' \\"
                );
            }
            (None, None) => {}
        }
    }

    let _ = write!(
        out,
        include_str!("zsh.tmpl"),
        arg_specs = arg_specs,
        enum_cases = enum_cases,
        opt_descriptions = opt_descriptions,
        bool_keys = bool_keys.join("|"),
        file_keys = file_keys.join("|"),
        file_or_none_keys = file_or_none_keys.join("|"),
        dir_or_none_keys = dir_or_none_keys.join("|"),
    );

    out
}

pub(super) fn fish_escape_single(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

pub(super) fn generate_fish_completions() -> String {
    let mut out = String::with_capacity(8 * 1024);

    let mut opt_entries = String::new();
    let mut bool_keys = Vec::new();
    let mut file_keys = Vec::new();
    let mut file_or_none_keys = Vec::new();
    let mut dir_or_none_keys = Vec::new();
    let mut enum_cases = String::new();

    for spec in OXSSHD_CONFIG_OPTIONS {
        let desc = fish_escape_single(spec.description);
        let _ = writeln!(
            opt_entries,
            "        printf '%s%s=\\t%s\\n' \"$prefix\" '{}' '{desc}'",
            spec.name
        );
        let lc = spec.name.to_ascii_lowercase();
        match spec.value_kind {
            ConfigValueKind::Bool => bool_keys.push(lc),
            ConfigValueKind::File => file_keys.push(lc),
            ConfigValueKind::FileOrNone => file_or_none_keys.push(lc),
            ConfigValueKind::DirOrNone => dir_or_none_keys.push(lc),
            ConfigValueKind::Enum(vals) => {
                let _ = writeln!(
                    enum_cases,
                    "        case {lc}\n            for v in {}\n                printf '%s%s=%s\\n' \"$prefix\" \"$key\" \"$v\"\n            end",
                    vals.join(" ")
                );
            }
            _ => {}
        }
    }

    let mut flag_lines = String::new();
    for spec in OXSSHD_PUBLIC_OPTIONS {
        let desc = fish_escape_single(spec.description);
        let mut parts = vec!["complete -c oxsshd".to_owned()];
        if let Some(ch) = spec.short {
            parts.push(format!("-s {ch}"));
        }
        if let Some(long) = spec.long {
            parts.push(format!("-l {long}"));
        }
        match spec.arg_kind {
            ServerArgKind::None => {}
            ServerArgKind::FreeText(_) => parts.push("-x".to_owned()),
            ServerArgKind::Enum(vals) => parts.push(format!("-x -a '{}'", vals.join(" "))),
            ServerArgKind::File => parts.push("-r -F".to_owned()),
            ServerArgKind::Dir => parts.push("-x -a '(__fish_complete_directories)'".to_owned()),
            ServerArgKind::ConfigOption => {
                parts.push("-x -a '(__oxsshd_complete_option)'".to_owned())
            }
        }
        parts.push(format!("-d '{desc}'"));
        let _ = writeln!(flag_lines, "{}", parts.join(" "));
    }

    let _ = write!(
        out,
        include_str!("fish.tmpl"),
        enum_cases = enum_cases,
        flag_lines = flag_lines,
        opt_entries = opt_entries,
        bool_keys = bool_keys.join(" "),
        file_keys = file_keys.join(" "),
        file_or_none_keys = file_or_none_keys.join(" "),
        dir_or_none_keys = dir_or_none_keys.join(" "),
    );

    out
}
