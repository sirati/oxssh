use super::*;

pub(super) fn generate_bash_completions() -> String {
    let mut out = String::with_capacity(16 * 1024);

    let long_flags = PUBLIC_LONG_OPTIONS
        .iter()
        .map(|o| format!("--{}", o.name))
        .collect::<Vec<_>>()
        .join(" ");

    let short_flags = PUBLIC_SHORT_OPTIONS
        .iter()
        .map(|o| format!("-{}", o.flag))
        .collect::<Vec<_>>()
        .join(" ");

    let req_long_opts = PUBLIC_LONG_OPTIONS
        .iter()
        .filter(|o| !matches!(o.arg_kind, ArgKind::None) && !o.optional_arg)
        .map(|o| format!("--{}", o.name))
        .collect::<Vec<_>>()
        .join("|");

    let opt_arg_long_opts = PUBLIC_LONG_OPTIONS
        .iter()
        .filter(|o| o.optional_arg)
        .map(|o| format!("--{}", o.name))
        .collect::<Vec<_>>()
        .join("|");

    let arg_short_chars: String = PUBLIC_SHORT_OPTIONS
        .iter()
        .filter(|o| !matches!(o.arg_kind, ArgKind::None))
        .map(|o| o.flag)
        .collect();

    let ciphers = supported_ciphers_str();
    let macs = supported_macs_str();
    let kex = supported_kex_str();
    let keys = supported_keys_str();
    let ctl_cmds = CONTROL_COMMANDS.join(" ");
    let query_opts = QUERY_OPTIONS.join(" ");
    let shell_init_targets = SHELL_INIT_TARGETS.join(" ");

    let mut opt_key_pairs = String::new();
    for spec in CLIENT_CONFIG_OPTIONS {
        let _ = writeln!(
            opt_key_pairs,
            "        '{}:{}'",
            spec.name.to_ascii_lowercase(),
            spec.name
        );
    }

    // Group `-o` value completion cases cleanly by value kind.
    let mut bool_keys = Vec::new();
    let mut file_keys = Vec::new();
    let mut file_or_none_keys = Vec::new();
    let mut host_keys = Vec::new();
    let mut host_or_none_keys = Vec::new();
    let mut cipher_keys = Vec::new();
    let mut mac_keys = Vec::new();
    let mut kex_keys = Vec::new();
    let mut key_alg_keys = Vec::new();
    let mut enum_cases = String::new();
    let mut values_or_file_cases = String::new();

    for spec in CLIENT_CONFIG_OPTIONS {
        let lc = spec.name.to_ascii_lowercase();
        match spec.value_kind {
            ConfigValueKind::Bool => bool_keys.push(lc),
            ConfigValueKind::File => file_keys.push(lc),
            ConfigValueKind::FileOrNone | ConfigValueKind::DirOrNone => file_or_none_keys.push(lc),
            ConfigValueKind::Host => host_keys.push(lc),
            ConfigValueKind::HostOrNone => host_or_none_keys.push(lc),
            ConfigValueKind::Ciphers => cipher_keys.push(lc),
            ConfigValueKind::Macs => mac_keys.push(lc),
            ConfigValueKind::KexAlgorithms => kex_keys.push(lc),
            ConfigValueKind::KeyAlgorithms => key_alg_keys.push(lc),
            ConfigValueKind::Enum(vals) => {
                let _ = writeln!(
                    enum_cases,
                    "        {lc}) _oxssh_reply_words \"$val\" \"$reply_prefix\" {} ;;",
                    vals.join(" ")
                );
            }
            ConfigValueKind::ValuesOrFile(vals) => {
                let _ = writeln!(
                    values_or_file_cases,
                    "        {lc}) _oxssh_reply_words \"$val\" \"$reply_prefix\" {}; _oxssh_complete_files \"$val\" \"$reply_prefix\" ;;",
                    vals.join(" ")
                );
            }
            ConfigValueKind::FreeText => {}
        }
    }

    // Build long-option value completion cases.
    let mut long_val_cases = String::new();
    for spec in PUBLIC_LONG_OPTIONS {
        match spec.arg_kind {
            ArgKind::Enum(vals) => {
                let _ = writeln!(
                    long_val_cases,
                    "        --{}) _oxssh_reply_words \"$val\" \"$reply_prefix\" {} ;;",
                    spec.name,
                    vals.join(" ")
                );
            }
            ArgKind::Host => {
                let _ = writeln!(
                    long_val_cases,
                    "        --{}) _oxssh_complete_user_host \"$val\" \"$reply_prefix\" \"$cfg_file\" ;;",
                    spec.name
                );
            }
            ArgKind::File => {
                let _ = writeln!(
                    long_val_cases,
                    "        --{}) _oxssh_complete_files \"$val\" \"$reply_prefix\" ;;",
                    spec.name
                );
            }
            ArgKind::FileOrNone => {
                let _ = writeln!(
                    long_val_cases,
                    "        --{}) _oxssh_reply_words \"$val\" \"$reply_prefix\" none; _oxssh_complete_files \"$val\" \"$reply_prefix\" ;;",
                    spec.name
                );
            }
            ArgKind::None
            | ArgKind::FreeText(_)
            | ArgKind::JumpHosts
            | ArgKind::ConfigOption
            | ArgKind::Ciphers
            | ArgKind::Macs => {}
        }
    }

    let _ = write!(
        out,
        concat!(include_str!("bash_helpers.tmpl"), "\n", include_str!("bash.tmpl")),
        keys = keys,
        arg_short_chars = arg_short_chars,
        ciphers = ciphers,
        ctl_cmds = ctl_cmds,
        enum_cases = enum_cases,
        kex = kex,
        long_flags = long_flags,
        long_val_cases = long_val_cases,
        macs = macs,
        opt_arg_long_opts = opt_arg_long_opts,
        opt_key_pairs = opt_key_pairs,
        query_opts = query_opts,
        req_long_opts = req_long_opts,
        shell_init_targets = shell_init_targets,
        short_flags = short_flags,
        values_or_file_cases = values_or_file_cases,
        bool_keys = bool_keys.join("|"),
        file_keys = file_keys.join("|"),
        file_or_none_keys = file_or_none_keys.join("|"),
        host_keys = host_keys.join("|"),
        host_or_none_keys = host_or_none_keys.join("|"),
        cipher_keys = cipher_keys.join("|"),
        mac_keys = mac_keys.join("|"),
        kex_keys = kex_keys.join("|"),
        key_alg_keys = key_alg_keys.join("|"),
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
