use super::*;

pub(super) fn generate_fish_completions() -> String {
    let mut out = String::with_capacity(20 * 1024);

    let ciphers = supported_ciphers_str();
    let macs = supported_macs_str();
    let kex = supported_kex_str();
    let keys = supported_keys_str();

    let mut opt_entries = String::new();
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
                    "        case {lc}\n            for v in {}\n                printf '%s%s=%s\\n' \"$prefix\" \"$key\" \"$v\"\n            end",
                    vals.join(" ")
                );
            }
            ConfigValueKind::ValuesOrFile(vals) => {
                let _ = writeln!(
                    values_or_file_cases,
                    "        case {lc}\n            for v in {}\n                printf '%s%s=%s\\n' \"$prefix\" \"$key\" \"$v\"\n            end\n            for p in (__fish_complete_path \"$val\")\n                printf '%s%s=%s\\n' \"$prefix\" \"$key\" \"$p\"\n            end",
                    vals.join(" ")
                );
            }
            ConfigValueKind::FreeText => {}
        }
    }

    let req_long_tokens = PUBLIC_LONG_OPTIONS
        .iter()
        .filter(|o| !matches!(o.arg_kind, ArgKind::None) && !o.optional_arg)
        .map(|o| format!("--{}", o.name))
        .collect::<Vec<_>>()
        .join(" ");

    let arg_short_tokens = PUBLIC_SHORT_OPTIONS
        .iter()
        .filter(|o| !matches!(o.arg_kind, ArgKind::None))
        .map(|o| format!("-{}", o.flag))
        .collect::<Vec<_>>()
        .join(" ");

    let mut flag_lines = String::new();
    for spec in PUBLIC_SHORT_OPTIONS {
        let desc = fish_escape_single(spec.description);
        let line = match spec.arg_kind {
            ArgKind::None => format!("complete -c oxssh -s {} -d '{desc}'", spec.flag),
            ArgKind::FreeText(_) => format!("complete -c oxssh -s {} -x -d '{desc}'", spec.flag),
            ArgKind::Enum(vals) => format!(
                "complete -c oxssh -s {} -x -a '{}' -d '{desc}'",
                spec.flag,
                vals.join(" ")
            ),
            ArgKind::File => format!("complete -c oxssh -s {} -r -F -d '{desc}'", spec.flag),
            ArgKind::FileOrNone => format!(
                "complete -c oxssh -s {} -r -F -a 'none' -d '{desc}'",
                spec.flag
            ),
            ArgKind::Host => format!(
                "complete -c oxssh -s {} -x -a '(__oxssh_complete_hosts)' -d '{desc}'",
                spec.flag
            ),
            ArgKind::JumpHosts => format!(
                "complete -c oxssh -s {} -x -a '(__oxssh_complete_jump_hosts)' -d '{desc}'",
                spec.flag
            ),
            ArgKind::ConfigOption => format!(
                "complete -c oxssh -s {} -x -a '(__oxssh_complete_option)' -d '{desc}'",
                spec.flag
            ),
            ArgKind::Ciphers => format!(
                "complete -c oxssh -s {} -x -a '{ciphers}' -d '{desc}'",
                spec.flag
            ),
            ArgKind::Macs => format!(
                "complete -c oxssh -s {} -x -a '{macs}' -d '{desc}'",
                spec.flag
            ),
        };
        let _ = writeln!(flag_lines, "{line}");
    }

    for spec in PUBLIC_LONG_OPTIONS {
        let desc = fish_escape_single(spec.description);
        let line = match spec.arg_kind {
            ArgKind::None => format!("complete -c oxssh -l {} -d '{desc}'", spec.name),
            ArgKind::FreeText(_) => format!("complete -c oxssh -l {} -x -d '{desc}'", spec.name),
            ArgKind::Enum(vals) => format!(
                "complete -c oxssh -l {} -x -a '{}' -d '{desc}'",
                spec.name,
                vals.join(" ")
            ),
            ArgKind::File => format!("complete -c oxssh -l {} -r -F -d '{desc}'", spec.name),
            ArgKind::FileOrNone => format!(
                "complete -c oxssh -l {} -r -F -a 'none' -d '{desc}'",
                spec.name
            ),
            ArgKind::Host => format!(
                "complete -c oxssh -l {} -x -a '(__oxssh_complete_hosts)' -d '{desc}'",
                spec.name
            ),
            ArgKind::JumpHosts => format!(
                "complete -c oxssh -l {} -x -a '(__oxssh_complete_jump_hosts)' -d '{desc}'",
                spec.name
            ),
            ArgKind::ConfigOption => format!(
                "complete -c oxssh -l {} -x -a '(__oxssh_complete_option)' -d '{desc}'",
                spec.name
            ),
            ArgKind::Ciphers => format!(
                "complete -c oxssh -l {} -x -a '{ciphers}' -d '{desc}'",
                spec.name
            ),
            ArgKind::Macs => format!(
                "complete -c oxssh -l {} -x -a '{macs}' -d '{desc}'",
                spec.name
            ),
        };
        let _ = writeln!(flag_lines, "{line}");
    }

    let _ = write!(
        out,
        include_str!("fish.tmpl"),
        keys = keys,
        arg_short_tokens = arg_short_tokens,
        ciphers = ciphers,
        enum_cases = enum_cases,
        flag_lines = flag_lines,
        kex = kex,
        macs = macs,
        opt_entries = opt_entries,
        req_long_tokens = req_long_tokens,
        values_or_file_cases = values_or_file_cases,
        bool_keys = bool_keys.join(" "),
        file_keys = file_keys.join(" "),
        file_or_none_keys = file_or_none_keys.join(" "),
        host_keys = host_keys.join(" "),
        host_or_none_keys = host_or_none_keys.join(" "),
        cipher_keys = cipher_keys.join(" "),
        mac_keys = mac_keys.join(" "),
        kex_keys = kex_keys.join(" "),
        key_alg_keys = key_alg_keys.join(" "),
        shell_init_targets = SHELL_INIT_TARGETS.join(" "),
    );

    out
}
