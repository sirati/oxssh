use super::*;

pub(super) fn generate_zsh_completions() -> String {
    let mut out = String::with_capacity(20 * 1024);

    let ciphers = supported_ciphers_str();
    let macs = supported_macs_str();
    let kex = supported_kex_str();
    let keys = supported_keys_str();

    let mut opt_descriptions = String::new();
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
                    "            {lc}) compadd -- {} ;;",
                    vals.join(" ")
                );
            }
            ConfigValueKind::ValuesOrFile(vals) => {
                let _ = writeln!(
                    values_or_file_cases,
                    "            {lc}) _alternative 'values:value:({})' 'files:file:_files' ;;",
                    vals.join(" ")
                );
            }
            ConfigValueKind::FreeText => {}
        }
    }

    let mut arg_specs = String::new();
    for spec in PUBLIC_SHORT_OPTIONS {
        let rep = if spec.repeatable { "*" } else { "" };
        let desc = zsh_escape_desc(spec.description);
        let entry = match spec.arg_kind {
            ArgKind::None => format!("'{rep}-{}[{desc}]'", spec.flag),
            ArgKind::FreeText(ph) => {
                format!("'{rep}-{}+[{desc}]:{}:'", spec.flag, zsh_escape_desc(ph))
            }
            ArgKind::Enum(vals) => {
                format!("'{rep}-{}+[{desc}]:value:({})'", spec.flag, vals.join(" "))
            }
            ArgKind::File => format!("'{rep}-{}+[{desc}]:file:_files'", spec.flag),
            ArgKind::FileOrNone => {
                format!(
                    "'{rep}-{}+[{desc}]:file:_alternative \"none:none:(none)\" \"files:file:_files\"'",
                    spec.flag
                )
            }
            ArgKind::Host => format!("'{rep}-{}+[{desc}]:host:_oxssh_hosts'", spec.flag),
            ArgKind::JumpHosts => {
                format!("'{rep}-{}+[{desc}]:jump host:_oxssh_jump_hosts'", spec.flag)
            }
            ArgKind::ConfigOption => {
                format!("'{rep}-{}+[{desc}]:option:_oxssh_config_option'", spec.flag)
            }
            ArgKind::Ciphers => format!("'{rep}-{}+[{desc}]:cipher:({ciphers})'", spec.flag),
            ArgKind::Macs => format!("'{rep}-{}+[{desc}]:mac:({macs})'", spec.flag),
        };
        let _ = writeln!(arg_specs, "        {entry} \\");
    }

    for spec in PUBLIC_LONG_OPTIONS {
        let rep = if spec.repeatable { "*" } else { "" };
        let desc = zsh_escape_desc(spec.description);
        let entry = match spec.arg_kind {
            ArgKind::None => format!("'{rep}--{}[{desc}]'", spec.name),
            ArgKind::FreeText(ph) => {
                format!("'{rep}--{}=[{desc}]:{}:'", spec.name, zsh_escape_desc(ph))
            }
            ArgKind::Enum(vals) => {
                let colons = if spec.optional_arg { "::" } else { ":" };
                format!(
                    "'{rep}--{}=[{desc}]{colons}mode:({})'",
                    spec.name,
                    vals.join(" ")
                )
            }
            ArgKind::File => format!("'{rep}--{}=[{desc}]:file:_files'", spec.name),
            ArgKind::FileOrNone => {
                format!(
                    "'{rep}--{}=[{desc}]:file:_alternative \"none:none:(none)\" \"files:file:_files\"'",
                    spec.name
                )
            }
            ArgKind::Host => format!("'{rep}--{}=[{desc}]:host:_oxssh_hosts'", spec.name),
            ArgKind::JumpHosts => {
                format!(
                    "'{rep}--{}=[{desc}]:jump host:_oxssh_jump_hosts'",
                    spec.name
                )
            }
            ArgKind::ConfigOption => {
                format!(
                    "'{rep}--{}=[{desc}]:option:_oxssh_config_option'",
                    spec.name
                )
            }
            ArgKind::Ciphers => format!("'{rep}--{}=[{desc}]:cipher:({ciphers})'", spec.name),
            ArgKind::Macs => format!("'{rep}--{}=[{desc}]:mac:({macs})'", spec.name),
        };
        let _ = writeln!(arg_specs, "        {entry} \\");
    }

    let _ = write!(
        out,
        include_str!("zsh.tmpl"),
        keys = keys,
        arg_specs = arg_specs,
        ciphers = ciphers,
        enum_cases = enum_cases,
        kex = kex,
        macs = macs,
        opt_descriptions = opt_descriptions,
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
        shell_init_targets = SHELL_INIT_TARGETS.join(" "),
    );

    out
}

pub(super) fn fish_escape_single(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}
