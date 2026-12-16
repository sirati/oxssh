//! Single-source-of-truth shell completions (Bash, Zsh, Fish) for `oxsshd`.
//!
//! All public CLI flags and `-o` server directives are verified directly against
//! `OxsshdCli::command()` (clap reflection) and `apply_cli_option` in `cli.rs`.
//!
//! Zero locks, zero `unsafe` code.

use std::fmt::Write as _;

use oxssh_config::{ConfigOptionSpec, ConfigValueKind};

use crate::cli::CompletionShell;

/// Argument completion category for an `oxsshd` CLI flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerArgKind {
    None,
    FreeText(&'static str),
    Enum(&'static [&'static str]),
    File,
    Dir,
    ConfigOption,
}

/// Declarative specification for a public `oxsshd` CLI option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerOptionSpec {
    pub short: Option<char>,
    pub long: Option<&'static str>,
    pub arg_kind: ServerArgKind,
    pub repeatable: bool,
    pub description: &'static str,
}

/// Supported `--completions` shell names.
pub const SERVER_COMPLETION_SHELLS: &[&str] = &["bash", "zsh", "fish"];

/// Authoritative table of all public `oxsshd` CLI options (excludes hidden internal roles).
pub const OXSSHD_PUBLIC_OPTIONS: &[ServerOptionSpec] = &[
    ServerOptionSpec {
        short: None,
        long: Some("help"),
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Print help information and exit",
    },
    ServerOptionSpec {
        short: Some('V'),
        long: Some("version"),
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Print version information and exit",
    },
    ServerOptionSpec {
        short: Some('f'),
        long: None,
        arg_kind: ServerArgKind::File,
        repeatable: false,
        description: "Path to server configuration file",
    },
    ServerOptionSpec {
        short: Some('p'),
        long: None,
        arg_kind: ServerArgKind::FreeText("PORT"),
        repeatable: true,
        description: "Port(s) to listen on",
    },
    ServerOptionSpec {
        short: Some('D'),
        long: None,
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Run in foreground without daemonizing",
    },
    ServerOptionSpec {
        short: Some('e'),
        long: None,
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Write diagnostic logs to standard error",
    },
    ServerOptionSpec {
        short: Some('d'),
        long: None,
        arg_kind: ServerArgKind::None,
        repeatable: true,
        description: "Debug mode / increase log verbosity",
    },
    ServerOptionSpec {
        short: Some('v'),
        long: None,
        arg_kind: ServerArgKind::None,
        repeatable: true,
        description: "Increase log verbosity",
    },
    ServerOptionSpec {
        short: Some('t'),
        long: None,
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Test configuration validity and host keys, then exit",
    },
    ServerOptionSpec {
        short: Some('T'),
        long: None,
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Extended test mode: dump effective configuration and exit",
    },
    ServerOptionSpec {
        short: Some('C'),
        long: None,
        arg_kind: ServerArgKind::FreeText("CONNECTION_SPEC"),
        repeatable: false,
        description: "Connection parameters for -T (user=...,addr=...,group=...)",
    },
    ServerOptionSpec {
        short: Some('h'),
        long: None,
        arg_kind: ServerArgKind::File,
        repeatable: true,
        description: "Host private key file(s)",
    },
    ServerOptionSpec {
        short: Some('o'),
        long: None,
        arg_kind: ServerArgKind::ConfigOption,
        repeatable: true,
        description: "OpenSSH-style Option=Value configuration override",
    },
    ServerOptionSpec {
        short: None,
        long: Some("single-user"),
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Run unprivileged for the current user only",
    },
    ServerOptionSpec {
        short: None,
        long: Some("no-privsep"),
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Run in-process without two-process privilege separation",
    },
    ServerOptionSpec {
        short: None,
        long: Some("udp-only"),
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Listen on UDP (QUIC oxssh/1 + h3) only",
    },
    ServerOptionSpec {
        short: None,
        long: Some("tcp-only"),
        arg_kind: ServerArgKind::None,
        repeatable: false,
        description: "Listen on TCP (SSH-2.0 + QMUX) only",
    },
    ServerOptionSpec {
        short: None,
        long: Some("data-dir"),
        arg_kind: ServerArgKind::Dir,
        repeatable: false,
        description: "Directory for persistent server state",
    },
    ServerOptionSpec {
        short: None,
        long: Some("sessions-dir"),
        arg_kind: ServerArgKind::Dir,
        repeatable: false,
        description: "Directory for detached per-session IPC sockets",
    },
    ServerOptionSpec {
        short: None,
        long: Some("completions"),
        arg_kind: ServerArgKind::Enum(SERVER_COMPLETION_SHELLS),
        repeatable: false,
        description: "Emit shell completion script to stdout and exit",
    },
];

/// Authoritative table of all `oxsshd -o` server configuration directives.
pub const OXSSHD_CONFIG_OPTIONS: &[ConfigOptionSpec] = &[
    ConfigOptionSpec { name: "AcceptEnv", value_kind: ConfigValueKind::FreeText, description: "Client environment variable patterns to accept", is_compat: false },
    ConfigOptionSpec { name: "AllowAgentForwarding", value_kind: ConfigValueKind::Bool, description: "Allow SSH agent forwarding", is_compat: false },
    ConfigOptionSpec { name: "AllowGroups", value_kind: ConfigValueKind::FreeText, description: "Group pattern allowlist", is_compat: false },
    ConfigOptionSpec { name: "AllowStreamLocalForwarding", value_kind: ConfigValueKind::Enum(&["yes", "no", "local", "remote"]), description: "Unix domain socket forwarding policy", is_compat: false },
    ConfigOptionSpec { name: "AllowTcpForwarding", value_kind: ConfigValueKind::Enum(&["yes", "no", "local", "remote"]), description: "TCP port forwarding policy", is_compat: false },
    ConfigOptionSpec { name: "AllowUdpForwarding", value_kind: ConfigValueKind::Enum(&["yes", "no", "local", "remote"]), description: "UDP port forwarding policy", is_compat: false },
    ConfigOptionSpec { name: "AllowUsers", value_kind: ConfigValueKind::FreeText, description: "User pattern allowlist", is_compat: false },
    ConfigOptionSpec { name: "AuthorizedKeysCommand", value_kind: ConfigValueKind::FileOrNone, description: "Program used to fetch authorized public keys", is_compat: false },
    ConfigOptionSpec { name: "AuthorizedKeysCommandUser", value_kind: ConfigValueKind::FreeText, description: "User to run AuthorizedKeysCommand as", is_compat: false },
    ConfigOptionSpec { name: "AuthorizedKeysFile", value_kind: ConfigValueKind::FileOrNone, description: "Authorized public keys file path(s)", is_compat: false },
    ConfigOptionSpec { name: "Banner", value_kind: ConfigValueKind::FileOrNone, description: "Pre-authentication banner file path", is_compat: false },
    ConfigOptionSpec { name: "ChallengeResponseAuthentication", value_kind: ConfigValueKind::Bool, description: "Alias for KbdInteractiveAuthentication", is_compat: false },
    ConfigOptionSpec { name: "ChrootDirectory", value_kind: ConfigValueKind::DirOrNone, description: "Directory to chroot into after authentication", is_compat: false },
    ConfigOptionSpec { name: "DenyGroups", value_kind: ConfigValueKind::FreeText, description: "Group pattern denylist", is_compat: false },
    ConfigOptionSpec { name: "DenyUsers", value_kind: ConfigValueKind::FreeText, description: "User pattern denylist", is_compat: false },
    ConfigOptionSpec { name: "DisableForwarding", value_kind: ConfigValueKind::Bool, description: "Disable all forwarding features", is_compat: false },
    ConfigOptionSpec { name: "ForceCommand", value_kind: ConfigValueKind::FreeText, description: "Force execution of a specific command", is_compat: false },
    ConfigOptionSpec { name: "GatewayPorts", value_kind: ConfigValueKind::Enum(&["no", "yes", "clientspecified"]), description: "Allow remote hosts to connect to forwarded ports", is_compat: false },
    ConfigOptionSpec { name: "HostCertificate", value_kind: ConfigValueKind::File, description: "Server host certificate file", is_compat: false },
    ConfigOptionSpec { name: "HostKey", value_kind: ConfigValueKind::File, description: "Server private host key file", is_compat: false },
    ConfigOptionSpec { name: "KbdInteractiveAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow keyboard-interactive authentication", is_compat: false },
    ConfigOptionSpec { name: "ListenAddress", value_kind: ConfigValueKind::FreeText, description: "Local socket address to listen on", is_compat: false },
    ConfigOptionSpec { name: "LoginGraceTime", value_kind: ConfigValueKind::FreeText, description: "Disconnect timeout for unauthenticated clients", is_compat: false },
    ConfigOptionSpec { name: "MaxAuthTries", value_kind: ConfigValueKind::FreeText, description: "Maximum authentication attempts per connection", is_compat: false },
    ConfigOptionSpec { name: "MaxConnections", value_kind: ConfigValueKind::FreeText, description: "Maximum concurrent connections", is_compat: false },
    ConfigOptionSpec { name: "MaxSessions", value_kind: ConfigValueKind::FreeText, description: "Maximum multiplexed sessions per connection", is_compat: false },
    ConfigOptionSpec { name: "MaxStartups", value_kind: ConfigValueKind::FreeText, description: "Max concurrent unauthenticated connections (start:rate:full)", is_compat: false },
    ConfigOptionSpec { name: "PasswordAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow password authentication", is_compat: false },
    ConfigOptionSpec { name: "PerSourceMaxStartups", value_kind: ConfigValueKind::FreeText, description: "Max concurrent unauthenticated connections per source IP", is_compat: false },
    ConfigOptionSpec { name: "PerSourcePenalties", value_kind: ConfigValueKind::FreeText, description: "Adaptive per-source penalty settings", is_compat: false },
    ConfigOptionSpec { name: "PerSourcePenaltyExemptList", value_kind: ConfigValueKind::FreeText, description: "CIDR list exempt from per-source penalties", is_compat: false },
    ConfigOptionSpec { name: "PermitListen", value_kind: ConfigValueKind::FreeText, description: "Allowed remote port forwarding listen addresses", is_compat: false },
    ConfigOptionSpec { name: "PermitOpen", value_kind: ConfigValueKind::FreeText, description: "Allowed TCP port forwarding destinations", is_compat: false },
    ConfigOptionSpec { name: "PermitRootLogin", value_kind: ConfigValueKind::Enum(&["yes", "no", "prohibit-password", "forced-commands-only"]), description: "Whether root login is permitted", is_compat: false },
    ConfigOptionSpec { name: "PermitTTY", value_kind: ConfigValueKind::Bool, description: "Allow pseudo-terminal allocation", is_compat: false },
    ConfigOptionSpec { name: "PermitTunnel", value_kind: ConfigValueKind::Enum(&["no", "yes", "point-to-point", "ethernet"]), description: "TUN/TAP device forwarding policy", is_compat: false },
    ConfigOptionSpec { name: "Port", value_kind: ConfigValueKind::FreeText, description: "Port number to listen on", is_compat: false },
    ConfigOptionSpec { name: "PrintMotd", value_kind: ConfigValueKind::Bool, description: "Print /etc/motd on interactive login", is_compat: false },
    ConfigOptionSpec { name: "PrivsepUser", value_kind: ConfigValueKind::FreeText, description: "Unprivileged user for privilege separation", is_compat: false },
    ConfigOptionSpec { name: "PubkeyAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow public-key authentication", is_compat: false },
    ConfigOptionSpec { name: "RequirePostQuantum", value_kind: ConfigValueKind::Bool, description: "Require post-quantum hybrid key exchange", is_compat: false },
    ConfigOptionSpec { name: "RevokedKeys", value_kind: ConfigValueKind::FileOrNone, description: "Key revocation list (KRL) file", is_compat: false },
    ConfigOptionSpec { name: "SessionTimeout", value_kind: ConfigValueKind::FreeText, description: "Idle timeout for detached persistent sessions", is_compat: false },
    ConfigOptionSpec { name: "SetEnv", value_kind: ConfigValueKind::FreeText, description: "Environment variables set for authenticated sessions", is_compat: false },
    ConfigOptionSpec { name: "Ssh3Enabled", value_kind: ConfigValueKind::Bool, description: "Enable SSH3 over HTTP/3 listener", is_compat: false },
    ConfigOptionSpec { name: "Ssh3UrlPath", value_kind: ConfigValueKind::FreeText, description: "SSH3 HTTP/3 endpoint URL path", is_compat: false },
    ConfigOptionSpec { name: "Subsystem", value_kind: ConfigValueKind::FreeText, description: "Configure external subsystem (e.g. sftp)", is_compat: false },
    ConfigOptionSpec { name: "TcpEnabled", value_kind: ConfigValueKind::Bool, description: "Enable SSHv2 and QMUX listener on TCP", is_compat: false },
    ConfigOptionSpec { name: "TrustedUserCAKeys", value_kind: ConfigValueKind::FileOrNone, description: "Trusted user CA public keys file", is_compat: false },
    ConfigOptionSpec { name: "UdpEnabled", value_kind: ConfigValueKind::Bool, description: "Enable native OxSSH QUIC listener on UDP", is_compat: false },
    ConfigOptionSpec { name: "UsePAM", value_kind: ConfigValueKind::Bool, description: "Enable PAM authentication/session interface", is_compat: false },
    ConfigOptionSpec { name: "X11DisplayOffset", value_kind: ConfigValueKind::FreeText, description: "First display number available for X11 forwarding", is_compat: false },
    ConfigOptionSpec { name: "X11Forwarding", value_kind: ConfigValueKind::Bool, description: "Allow X11 forwarding", is_compat: false },
    ConfigOptionSpec { name: "X11UseLocalhost", value_kind: ConfigValueKind::Bool, description: "Bind X11 forwarding server to loopback only", is_compat: false },
];

/// Generate a complete shell completion script for `oxsshd` for the requested shell.
#[must_use]
pub fn generate_server_completions(shell: CompletionShell) -> String {
    match shell {
        CompletionShell::Bash => generate_bash_completions(),
        CompletionShell::Zsh => generate_zsh_completions(),
        CompletionShell::Fish => generate_fish_completions(),
    }
}

fn generate_bash_completions() -> String {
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
        r#"# Bash completion for oxsshd (generated by `oxsshd --completions bash`)
# Self-contained (no bash-completion dependency); compatible with Bash 3.2+.

_oxsshd_reply_words() {{
    local cur="$1"
    local prefix="$2"
    shift 2
    local w
    for w in "$@"; do
        case "$w" in
            "$cur"*) COMPREPLY+=("${{prefix}}${{w}}") ;;
        esac
    done
}}

_oxsshd_complete_files() {{
    local cur="$1"
    local prefix="$2"
    local item
    compopt -o filenames 2>/dev/null || true
    while IFS= read -r item; do
        [ -n "$item" ] && COMPREPLY+=("${{prefix}}${{item}}")
    done < <(compgen -f -- "$cur")
}}

_oxsshd_complete_dirs() {{
    local cur="$1"
    local prefix="$2"
    local item
    compopt -o filenames 2>/dev/null || true
    while IFS= read -r item; do
        [ -n "$item" ] && COMPREPLY+=("${{prefix}}${{item}}")
    done < <(compgen -d -- "$cur")
}}

_oxsshd_complete_opt_key() {{
    local cur="$1"
    local attached_prefix="$2"
    local cur_lc pair opt_lc opt_canon
    cur_lc="$(printf '%s' "$cur" | tr '[:upper:]' '[:lower:]')"
    compopt -o nospace 2>/dev/null || true
    local pairs=(
{opt_key_pairs}    )
    for pair in "${{pairs[@]}}"; do
        opt_lc="${{pair%%:*}}"
        opt_canon="${{pair#*:}}"
        case "$opt_lc" in
            "$cur_lc"*) COMPREPLY+=("${{attached_prefix}}${{opt_canon}}=") ;;
        esac
    done
}}

_oxsshd_complete_opt_val() {{
    local key="$1"
    local val="$2"
    local reply_prefix="$3"
    local key_lc
    key_lc="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')"
    case "$key_lc" in
        {bool_keys}) _oxsshd_reply_words "$val" "$reply_prefix" yes no ;;
{enum_cases}        {file_keys}) _oxsshd_complete_files "$val" "$reply_prefix" ;;
        {file_or_none_keys}) _oxsshd_reply_words "$val" "$reply_prefix" none; _oxsshd_complete_files "$val" "$reply_prefix" ;;
        {dir_or_none_keys}) _oxsshd_reply_words "$val" "$reply_prefix" none; _oxsshd_complete_dirs "$val" "$reply_prefix" ;;
    esac
}}

_oxsshd_complete_long_val() {{
    local opt="$1"
    local val="$2"
    local reply_prefix="$3"
    case "$opt" in
        --data-dir|--sessions-dir) _oxsshd_complete_dirs "$val" "$reply_prefix" ;;
        --completions) _oxsshd_reply_words "$val" "$reply_prefix" {shells} ;;
    esac
}}

_oxsshd_complete() {{
    COMPREPLY=()
    local cword="$COMP_CWORD"
    local cur="${{COMP_WORDS[cword]:-}}"
    local prev="" prev2="" prev3=""
    [ "$cword" -ge 1 ] && prev="${{COMP_WORDS[cword - 1]:-}}"
    [ "$cword" -ge 2 ] && prev2="${{COMP_WORDS[cword - 2]:-}}"
    [ "$cword" -ge 3 ] && prev3="${{COMP_WORDS[cword - 3]:-}}"

    # 1. Bash split on '=' (`--opt = val`, `-o Key = val`, `-oKey = val`)
    if [ "$prev" = "=" ]; then
        case "$prev2" in
            --*)
                _oxsshd_complete_long_val "$prev2" "$cur" ""
                return 0
                ;;
            -o?*)
                _oxsshd_complete_opt_val "${{prev2#-o}}" "$cur" ""
                return 0
                ;;
        esac
        if [ "$prev3" = "-o" ]; then
            _oxsshd_complete_opt_val "$prev2" "$cur" ""
            return 0
        fi
    fi

    # 2. Unsplit '=' in current word (`--opt=val`, `-o Key=val`, `-oKey=val`)
    case "$cur" in
        --*=*)
            local eq_prefix=""
            case "${{COMP_WORDBREAKS:-=}}" in
                *=*) eq_prefix="" ;;
                *) eq_prefix="${{cur%%=*}}=" ;;
            esac
            _oxsshd_complete_long_val "${{cur%%=*}}" "${{cur#*=}}" "$eq_prefix"
            return 0
            ;;
        -o?*=*)
            local body="${{cur#-o}}" eq_prefix=""
            case "${{COMP_WORDBREAKS:-=}}" in
                *=*) eq_prefix="" ;;
                *) eq_prefix="${{cur%%=*}}=" ;;
            esac
            _oxsshd_complete_opt_val "${{body%%=*}}" "${{body#*=}}" "$eq_prefix"
            return 0
            ;;
        *=*)
            if [ "$prev" = "-o" ]; then
                local eq_prefix=""
                case "${{COMP_WORDBREAKS:-=}}" in
                    *=*) eq_prefix="" ;;
                    *) eq_prefix="${{cur%%=*}}=" ;;
                esac
                _oxsshd_complete_opt_val "${{cur%%=*}}" "${{cur#*=}}" "$eq_prefix"
                return 0
            fi
            ;;
    esac

    # 3. Previous option expecting an argument
    case "$prev" in
        --data-dir|--sessions-dir|--completions)
            _oxsshd_complete_long_val "$prev" "$cur" ""
            return 0
            ;;
        -f|-h)
            _oxsshd_complete_files "$cur" ""
            return 0
            ;;
        -o)
            _oxsshd_complete_opt_key "$cur" ""
            return 0
            ;;
        -p|-C)
            return 0
            ;;
    esac

    # 4. Attached short options (`-oPermit`, `-f/etc/...`, `-h/etc/...`)
    case "$cur" in
        -o?*) _oxsshd_complete_opt_key "${{cur#-o}}" "-o"; return 0 ;;
        -f?*) _oxsshd_complete_files "${{cur#-f}}" "-f"; return 0 ;;
        -h?*) _oxsshd_complete_files "${{cur#-h}}" "-h"; return 0 ;;
    esac

    # 5. Flag completion
    case "$cur" in
        --*)
            _oxsshd_reply_words "$cur" "" {long_flags}
            return 0
            ;;
        *)
            _oxsshd_reply_words "$cur" "" {short_flags} {long_flags}
            return 0
            ;;
    esac
}}

if type complete >/dev/null 2>&1; then
    complete -F _oxsshd_complete oxsshd
fi
"#,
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

fn zsh_escape_desc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace(':', "\\:")
}

fn generate_zsh_completions() -> String {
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
        r#"#compdef oxsshd
# Zsh completion for oxsshd (generated by `oxsshd --completions zsh`)

_oxsshd_config_option() {{
    if compset -P '*='; then
        local key="${{IPREFIX%=}}"
        key="${{key#-o}}"
        case "${{key:l}}" in
            {bool_keys}) compadd -- yes no ;;
{enum_cases}            {file_keys}) _files ;;
            {file_or_none_keys}) _alternative 'none:none:(none)' 'files:file:_files' ;;
            {dir_or_none_keys}) _alternative 'none:none:(none)' 'dirs:directory:_files -/' ;;
        esac
        return
    fi

    local -a opts
    opts=(
{opt_descriptions}    )
    _describe -t sshd-options 'server configuration option' opts -S '='
}}

_oxsshd() {{
    _arguments -s -S \
{arg_specs}        && return 0
}}

_oxsshd "$@"
"#,
        bool_keys = bool_keys.join("|"),
        file_keys = file_keys.join("|"),
        file_or_none_keys = file_or_none_keys.join("|"),
        dir_or_none_keys = dir_or_none_keys.join("|"),
    );

    out
}

fn fish_escape_single(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn generate_fish_completions() -> String {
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
        r#"# Fish completion for oxsshd (generated by `oxsshd --completions fish`)

function __oxsshd_complete_option
    set -l tok (commandline -ct)
    set -l prefix ""
    if string match -qr '^-o' -- "$tok"
        set prefix "-o"
        set tok (string sub -s 3 -- "$tok")
    end
    if not string match -q '*=*' -- "$tok"
{opt_entries}        return
    end
    set -l key (string replace -r '=.*$' '' -- "$tok")
    set -l val (string replace -r '^[^=]*=' '' -- "$tok")
    set -l key_lc (string lower -- "$key")
    switch "$key_lc"
        case {bool_keys}
            for v in yes no
                printf '%s%s=%s\n' "$prefix" "$key" "$v"
            end
{enum_cases}        case {file_keys}
            for p in (__fish_complete_path "$val")
                printf '%s%s=%s\n' "$prefix" "$key" "$p"
            end
        case {file_or_none_keys}
            printf '%s%s=none\n' "$prefix" "$key"
            for p in (__fish_complete_path "$val")
                printf '%s%s=%s\n' "$prefix" "$key" "$p"
            end
        case {dir_or_none_keys}
            printf '%s%s=none\n' "$prefix" "$key"
            for d in (__fish_complete_directories "$val")
                printf '%s%s=%s\n' "$prefix" "$key" "$d"
            end
    end
end

complete -c oxsshd -f
{flag_lines}"#,
        bool_keys = bool_keys.join(" "),
        file_keys = file_keys.join(" "),
        file_or_none_keys = file_or_none_keys.join(" "),
        dir_or_none_keys = dir_or_none_keys.join(" "),
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{OxsshdCli, apply_cli_option};
    use clap::CommandFactory;
    use oxssh_config::ServerConfig;
    use std::collections::BTreeSet;

    fn extract_server_o_arms() -> BTreeSet<String> {
        let src = include_str!("cli.rs");
        let start = src
            .find("pub fn apply_cli_option(")
            .expect("apply_cli_option in cli.rs");
        let end = src[start..]
            .find("pub fn run_test_mode(")
            .expect("run_test_mode after apply_cli_option");
        let body = &src[start..start + end];
        let match_start = body.find("match key.as_str() {").expect("match key.as_str()");
        let mut keys = BTreeSet::new();
        for line in body[match_start..].lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('"') || !trimmed.contains("=>") {
                continue;
            }
            let lhs = trimmed.split("=>").next().unwrap_or("");
            for part in lhs.split('|') {
                let p = part.trim();
                if let Some(inner) = p.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    keys.insert(inner.to_owned());
                }
            }
        }
        keys
    }

    #[test]
    fn oxsshd_completions_match_clap_cli_and_omit_hidden_flags() {
        let bash = generate_server_completions(CompletionShell::Bash);
        let zsh = generate_server_completions(CompletionShell::Zsh);
        let fish = generate_server_completions(CompletionShell::Fish);

        let cmd = OxsshdCli::command();
        for arg in cmd.get_arguments() {
            if arg.is_hide_set() {
                if let Some(long) = arg.get_long() {
                    assert!(
                        !bash.contains(long),
                        "bash leaked hidden oxsshd flag --{long}"
                    );
                    assert!(!zsh.contains(long), "zsh leaked hidden oxsshd flag --{long}");
                    assert!(
                        !fish.contains(long),
                        "fish leaked hidden oxsshd flag --{long}"
                    );
                }
                continue;
            }
            if let Some(long) = arg.get_long() {
                let flag = format!("--{long}");
                assert!(bash.contains(&flag), "oxsshd bash missing {flag}");
                assert!(zsh.contains(&flag), "oxsshd zsh missing {flag}");
                assert!(
                    fish.contains(&format!("-l {long}")),
                    "oxsshd fish missing -l {long}"
                );
            }
            if let Some(short) = arg.get_short() {
                let flag = format!("-{short}");
                assert!(bash.contains(&flag), "oxsshd bash missing {flag}");
                assert!(zsh.contains(&flag), "oxsshd zsh missing {flag}");
                assert!(
                    fish.contains(&format!("-s {short}")),
                    "oxsshd fish missing -s {short}"
                );
            }
        }
    }

    #[test]
    fn oxsshd_o_options_stay_in_lockstep_with_apply_cli_option() {
        let parser_keys = extract_server_o_arms();
        let mut declared_keys = BTreeSet::new();
        let bash = generate_server_completions(CompletionShell::Bash);
        let zsh = generate_server_completions(CompletionShell::Zsh);
        let fish = generate_server_completions(CompletionShell::Fish);

        for spec in OXSSHD_CONFIG_OPTIONS {
            let lc = spec.name.to_ascii_lowercase();
            assert!(
                declared_keys.insert(lc.clone()),
                "duplicate oxsshd -o option: {}",
                spec.name
            );
            assert!(bash.contains(spec.name), "oxsshd bash missing -o {}", spec.name);
            assert!(zsh.contains(spec.name), "oxsshd zsh missing -o {}", spec.name);
            assert!(fish.contains(spec.name), "oxsshd fish missing -o {}", spec.name);

            // Verify every advertised enum/bool value parses in `apply_cli_option`.
            match spec.value_kind {
                ConfigValueKind::Bool => {
                    for v in ["yes", "no"] {
                        let mut cfg = ServerConfig::default();
                        apply_cli_option(&mut cfg, &format!("{}={v}", spec.name))
                            .unwrap_or_else(|e| panic!("oxsshd -o {}={v} failed: {e}", spec.name));
                    }
                }
                ConfigValueKind::Enum(vals) => {
                    for v in vals {
                        let mut cfg = ServerConfig::default();
                        apply_cli_option(&mut cfg, &format!("{}={v}", spec.name))
                            .unwrap_or_else(|e| panic!("oxsshd -o {}={v} failed: {e}", spec.name));
                    }
                }
                _ => {
                    let sample = match lc.as_str() {
                        "port" | "x11displayoffset" | "persourcemaxstartups" | "maxconnections"
                        | "maxsessions" | "maxauthtries" => "22",
                        "listenaddress" => "127.0.0.1:2222",
                        "logingracetime" | "sessiontimeout" => "60s",
                        "maxstartups" => "10:30:60",
                        "persourcepenalties" => "no",
                        "setenv" => "FOO=bar",
                        "subsystem" => "sftp internal-sftp",
                        _ => "example",
                    };
                    let mut cfg = ServerConfig::default();
                    apply_cli_option(&mut cfg, &format!("{}={sample}", spec.name))
                        .unwrap_or_else(|e| panic!("oxsshd -o {}={sample} failed: {e}", spec.name));
                }
            }
        }

        assert_eq!(
            parser_keys, declared_keys,
            "OXSSHD_CONFIG_OPTIONS drifted from apply_cli_option in crates/oxssh-server/src/cli.rs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn live_bash_oxsshd_completion_syntax_and_behavior() {
        use std::process::Command;

        let script = generate_server_completions(CompletionShell::Bash);
        let dir = std::env::temp_dir().join(format!(
            "oxsshd-bash-comp-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("oxsshd.bash");
        std::fs::write(&script_path, &script).unwrap();

        let syntax = Command::new("bash")
            .args(["--norc", "--noprofile", "-n"])
            .arg(&script_path)
            .output()
            .expect("invoke bash -n");
        assert!(
            syntax.status.success(),
            "oxsshd bash -n failed: {}",
            String::from_utf8_lossy(&syntax.stderr)
        );

        let run_case = |snippet: &str| -> Vec<String> {
            let full = format!(
                "source {:?}\n{snippet}\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"",
                script_path
            );
            let out = Command::new("bash")
                .args(["--norc", "--noprofile", "-c", &full])
                .output()
                .expect("run oxsshd bash completion case");
            assert!(
                out.status.success(),
                "bash snippet failed: {}\nstderr: {}",
                snippet,
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.stderr.is_empty(),
                "oxsshd bash snippet emitted unexpected stderr for `{}`: {}",
                snippet,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };

        assert_eq!(
            run_case("COMP_WORDS=(oxsshd --sing); COMP_CWORD=1; _oxsshd_complete"),
            vec!["--single-user"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(oxsshd --completions ''); COMP_CWORD=2; _oxsshd_complete"),
            vec!["bash", "zsh", "fish"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(oxsshd --completions = z); COMP_CWORD=3; _oxsshd_complete"),
            vec!["zsh"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(oxsshd -o PermitRoot); COMP_CWORD=2; _oxsshd_complete"),
            vec!["PermitRootLogin="]
        );
        assert_eq!(
            run_case("COMP_WORDS=(oxsshd -o PermitRootLogin = p); COMP_CWORD=4; _oxsshd_complete"),
            vec!["prohibit-password"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(oxsshd -o PermitRootLogin=p); COMP_CWORD=2; _oxsshd_complete"),
            vec!["prohibit-password"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
