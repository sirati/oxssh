//! Single-source-of-truth shell completions (Bash, Zsh, Fish) for `oxssh` / `ssh`.
//!
//! All public CLI flags, short options, enum values, algorithm names, and `-o`
//! configuration directives are generated from declarative tables verified
//! directly against `cli.rs` and `oxssh_config::CLIENT_CONFIG_OPTIONS`.
//!
//! Zero locks, zero `unsafe` code.

use std::fmt::Write as _;

use oxssh_config::{CLIENT_CONFIG_OPTIONS, ConfigValueKind};
use oxssh_ssh2::kex::{OXSSH_CIPHER_ORDER, OXSSH_KEX_ORDER, OXSSH_KEY_ORDER, OXSSH_MAC_ORDER};

use crate::cli::CompletionShell;

/// Argument completion category for a CLI flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    /// Boolean flag taking no value.
    None,
    /// Free-form argument with a display placeholder (e.g. `PORT`, `NAME`).
    FreeText(&'static str),
    /// Fixed set of allowed enum values.
    Enum(&'static [&'static str]),
    /// Filesystem path.
    File,
    /// Filesystem path or `none`.
    FileOrNone,
    /// Remote SSH host (supporting `user@host`).
    Host,
    /// Comma-separated jump hosts (`[user@]host[:port],...` or `none`).
    JumpHosts,
    /// OpenSSH/OxSSH `-o Option=Value` directive.
    ConfigOption,
    /// Supported SSHv2 cipher algorithm(s).
    Ciphers,
    /// Supported SSHv2 MAC algorithm(s).
    Macs,
}

/// Declarative specification for a public long CLI option (`--<name>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongOptionSpec {
    pub name: &'static str,
    pub arg_kind: ArgKind,
    pub optional_arg: bool,
    pub repeatable: bool,
    pub description: &'static str,
}

/// Declarative specification for a public short CLI option (`-<flag>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortOptionSpec {
    pub flag: char,
    pub arg_kind: ArgKind,
    pub repeatable: bool,
    pub description: &'static str,
}

/// Supported `-O <ctl_cmd>` values (matches `ControlCommand::from_str`).
pub const CONTROL_COMMANDS: &[&str] = &["check", "forward", "cancel", "exit", "stop"];

/// Supported `-Q <query_option>` values (matches `run_query_option`).
pub const QUERY_OPTIONS: &[&str] = &[
    "kex",
    "cipher",
    "mac",
    "key",
    "sig",
    "key-sig",
    "oxssh-rich",
];

/// Supported `shell-init` shell names (matches `parse_shell_init_kind`).
pub const SHELL_INIT_TARGETS: &[&str] = &["bash", "zsh"];

/// Supported `--completions` shell names (matches `parse_completion_shell`).
pub const COMPLETION_SHELLS: &[&str] = &["bash", "zsh", "fish"];

/// Hidden internal/legacy long flags accepted by `cli.rs` for backward compatibility
/// that MUST NEVER appear in `--help` or shell completions.
pub const HIDDEN_LONG_OPTIONS: &[&str] = &[
    "restore-terminal-session",
    "install-macos-reconnect",
    "uninstall-macos-reconnect",
];

/// Legacy OpenSSH no-op short flags accepted by `cli.rs` that are omitted from completions.
pub const HIDDEN_SHORT_OPTIONS: &[char] = &['2', 'k', 'K'];

/// Authoritative table of all public long options of `oxssh`.
pub const PUBLIC_LONG_OPTIONS: &[LongOptionSpec] = &[
    LongOptionSpec {
        name: "help",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Show usage help and exit",
    },
    LongOptionSpec {
        name: "version",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Show version information and exit",
    },
    LongOptionSpec {
        name: "transport",
        arg_kind: ArgKind::Enum(&["auto", "quic", "ssh3", "ssh2", "udpmux"]),
        optional_arg: false,
        repeatable: false,
        description: "Select transport protocol",
    },
    LongOptionSpec {
        name: "redundancy",
        arg_kind: ArgKind::Enum(&["auto", "1", "2", "3"]),
        optional_arg: false,
        repeatable: false,
        description: "Packet duplication redundancy",
    },
    LongOptionSpec {
        name: "udpmux-links",
        arg_kind: ArgKind::FreeText("N"),
        optional_arg: false,
        repeatable: false,
        description: "Number of parallel UDP mux links",
    },
    LongOptionSpec {
        name: "quic-port",
        arg_kind: ArgKind::FreeText("PORT"),
        optional_arg: false,
        repeatable: false,
        description: "UDP/QUIC destination port",
    },
    LongOptionSpec {
        name: "attach",
        arg_kind: ArgKind::FreeText("NAME"),
        optional_arg: false,
        repeatable: false,
        description: "Attach to an existing persistent session",
    },
    LongOptionSpec {
        name: "list-sessions",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "List remote persistent sessions and exit",
    },
    LongOptionSpec {
        name: "end-session",
        arg_kind: ArgKind::FreeText("NAME"),
        optional_arg: false,
        repeatable: false,
        description: "Terminate a remote persistent session",
    },
    LongOptionSpec {
        name: "no-zero-rtt",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Disable 0-RTT fast reconnect",
    },
    LongOptionSpec {
        name: "url-path",
        arg_kind: ArgKind::FreeText("PATH"),
        optional_arg: false,
        repeatable: false,
        description: "SSH3 HTTP/3 endpoint URL path",
    },
    LongOptionSpec {
        name: "doctor",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Run DNS, TCP, UDP/QUIC, and key diagnostics",
    },
    LongOptionSpec {
        name: "screen-diff",
        arg_kind: ArgKind::Enum(&["no", "auto", "yes"]),
        optional_arg: true,
        repeatable: false,
        description: "Virtual terminal screen-diff sync mode",
    },
    LongOptionSpec {
        name: "predict",
        arg_kind: ArgKind::Enum(&["no", "auto", "yes"]),
        optional_arg: true,
        repeatable: false,
        description: "Speculative local echo prediction mode",
    },
    LongOptionSpec {
        name: "predict-underline",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Underline unconfirmed predicted keystrokes",
    },
    LongOptionSpec {
        name: "no-predict-underline",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Do not underline predicted keystrokes",
    },
    LongOptionSpec {
        name: "predict-threshold-ms",
        arg_kind: ArgKind::FreeText("MS"),
        optional_arg: false,
        repeatable: false,
        description: "RTT threshold in ms for --predict auto",
    },
    LongOptionSpec {
        name: "shell-assist",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Enable local shell readline and completion assist",
    },
    LongOptionSpec {
        name: "no-shell-assist",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Disable local shell readline assist",
    },
    LongOptionSpec {
        name: "shell-assist-max-history",
        arg_kind: ArgKind::FreeText("N"),
        optional_arg: false,
        repeatable: false,
        description: "Maximum shell history entries synced",
    },
    LongOptionSpec {
        name: "nested-passthrough",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Allow nested terminal protocol passthrough",
    },
    LongOptionSpec {
        name: "no-nested-passthrough",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Disable nested terminal protocol passthrough",
    },
    LongOptionSpec {
        name: "persist",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Keep remote session alive across disconnects",
    },
    LongOptionSpec {
        name: "no-persist",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Disable persistent remote session",
    },
    LongOptionSpec {
        name: "wait-for-network",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Retry initial connection until network/agent is ready",
    },
    LongOptionSpec {
        name: "multipath",
        arg_kind: ArgKind::Enum(&["auto", "no", "fastest", "split"]),
        optional_arg: false,
        repeatable: false,
        description: "Multi-path QUIC bonding policy",
    },
    LongOptionSpec {
        name: "tcp-companion",
        arg_kind: ArgKind::Enum(&["auto", "yes", "no"]),
        optional_arg: true,
        repeatable: false,
        description: "TCP QMUX companion and UDP-blocked failover mode",
    },
    LongOptionSpec {
        name: "no-tcp-companion",
        arg_kind: ArgKind::None,
        optional_arg: false,
        repeatable: false,
        description: "Disable TCP QMUX companion and failover",
    },
    LongOptionSpec {
        name: "alt-host",
        arg_kind: ArgKind::Host,
        optional_arg: false,
        repeatable: true,
        description: "Additional endpoint dialed in parallel",
    },
    LongOptionSpec {
        name: "shell-init",
        arg_kind: ArgKind::Enum(SHELL_INIT_TARGETS),
        optional_arg: false,
        repeatable: false,
        description: "Emit shell integration script",
    },
    LongOptionSpec {
        name: "completions",
        arg_kind: ArgKind::Enum(COMPLETION_SHELLS),
        optional_arg: false,
        repeatable: false,
        description: "Emit shell completion script",
    },
];

/// Authoritative table of all public short options of `oxssh`.
pub const PUBLIC_SHORT_OPTIONS: &[ShortOptionSpec] = &[
    ShortOptionSpec { flag: '4', arg_kind: ArgKind::None, repeatable: false, description: "Use IPv4 addresses only" },
    ShortOptionSpec { flag: '6', arg_kind: ArgKind::None, repeatable: false, description: "Use IPv6 addresses only" },
    ShortOptionSpec { flag: 'A', arg_kind: ArgKind::None, repeatable: false, description: "Enable authentication agent forwarding" },
    ShortOptionSpec { flag: 'a', arg_kind: ArgKind::None, repeatable: false, description: "Disable authentication agent forwarding" },
    ShortOptionSpec { flag: 'B', arg_kind: ArgKind::FreeText("INTERFACE"), repeatable: false, description: "Bind outgoing connection to interface" },
    ShortOptionSpec { flag: 'b', arg_kind: ArgKind::FreeText("ADDRESS"), repeatable: false, description: "Bind outgoing connection to local address" },
    ShortOptionSpec { flag: 'C', arg_kind: ArgKind::None, repeatable: false, description: "Request compression" },
    ShortOptionSpec { flag: 'c', arg_kind: ArgKind::Ciphers, repeatable: false, description: "Cipher specification" },
    ShortOptionSpec { flag: 'D', arg_kind: ArgKind::FreeText("[ADDR:]PORT"), repeatable: true, description: "Dynamic SOCKS5 port forwarding" },
    ShortOptionSpec { flag: 'E', arg_kind: ArgKind::File, repeatable: false, description: "Append debug logs to log file" },
    ShortOptionSpec { flag: 'e', arg_kind: ArgKind::Enum(&["~", "none"]), repeatable: false, description: "Set escape character" },
    ShortOptionSpec { flag: 'F', arg_kind: ArgKind::FileOrNone, repeatable: false, description: "Alternative per-user configuration file" },
    ShortOptionSpec { flag: 'f', arg_kind: ArgKind::None, repeatable: false, description: "Go to background after authentication" },
    ShortOptionSpec { flag: 'G', arg_kind: ArgKind::None, repeatable: false, description: "Print resolved configuration and exit" },
    ShortOptionSpec { flag: 'g', arg_kind: ArgKind::None, repeatable: false, description: "Allow remote hosts to connect to local forwards" },
    ShortOptionSpec { flag: 'h', arg_kind: ArgKind::None, repeatable: false, description: "Show usage help and exit" },
    ShortOptionSpec { flag: 'I', arg_kind: ArgKind::File, repeatable: false, description: "PKCS#11 shared library" },
    ShortOptionSpec { flag: 'i', arg_kind: ArgKind::File, repeatable: true, description: "Identity private key file" },
    ShortOptionSpec { flag: 'J', arg_kind: ArgKind::JumpHosts, repeatable: true, description: "Connect via ProxyJump destination" },
    ShortOptionSpec { flag: 'L', arg_kind: ArgKind::FreeText("FORWARD"), repeatable: true, description: "Local port/UDP/Unix forwarding" },
    ShortOptionSpec { flag: 'l', arg_kind: ArgKind::FreeText("USER"), repeatable: false, description: "Remote login username" },
    ShortOptionSpec { flag: 'M', arg_kind: ArgKind::None, repeatable: true, description: "Place client into ControlMaster mode" },
    ShortOptionSpec { flag: 'm', arg_kind: ArgKind::Macs, repeatable: false, description: "MAC specification" },
    ShortOptionSpec { flag: 'N', arg_kind: ArgKind::None, repeatable: false, description: "Do not execute a remote command" },
    ShortOptionSpec { flag: 'n', arg_kind: ArgKind::None, repeatable: false, description: "Redirect stdin from /dev/null" },
    ShortOptionSpec { flag: 'O', arg_kind: ArgKind::Enum(CONTROL_COMMANDS), repeatable: false, description: "Control an active ControlMaster" },
    ShortOptionSpec { flag: 'o', arg_kind: ArgKind::ConfigOption, repeatable: true, description: "Set ssh_config option (Key=Value)" },
    ShortOptionSpec { flag: 'P', arg_kind: ArgKind::FreeText("TAG"), repeatable: false, description: "Tag name for Match tagged blocks" },
    ShortOptionSpec { flag: 'p', arg_kind: ArgKind::FreeText("PORT"), repeatable: false, description: "Remote port number" },
    ShortOptionSpec { flag: 'Q', arg_kind: ArgKind::Enum(QUERY_OPTIONS), repeatable: false, description: "Query supported algorithms" },
    ShortOptionSpec { flag: 'q', arg_kind: ArgKind::None, repeatable: false, description: "Quiet mode" },
    ShortOptionSpec { flag: 'R', arg_kind: ArgKind::FreeText("FORWARD"), repeatable: true, description: "Remote port/UDP/Unix forwarding" },
    ShortOptionSpec { flag: 'S', arg_kind: ArgKind::FileOrNone, repeatable: false, description: "ControlMaster socket path or none" },
    ShortOptionSpec { flag: 's', arg_kind: ArgKind::None, repeatable: false, description: "Invoke a remote subsystem" },
    ShortOptionSpec { flag: 'T', arg_kind: ArgKind::None, repeatable: false, description: "Disable pseudo-terminal allocation" },
    ShortOptionSpec { flag: 't', arg_kind: ArgKind::None, repeatable: true, description: "Force pseudo-terminal allocation" },
    ShortOptionSpec { flag: 'V', arg_kind: ArgKind::None, repeatable: false, description: "Display version number and exit" },
    ShortOptionSpec { flag: 'v', arg_kind: ArgKind::None, repeatable: true, description: "Verbose mode (repeatable)" },
    ShortOptionSpec { flag: 'W', arg_kind: ArgKind::FreeText("HOST:PORT"), repeatable: false, description: "Forward stdin/stdout to host:port" },
    ShortOptionSpec { flag: 'w', arg_kind: ArgKind::FreeText("LOCAL[:REMOTE]"), repeatable: false, description: "Request TUN/TAP tunnel device forwarding" },
    ShortOptionSpec { flag: 'X', arg_kind: ArgKind::None, repeatable: false, description: "Enable X11 forwarding" },
    ShortOptionSpec { flag: 'x', arg_kind: ArgKind::None, repeatable: false, description: "Disable X11 forwarding" },
    ShortOptionSpec { flag: 'Y', arg_kind: ArgKind::None, repeatable: false, description: "Enable trusted X11 forwarding" },
];

fn supported_ciphers_str() -> String {
    OXSSH_CIPHER_ORDER
        .iter()
        .map(|c| c.as_ref())
        .collect::<Vec<_>>()
        .join(" ")
}

fn supported_macs_str() -> String {
    OXSSH_MAC_ORDER
        .iter()
        .map(|m| m.as_ref())
        .collect::<Vec<_>>()
        .join(" ")
}

fn supported_kex_str() -> String {
    OXSSH_KEX_ORDER
        .iter()
        .map(|k| k.as_ref())
        .filter(|k| !k.starts_with("ext-info-") && !k.starts_with("kex-strict-"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn supported_keys_str() -> String {
    OXSSH_KEY_ORDER
        .iter()
        .map(|k| k.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generate a complete shell completion script for `oxssh` for the requested shell.
#[must_use]
pub fn generate_client_completions(shell: CompletionShell) -> String {
    match shell {
        CompletionShell::Bash => generate_bash_completions(),
        CompletionShell::Zsh => generate_zsh_completions(),
        CompletionShell::Fish => generate_fish_completions(),
    }
}

fn generate_bash_completions() -> String {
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
        let _ = writeln!(opt_key_pairs, "        '{}:{}'", spec.name.to_ascii_lowercase(), spec.name);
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
        r#"# Bash completion for oxssh / ssh (generated by `oxssh --completions bash`)
# Self-contained (no bash-completion dependency); compatible with Bash 3.2+.

_oxssh_reply_words() {{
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

_oxssh_complete_files() {{
    local cur="$1"
    local prefix="$2"
    local item
    compopt -o filenames 2>/dev/null || true
    while IFS= read -r item; do
        [ -n "$item" ] && COMPREPLY+=("${{prefix}}${{item}}")
    done < <(compgen -f -- "$cur")
}}

_oxssh_parse_ssh_config_file() {{
    local file="$1"
    local depth="$2"
    [ "$depth" -gt 16 ] && return 0
    [ -r "$file" ] && [ -f "$file" ] || return 0
    case "$_oxssh_visited" in
        *":$file:"*) return 0 ;;
    esac
    _oxssh_visited="${{_oxssh_visited}}${{file}}:"

    local base_dir
    case "$file" in
        */*) base_dir="${{file%/*}}" ;;
        *) base_dir="." ;;
    esac

    local line kw rest tok inc_pat expanded match_file
    while IFS= read -r line || [ -n "$line" ]; do
        line="${{line%$'\r'}}"
        line="${{line#"${{line%%[![:space:]]*}}"}}"
        [ -z "$line" ] && continue
        case "$line" in \#*) continue ;; esac
        kw="${{line%%[[:space:]=]*}}"
        rest="${{line#"$kw"}}"
        rest="${{rest#"${{rest%%[![:space:]=]*}}"}}"
        case "$kw" in
            [Hh][Oo][Ss][Tt])
                for tok in $rest; do
                    case "$tok" in \#*) break ;; esac
                    tok="${{tok#\"}}"; tok="${{tok%\"}}"
                    tok="${{tok#\'}}"; tok="${{tok%\'}}"
                    case "$tok" in
                        ""|!*|*[\*\?]*) continue ;;
                    esac
                    printf '%s\n' "$tok"
                done
                ;;
            [Ii][Nn][Cc][Ll][Uu][Dd][Ee])
                for inc_pat in $rest; do
                    case "$inc_pat" in \#*) break ;; esac
                    inc_pat="${{inc_pat#\"}}"; inc_pat="${{inc_pat%\"}}"
                    inc_pat="${{inc_pat#\'}}"; inc_pat="${{inc_pat%\'}}"
                    [ -z "$inc_pat" ] && continue
                    case "$inc_pat" in
                        "~") inc_pat="$HOME" ;;
                        "~/"*) inc_pat="$HOME/${{inc_pat#~/}}" ;;
                    esac
                    case "$inc_pat" in
                        /*) expanded="$inc_pat" ;;
                        *) expanded="${{base_dir}}/${{inc_pat}}" ;;
                    esac
                    while IFS= read -r match_file; do
                        [ -f "$match_file" ] && _oxssh_parse_ssh_config_file "$match_file" $((depth + 1))
                    done < <(IFS=''; set +f; shopt -s nullglob 2>/dev/null || true; for p in $expanded; do [ -f "$p" ] && printf '%s\n' "$p"; done | LC_ALL=C sort)
                done
                ;;
        esac
    done < "$file"
}}

_oxssh_collect_hosts() {{
    local cfg_override="$1"
    (
        set -f
        local _oxssh_visited=":"
        local xdg_cfg="${{XDG_CONFIG_HOME:-$HOME/.config}}/oxssh/config"
        local kh_files=()
        local kh
        {{
            if [ -n "$cfg_override" ]; then
                if [ "$cfg_override" != "none" ]; then
                    case "$cfg_override" in
                        "~/"*) cfg_override="$HOME/${{cfg_override#~/}}" ;;
                    esac
                    _oxssh_parse_ssh_config_file "$cfg_override" 0
                fi
            else
                _oxssh_parse_ssh_config_file "$xdg_cfg" 0
                _oxssh_parse_ssh_config_file "$HOME/.ssh/config" 0
                _oxssh_parse_ssh_config_file "/etc/ssh/ssh_config" 0
            fi
            for kh in "$HOME/.ssh/known_hosts" "$HOME/.ssh/known_hosts2" "/etc/ssh/ssh_known_hosts"; do
                [ -r "$kh" ] && [ -f "$kh" ] && kh_files+=("$kh")
            done
            if [ "${{#kh_files[@]}}" -gt 0 ]; then
                awk '
                    /^[[:space:]]*(#|$|@|\|)/ {{ next }}
                    {{
                        n = split($1, arr, ",")
                        for (i = 1; i <= n; i++) {{
                            h = arr[i]
                            if (h == "" || h ~ /^!/ || h ~ /[*?|]/) continue
                            if (substr(h, 1, 1) == "[") {{
                                idx = index(h, "]")
                                if (idx > 2) h = substr(h, 2, idx - 2)
                            }}
                            if (h != "") print h
                        }}
                    }}
                ' "${{kh_files[@]}}" 2>/dev/null
            fi
        }} | awk '!seen[$0]++'
    )
}}

_oxssh_complete_hosts() {{
    local cur="$1"
    local prefix="$2"
    local cfg_file="$3"
    local hosts h
    hosts="$(_oxssh_collect_hosts "$cfg_file")"
    [ -z "$hosts" ] && return 0
    if declare -F _oxssh_host_filter >/dev/null 2>&1; then
        hosts="$(printf '%s\n' "$hosts" | _oxssh_host_filter)"
    fi
    [ -z "$hosts" ] && return 0
    while IFS= read -r h; do
        [ -n "$h" ] || continue
        case "$h" in
            "$cur"*) COMPREPLY+=("${{prefix}}${{h}}") ;;
        esac
    done <<< "$hosts"
}}

_oxssh_complete_user_host() {{
    local cur="$1"
    local reply_prefix="$2"
    local cfg_file="$3"
    local user_prefix="" host_part="$cur"
    case "$cur" in
        *@*)
            user_prefix="${{cur%@*}}@"
            host_part="${{cur##*@}}"
            ;;
    esac
    _oxssh_complete_hosts "$host_part" "${{reply_prefix}}${{user_prefix}}" "$cfg_file"
}}

_oxssh_complete_jump_hosts() {{
    local cur="$1"
    local reply_prefix="$2"
    local cfg_file="$3"
    local hop_prefix="" hop_cur="$cur"
    case "$cur" in
        *,*)
            hop_prefix="${{cur%,*}},"
            hop_cur="${{cur##*,}}"
            ;;
        *)
            case "none" in
                "$cur"*) COMPREPLY+=("${{reply_prefix}}none") ;;
            esac
            ;;
    esac
    _oxssh_complete_user_host "$hop_cur" "${{reply_prefix}}${{hop_prefix}}" "$cfg_file"
}}

_oxssh_complete_opt_key() {{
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

_oxssh_complete_opt_val() {{
    local key="$1"
    local val="$2"
    local reply_prefix="$3"
    local cfg_file="$4"
    local key_lc
    key_lc="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')"
    case "$key_lc" in
        {bool_keys}) _oxssh_reply_words "$val" "$reply_prefix" yes no ;;
{enum_cases}{values_or_file_cases}        {file_keys}) _oxssh_complete_files "$val" "$reply_prefix" ;;
        {file_or_none_keys}) _oxssh_reply_words "$val" "$reply_prefix" none; _oxssh_complete_files "$val" "$reply_prefix" ;;
        {host_keys}) _oxssh_complete_jump_hosts "$val" "$reply_prefix" "$cfg_file" ;;
        {host_or_none_keys}) _oxssh_complete_jump_hosts "$val" "$reply_prefix" "$cfg_file" ;;
        {cipher_keys}) _oxssh_reply_words "$val" "$reply_prefix" {ciphers} ;;
        {mac_keys}) _oxssh_reply_words "$val" "$reply_prefix" {macs} ;;
        {kex_keys}) _oxssh_reply_words "$val" "$reply_prefix" {kex} ;;
        {key_alg_keys}) _oxssh_reply_words "$val" "$reply_prefix" {keys} ;;
    esac
}}

_oxssh_complete_long_val() {{
    local opt="$1"
    local val="$2"
    local reply_prefix="$3"
    local cfg_file="$4"
    case "$opt" in
{long_val_cases}    esac
}}

_oxssh_short_takes_arg() {{
    local tok="$1"
    case "$tok" in
        --*|-|"") return 1 ;;
        -*)
            local cluster="${{tok#-}}"
            local i ch
            for ((i = 0; i < ${{#cluster}}; i++)); do
                ch="${{cluster:i:1}}"
                case "$ch" in
                    [{arg_short_chars}])
                        if [ $((i + 1)) -eq ${{#cluster}} ]; then
                            printf '%s' "$ch"
                            return 0
                        fi
                        return 1
                        ;;
                esac
            done
            ;;
    esac
    return 1
}}

_oxssh_complete() {{
    COMPREPLY=()
    local cword="$COMP_CWORD"
    local cur="${{COMP_WORDS[cword]:-}}"
    local prev="" prev2="" prev3=""
    [ "$cword" -ge 1 ] && prev="${{COMP_WORDS[cword - 1]:-}}"
    [ "$cword" -ge 2 ] && prev2="${{COMP_WORDS[cword - 2]:-}}"
    [ "$cword" -ge 3 ] && prev3="${{COMP_WORDS[cword - 3]:-}}"

    # Top-level subcommand: `oxssh shell-init <bash|zsh>`
    if [ "$cword" -ge 2 ] && [ "${{COMP_WORDS[1]:-}}" = "shell-init" ]; then
        if [ "$cword" -eq 2 ]; then
            _oxssh_reply_words "$cur" "" {shell_init_targets}
        fi
        return 0
    fi

    # Scan prior words to track `-F`, `--`, destination host, and remote command.
    local cfg_file="" seen_dd=0 seen_host=0 in_remote_cmd=0
    local i=1 w next_w short_arg
    while [ "$i" -lt "$cword" ]; do
        w="${{COMP_WORDS[i]}}"
        if [ "$seen_dd" -eq 1 ]; then
            if [ "$seen_host" -eq 0 ]; then
                seen_host=1
                while [ $((i + 1)) -lt "$cword" ] && {{ [ "${{COMP_WORDS[i + 1]}}" = "@" ] || [ "${{COMP_WORDS[i + 1]}}" = ":" ]; }}; do
                    i=$((i + 2))
                done
                [ "$i" -ge "$cword" ] && seen_host=0
            else
                in_remote_cmd=1
                break
            fi
            i=$((i + 1))
            continue
        fi
        if [ "$w" = "--" ]; then
            seen_dd=1
            i=$((i + 1))
            continue
        fi
        case "$w" in
            {req_long_opts})
                if [ $((i + 1)) -lt "$cword" ] && [ "${{COMP_WORDS[i + 1]}}" = "=" ]; then
                    i=$((i + 3))
                else
                    i=$((i + 2))
                fi
                while [ "$i" -lt "$cword" ] && {{ [ "${{COMP_WORDS[i]}}" = "@" ] || [ "${{COMP_WORDS[i]}}" = ":" ]; }}; do
                    i=$((i + 2))
                done
                continue
                ;;
            {opt_arg_long_opts})
                if [ $((i + 1)) -lt "$cword" ] && [ "${{COMP_WORDS[i + 1]}}" = "=" ]; then
                    i=$((i + 3))
                elif [ $((i + 1)) -lt "$cword" ]; then
                    next_w="${{COMP_WORDS[i + 1]}}"
                    case "$next_w" in
                        no|off|false|auto|yes|on|true|always) i=$((i + 2)) ;;
                        *) i=$((i + 1)) ;;
                    esac
                else
                    i=$((i + 1))
                fi
                continue
                ;;
            --*)
                i=$((i + 1))
                continue
                ;;
            -F)
                if [ $((i + 1)) -lt "$cword" ]; then
                    cfg_file="${{COMP_WORDS[i + 1]}}"
                fi
                i=$((i + 2))
                continue
                ;;
            -F?*)
                cfg_file="${{w#-F}}"
                i=$((i + 1))
                continue
                ;;
            -o)
                if [ $((i + 2)) -lt "$cword" ] && [ "${{COMP_WORDS[i + 2]}}" = "=" ]; then
                    i=$((i + 4))
                else
                    i=$((i + 2))
                fi
                while [ "$i" -lt "$cword" ] && {{ [ "${{COMP_WORDS[i]}}" = "@" ] || [ "${{COMP_WORDS[i]}}" = ":" ]; }}; do
                    i=$((i + 2))
                done
                continue
                ;;
            -o?*)
                if [ $((i + 1)) -lt "$cword" ] && [ "${{COMP_WORDS[i + 1]}}" = "=" ]; then
                    i=$((i + 3))
                else
                    i=$((i + 1))
                fi
                continue
                ;;
            -*)
                if short_arg="$(_oxssh_short_takes_arg "$w")"; then
                    i=$((i + 2))
                    while [ "$i" -lt "$cword" ] && {{ [ "${{COMP_WORDS[i]}}" = "@" ] || [ "${{COMP_WORDS[i]}}" = ":" ]; }}; do
                        i=$((i + 2))
                    done
                else
                    i=$((i + 1))
                fi
                continue
                ;;
        esac

        if [ "$seen_host" -eq 0 ]; then
            seen_host=1
            while [ $((i + 1)) -lt "$cword" ] && {{ [ "${{COMP_WORDS[i + 1]}}" = "@" ] || [ "${{COMP_WORDS[i + 1]}}" = ":" ]; }}; do
                i=$((i + 2))
            done
            [ "$i" -ge "$cword" ] && seen_host=0
        else
            in_remote_cmd=1
            break
        fi
        i=$((i + 1))
    done

    [ "$in_remote_cmd" -eq 1 ] && return 0

    if [ "$seen_dd" -eq 1 ]; then
        if [ "$seen_host" -eq 0 ]; then
            if [ "$prev" = "@" ]; then
                _oxssh_complete_hosts "$cur" "" "$cfg_file"
            else
                _oxssh_complete_user_host "$cur" "" "$cfg_file"
            fi
        fi
        return 0
    fi

    # 1. Handle Bash splitting on '=' (`--opt = val`, `-o Key = val`, `-oKey = val`)
    if [ "$prev" = "=" ]; then
        case "$prev2" in
            --*)
                _oxssh_complete_long_val "$prev2" "$cur" "" "$cfg_file"
                return 0
                ;;
            -o?*)
                _oxssh_complete_opt_val "${{prev2#-o}}" "$cur" "" "$cfg_file"
                return 0
                ;;
        esac
        if [ "$prev3" = "-o" ]; then
            _oxssh_complete_opt_val "$prev2" "$cur" "" "$cfg_file"
            return 0
        fi
    fi

    # 2. Handle unsplit `=` in current word (`--opt=val`, `-o Key=val`, `-oKey=val`)
    case "$cur" in
        --*=*)
            local eq_prefix=""
            case "${{COMP_WORDBREAKS:-=}}" in
                *=*) eq_prefix="" ;;
                *) eq_prefix="${{cur%%=*}}=" ;;
            esac
            _oxssh_complete_long_val "${{cur%%=*}}" "${{cur#*=}}" "$eq_prefix" "$cfg_file"
            return 0
            ;;
        -o?*=*)
            local body="${{cur#-o}}" eq_prefix=""
            case "${{COMP_WORDBREAKS:-=}}" in
                *=*) eq_prefix="" ;;
                *) eq_prefix="${{cur%%=*}}=" ;;
            esac
            _oxssh_complete_opt_val "${{body%%=*}}" "${{body#*=}}" "$eq_prefix" "$cfg_file"
            return 0
            ;;
        *=*)
            if [ "$prev" = "-o" ]; then
                local eq_prefix=""
                case "${{COMP_WORDBREAKS:-=}}" in
                    *=*) eq_prefix="" ;;
                    *) eq_prefix="${{cur%%=*}}=" ;;
                esac
                _oxssh_complete_opt_val "${{cur%%=*}}" "${{cur#*=}}" "$eq_prefix" "$cfg_file"
                return 0
            fi
            ;;
    esac

    # 3. Handle Bash splitting on '@' (`user @ host`)
    if [ "$prev" = "@" ]; then
        _oxssh_complete_hosts "$cur" "" "$cfg_file"
        return 0
    fi

    # 4. Handle previous word expecting an option argument
    case "$prev" in
        {req_long_opts})
            _oxssh_complete_long_val "$prev" "$cur" "" "$cfg_file"
            return 0
            ;;
        {opt_arg_long_opts})
            case "$cur" in
                -*) ;;
                *)
                    _oxssh_complete_long_val "$prev" "$cur" "" "$cfg_file"
                    [ "${{#COMPREPLY[@]}}" -gt 0 ] && return 0
                    ;;
            esac
            ;;
    esac

    if short_arg="$(_oxssh_short_takes_arg "$prev")"; then
        case "$short_arg" in
            o) _oxssh_complete_opt_key "$cur" ""; return 0 ;;
            O) _oxssh_reply_words "$cur" "" {ctl_cmds}; return 0 ;;
            Q) _oxssh_reply_words "$cur" "" {query_opts}; return 0 ;;
            c) _oxssh_reply_words "$cur" "" {ciphers}; return 0 ;;
            m) _oxssh_reply_words "$cur" "" {macs}; return 0 ;;
            e) _oxssh_reply_words "$cur" "" "~" none; return 0 ;;
            i|F|E|I) _oxssh_complete_files "$cur" ""; return 0 ;;
            S) _oxssh_reply_words "$cur" "" none; _oxssh_complete_files "$cur" ""; return 0 ;;
            J) _oxssh_complete_jump_hosts "$cur" "" "$cfg_file"; return 0 ;;
            *) return 0 ;;
        esac
    fi

    # 5. Attached short option values (`-oTrans`, `-Oche`, `-Qk`, `-i~/.ssh/`, `-Jhost`)
    case "$cur" in
        -o?*) _oxssh_complete_opt_key "${{cur#-o}}" "-o"; return 0 ;;
        -O?*) _oxssh_reply_words "${{cur#-O}}" "-O" {ctl_cmds}; return 0 ;;
        -Q?*) _oxssh_reply_words "${{cur#-Q}}" "-Q" {query_opts}; return 0 ;;
        -c?*) _oxssh_reply_words "${{cur#-c}}" "-c" {ciphers}; return 0 ;;
        -m?*) _oxssh_reply_words "${{cur#-m}}" "-m" {macs}; return 0 ;;
        -i?*) _oxssh_complete_files "${{cur#-i}}" "-i"; return 0 ;;
        -F?*) _oxssh_complete_files "${{cur#-F}}" "-F"; return 0 ;;
        -E?*) _oxssh_complete_files "${{cur#-E}}" "-E"; return 0 ;;
        -I?*) _oxssh_complete_files "${{cur#-I}}" "-I"; return 0 ;;
        -S?*) _oxssh_reply_words "${{cur#-S}}" "-S" none; _oxssh_complete_files "${{cur#-S}}" "-S"; return 0 ;;
        -J?*) _oxssh_complete_jump_hosts "${{cur#-J}}" "-J" "$cfg_file"; return 0 ;;
    esac

    # 6. Flag completion (`--...` or `-...`)
    case "$cur" in
        --*)
            _oxssh_reply_words "$cur" "" {long_flags}
            return 0
            ;;
        -*)
            _oxssh_reply_words "$cur" "" {short_flags} {long_flags}
            return 0
            ;;
    esac

    # 7. Positional destination `[user@]hostname`
    if [ "$seen_host" -eq 0 ]; then
        _oxssh_complete_user_host "$cur" "" "$cfg_file"
    fi
    return 0
}}

if type complete >/dev/null 2>&1; then
    complete -F _oxssh_complete oxssh
    if _oxssh_ssh_bin="$(command -v ssh 2>/dev/null)"; then
        case "$_oxssh_ssh_bin:$(readlink "$_oxssh_ssh_bin" 2>/dev/null || true)" in
            *oxssh*) complete -F _oxssh_complete ssh ;;
        esac
    fi
    unset _oxssh_ssh_bin
fi
"#,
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

fn zsh_escape_desc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace(':', "\\:")
}

fn generate_zsh_completions() -> String {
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
                format!("'{rep}--{}=[{desc}]:jump host:_oxssh_jump_hosts'", spec.name)
            }
            ArgKind::ConfigOption => {
                format!("'{rep}--{}=[{desc}]:option:_oxssh_config_option'", spec.name)
            }
            ArgKind::Ciphers => format!("'{rep}--{}=[{desc}]:cipher:({ciphers})'", spec.name),
            ArgKind::Macs => format!("'{rep}--{}=[{desc}]:mac:({macs})'", spec.name),
        };
        let _ = writeln!(arg_specs, "        {entry} \\");
    }

    let _ = write!(
        out,
        r#"#compdef oxssh
# Zsh completion for oxssh / ssh (generated by `oxssh --completions zsh`)

_oxssh_parse_config_file() {{
    local file="$1"
    local -i depth="$2"
    (( depth > 16 )) && return 0
    [[ -r "$file" && -f "$file" ]] || return 0
    (( _oxssh_seen_files[(Ie)$file] )) && return 0
    _oxssh_seen_files+=("$file")

    local base_dir="${{file:h}}"
    local line kw rest tok inc_pat expanded match_file
    local -a tokens matches
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${{line%$'\r'}}"
        line="${{line#"${{line%%[![:space:]]*}}"}}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        kw="${{line%%[[:space:]=]*}}"
        rest="${{line#"$kw"}}"
        rest="${{rest#"${{rest%%[![:space:]=]*}}"}}"
        case "${{kw:l}}" in
            host)
                tokens=(${{=rest}})
                for tok in "${{tokens[@]}}"; do
                    [[ "$tok" == \#* ]] && break
                    tok="${{tok#\"}}"; tok="${{tok%\"}}"
                    tok="${{tok#\'}}"; tok="${{tok%\'}}"
                    [[ -z "$tok" || "$tok" == !* || "$tok" == *[\*\?]* ]] && continue
                    _oxssh_host_list+=("$tok")
                done
                ;;
            include)
                tokens=(${{=rest}})
                for inc_pat in "${{tokens[@]}}"; do
                    [[ "$inc_pat" == \#* ]] && break
                    inc_pat="${{inc_pat#\"}}"; inc_pat="${{inc_pat%\"}}"
                    inc_pat="${{inc_pat#\'}}"; inc_pat="${{inc_pat%\'}}"
                    [[ -z "$inc_pat" ]] && continue
                    inc_pat="${{inc_pat/#\~\//$HOME/}}"
                    if [[ "$inc_pat" == /* ]]; then
                        expanded="$inc_pat"
                    else
                        expanded="${{base_dir}}/${{inc_pat}}"
                    fi
                    matches=(${{~expanded}}(N))
                    for match_file in "${{matches[@]}}"; do
                        [[ -f "$match_file" ]] && _oxssh_parse_config_file "$match_file" $(( depth + 1 ))
                    done
                done
                ;;
        esac
    done < "$file"
}}

_oxssh_collect_hosts() {{
    local cfg_override=""
    local -i i
    for (( i = 2; i < CURRENT; i++ )); do
        if [[ "${{words[i]}}" == "-F" ]] && (( i + 1 < CURRENT )); then
            cfg_override="${{words[i + 1]}}"
        elif [[ "${{words[i]}}" == -F?* ]]; then
            cfg_override="${{words[i]#-F}}"
        fi
    done

    local -a _oxssh_seen_files _oxssh_host_list kh_files
    local xdg_cfg="${{XDG_CONFIG_HOME:-$HOME/.config}}/oxssh/config"
    if [[ -n "$cfg_override" ]]; then
        if [[ "$cfg_override" != "none" ]]; then
            cfg_override="${{cfg_override/#\~\//$HOME/}}"
            _oxssh_parse_config_file "$cfg_override" 0
        fi
    else
        _oxssh_parse_config_file "$xdg_cfg" 0
        _oxssh_parse_config_file "$HOME/.ssh/config" 0
        _oxssh_parse_config_file "/etc/ssh/ssh_config" 0
    fi

    local kh
    for kh in "$HOME/.ssh/known_hosts" "$HOME/.ssh/known_hosts2" "/etc/ssh/ssh_known_hosts"; do
        [[ -r "$kh" && -f "$kh" ]] && kh_files+=("$kh")
    done
    if (( ${{#kh_files}} > 0 )); then
        local kh_host
        while IFS= read -r kh_host; do
            [[ -n "$kh_host" ]] && _oxssh_host_list+=("$kh_host")
        done < <(awk '
            /^[[:space:]]*(#|$|@|\|)/ {{ next }}
            {{
                n = split($1, arr, ",")
                for (i = 1; i <= n; i++) {{
                    h = arr[i]
                    if (h == "" || h ~ /^!/ || h ~ /[*?|]/) continue
                    if (substr(h, 1, 1) == "[") {{
                        idx = index(h, "]")
                        if (idx > 2) h = substr(h, 2, idx - 2)
                    }}
                    if (h != "") print h
                }}
            }}
        ' "${{kh_files[@]}}" 2>/dev/null)
    fi

    typeset -ga _oxssh_hosts_result
    _oxssh_hosts_result=(${{(u)_oxssh_host_list}})
}}

_oxssh_hosts() {{
    compset -P '*@'
    _oxssh_collect_hosts
    local expl
    _wanted hosts expl 'SSH host' compadd -a _oxssh_hosts_result
}}

_oxssh_jump_hosts() {{
    local had_comma=0
    if compset -P '*,'; then
        had_comma=1
    fi
    if compset -P '*@'; then
        _oxssh_collect_hosts
        local expl
        _wanted hosts expl 'jump host' compadd -a _oxssh_hosts_result
        return
    fi
    _oxssh_collect_hosts
    local expl
    if (( had_comma )); then
        _wanted hosts expl 'jump host' compadd -a _oxssh_hosts_result
    else
        _wanted hosts expl 'jump host' compadd -- none "${{_oxssh_hosts_result[@]}}"
    fi
}}

_oxssh_config_option() {{
    if compset -P '*='; then
        local key="${{IPREFIX%=}}"
        key="${{key#-o}}"
        case "${{key:l}}" in
            {bool_keys}) compadd -- yes no ;;
{enum_cases}{values_or_file_cases}            {file_keys}) _files ;;
            {file_or_none_keys}) _alternative 'none:none:(none)' 'files:file:_files' ;;
            {host_keys}) _oxssh_jump_hosts ;;
            {host_or_none_keys}) _oxssh_jump_hosts ;;
            {cipher_keys}) compadd -- {ciphers} ;;
            {mac_keys}) compadd -- {macs} ;;
            {kex_keys}) compadd -- {kex} ;;
            {key_alg_keys}) compadd -- {keys} ;;
        esac
        return
    fi

    local -a opts
    opts=(
{opt_descriptions}    )
    _describe -t ssh-options 'configuration option' opts -S '='
}}

_oxssh() {{
    if (( CURRENT == 3 )) && [[ "${{words[2]}}" == "shell-init" ]]; then
        compadd -- {shell_init_targets}
        return 0
    fi

    _arguments -s -S \
{arg_specs}        '1:destination:_oxssh_hosts' \
        '*::command:_normal'
}}

_oxssh "$@"
"#,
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

fn fish_escape_single(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn generate_fish_completions() -> String {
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
        let _ = writeln!(opt_entries, "        printf '%s%s=\\t%s\\n' \"$prefix\" '{}' '{desc}'", spec.name);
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
        r#"# Fish completion for oxssh / ssh (generated by `oxssh --completions fish`)

function __oxssh_parse_config_file --argument-names file depth
    test "$depth" -gt 16; and return
    test -r "$file" -a -f "$file"; or return
    if contains -- "$file" $__oxssh_seen_files
        return
    end
    set -a __oxssh_seen_files "$file"

    set -l base_dir (path dirname -- "$file" 2>/dev/null; or dirname -- "$file")
    while read -l line
        set line (string trim -- "$line")
        test -z "$line"; and continue
        string match -qr '^#' -- "$line"; and continue
        set -l kw (string lower -- (string replace -r '[[:space:]=].*$' '' -- "$line"))
        set -l rest (string replace -r '^[^[:space:]=]+[[:space:]=]+' '' -- "$line")
        switch "$kw"
            case host
                for tok in (string split -n ' ' -- (string replace -ra '[[:space:]]+' ' ' -- "$rest"))
                    string match -qr '^#' -- "$tok"; and break
                    set tok (string trim -c "\"'" -- "$tok")
                    test -z "$tok"; and continue
                    string match -qr '^!|[*?]' -- "$tok"; and continue
                    printf '%s\n' "$tok"
                end
            case include
                for pat in (string split -n ' ' -- (string replace -ra '[[:space:]]+' ' ' -- "$rest"))
                    string match -qr '^#' -- "$pat"; and break
                    set pat (string trim -c "\"'" -- "$pat")
                    test -z "$pat"; and continue
                    set pat (string replace -r '^~/' "$HOME/" -- "$pat")
                    if not string match -qr '^/' -- "$pat"
                        set pat "$base_dir/$pat"
                    end
                    for f in (sh -c 'for p in $1; do [ -f "$p" ] && printf "%s\n" "$p"; done' _ "$pat" 2>/dev/null)
                        __oxssh_parse_config_file "$f" (math "$depth + 1")
                    end
                end
        end
    end < "$file"
end

function __oxssh_collect_hosts
    set -l tokens (commandline -opc)
    set -l cfg_override ""
    set -l idx 2
    while test "$idx" -le (count $tokens)
        if test "$tokens[$idx]" = "-F"
            set -l next (math "$idx + 1")
            if test "$next" -le (count $tokens)
                set cfg_override "$tokens[$next]"
            end
            set idx (math "$idx + 2")
            continue
        else if string match -qr '^-F.+' -- "$tokens[$idx]"
            set cfg_override (string sub -s 3 -- "$tokens[$idx]")
        end
        set idx (math "$idx + 1")
    end

    set -g __oxssh_seen_files
    set -l xdg_cfg "$HOME/.config/oxssh/config"
    if set -q XDG_CONFIG_HOME; and test -n "$XDG_CONFIG_HOME"
        set xdg_cfg "$XDG_CONFIG_HOME/oxssh/config"
    end

    begin
        if test -n "$cfg_override"
            if test "$cfg_override" != "none"
                set cfg_override (string replace -r '^~/' "$HOME/" -- "$cfg_override")
                __oxssh_parse_config_file "$cfg_override" 0
            end
        else
            __oxssh_parse_config_file "$xdg_cfg" 0
            __oxssh_parse_config_file "$HOME/.ssh/config" 0
            __oxssh_parse_config_file "/etc/ssh/ssh_config" 0
        end

        set -l kh_files
        for kh in "$HOME/.ssh/known_hosts" "$HOME/.ssh/known_hosts2" "/etc/ssh/ssh_known_hosts"
            test -r "$kh" -a -f "$kh"; and set -a kh_files "$kh"
        end
        if test (count $kh_files) -gt 0
            awk '
                /^[[:space:]]*(#|$|@|\|)/ {{ next }}
                {{
                    n = split($1, arr, ",")
                    for (i = 1; i <= n; i++) {{
                        h = arr[i]
                        if (h == "" || h ~ /^!/ || h ~ /[*?|]/) continue
                        if (substr(h, 1, 1) == "[") {{
                            idx = index(h, "]")
                            if (idx > 2) h = substr(h, 2, idx - 2)
                        }}
                        if (h != "") print h
                    }}
                }}
            ' $kh_files 2>/dev/null
        end
    end | awk '!seen[$0]++'
    set -e __oxssh_seen_files
end

function __oxssh_complete_hosts
    set -l tok (commandline -ct)
    set -l user_prefix ""
    if string match -q '*@*' -- "$tok"
        set user_prefix (string replace -r '@[^@]*$' '@' -- "$tok")
    end
    for h in (__oxssh_collect_hosts)
        printf '%s%s\n' "$user_prefix" "$h"
    end
end

function __oxssh_complete_jump_hosts
    set -l tok (commandline -ct)
    set -l hop_prefix ""
    set -l hop_cur "$tok"
    if string match -q '*,*' -- "$tok"
        set hop_prefix (string replace -r ',[^,]*$' ',' -- "$tok")
        set hop_cur (string replace -r '^.*,' '' -- "$tok")
    else
        echo none
    end
    set -l user_prefix ""
    if string match -q '*@*' -- "$hop_cur"
        set user_prefix (string replace -r '@[^@]*$' '@' -- "$hop_cur")
    end
    for h in (__oxssh_collect_hosts)
        printf '%s%s%s\n' "$hop_prefix" "$user_prefix" "$h"
    end
end

function __oxssh_complete_option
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
{enum_cases}{values_or_file_cases}        case {file_keys}
            for p in (__fish_complete_path "$val")
                printf '%s%s=%s\n' "$prefix" "$key" "$p"
            end
        case {file_or_none_keys}
            printf '%s%s=none\n' "$prefix" "$key"
            for p in (__fish_complete_path "$val")
                printf '%s%s=%s\n' "$prefix" "$key" "$p"
            end
        case {host_keys}
            for h in (__oxssh_collect_hosts)
                printf '%s%s=%s\n' "$prefix" "$key" "$h"
            end
        case {host_or_none_keys}
            printf '%s%s=none\n' "$prefix" "$key"
            for h in (__oxssh_collect_hosts)
                printf '%s%s=%s\n' "$prefix" "$key" "$h"
            end
        case {cipher_keys}
            for v in {ciphers}
                printf '%s%s=%s\n' "$prefix" "$key" "$v"
            end
        case {mac_keys}
            for v in {macs}
                printf '%s%s=%s\n' "$prefix" "$key" "$v"
            end
        case {kex_keys}
            for v in {kex}
                printf '%s%s=%s\n' "$prefix" "$key" "$v"
            end
        case {key_alg_keys}
            for v in {keys}
                printf '%s%s=%s\n' "$prefix" "$key" "$v"
            end
    end
end

function __oxssh_needs_destination
    set -l tokens (commandline -opc)
    if test (count $tokens) -ge 2; and test "$tokens[2]" = "shell-init"
        return 1
    end
    set -l skip_next 0
    set -l seen_dd 0
    for tok in $tokens[2..-1]
        if test "$skip_next" -eq 1
            set skip_next 0
            continue
        end
        if test "$seen_dd" -eq 1
            return 1
        end
        if test "$tok" = "--"
            set seen_dd 1
            continue
        end
        if contains -- "$tok" {req_long_tokens} {arg_short_tokens}
            set skip_next 1
            continue
        end
        if string match -qr '^-' -- "$tok"
            continue
        end
        return 1
    end
    return 0
end

complete -c oxssh -f
complete -c oxssh -n 'set -l t (commandline -opc); test (count $t) -eq 2; and test "$t[2]" = "shell-init"' -a '{shell_init_targets}' -d 'Target shell for shell-init'
complete -c oxssh -n '__oxssh_needs_destination' -a '(__oxssh_complete_hosts)' -d 'SSH host'
{flag_lines}"#,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{CliArgs, format_usage};
    use std::collections::BTreeSet;

    fn extract_parse_long_option_arms() -> BTreeSet<String> {
        let src = include_str!("cli.rs");
        let start = src
            .find("fn parse_long_option(")
            .expect("parse_long_option in cli.rs");
        let end = src[start..]
            .find("fn parse_short_cluster(")
            .expect("parse_short_cluster after parse_long_option");
        let body = &src[start..start + end];
        let match_start = body.find("match name {").expect("match name in parse_long_option");
        let mut arms = BTreeSet::new();
        for line in body[match_start..].lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix('"')
                && let Some((opt, after)) = rest.split_once('"')
                && after.trim_start().starts_with("=>")
            {
                arms.insert(opt.to_owned());
            }
        }
        arms
    }

    fn extract_parse_short_cluster_arms() -> BTreeSet<char> {
        let src = include_str!("cli.rs");
        let start = src
            .find("fn parse_short_cluster(")
            .expect("parse_short_cluster in cli.rs");
        let end = src[start..]
            .find("pub fn effective_cli_user(")
            .expect("effective_cli_user after parse_short_cluster");
        let body = &src[start..start + end];
        let match_start = body.find("match ch {").expect("match ch in parse_short_cluster");
        let mut chars = BTreeSet::new();
        for line in body[match_start..].lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('\'') || !trimmed.contains("=>") {
                continue;
            }
            let lhs = trimmed.split("=>").next().unwrap_or("");
            for part in lhs.split('|') {
                let p = part.trim();
                let bytes = p.as_bytes();
                if bytes.len() == 3 && bytes[0] == b'\'' && bytes[2] == b'\'' {
                    chars.insert(bytes[1] as char);
                }
            }
        }
        chars
    }

    #[test]
    fn cli_long_and_short_tables_stay_in_lockstep_with_parser() {
        let parser_longs = extract_parse_long_option_arms();
        let mut declared_longs = BTreeSet::new();
        for spec in PUBLIC_LONG_OPTIONS {
            assert!(
                declared_longs.insert(spec.name.to_owned()),
                "duplicate public long option: --{}",
                spec.name
            );
        }
        for &hidden in HIDDEN_LONG_OPTIONS {
            assert!(
                declared_longs.insert(hidden.to_owned()),
                "hidden long option overlaps public table: --{hidden}"
            );
        }
        assert_eq!(
            parser_longs, declared_longs,
            "PUBLIC_LONG_OPTIONS + HIDDEN_LONG_OPTIONS drifted from parse_long_option in cli.rs"
        );

        let parser_shorts = extract_parse_short_cluster_arms();
        let mut declared_shorts = BTreeSet::new();
        for spec in PUBLIC_SHORT_OPTIONS {
            assert!(
                declared_shorts.insert(spec.flag),
                "duplicate public short option: -{}",
                spec.flag
            );
        }
        for &hidden in HIDDEN_SHORT_OPTIONS {
            assert!(
                declared_shorts.insert(hidden),
                "hidden short option overlaps public table: -{hidden}"
            );
        }
        assert_eq!(
            parser_shorts, declared_shorts,
            "PUBLIC_SHORT_OPTIONS + HIDDEN_SHORT_OPTIONS drifted from parse_short_cluster in cli.rs"
        );
    }

    #[test]
    fn every_public_long_option_parses_in_cli_args() {
        for spec in PUBLIC_LONG_OPTIONS {
            let flag = format!("--{}", spec.name);
            match spec.arg_kind {
                ArgKind::None => {
                    let argv = if matches!(spec.name, "help" | "version") {
                        vec![flag.clone()]
                    } else {
                        vec![flag.clone(), "example.com".to_owned()]
                    };
                    CliArgs::parse_from(argv)
                        .unwrap_or_else(|e| panic!("failed to parse {flag}: {e}"));
                }
                ArgKind::Enum(vals) => {
                    for &v in vals {
                        let argv_sep = if matches!(spec.name, "shell-init" | "completions") {
                            vec![flag.clone(), v.to_owned()]
                        } else {
                            vec![flag.clone(), v.to_owned(), "example.com".to_owned()]
                        };
                        CliArgs::parse_from(argv_sep)
                            .unwrap_or_else(|e| panic!("failed to parse {flag} {v}: {e}"));

                        let inline = format!("{flag}={v}");
                        let argv_eq = if matches!(spec.name, "shell-init" | "completions") {
                            vec![inline.clone()]
                        } else {
                            vec![inline.clone(), "example.com".to_owned()]
                        };
                        CliArgs::parse_from(argv_eq)
                            .unwrap_or_else(|e| panic!("failed to parse {inline}: {e}"));
                    }
                    if spec.optional_arg {
                        CliArgs::parse_from([flag.as_str(), "example.com"])
                            .unwrap_or_else(|e| panic!("failed to parse bare {flag}: {e}"));
                    }
                }
                ArgKind::FreeText(_) | ArgKind::Host | ArgKind::File | ArgKind::FileOrNone => {
                    let sample = match spec.name {
                        "quic-port" => "2323",
                        "udpmux-links" | "predict-threshold-ms" | "shell-assist-max-history" => "4",
                        "url-path" => "/ssh3-term",
                        _ => "sample-val",
                    };
                    CliArgs::parse_from([flag.as_str(), sample, "example.com"])
                        .unwrap_or_else(|e| panic!("failed to parse {flag} {sample}: {e}"));
                    let inline = format!("{flag}={sample}");
                    CliArgs::parse_from([inline.as_str(), "example.com"])
                        .unwrap_or_else(|e| panic!("failed to parse {inline}: {e}"));
                }
                ArgKind::JumpHosts | ArgKind::ConfigOption | ArgKind::Ciphers | ArgKind::Macs => {}
            }
        }
    }

    #[test]
    fn completions_include_all_public_flags_and_config_keys_and_omit_hidden_flags() {
        let usage = format_usage();
        let bash = generate_client_completions(CompletionShell::Bash);
        let zsh = generate_client_completions(CompletionShell::Zsh);
        let fish = generate_client_completions(CompletionShell::Fish);

        // Hidden flags (and non-existent `--macos-reconnect`) MUST NEVER appear in usage or completions.
        for forbidden in [
            "--restore-terminal-session",
            "--install-macos-reconnect",
            "--uninstall-macos-reconnect",
            "--macos-reconnect",
            "restore-terminal-session",
            "install-macos-reconnect",
            "uninstall-macos-reconnect",
            "macos-reconnect",
        ] {
            assert!(!usage.contains(forbidden), "usage leaked hidden flag {forbidden}");
            assert!(!bash.contains(forbidden), "bash completions leaked hidden flag {forbidden}");
            assert!(!zsh.contains(forbidden), "zsh completions leaked hidden flag {forbidden}");
            assert!(!fish.contains(forbidden), "fish completions leaked hidden flag {forbidden}");
        }

        // `--wait-for-network` MUST remain public in usage and all completions.
        assert!(usage.contains("--wait-for-network"));
        assert!(bash.contains("--wait-for-network"));
        assert!(zsh.contains("--wait-for-network"));
        assert!(fish.contains("-l wait-for-network"));

        // Every public long flag appears in all three completion scripts.
        for spec in PUBLIC_LONG_OPTIONS {
            let long_flag = format!("--{}", spec.name);
            assert!(bash.contains(&long_flag), "bash missing {long_flag}");
            assert!(zsh.contains(&long_flag), "zsh missing {long_flag}");
            assert!(
                fish.contains(&format!("-l {}", spec.name)),
                "fish missing -l {}",
                spec.name
            );
        }

        // Every config key from `oxssh-config` appears in all three completion scripts.
        for cfg_opt in CLIENT_CONFIG_OPTIONS {
            assert!(
                bash.contains(cfg_opt.name),
                "bash missing -o key {}",
                cfg_opt.name
            );
            assert!(
                zsh.contains(cfg_opt.name),
                "zsh missing -o key {}",
                cfg_opt.name
            );
            assert!(
                fish.contains(cfg_opt.name),
                "fish missing -o key {}",
                cfg_opt.name
            );
        }

        // Verify bash host filter hook is present.
        assert!(bash.contains("_oxssh_host_filter"));
    }

    #[cfg(unix)]
    #[test]
    fn live_bash_completion_syntax_and_behavior() {
        use std::process::Command;

        let bash_script = generate_client_completions(CompletionShell::Bash);

        let dir = std::env::temp_dir().join(format!(
            "oxssh-bash-comp-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ssh/conf.d")).unwrap();
        let script_path = dir.join("oxssh.bash");
        std::fs::write(&script_path, &bash_script).unwrap();

        // 1. Verify zero bash syntax errors (`bash -n`).
        let syntax = Command::new("bash")
            .args(["--norc", "--noprofile", "-n"])
            .arg(&script_path)
            .output()
            .expect("invoke bash -n");
        assert!(
            syntax.status.success(),
            "bash -n failed: {}",
            String::from_utf8_lossy(&syntax.stderr)
        );

        // Create temporary SSH config (with Include, wildcards, negations) and known_hosts.
        std::fs::write(
            dir.join(".ssh/config"),
            "\
Include conf.d/*.conf

Host alpha-box *.wildcard !excluded-box
    User alice

Host beta-box
    HostName 10.0.0.2
",
        )
        .unwrap();
        std::fs::write(
            dir.join(".ssh/conf.d/extra.conf"),
            "\
Host included-box blocked.ad.example
    Port 2323
",
        )
        .unwrap();
        std::fs::write(
            dir.join(".ssh/known_hosts"),
            "\
# comment
|1|hashed== ssh-ed25519 AAAA
[known-port.local]:2222,192.0.2.55 ssh-ed25519 AAAA
@revoked revoked.example ssh-ed25519 AAAA
",
        )
        .unwrap();

        let run_case = |snippet: &str| -> Vec<String> {
            let full = format!(
                "source {:?}\n{snippet}\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"",
                script_path
            );
            let out = Command::new("bash")
                .args(["--norc", "--noprofile", "-c", &full])
                .env("HOME", &dir)
                .env("XDG_CONFIG_HOME", dir.join(".config"))
                .output()
                .expect("run bash completion case");
            assert!(
                out.status.success(),
                "bash snippet failed: {}\nstderr: {}",
                snippet,
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.stderr.is_empty(),
                "bash snippet emitted unexpected stderr for `{}`: {}",
                snippet,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };

        // 2. Long flag prefix completion
        assert_eq!(
            run_case("COMP_WORDS=(ssh --trans); COMP_CWORD=1; _oxssh_complete"),
            vec!["--transport"]
        );

        // 3. Space-separated enum value completion
        assert_eq!(
            run_case("COMP_WORDS=(ssh --transport ''); COMP_CWORD=2; _oxssh_complete"),
            vec!["auto", "quic", "ssh3", "ssh2", "udpmux"]
        );

        // 4. `--opt=val` both split on '=' (default COMP_WORDBREAKS) and unsplit
        assert_eq!(
            run_case("COMP_WORDS=(ssh --transport = q); COMP_CWORD=3; _oxssh_complete"),
            vec!["quic"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh --transport=q); COMP_CWORD=1; _oxssh_complete"),
            vec!["quic"]
        );
        assert_eq!(
            run_case(
                "COMP_WORDBREAKS=' '; COMP_WORDS=(ssh --transport=q); COMP_CWORD=1; _oxssh_complete"
            ),
            vec!["--transport=quic"]
        );

        // 5. `-o Key=` completion (both PascalCase and case-insensitive)
        assert_eq!(
            run_case("COMP_WORDS=(ssh -o Trans); COMP_CWORD=2; _oxssh_complete"),
            vec!["TransportMode="]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh -o trans); COMP_CWORD=2; _oxssh_complete"),
            vec!["TransportMode="]
        );

        // 6. `-o Key=val` completion (unsplit, split on '=', and attached `-oKey=val`)
        assert_eq!(
            run_case("COMP_WORDS=(ssh -o TransportMode=q); COMP_CWORD=2; _oxssh_complete"),
            vec!["quic"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh -o TransportMode = q); COMP_CWORD=4; _oxssh_complete"),
            vec!["quic"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh -oTransportMode = q); COMP_CWORD=3; _oxssh_complete"),
            vec!["quic"]
        );
        assert_eq!(
            run_case(
                "COMP_WORDBREAKS=' '; COMP_WORDS=(ssh -o TransportMode=q); COMP_CWORD=2; _oxssh_complete"
            ),
            vec!["TransportMode=quic"]
        );

        // 7. `-O` and `-Q` values
        assert_eq!(
            run_case("COMP_WORDS=(ssh -O ''); COMP_CWORD=2; _oxssh_complete"),
            vec!["check", "forward", "cancel", "exit", "stop"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh -Q ''); COMP_CWORD=2; _oxssh_complete"),
            vec!["kex", "cipher", "mac", "key", "sig", "key-sig", "oxssh-rich"]
        );

        // 8. Host completion from config + Include + known_hosts (excluding wildcards/negations/hashed/revoked)
        let hosts = run_case("COMP_WORDS=(ssh ''); COMP_CWORD=1; _oxssh_complete");
        assert!(hosts.contains(&"alpha-box".to_owned()), "hosts={hosts:?}");
        assert!(hosts.contains(&"beta-box".to_owned()), "hosts={hosts:?}");
        assert!(hosts.contains(&"included-box".to_owned()), "hosts={hosts:?}");
        assert!(hosts.contains(&"known-port.local".to_owned()), "hosts={hosts:?}");
        assert!(hosts.contains(&"192.0.2.55".to_owned()), "hosts={hosts:?}");
        assert!(!hosts.iter().any(|h| h.contains('*') || h.contains('!') || h.contains('|') || h == "revoked.example"));

        // 9. `user@host` prefix preservation (unsplit and split on '@')
        assert_eq!(
            run_case("COMP_WORDS=(ssh alice@inc); COMP_CWORD=1; _oxssh_complete"),
            vec!["alice@included-box"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh alice @ inc); COMP_CWORD=3; _oxssh_complete"),
            vec!["included-box"]
        );

        // 10. `-J` comma-separated hosts and `--alt-host`
        assert_eq!(
            run_case("COMP_WORDS=(ssh -J alpha-box,bob@bet); COMP_CWORD=2; _oxssh_complete"),
            vec!["alpha-box,bob@beta-box"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh --alt-host inc); COMP_CWORD=2; _oxssh_complete"),
            vec!["included-box"]
        );

        // 11. `_oxssh_host_filter` hook filters hosts without breaking option completion
        let filtered_hosts = run_case(
            "_oxssh_host_filter() { grep -v 'blocked\\.ad\\.example'; }\nCOMP_WORDS=(ssh ''); COMP_CWORD=1; _oxssh_complete",
        );
        assert!(filtered_hosts.contains(&"included-box".to_owned()));
        assert!(!filtered_hosts.contains(&"blocked.ad.example".to_owned()));
        let opts_with_filter = run_case(
            "_oxssh_host_filter() { grep -v 'blocked\\.ad\\.example'; }\nCOMP_WORDS=(ssh --trans); COMP_CWORD=1; _oxssh_complete",
        );
        assert_eq!(opts_with_filter, vec!["--transport"]);

        // 12. Trailing options after `user@host` and `-L host:port:host` colon-split still complete,
        // while remote command stops oxssh option completion!
        assert_eq!(
            run_case("COMP_WORDS=(ssh alice @ alpha-box --trans); COMP_CWORD=4; _oxssh_complete"),
            vec!["--transport"]
        );
        assert_eq!(
            run_case("COMP_WORDS=(ssh -L 8080 : localhost : 80 --trans); COMP_CWORD=7; _oxssh_complete"),
            vec!["--transport"]
        );
        assert!(
            run_case("COMP_WORDS=(ssh alpha-box ls --trans); COMP_CWORD=3; _oxssh_complete")
                .is_empty()
        );

        // 13. `oxssh shell-init <bash|zsh>`
        assert_eq!(
            run_case("COMP_WORDS=(oxssh shell-init ''); COMP_CWORD=2; _oxssh_complete"),
            vec!["bash", "zsh"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
