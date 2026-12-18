use super::*;

/// Authoritative table of all public short options of `oxssh`.
#[rustfmt::skip]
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

pub(super) fn supported_ciphers_str() -> String {
    OXSSH_CIPHER_ORDER
        .iter()
        .map(|c| c.as_ref())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn supported_macs_str() -> String {
    OXSSH_MAC_ORDER
        .iter()
        .map(|m| m.as_ref())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn supported_kex_str() -> String {
    OXSSH_KEX_ORDER
        .iter()
        .map(|k| k.as_ref())
        .filter(|k| !k.starts_with("ext-info-") && !k.starts_with("kex-strict-"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn supported_keys_str() -> String {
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
