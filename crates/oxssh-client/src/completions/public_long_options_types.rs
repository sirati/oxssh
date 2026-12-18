use super::*;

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

/// Supported `-Q <query_option>` values (matches `run_query_option`).
pub const QUERY_OPTIONS: &[&str] = &[
    "help",
    "kex",
    "cipher",
    "cipher-auth",
    "compression",
    "protocol-version",
    "key-cert",
    "key-plain",
    "mac",
    "key",
    "sig",
    "key-sig",
    "oxssh-rich",
];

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
