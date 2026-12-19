use super::*;

/// Heuristic matching OpenSSH's `-L` bind-host omission rule so `-g` promotes only implicit binds.
pub(super) fn is_implicit_bind_local_forward(raw: &str) -> bool {
    let s = raw.trim();
    let s = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("udp/"))
        .or_else(|| s.strip_prefix("udp:"))
        .unwrap_or(s);
    if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") || s.starts_with("unix:") {
        return false;
    }
    // Count colon-separated fields outside `[...]`.
    let count = count_colon_fields(s);
    // `port:host:hostport` (3 fields) or `port:/remote.sock` (2 fields where first is port)
    // omit the bind host.
    match count {
        2 => s
            .split(':')
            .next()
            .is_some_and(|p| p.parse::<u16>().is_ok()),
        3 => s
            .split(':')
            .next()
            .is_some_and(|p| p.parse::<u16>().is_ok()),
        _ => false,
    }
}

pub(super) fn is_implicit_bind_dynamic(raw: &str) -> bool {
    let s = raw.trim();
    !s.contains(':') && s.parse::<u16>().is_ok()
}

pub(super) fn count_colon_fields(s: &str) -> usize {
    let mut in_brackets = false;
    let mut count = 1usize;
    for ch in s.chars() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => count += 1,
            _ => {}
        }
    }
    count
}

/// Format OpenSSH-style usage/help text.
pub fn format_usage() -> String {
    format!(
        "\
{VERSION_STRING}
usage: oxssh [-46AaCfGgMNnqsTtVvXxY] [-B bind_interface] [-b bind_address]
             [-c cipher_spec] [-D [bind_address:]port] [-E log_file]
             [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]
             [-J destination] [-L address] [-l login_name] [-m mac_spec]
             [-O ctl_cmd] [-o option] [-P tag] [-p port] [-Q query_option]
             [-R address] [-S ctl_path] [-W host:port]
             [-w local_tun[:remote_tun]] [oxssh_options]
             [user@]hostname [command [argument ...]]
       oxssh --forwards [list | stop ID | prune [--confirmed] CATEGORY...]
       oxssh shell-init <bash|zsh>
       oxssh --completions <bash|zsh|fish>

Transport & multipath options:
  --transport <auto|quic|ssh3|ssh2|udpmux>   Select transport protocol
  --quic-port <PORT>                         UDP/QUIC destination port
  --redundancy <auto|1|2|3>                  Packet duplication redundancy
  --udpmux-links <N>                         UDP mux parallel links
  --multipath <auto|no|fastest|split>        Multi-path bonding policy
  --tcp-companion [auto|yes|no]              TCP QMUX companion/failover mode
  --no-tcp-companion                         Disable TCP QMUX companion
  --alt-host <TARGET>                        Additional endpoint to race/bond
  --no-zero-rtt                              Disable 0-RTT fast reconnect
  --url-path <PATH>                          SSH3 HTTP/3 endpoint URL path

Local forwarding inventory (Unix):
  --forwards [list]                          Show this user's incoming and outgoing forwards
  --forwards stop ID                         Stop one listener, stream or ControlMaster
  --forwards prune CATEGORY...               Preview matching disconnected entries, then confirm
  --forwards prune all                       Preview all disconnected entries, then confirm
  --confirmed                                Skip the prompt (otherwise non-TTY is dry run)
  Services: sockets, ssh-agents, tcp, udp, socks, x11, tunnel
  Other categories: incoming, outgoing, listener, reverse-listener, stream, reverse-stream, ControlMaster

Session options:
  --[no-]persist                             Keep remote session across drops
  --attach <NAME>                            Attach to a persistent session
  --list-sessions                            List remote persistent sessions
  --end-session <NAME>                       Terminate a persistent session
  --wait-for-network                         Retry initial connect until ready

Terminal & shell options:
  --screen-diff [no|auto|yes]                Virtual terminal screen-diff sync
  --predict [no|auto|yes]                    Speculative local echo prediction
  --[no-]predict-underline                   Underline unconfirmed predictions
  --predict-threshold-ms <MS>                RTT threshold for --predict auto
  --[no-]shell-assist                        Enable local shell readline assist
  --shell-assist-max-history <N>             Max shell history entries synced
  --[no-]nested-passthrough                  Allow nested terminal passthrough

Diagnostics & setup:
  --doctor                                   Run DNS, TCP, QUIC, and key checks
  --shell-init <bash|zsh>                    Emit shell integration script
  --completions <bash|zsh|fish>              Emit shell completion script
  -h, --help                                 Show this help message and exit
  -V, --version                              Show version information and exit"
    )
}
