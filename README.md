# OxSSH

Drop-in Rust replacement for OpenSSH (`oxssh` and `oxsshd`) supporting **native QUIC (`oxssh/1`)**, **standard TCP SSHv2** (with post-quantum `mlkem768x25519-sha256` and `sntrup761x25519-sha512`), and **SSH3 (`h3`)** interoperability on Linux, macOS, and Windows.

Built strictly with **Tokio async single-owner actors, channels, and lock-free atomics** (zero `Mutex`, `RwLock`, or `parking_lot` across all 17 crates, enforced by [scripts/check_no_locks.sh](scripts/check_no_locks.sh)), and `#![forbid(unsafe_code)]` everywhere except tightly scoped OS wrappers in `oxssh-platform`.

## Highlights

- **Multi-protocol racing (`--transport auto`, default)**: Simultaneously races 2 UDP QUIC sockets (offering ALPN `["oxssh/1", "h3"]`) and TCP SSHv2, plus dual-stack IPv4 + IPv6 and multi-target aliases (`HostNames` / `AltHostName` / `--alt-host`).
- **Adaptive flaky-link packet duplication (`oxssh-flaky`)**: Automatically measures wire and QUIC loss rates and duplicates RTT-sensitive packets (1x, 2x, or 3x) with O(1) lock-free deduplication and size-scaled loss thresholds (tiny packets duplicate at 1.5% / 8% loss; 1200 B bulk packets duplicate only at 10% / 22% loss). Unreliable UDP tunnels (`-L udp:`, `-R udp:`, ProxyJump UDP) stay strictly 1x.
- **Forward-secret single-use challenge-pool 0-RTT (`oxssh-crypto`)**: 252-byte Ed25519 envelope fitting in a single UDP packet, RAM-only server challenge pool (no CoW disk/snapshot leakage), sharded 64-bit blinded tags (`attempt_idx` 0..=255 at 1x server RAM), mandatory live SSH private-key signature binding `blake3(intent)`, configurable `zero_rtt_sibling_window_ms` (default 2000 ms), and automatic 0-RTT flood shedding.
- **Session survival (`oxssh-session`)**: Exact byte-offset replay across IP changes (QUIC migration), network drops, and `oxsshd` restarts via detached `--session-holder` subprocesses and persistent QUIC stateless reset keys.
- **Full OpenSSH parity + UDP features**:
  - Local, Remote, Dynamic SOCKS4/5, and stdio forwarding (`-L`, `-R`, `-D`, `-W`), **UDP forwarding** (`-L udp:...`, `-R udp:...`), Unix domain sockets (`StreamLocal`), SSH agent (`-A` + `session-bind@openssh.com`), X11 (`-X`/`-Y`), TUN/TAP (`-w`).
  - `ControlMaster` / `ControlPath` / `ControlPersist` (`-M`, `-S`, `-O`), escape sequences (`~.`, `~C`, `~#`, `~^Z`, `~?`), `ObscureKeystrokeTiming`, built-in `internal-sftp` with chroot jail, full `~/.ssh/config` (`Host`, `Match`, `Include`, `%` tokens, `CanonicalizeHostname`), and `oxsshd.toml` / `sshd_config` (`-t`, `-T`, `SIGHUP` live reload).
  - All 4 `ProxyJump` topologies, including jumping through a plain TCP SSHv2 bastion into a QUIC `oxsshd` target using an in-process, lock-free 20-link parallel TCP UDP multiplexer (`oxssh-udpmux`).
- **Dual-stack & multi-target multipath bonding (`oxssh-multipath`)**: Bonds multiple responding sibling paths sharing a `handshake_id` with zero duplicate SSH auth prompts, preferring the fastest path when dominant, splitting proportionally (e.g., 50/50) when balanced, and failing over in 0-RTT on path drop.
- **Opt-in double-sided virtual terminal buffer & local echo (`oxssh-term`, OFF by default)**:
  - Server always maintains an `alacritty_terminal` mirror (`D4_unified_sota` 2D motion-compensated block shifts + `F4_adaptive_4tier_sota` 4-tier frame coalescing + `DECRQM ?2026$p` auto-responder).
  - Client enables via `--screen-diff <no|auto|yes>` / `ScreenDiff` and `--predict <no|auto|yes>` / `PredictiveEcho`.
- **Opt-in Bash/Zsh shell assist & nested OxSSH/tmux relay (`oxssh-shell`, OFF by default)**:
  - Local readline/ZLE emulation (`Up`/`Down`, `Ctrl-R`/`Ctrl-S`, `Tab` prefix + 2-level subcommand / 1-level filepath prefetching, Emacs shortcuts) driven by server-side PTY probing or direct `.bashrc`/`.zshrc` hooks (`eval "$(oxssh shell-init bash|zsh)"`) gated behind strict root-owned non-writable binary path verification.
  - Nested OxSSH / tmux viewport discovery and direct relay over private unused ECMA-48 APC framing (`\x1b_OXSSH1;...\x1b\\`), active only when both outer and inner sessions opt in (`--nested-passthrough` / `NestedTerminalPassthrough yes`).
- **Daemon security (`oxssh-server`, `oxssh-platform`)**: 2-process Unix privilege separation, `StrictModes`, UID/GID drop + `closefrom`, `PerSourcePenalties` (IPv6 `/64`), `MaxStartups`, stateless QUIC Retry under flood, and bounded wire framing.

## Quick usage

```bash
# Connect (auto-races 2x UDP QUIC + TCP SSHv2, loads ~/.ssh/known_hosts + ~/.config/oxssh/known_hosts)
oxssh -p 2323 user@host

# Force QUIC with adaptive or fixed 2x/3x packet duplication
oxssh -p 2323 --transport quic --redundancy auto user@host
oxssh -p 2323 --transport quic --redundancy 2 user@host

# Enable opt-in flaky-link terminal enhancements (all OFF by default)
oxssh -p 2323 --screen-diff yes --predict auto --shell-assist user@host

# Optional Bash/Zsh prompt hook (put in ~/.bashrc or ~/.zshrc)
eval "$(oxssh shell-init bash)"
eval "$(oxssh shell-init zsh)"

# Multi-target alias in ~/.ssh/config
# Host mybox
#     HostName mybox.tailnet.ts.net
#     HostNames 100.110.132.92:2323, 192.168.1.50:2323
#     Port 2323
#     Multipath auto
#     ScreenDiff auto
#     PredictiveEcho auto
#     ShellAssist yes
#     ShellAssistMaxHistory 1000
#     NestedTerminalPassthrough no

# Diagnostics
oxssh --doctor -p 2323 user@host

# Run server (single-user or daemon)
oxsshd -f ~/.config/oxssh/oxsshd.toml --single-user
oxsshd -t -f ~/.config/oxssh/oxsshd.toml
```

## Workspace layout (17 crates)

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

- `oxssh-core`: shared types, errors, limits, paths, lock-free actor primitives
- `oxssh-proto`: bounded binary framing, `OxMessage`, 0-RTT envelopes, replay dedup, redundancy header
- `oxssh-crypto`: OpenSSH keys/certs/KRL/`known_hosts`/`authorized_keys`, PQ `X25519MLKEM768` TLS 1.3, forward-secret 0-RTT challenge pool, chaff scheduler
- `oxssh-config`: OpenSSH `ssh_config` and `oxsshd.toml` / `sshd_config` parser and validator
- `oxssh-flaky`: lock-free `AdaptiveRedundancySocket`, size-scaled loss thresholds, UDP tunnel non-duplication, BBR/flaky QUIC config, loss simulator
- `oxssh-multipath`: dual-stack IPv4+IPv6 parallel resolver, multi-target aliases, shared handshake group bonding, weighted split-tunnel scheduler, reorder buffer
- `oxssh-udpmux`: lock-free 20-link UDP-over-TCP multiplexer for SSH2-bastion ProxyJump
- `oxssh-ssh2`: post-quantum `russh` SSHv2 client/server + SFTP + agent forwarding
- `oxssh-ssh3`: HTTP/3 Extended CONNECT + QPACK + QUIC datagram + JWT SSH3 interop
- `oxssh-platform`: cross-platform PTY, Unix privsep, local IPC, TUN/TAP, X11, network monitor
- `oxssh-term`: double-sided `alacritty_terminal` mirror, `D4_unified_sota` 2D motion diff, `F4_adaptive_4tier_sota` frame coalescer, epoch-gated local echo predictor
- `oxssh-shell`: private APC ANSI extension, tmux viewport grid discovery, root-owned binary verifier, PTY prober, local readline/ZLE emulator
- `oxssh-session`: persistent detached `SessionHolder`, byte-offset ring buffer, reconnectable forward buffer, built-in `internal-sftp`
- `oxssh-mux`: `ControlMaster` actor and client (`-M`, `-S`, `-O`)
- `oxssh-transport`: `DdosActor`, `OxQuicClient`/`OxQuicServer`, `HandshakeRacer`, `DualServer`
- `oxssh-client`: `oxssh` CLI binary
- `oxssh-server`: `oxsshd` daemon binary

## Building & verification

```bash
# Enforce zero locks across all crates
./scripts/check_no_locks.sh

# Run full workspace test suite (NixOS)
nix shell nixpkgs#gcc nixpkgs#cmake nixpkgs#pkg-config -c env RUSTFLAGS="-D warnings" cargo test --workspace
```
