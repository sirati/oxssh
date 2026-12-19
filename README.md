# OxSSH

Drop-in replacement for `ssh` and `sshd` that additionally speaks the SSH3 protocol and the QuicOxSSH protocol.

It also supports:

- UDP proxy and reverse proxy.
- Proxy jumping through heterogeneous protocols.
- Multiplexing UDP over multiple TCP SSHv2 connections, either by running a helper process on the remote host or by using multiple SSHv2 connections without a helper when proxy jumping to SSH3 or QuicOxSSH.
- Negotiated bulk transfers for the built-in SFTP subsystem and applications that can describe independent objects. See [Bulk transfers](https://github.com/sirati/oxssh/blob/main/BULK.md).

See [SECURITY.md](https://github.com/sirati/oxssh/blob/main/SECURITY.md) for deployment boundaries, compatibility changes and verification commands.

## Forwarding through a reconnect

Press Enter, then `~?`, to see ControlMaster details and the live forwarding
table. Use `~#` for the full listing on a small terminal. Local and reverse
entries show their bound address or Unix path and destination. The owning
client also shows active connection counts.

Two updated OxSSH endpoints automatically negotiate stream recovery for
local and reverse TCP, Unix sockets and SOCKS connections over native QUIC.
During a path outage the endpoints keep their application sockets open.
Writes may block once the buffers fill. After reconnect, each direction
continues from its last acknowledged byte. UDP mappings refresh, but lost
datagrams are not replayed.

This works while both processes and application sockets survive. It cannot
override application deadlines, a process restart, or a target closing its
socket. Old peers keep their original forwarding protocol. An intentional
disconnect releases the forwards. `--persist` does not save forwarding rules
for a future client. A running ControlMaster still follows `ControlPersist`.

## Managing local forwarding sockets

Run these commands in a separate terminal on the machine that owns the sockets.
They work without a destination, a working network connection or a ControlMaster.

| Command | Effect |
| --- | --- |
| `oxssh --forwards` | List this Unix user's forwarding entries, including IDs, process IDs, state, direction and endpoints. |
| `oxssh --forwards stop ID` | Request shutdown of the specific entry. Copy its complete ID from the list. |
| `oxssh --forwards prune sockets` | Preview disconnected Unix socket forwards. |
| `oxssh --forwards prune ssh-agents` | Preview disconnected SSH agent forwarding. |
| `oxssh --forwards prune tcp udp` | Preview disconnected TCP and UDP forwards. |
| `oxssh --forwards prune all` | Preview all disconnected entries. |
| `oxssh --forwards prune sockets,udp --confirmed` | Print the preview and prune without prompting. |

**Prune always prints its selection first.** At the `[y/N]` prompt, press Enter
to cancel or type `y` or `yes` to proceed. If stdin or stdout is not a terminal,
the default is a dry run. Use `--confirmed` for unattended cleanup. After
confirmation, OxSSH rechecks each previewed ID and lists entries it kept
open, including any that reconnected during the prompt.

Select a service (`sockets`, `ssh-agents`, `tcp`, `udp`, `socks`, `x11`,
`tunnel`), direction (`incoming`, `outgoing`) or kind (`listener`,
`reverse-listener`, `stream`, `reverse-stream`, `ControlMaster`). The listing
shows service labels in brackets. Unix sockets, forwarded agents, and SOCKS
are separate categories. Listeners use the bound endpoint type and streams
use their own endpoint type. Multiple categories separated by spaces or
commas match **any** selection. Bare `prune` is rejected. Use `all` alone.

**Outgoing** entries belong to local clients. **Incoming** entries belong to
the local daemon and are visible only to the account that owns them. Stopping a
listener prevents new connections. Stop a stream separately to close its
existing connection. Stopping a ControlMaster behaves like `-O stop`, allowing
attached sessions to finish.

Pruning discards pending recovery for the selected sockets. Use it only when
you no longer want those connections to resume. Run the list again to confirm
shutdown. An unreachable machine cannot receive a stop request. Run the command
there too if it still holds a disconnected socket.

The inventory covers updated OxSSH processes sharing the same Unix `/tmp`.
It does not scan other programs' sockets or delete unrelated files.

## Incremental Nix builds

Run `nix build .#oxssh` to build both executables and shell completions.
The package uses crate2nix with a separate derivation for each crate. A source
edit rebuilds that crate and its dependents. Editing only the client leaves
the daemon cached. The first build needs a new cache.

After changing Cargo manifests or the lockfile, regenerate and commit
`Cargo.nix` with `nix develop -c scripts/update_cargo_nix.sh`. The script
also applies a feature-resolution correction for crate2nix 0.15.0.
