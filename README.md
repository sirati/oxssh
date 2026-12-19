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
| `oxssh --forwards prune incoming` | Stop disconnected incoming entries only. |
| `oxssh --forwards prune stream reverse-stream` | Stop disconnected streams of either kind, leaving listeners alone. |
| `oxssh --forwards prune all` | Stop every disconnected entry owned by this user on this machine. |

Choose categories from the direction and kind columns of the listing.
Use `incoming`, `outgoing`, `listener`, `reverse-listener`, `stream`,
`reverse-stream` or `ControlMaster`. Separate multiple categories with spaces
or commas. An entry matches if any selected category applies. Bare `prune`
is rejected, and `all` must be used alone.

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
