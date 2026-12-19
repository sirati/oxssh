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

## Incremental Nix builds

Run `nix build .#oxssh` to build both executables and shell completions.
The package uses crate2nix with a separate derivation for each crate. A source
edit rebuilds that crate and its dependents. Editing only the client leaves
the daemon cached. The first build needs a new cache.

After changing Cargo manifests or the lockfile, regenerate and commit
`Cargo.nix` with `nix develop -c scripts/update_cargo_nix.sh`. The script
also applies a feature-resolution correction for crate2nix 0.15.0.
