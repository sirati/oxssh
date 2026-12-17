# OxSSH

Drop-in replacement for `ssh` and `sshd` that additionally speaks the SSH3 protocol and the QuicOxSSH protocol.

It also supports:

- UDP proxy and reverse proxy.
- Proxy jumping through heterogeneous protocols.
- Multiplexing UDP over multiple TCP SSHv2 connections, either by running a helper process on the remote host or by using multiple SSHv2 connections without a helper when proxy jumping to SSH3 or QuicOxSSH.
- Negotiated bulk transfers for the built-in SFTP subsystem and applications that can describe independent objects. See [Bulk transfers](https://github.com/sirati/oxssh/blob/main/BULK.md).

See [SECURITY.md](https://github.com/sirati/oxssh/blob/main/SECURITY.md) for deployment boundaries, compatibility changes and verification commands.
