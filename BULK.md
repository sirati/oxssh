# Bulk transfers

## Using SFTP

Run the standard OpenSSH client with `sftp -S oxssh -o SftpBulk=yes user@host` or
`scp -S oxssh -o SftpBulk=yes file user@host:destination`. Range transfers are opt-in because setup and repair round trips can outweigh bandwidth savings. OxSSH negotiates bulk support
when the destination runs the built-in SFTP subsystem over QuicOxSSH.
The client groups pipelined file reads and writes. File opens, permissions,
renames and other control operations still use SFTP. SSHv2, SSH3, external
SFTP servers and older peers use ordinary ordered transfers.

`BulkRamMb` sets the client transfer budget in MiB. The default is 16.
Each side uses the smaller advertised budget. The budget limits the transfer
engine's in-flight data. QUIC buffers, application windows and disk spools
are accounted for separately. Concurrent transfers each have their own budget.

## Application interface

Probe with `ssh -Q oxssh-rich`. A successful probe describes the local
executable. The application must also wait for the session's accept or
decline record. On Unix, pass a connected Unix stream with
`-oRichTransportFd=3`, or expose a private listening socket using
`OXSSH_APP_TRANSPORT_SOCK`. Keep the channel separate from stdout and stderr.
Use a nonpersistent exec session without a PTY. Set `OXSSH_RICH=0` to
disable the application interface. The server can disable it with
`PermitRichTransport no`. Forced commands retain their ordinary stream.

Use the [record definitions](crates/oxssh-rich/src/protocol.rs) and
[framing implementation](crates/oxssh-rich/src/bridge.rs) for framing,
object IDs, credit and commit semantics. Stream records preserve order.
Splice records place verified object bytes at an exact point in the remote
command's stdin. A cooperating remote program can receive independent
objects through a separate local socket. A failed transfer after command
launch is an error. Replaying a command automatically could repeat side effects.

## Nix

With the NixOS module, enable the patched Nix build on the initiating host.

```nix
programs.oxssh = {
  enable = true;
  replaceOpenSsh = true;
  enableNixRichTransport = true;
};
```

The overlay is also available as `overlays.nix-oxssh` and provides
`pkgs.nix-oxssh` for Nix 2.35. The patched client probes the SSH executable
and negotiates automatically. Use `nix copy --to 'ssh-ng://host?rich-transport=true' /nix/store/…`
to require rich negotiation or set `rich-transport=false` for an ordered
comparison. Splicing works with an ordinary remote Nix process behind an
updated OxSSH server. Bidirectional object delivery needs a patched remote
worker that negotiates the sideband feature. The SSH daemon never parses NARs.

## Trusted jump hosts

Ordinary ProxyJump keeps the relay outside the bulk protocol. Enable custody
only for a jump host allowed to observe transfer metadata and buffer encrypted
chunks. An example client configuration follows.

```sshconfig
Host destination
    ProxyJump bastion
    TrustedProxyJump bastion yes
```

On the bastion, enable custody for the intended account.

```sshconfig
Match User transfer
    PermitBulkRelay yes
    RelayCustodyRamMb 16
```

Relay permission defaults to off. Ordinary forwarding restrictions still
apply to the target. An approved relay can observe timing, sizes and repair
requests. The endpoints retain the payload keys and verify completion.

## Standalone use and verification

[oxbulk-core](crates/oxbulk-core/src/lib.rs) implements transfer scheduling,
feedback, coding and credit. [quinn-bulk](crates/quinn-bulk/src/lib.rs)
adapts the engine to Quinn. See the [integration tests](crates/quinn-bulk/tests/integration_suite.rs)
for direct, lossy, multipath and stream-only examples.

```sh
nix develop -c cargo test --workspace
nix develop -c cargo test --release -p quinn-bulk quinn_350ms_wan_blackout_benchmark -- --ignored --nocapture
./scripts/check_no_locks.sh
```
