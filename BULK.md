# Bulk transfers

## Using SFTP

Run `sftp -S oxssh user@host` or `scp -S oxssh file user@host:destination`.
The default `SftpBulk auto` selects pipelined transfers when the measured RTT
is at least 100 ms, the client budget is at least 2 MiB and the remote OxSSH
server advertises pipeline support for its built-in SFTP subsystem. This
avoids extra setup on short paths. With direct UDP, automatic SFTP leaves
the warm TCP companion on the control connection. Explicit split policies
and forced bulk transfers can still use both paths. Use `-o SftpBulk=no` for ordinary SFTP,
or `-o SftpBulk=yes` to request bulk transfers even on short paths and
with older OxSSH servers that support only serial ranges. SSHv2, SSH3 and
external SFTP servers retain the ordinary byte stream.

The client and server negotiate the range extension independently of the
standard SFTP v3 protocol. Each direction can have up to eight transfers
in flight. Each transfer has a unique ID, a share of the negotiated credit
and a verified payload. Uploads return SFTP status only after the server
has performed the write. Either endpoint can finish a later range while an
earlier range is under repair. Overlapping writes, append operations, handle
changes, close and fsync preserve their ordering. The client reads ahead
on sequential downloads, including large requests starting at offset zero.
This can transfer extra data if a reader stops early.

`BulkRamMb` sets the transfer engine budget in MiB. The default is 16.
Each side uses the smaller advertised budget. The driver divides the
budget across two, four or eight concurrent transfers. Connection buffers,
application staging and disk spools are separate. A 1 MiB budget, a
stream-only transport or a custody route uses a single transfer at a time
when bulk is explicitly requested.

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

A dedicated trusted QMUX leg can negotiate packet sequencing before QUIC
replay filtering. A delayed TCP link can otherwise make authentic packets
arrive outside the replay window. The queue holds at most 2,048 packets and
skips gaps after 320 ms. Ordinary tunnels keep their existing behavior.

## Standalone use and verification

[oxbulk-core](crates/oxbulk-core/src/lib.rs) implements transfer scheduling,
feedback, coding and credit. [quinn-bulk](crates/quinn-bulk/src/lib.rs)
adapts the engine to Quinn. See the [integration tests](crates/quinn-bulk/tests/integration_suite.rs)
for direct, lossy, multipath and stream-only examples.

```sh
nix develop -c env TMPDIR=/tmp cargo test --workspace -- --test-threads=1
nix develop -c cargo test --release -p quinn-bulk quinn_350ms_wan_blackout_benchmark -- --ignored --nocapture
nix develop -c cargo test --release -p oxssh-transport --test transport_e2e trusted_relay_paired_wan_benchmark -- --ignored --nocapture
nix develop -c cargo build --release -p oxssh -p oxsshd
nix develop -c python3 scripts/bench_sftp.py --cases ordered auto --require-overlap --probe --kib 32768 --seed 42
./scripts/check_no_locks.sh
```
