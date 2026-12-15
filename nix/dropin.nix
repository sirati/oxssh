{
  lib,
  stdenv,
  runCommand,
  oxssh,
  openssh ? null,
  opensshBin ? if openssh != null then "${openssh}/bin/ssh" else "/usr/bin/ssh",
}:
runCommand "oxssh-dropin-${oxssh.version}"
  {
    meta = (oxssh.meta or { }) // {
      description = "OxSSH drop-in CLI wrapper exposing oxssh as ssh and OpenSSH as ssh2";
      # Higher priority than pkgs.openssh (default 5) so `ssh` resolves to `oxssh`
      # while `scp`, `sftp`, `ssh-keygen`, `ssh-add`, `ssh-agent`, and `sshd` stay untouched.
      priority = 1;
      platforms = lib.platforms.unix;
    };
  }
  ''
    mkdir -p "$out/bin"
    ln -s "${oxssh}/bin/oxssh" "$out/bin/oxssh"
    ln -s "${oxssh}/bin/oxsshd" "$out/bin/oxsshd"
    ln -s "${oxssh}/bin/oxssh" "$out/bin/ssh"
    ln -s "${opensshBin}" "$out/bin/ssh2"
  ''
