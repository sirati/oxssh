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
    ln -s -- ${lib.escapeShellArg opensshBin} "$out/bin/ssh2"

    oxssh_bash=""
    for cand in \
      "${oxssh}/share/bash-completion/completions/oxssh" \
      "${oxssh}/share/bash-completion/completions/oxssh.bash"
    do
      if [ -f "$cand" ]; then
        oxssh_bash="$cand"
        break
      fi
    done

    if [ -n "$oxssh_bash" ]; then
      mkdir -p "$out/share/bash-completion/completions"
      cp "$oxssh_bash" "$out/share/bash-completion/completions/oxssh"
      for cand in \
        "${oxssh}/share/bash-completion/completions/oxsshd" \
        "${oxssh}/share/bash-completion/completions/oxsshd.bash"
      do
        if [ -f "$cand" ]; then
          cp "$cand" "$out/share/bash-completion/completions/oxsshd"
          break
        fi
      done
      {
        cat "$oxssh_bash"
        printf '\ncomplete -F _oxssh_complete ssh\n'
      } > "$out/share/bash-completion/completions/ssh"
    fi

    if [ -f "${oxssh}/share/zsh/site-functions/_oxssh" ]; then
      mkdir -p "$out/share/zsh/site-functions"
      cp "${oxssh}/share/zsh/site-functions/_oxssh" "$out/share/zsh/site-functions/_oxssh"
      if [ -f "${oxssh}/share/zsh/site-functions/_oxsshd" ]; then
        cp "${oxssh}/share/zsh/site-functions/_oxsshd" "$out/share/zsh/site-functions/_oxsshd"
      fi
      printf '#compdef ssh\nautoload -Uz _oxssh\n_oxssh "$@"\n' > "$out/share/zsh/site-functions/_ssh"
    fi

    if [ -f "${oxssh}/share/fish/vendor_completions.d/oxssh.fish" ]; then
      mkdir -p "$out/share/fish/vendor_completions.d"
      cp "${oxssh}/share/fish/vendor_completions.d/oxssh.fish" "$out/share/fish/vendor_completions.d/oxssh.fish"
      if [ -f "${oxssh}/share/fish/vendor_completions.d/oxsshd.fish" ]; then
        cp "${oxssh}/share/fish/vendor_completions.d/oxsshd.fish" "$out/share/fish/vendor_completions.d/oxsshd.fish"
      fi
      printf '# OxSSH drop-in completion for ssh\ncomplete -c ssh -e\ncomplete -c ssh -w oxssh\n' > "$out/share/fish/vendor_completions.d/ssh.fish"
    fi
  ''
