#!/usr/bin/env bash
# Run with nix built from overlays.nix-oxssh. Every store and key is ephemeral.
# Set MUX=1 to require Nix-managed ControlMaster reuse.
# Usage: nix/tests/rich-copy.sh /path/to/patched/nix/bin /path/to/oxssh/bin
set -euo pipefail

nixbin=$(realpath "${1:?expected patched Nix bin directory}")
oxbin=$(realpath "${2:?expected OxSSH bin directory}")
stockbin=${STOCK_NIX_BIN:-$(dirname "$(command -v nix)")}
umask 077
dir=$(mktemp -d "$HOME/.oxssh-copy.XXXXXXXX")
pid=
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  if [[ ${KEEP_TMP:-0} == 1 ]]; then
    echo "Test artifacts in $dir" >&2
  else
    chmod -R u+w "$dir"
    rm -rf -- "$dir"
  fi
}
trap cleanup EXIT
mkdir "$dir/bin" "$dir/data" "$dir/sessions"
# Also force an unaware remote when the system's default Nix already has the patch.
cat > "$dir/plain-daemon" <<EOF
#!/bin/sh
export OXSSH_RICH=0
exec "$stockbin/nix-daemon" "\$@"
EOF
chmod +x "$dir/plain-daemon"
ln -s "$oxbin/oxssh" "$dir/bin/ssh"
export PATH="$dir/bin:$nixbin:$PATH"
export NIX_CONFIG='experimental-features = nix-command
substituters =
builders ='
unset OXSSH_RICH OXSSH_RICH_FD OXSSH_APP_TRANSPORT_SOCK
mux=
if [[ ${MUX:-0} == 1 ]]; then
  mux='&max-connections=2'
fi
ssh-keygen -q -t ed25519 -N '' -f "$dir/host"
ssh-keygen -q -t ed25519 -N '' -f "$dir/user"
port=$((20000 + RANDOM))
cat > "$dir/oxsshd.toml" <<EOF
listen_addrs = ["127.0.0.1:$port"]
host_keys = ["$dir/host"]
authorized_keys_files = ["$dir/user.pub"]
password_authentication = false
kbd_interactive_authentication = false
EOF
cat > "$dir/config" <<EOF
Host ox-rich-loop
  HostName 127.0.0.1
  Port $port
  User $(id -un)
  IdentityFile $dir/user
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking accept-new
  UserKnownHostsFile $dir/known_hosts
EOF
export NIX_SSHOPTS="-F $dir/config"
start_server() {
  "$oxbin/oxsshd" -D -e -f "$dir/oxsshd.toml" --single-user --no-privsep \
    --data-dir "$dir/data" --sessions-dir "$dir/sessions" >"$dir/server.log" 2>&1 &
  pid=$!
  sleep 0.4
  if ! timeout 15 ssh -F "$dir/config" ox-rich-loop true; then
    cat "$dir/server.log" >&2
    exit 1
  fi
}
start_server

# Larger than the initial credit window. A second NAR checks multi-object ordering.
dd if=/dev/urandom of="$dir/random" bs=1M count=10 status=none
printf '%064d\n' {1..1000} > "$dir/text"
paths=()
for file in random text; do
  paths+=("$(nix --store "$dir/source" store add "$dir/$file")")
done
verify() {
  local path
  for path in "${paths[@]}"; do
    cmp "$dir/source$path" "$1$path"
  done
}
copy() {
  local name=$1
  shift
  if ! timeout 120 nix --debug copy --no-check-sigs "$@" "${paths[@]}" >"$dir/$name.log" 2>&1; then
    tail -n 50 "$dir/$name.log" "$dir/server.log" >&2
    exit 1
  fi
  if [[ -n $mux ]]; then
    grep -q 'reusing master' "$dir/$name.log"
  fi
  if [[ $name != fallback && $name != declined ]]; then
    grep -q 'OxSSH rich transport accepted' "$dir/$name.log"
  elif grep -q 'OxSSH rich transport accepted' "$dir/$name.log"; then
    echo "unexpected rich transport acceptance in $name" >&2
    exit 1
  fi
  if [[ $name == push || $name == pull ]]; then
    grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/$name.log" || {
      echo "missing sideband negotiation in $name" >&2
      exit 1
    }
  elif grep -q "negotiated feature 'bulk-sideband-v1'" "$dir/$name.log"; then
    echo "unexpected sideband negotiation in $name" >&2
    exit 1
  fi
  echo "$name succeeded"
}
OXSSH_RICH=0 copy fallback --from "$dir/source" --to "ssh-ng://ox-rich-loop?remote-store=$dir/fallback&remote-program=$dir/plain-daemon$mux"
verify "$dir/fallback"

copy splice --from "$dir/source" --to "ssh-ng://ox-rich-loop?rich-transport=true&remote-store=$dir/splice&remote-program=$dir/plain-daemon$mux"
verify "$dir/splice"
copy legacy --from "$dir/source" --to "ssh://ox-rich-loop?rich-transport=true&remote-store=$dir/legacy&remote-program=$stockbin/nix-store$mux"
verify "$dir/legacy"

remote="ssh-ng://ox-rich-loop?rich-transport=true&remote-store=$dir/objects&remote-program=$nixbin/nix-daemon$mux"
copy push --from "$dir/source" --to "$remote"
verify "$dir/objects"
copy pull --from "$remote" --to "$dir/pull"
verify "$dir/pull"

# Exercise negotiated auto fallback against an OxSSH endpoint with rich transport disabled.
kill "$pid"
wait "$pid" || true
pid=
echo 'permit_rich_transport = false' >> "$dir/oxsshd.toml"
start_server
copy declined --from "$dir/source" --to "ssh-ng://ox-rich-loop?remote-store=$dir/declined&remote-program=$dir/plain-daemon$mux"
grep -q "OxSSH declined rich transport" "$dir/declined.log"
verify "$dir/declined"
