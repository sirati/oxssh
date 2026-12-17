#!/usr/bin/env bash
# Linux only. Namespace root maps to the unprivileged invoking user.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(id -u) == 0 ]]; then
    echo 'Run as an ordinary user with subordinate UID and GID ranges.' >&2
    exit 1
fi
cargo build --locked -p oxsshd --bin oxsshd
test_binary=$(cargo test --locked -p oxsshd --lib --no-run --message-format=json |
    python3 -c 'import json,sys; print([m["executable"] for m in map(json.loads,sys.stdin) if m.get("executable") and m["target"]["name"] == "oxssh_server"][0])')
work=$(mktemp -d /tmp/oxssh-drop.XXXXXXXX)
trap 'unshare --map-auto --map-root-user -- rm -rf -- "$work"' EXIT
install -m 755 "$(dirname "$(dirname "$test_binary")")/oxsshd" "$work/oxsshd"
chmod 711 "$work"
export OXSSH_WORKER_FIXTURE="$work"
unshare --map-auto --map-root-user --net -- "$test_binary" --ignored --exact \
    sftp_worker::tests::mapped_root_worker_creates_files_as_the_selected_account
