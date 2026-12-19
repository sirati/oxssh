#!/usr/bin/env bash
# Run in the pinned developer environment with nix develop -c scripts/check_security.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo audit --deny warnings
./scripts/check_no_locks.sh
cargo clippy --locked --workspace --all-targets -- -D warnings
# Keep the Unix domain socket names used by integration tests short.
TMPDIR=/tmp cargo test --locked --workspace --no-fail-fast -- --test-threads=1
# Test this checkout, including when Cargo uses a custom target directory.
cargo build --locked --bin oxssh --bin oxsshd
target_dir=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
export OXSSH_BIN="$target_dir/debug/oxssh"
export OXSSHD_BIN="$target_dir/debug/oxsshd"
python3 -B scripts/check_interactive_ssh2.py "$OXSSH_BIN"
if [[ $(uname -s) == Linux ]]; then
  python3 -B scripts/check_nested_history.py "$OXSSH_BIN" "$OXSSHD_BIN"
  ./scripts/test_root_podman.sh
fi
