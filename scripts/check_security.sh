#!/usr/bin/env bash
# Run in the pinned developer environment with nix develop -c scripts/check_security.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo audit --deny warnings
./scripts/check_no_locks.sh
cargo clippy --locked --workspace --all-targets -- -D warnings
# Keep the Unix domain socket names used by integration tests short.
TMPDIR=/tmp cargo test --locked --workspace --no-fail-fast -- --test-threads=1
