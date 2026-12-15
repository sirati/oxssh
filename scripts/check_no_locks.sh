#!/usr/bin/env bash
# Enforce the zero-locks architectural invariant across all workspace crates.
# Fails if any Mutex, RwLock, or parking_lot lock appears in source code.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BAD=$(grep -rnE '\b(Mutex|RwLock|ReentrantMutex|FairMutex|parking_lot)\b' "$ROOT/crates" --include='*.rs' \
  | grep -vE '^\s*[^:]+:[0-9]+:\s*//' \
  | grep -vE 'check_no_locks' || true)

if [ -n "$BAD" ]; then
  echo "ERROR: Lock primitives detected in workspace (zero-locks invariant violated):" >&2
  echo "$BAD" >&2
  exit 1
fi

echo "OK: Zero locks found across all crates."
