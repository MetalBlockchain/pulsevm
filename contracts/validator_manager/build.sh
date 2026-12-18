#!/usr/bin/env bash
# Build the ACP-77 Validator Manager contract to wasm32-unknown-unknown.
#
# PulseVM requires data segments in the first 64 KiB, so the linker is told to
# place the global base at 1024 and not put the stack first.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# Homebrew's rustc can shadow rustup's on macOS, which loses the
# wasm32-unknown-unknown std. Prefer rustup's toolchain when it is present, and
# fall back to whatever `cargo` is on PATH (CI installs rustup's).
CARGO=cargo
if command -v rustup >/dev/null 2>&1; then
  RUSTUP_BIN="$(rustup which --toolchain stable cargo 2>/dev/null || true)"
  if [[ -n "$RUSTUP_BIN" ]]; then
    CARGO="$RUSTUP_BIN"
    export RUSTC="$(dirname "$RUSTUP_BIN")/rustc"
  fi
fi

RUSTFLAGS="-C link-arg=--no-stack-first -C link-arg=--global-base=1024 -C link-arg=-zstack-size=16384" \
  "$CARGO" build --release --target wasm32-unknown-unknown

echo "built: target/wasm32-unknown-unknown/release/pulsevm_validator_manager.wasm"
