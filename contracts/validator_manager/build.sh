#!/usr/bin/env bash
# Build the ACP-77 Validator Manager contract to wasm32-unknown-unknown.
#
# PulseVM requires data segments in the first 64 KiB, so the linker is told to
# place the global base at 1024 and not put the stack first.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# Homebrew's rustc shadows rustup's; use the rustup toolchain explicitly so the
# wasm32-unknown-unknown std is found.
RUSTUP_BIN="${RUSTUP_BIN:-$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin}"
if [[ -x "$RUSTUP_BIN/rustc" ]]; then
  export RUSTC="$RUSTUP_BIN/rustc"
  CARGO="$RUSTUP_BIN/cargo"
else
  CARGO=cargo
fi

RUSTFLAGS="-C link-arg=--no-stack-first -C link-arg=--global-base=1024 -C link-arg=-zstack-size=16384" \
  "$CARGO" build --release --target wasm32-unknown-unknown

echo "built: target/wasm32-unknown-unknown/release/pulsevm_validator_manager.wasm"
