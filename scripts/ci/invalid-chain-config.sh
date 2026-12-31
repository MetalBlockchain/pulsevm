#!/usr/bin/env bash
# Invalid chain config must degrade, not stall (matrix D19, PKG-6).
#
# Paul's case: a validator configured with empty_block_interval_ms=10 and
# log_level=bogus used to refuse chain start with MetalGo up, stalling the
# chain. The required behaviour: log INVALID CHAIN CONFIG, ignore the bad
# settings, serve at the defaults, and cost the other validators nothing.
#
# The compat cluster applies chain-config env knobs to every node, so this
# boots all five with both bad values (stronger than Paul's one bad node for
# the log and serving assertions; the 0-empty-windows rule is then about the
# whole set running at the default heartbeat). A per-node variant needs a
# per-node chain-config knob in lib/compat-cluster.sh, which is another
# package's file.
#
# Assertions (lib/durability_judge.py invalid-config, red-checked by
# --self-test): at least one INVALID CHAIN CONFIG line on node1, node1
# serves, and 0 empty 10 s windows across all five heads over
# INVALID_CONFIG_SAMPLE_SECS (default 60).
#
# Usage: scripts/ci/invalid-chain-config.sh | --self-test
set -euo pipefail
CHECK_NAME=invalid-config
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

durability_judge() { python3 -I "$CI_LIB_DIR/durability_judge.py" "$@"; }

if [[ "${1:-}" == "--self-test" ]]; then
    durability_judge self-test | grep -E 'invalid-config|trace-windows'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    printf 'invalid_lines 0\nserving 1\nwindow 1 5\n' >"$tmp/record"
    if durability_judge invalid-config "$tmp/record" >/dev/null 2>&1; then
        echo "self-test FAIL: a missing INVALID CHAIN CONFIG line passed" >&2; exit 1
    fi
    echo "self-test ok: a missing INVALID CHAIN CONFIG line fails through the shell path"
    printf 'invalid_lines 2\nserving 1\nwindow 1 5\nwindow 2 0\n' >"$tmp/record"
    if durability_judge invalid-config "$tmp/record" >/dev/null 2>&1; then
        echo "self-test FAIL: an empty window passed" >&2; exit 1
    fi
    echo "self-test ok: an empty window fails through the shell path"
    echo "self-test passed"
    exit 0
fi

SAMPLE_SECS="${INVALID_CONFIG_SAMPLE_SECS:-60}"
RECORD="$WORK/invalid-config-record.txt"
TRACE="$WORK/invalid-config-trace.txt"

export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=10
export PULSEVM_LOG_LEVEL=bogus
trap cluster_teardown EXIT
cluster_boot "$PLUGIN_BIN"
wait_converged 180 "with a bogus chain config"

nodes=()
for n in $(seq 1 "$NODE_COUNT"); do nodes+=("$n"); done
head_sampler_start "$TRACE" "${nodes[@]}"
sleep "$SAMPLE_SECS"
head_sampler_stop "$TRACE"

{
    echo "invalid_lines $(node_log_count 1 'INVALID CHAIN CONFIG')"
    if [[ "$(node_head 1)" -gt 0 ]]; then echo "serving 1"; else echo "serving 0"; fi
} >"$RECORD"
w=0
while read -r fewest; do
    w=$((w + 1)); echo "window $w $fewest" >>"$RECORD"
done < <(durability_judge trace-windows "$TRACE" 10000)
cp "$RECORD" "$TRACE" "$WORK/evidence/"

status=0
durability_judge invalid-config "$RECORD" || status=$?
case "$status" in
    0) say "PASS: bogus chain config logged INVALID CHAIN CONFIG, serves at the default, 0 empty windows" ;;
    3) fail "no 10 s window closed in $SAMPLE_SECS s: nothing was proved" ;;
    *) fail "the bogus chain config was silent, refused to serve, or stalled a window (see $RECORD)" ;;
esac
