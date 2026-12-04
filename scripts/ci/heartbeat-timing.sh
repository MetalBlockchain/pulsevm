#!/usr/bin/env bash
# Idle heartbeat timing: on a chain with nothing to do, how often are empty
# blocks made, against the empty_block_interval_ms setting?
#
# Why: Paul's rehearsals kept finding the heartbeat off its setting (500 ms
# giving one block every five seconds; idle gaps of twice the interval at
# 60000, because a heartbeat refused just short of the boundary waited a whole
# second interval). The unit tests in block_timer.rs model the chain; this
# measures five real validators under MetalGo.
#
# What it does: boot five validators with empty_block_interval_ms =
# HEARTBEAT_INTERVAL_MS, wait for them to agree, send nothing for
# HEARTBEAT_IDLE_SECS (default 120), then read the timestamp of every block
# made in that time from a node and judge the gaps between them:
#   STRICT_HEARTBEAT=1 (the workflow sets it): every gap <= the setting rounded
#     up to a 500 ms slot + one slot + HEARTBEAT_JITTER_MS (default 1000), no
#     gap shorter than the setting, and blocks/min between 60000/(that max
#     gap) and 5% above 60000/setting.
#   otherwise: every gap <= 2 x setting + one slot + jitter. This tolerates the
#     known pre-fix doubling and only catches something worse; it exists so the
#     check can be run on a build from before the heartbeat fix.
# Fewer than five gaps in the window proves nothing and fails.
# Prints a row like Paul's table (setting, blocks/min, min/max gap) and writes
# it as JSON to HEARTBEAT_ROW_OUT for the workflow's combined table.
#
# Usage: HEARTBEAT_INTERVAL_MS=500 scripts/ci/heartbeat-timing.sh | --self-test
set -euo pipefail
CHECK_NAME=heartbeat
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

if [[ "${1:-}" == "--self-test" ]]; then
    python3 -I "$CI_LIB_DIR/compat_judge.py" self-test | grep -E 'setting|blocks/min|table|gaps|missing'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    # A 500 ms setting that makes one block every five seconds (the report).
    python3 -c '
import datetime
t = datetime.datetime(2026, 1, 1)
for i in range(30):
    print(100 + i, (t + datetime.timedelta(seconds=5 * i)).isoformat(timespec="milliseconds"))' >"$tmp/slow"
    if STRICT_HEARTBEAT=1 judge heartbeat 500 "$tmp/slow" >/dev/null 2>&1; then
        echo "self-test FAIL: 500 ms making a block every 5 s passed" >&2; exit 1
    fi
    echo "self-test ok: the shell path fails a 500 ms chain making a block every 5 s"
    echo "self-test passed"
    exit 0
fi

INTERVAL="${HEARTBEAT_INTERVAL_MS:?set HEARTBEAT_INTERVAL_MS}"
IDLE_SECS="${HEARTBEAT_IDLE_SECS:-120}"
ROW_OUT="${HEARTBEAT_ROW_OUT:-$WORK/heartbeat-$INTERVAL.json}"
[[ "$INTERVAL" =~ ^[0-9]+$ ]] || fail "HEARTBEAT_INTERVAL_MS must be a number of milliseconds"

trap cluster_teardown EXIT
export PULSEVM_EMPTY_BLOCK_INTERVAL_MS="$INTERVAL"
cluster_boot "$PLUGIN_BIN"
wait_converged 180 "before the idle window"
# The setting must have been taken, not replaced by the default with an error.
node1_log="$(node_logs 1 || true)"
if grep -qF "empty_block_interval_ms must be" <<<"$node1_log"; then
    fail "node1 rejected empty_block_interval_ms=$INTERVAL; the default was measured instead"
fi

# Let the boot traffic settle: the measurement starts at the first block made
# after a quiet interval.
sleep $(( (INTERVAL / 1000) + 2 ))
from="$(node_head 1)"
say "idle for $IDLE_SECS s at empty_block_interval_ms=$INTERVAL, from block $from"
sleep "$IDLE_SECS"
to="$(node_head 1)"
[[ "$to" -gt "$from" ]] || fail "no block at all in $IDLE_SECS idle seconds (head stayed at $from)"

url="$(node_url 1)"
: >"$WORK/blocks.txt"
for b in $(seq "$from" "$to"); do
    ts="$(rpc "$url" pulsevm.getBlock "{\"block_num_or_id\":\"$b\"}" | jq -er '.result.timestamp')" \
        || fail "could not read block $b from node1"
    echo "$b $ts" >>"$WORK/blocks.txt"
done
cp "$WORK/blocks.txt" "$WORK/evidence/heartbeat-$INTERVAL-blocks.txt"

say "judging $((to - from)) gaps (STRICT_HEARTBEAT=${STRICT_HEARTBEAT:-0}, jitter ${HEARTBEAT_JITTER_MS:-1000} ms)"
status=0
judge heartbeat "$INTERVAL" "$WORK/blocks.txt" "$ROW_OUT" || status=$?
case "$status" in
    0) say "PASS: empty_block_interval_ms=$INTERVAL" ;;
    3) fail "too few blocks in the idle window to judge the heartbeat at $INTERVAL ms" ;;
    *) fail "idle block timing is off its setting at empty_block_interval_ms=$INTERVAL" ;;
esac
