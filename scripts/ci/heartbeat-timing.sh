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
#   HEARTBEAT_PROFILE=paul: use the per-setting F02 envelope from Paul's measured
#     600 s rehearsal: 500 ms >=110/min and gaps <=1 s; 5000 ms >=9/min and
#     gaps <10 s; 60000 ms at most one gap >90 s and all gaps <=122 s.
#   Otherwise STRICT_HEARTBEAT=1 uses the setting rounded up to a 500 ms slot,
#     plus one slot and HEARTBEAT_JITTER_MS; lenient mode tolerates the known
#     pre-fix doubling.
# Fewer than five gaps in the window proves nothing and fails.
# Prints a row like Paul's table (setting, blocks/min, min/max gap) and writes
# it as JSON to HEARTBEAT_ROW_OUT for the workflow's combined table.
# F03 idle cost: node1's append-only history files (block log, chain-state
# log, trace logs) are sized around the idle window and rated by
# lib/timing_judge.py: at 500 ms the bound is 2x Paul's measured 7.86 MB/h
# per history node. It is a proxy for his history-node number (this cluster
# has no separate history node in the heartbeat legs) and is named as one.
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
    if judge heartbeat-profile 500 "$tmp/slow" >/dev/null 2>&1; then
        echo "self-test FAIL: Paul 500 ms profile accepted one block every 5 s" >&2; exit 1
    fi
    echo "self-test ok: the shell path fails a 500 ms chain making a block every 5 s"
    # F02 re-derivation, pinned at the shell path: Paul's real 5 s hosts show
    # gaps of 5.0-9.5 s (none of 108 reached 10 s) at 10.8/min. The old
    # strict generic budget (setting + one slot + 1 s jitter = 6.5 s) rejects
    # that measured reality; the paul profile is the re-derived judge for
    # 5000 ms (no gap >= 10 s, rate >= 9/min) and the workflow routes the
    # 5000 ms leg through it (HEARTBEAT_PROFILE=paul), never through strict.
    python3 -I "$CI_LIB_DIR/compat_judge.py" self-test | grep -E 'Paul 5 s profile'
    python3 -c '
import datetime, sys
t = datetime.datetime(2026, 1, 1)
gaps = [5.0, 5.5, 6.5, 5.5, 6.5, 6.0, 5.0, 9.5, 5.0, 5.0]
print(100, t.isoformat(timespec="milliseconds"))
for i, g in enumerate(gaps):
    t += datetime.timedelta(seconds=g)
    print(101 + i, t.isoformat(timespec="milliseconds"))' >"$tmp/paul5s"
    judge heartbeat-profile 5000 "$tmp/paul5s" >/dev/null || { echo "self-test FAIL: Paul's measured 5 s shape (max 9.5 s) did not pass the re-derived profile" >&2; exit 1; }
    echo "self-test ok: Paul's measured 5 s shape passes the re-derived profile (no gap >= 10 s, rate >= 9/min)"
    if STRICT_HEARTBEAT=1 judge heartbeat 5000 "$tmp/paul5s" >/dev/null 2>&1; then
        echo "self-test FAIL: the old strict 6.5 s budget unexpectedly accepts a 9.5 s gap; re-check which judge the 5000 ms leg uses" >&2; exit 1
    fi
    echo "self-test ok: the old strict 6.5 s budget rejects Paul's hosts, confirming the 5000 ms leg must use the profile"
    python3 -I "$CI_LIB_DIR/timing_judge.py" self-test | grep -E 'idle-cost'
    # 3 MB of history in Paul's 600 s window is 18 MB/h: over 2x his 7.86.
    printf '500 1000000 4000000 600\n' >"$tmp/costly"
    if python3 -I "$CI_LIB_DIR/timing_judge.py" idle-cost "$tmp/costly" >/dev/null 2>&1; then
        echo "self-test FAIL: an idle heartbeat over the F03 budget passed" >&2; exit 1
    fi
    echo "self-test ok: the shell path fails an idle heartbeat over the F03 budget"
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

# Node1's append-only history bytes (the F03 proxy). Regular files only and
# sizes, not disk blocks, so the number is the same on any filesystem.
history_bytes() {
    python3 -c '
import os, sys
total = 0
for root, _dirs, names in os.walk(sys.argv[1]):
    for name in names:
        if name.startswith(("block_log", "chain_state_log")) or ("trace" in name and ".log" in name):
            total += os.path.getsize(os.path.join(root, name))
print(total)' "$(node_data_dir 1)"
}

# Let the boot traffic settle: the measurement starts at the first block made
# after a quiet interval.
sleep $(( (INTERVAL / 1000) + 2 ))
cost_bytes_before="$(history_bytes)"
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

# F03: rate the history bytes the idle heartbeat wrote. Over budget fails;
# an inconclusive proxy (a short window, or sizes that shrank under
# compaction) is reported as proving nothing, never as a pass.
cost_bytes_after="$(history_bytes)"
printf '%s %s %s %s\n' "$INTERVAL" "$cost_bytes_before" "$cost_bytes_after" "$IDLE_SECS" >"$WORK/idle-cost-$INTERVAL.txt"
cp "$WORK/idle-cost-$INTERVAL.txt" "$WORK/evidence/"
cost_status=0
python3 -I "$CI_LIB_DIR/timing_judge.py" idle-cost "$WORK/idle-cost-$INTERVAL.txt" || cost_status=$?
case "$cost_status" in
    0) ;;
    3) say "WARNING: the F03 idle-cost proxy proved nothing at $INTERVAL ms (see idle-cost-$INTERVAL.txt)" ;;
    *) fail "the idle heartbeat at $INTERVAL ms wrote history over the F03 budget (2x Paul's 7.86 MB/h at 500 ms)" ;;
esac

say "judging $((to - from)) gaps (profile=${HEARTBEAT_PROFILE:-generic}, strict=${STRICT_HEARTBEAT:-0}, jitter ${HEARTBEAT_JITTER_MS:-1000} ms)"
status=0
if [[ "${HEARTBEAT_PROFILE:-}" == "paul" ]]; then
    judge heartbeat-profile "$INTERVAL" "$WORK/blocks.txt" "$ROW_OUT" || status=$?
elif [[ "${HEARTBEAT_PROFILE:-}" == "mixed" ]]; then
    judge heartbeat-profile mixed "$WORK/blocks.txt" "$ROW_OUT" || status=$?
else
    judge heartbeat "$INTERVAL" "$WORK/blocks.txt" "$ROW_OUT" || status=$?
fi
case "$status" in
    0) say "PASS: empty_block_interval_ms=$INTERVAL" ;;
    3) fail "too few blocks in the idle window to judge the heartbeat at $INTERVAL ms" ;;
    *) fail "idle block timing is off its setting at empty_block_interval_ms=$INTERVAL" ;;
esac
