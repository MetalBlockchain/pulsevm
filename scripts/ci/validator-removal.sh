#!/usr/bin/env bash
# Real validator removal before a sync (matrix E03, PKG-6).
#
# Why: a validator that state-syncs or replays while still in the set stalls
# the others (Paul: a ~37 s validator sync emptied every 10 s window). The
# operator procedure is to take the node out of the validator set first, let
# it catch up holding no stake, then add it back at the tip (Paul: two syncs
# and a 233 s replay that way, 0 empty windows; the removal was seen by all
# five nodes in 0.42 s). Until now CI only emulated this with a fresh node
# that never had stake (scale-sync-stall.sh, SCALE_MODE=nonvalidator): the
# P-chain removal and re-add themselves were never exercised.
#
# What this does, for real, on the five-validator compat cluster:
#   1. Records the validator set as every node reports it
#      (platform.getCurrentValidators) with the victim in it.
#   2. Issues a real RemoveSubnetValidatorTx through the runner
#      (`control remove-subnet-validator`, which signs with the subnet
#      control keys the runner holds for this throwaway network), then polls
#      every surviving node until the victim is gone from all of them.
#   3. Lets the victim fall behind, then brings it back tracking the subnet
#      with no stake and samples the survivors' heads while it catches up.
#      The runner's removal also drops the subnet from the node's
#      track-subnets and restarts it, after which it would never see the
#      chain again; this script uses the runner's restart-node control with
#      the subnet explicitly re-tracked, keeping the process under runner
#      supervision for the later AddSubnetValidatorTx.
#   4. Re-adds the victim with a real AddSubnetValidatorTx
#      (`control add-subnet-validators`) and polls until every node reports
#      it back in the set, then waits for convergence.
#
# Assertions (lib/durability_judge.py, shown red by --self-test): the removal
# takes effect (set shrinks by exactly the victim) and the re-add restores
# it; exactly 0 empty 10 s windows on the survivors while the removed node
# catches up; the removal is seen by every node within
# REMOVAL_MAX_SEEN_SECS of issue (default 30 s: a CI budget for a polling
# loop on a 4-vCPU runner, not Paul's 0.42 s, which is quoted in the judge
# output for comparison).
#
# Production state_sync_min_blocks_behind (1024) and the multi-hundred-MB
# sync are the scale-faults legs' territory; this leg uses a test-only short
# summary interval/behind threshold so the 120-block compat fixture exercises
# an actual snapshot sync. It records that sync and samples through at least
# one full 10 s window around recovery. No closed window or no sync marker is
# inconclusive and cannot pass.
#
# Usage: scripts/ci/validator-removal.sh | --self-test
#   REMOVAL_VICTIM_NODE (default 5)
#   REMOVAL_BEHIND_BLOCKS (default 120)   blocks the survivors make while it is out
#   REMOVAL_MAX_SEEN_SECS (default 30)
#   REMOVAL_CATCHUP_SECS (default 600)
set -euo pipefail
CHECK_NAME=validator-removal
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

durability_judge() { python3 -I "$CI_LIB_DIR/durability_judge.py" "$@"; }

if [[ "${1:-}" == "--self-test" ]]; then
    durability_judge self-test | grep -E 'removal|trace-windows'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    cat >"$tmp/record" <<'EOF'
validators before 5 1
event removal_issued 100000
event removal_seen_all 100400
validators after_removal 4 0
window 1 7
window 2 9
validators after_readd 5 1
EOF
    durability_judge validator-removal "$tmp/record" 5 30000 >/dev/null \
        || { echo "self-test FAIL: an effective removal did not pass through the shell path" >&2; exit 1; }
    echo "self-test ok: an effective removal with no empty window passes through the shell path"
    sed -i.bak 's/^validators after_removal 4 0/validators after_removal 5 1/' "$tmp/record"
    if durability_judge validator-removal "$tmp/record" 5 30000 >/dev/null 2>&1; then
        echo "self-test FAIL: a removal that does not take effect passed" >&2; exit 1
    fi
    echo "self-test ok: a removal that does not take effect fails through the shell path"
    # A stalled survivor trace must read as an empty window end to end.
    python3 -c '
for i in range(31):
    print(i * 1000, 10 + i, 10 + min(i, 4))' >"$tmp/trace"
    fewest="$(durability_judge trace-windows "$tmp/trace" 10000 | tail -1)"
    [[ "$fewest" == 0 ]] || { echo "self-test FAIL: stalled trace gave fewest=$fewest, want 0" >&2; exit 1; }
    echo "self-test ok: a stalled survivor trace reads as an empty window"
    echo "self-test passed"
    exit 0
fi

VICTIM="${REMOVAL_VICTIM_NODE:-5}"
BEHIND_BLOCKS="${REMOVAL_BEHIND_BLOCKS:-120}"
MAX_SEEN_MS=$(( ${REMOVAL_MAX_SEEN_SECS:-30} * 1000 ))
CATCHUP_SECS="${REMOVAL_CATCHUP_SECS:-600}"
# Keep the live fixture short while selecting a real summary above the
# removed node's tip. These settings are fixture-only, not production values.
export PULSEVM_STATE_SUMMARY_INTERVAL=32
export PULSEVM_STATE_SUMMARY_MIN_AGE=8
export PULSEVM_STATE_SYNC_MIN_BLOCKS_BEHIND=16
RECORD="$WORK/validator-removal-record.txt"
TRACE="$WORK/validator-removal-trace.txt"

trap cluster_teardown EXIT
cluster_boot "$PLUGIN_BIN"
wait_converged 180 "before the removal"
mkdir -p "$WORK/evidence"
: >"$RECORD"

platform_rpc() { # node method params
    local port; port="$(node_http_port "$1")" || return 1
    curl --fail --silent --max-time 5 -X POST "http://127.0.0.1:$port/ext/P" \
        -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}"
}
info_rpc() { # node method
    local port; port="$(node_http_port "$1")" || return 1
    curl --fail --silent --max-time 5 -X POST "http://127.0.0.1:$port/ext/info" \
        -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":{}}"
}

SUBNET_ID="$(platform_rpc 1 platform.getBlockchains '{}' | jq -er --arg id "$CHAIN_BC_ID" '.result.blockchains[] | select(.id == $id) | .subnetID')" \
    || fail "could not read the subnet id of chain $CHAIN_BC_ID from node1"
VICTIM_NODE_ID="$(info_rpc "$VICTIM" info.getNodeID | jq -er '.result.nodeID')" \
    || fail "could not read node$VICTIM's node id"
say "subnet $SUBNET_ID, victim node$VICTIM is $VICTIM_NODE_ID"

# "count victim_present" as one node reports the subnet's validator set.
validator_view() { # node
    platform_rpc "$1" platform.getCurrentValidators "{\"subnetID\":\"$SUBNET_ID\"}" 2>/dev/null \
        | jq -r --arg me "$VICTIM_NODE_ID" '"\(.result.validators | length) \([.result.validators[].nodeID] | index($me) // -1 | if . >= 0 then 1 else 0 end)"' 2>/dev/null \
        || echo "0 0"
}
# 0 once every surviving node reports the victim present/absent as asked.
wait_validator_view() { # want_present timeout_s
    local deadline=$((SECONDS + $2)) n view count present ok
    while [[ $SECONDS -lt $deadline ]]; do
        ok=1
        for n in $(seq 1 "$NODE_COUNT"); do
            [[ "$n" == "$VICTIM" ]] && continue
            view="$(validator_view "$n")"; read -r count present <<<"$view"
            if [[ "$present" != "$1" || "$count" -lt 1 ]]; then ok=0; break; fi
        done
        [[ "$ok" == 1 ]] && return 0
        sleep 1
    done
    return 1
}
record_view() { # phase node
    local view; view="$(validator_view "$2")"
    echo "validators $1 $view" >>"$RECORD"
    say "$1: node$2 reports validators=$view (count victim_present)"
}

wait_validator_view 1 120 || fail "node$VICTIM is not in the validator set to begin with"
record_view before 1

say "issuing RemoveSubnetValidatorTx for node$VICTIM via the runner"
echo "event removal_issued $(now_ms)" >>"$RECORD"
"$RUNNER_BIN" control remove-subnet-validator \
    "[{\"subnet_id\":\"$SUBNET_ID\",\"node_names\":[\"node$VICTIM\"]}]" \
    --endpoint="$(runner_endpoint)" >>"$WORK/evidence/remove-validator.log" 2>&1 \
    || { cat "$WORK/evidence/remove-validator.log" >&2; fail "control remove-subnet-validator failed (see remove-validator.log)"; }
if wait_validator_view 0 $((MAX_SEEN_MS / 1000)); then
    echo "event removal_seen_all $(now_ms)" >>"$RECORD"
else
    # Record the truth late rather than not at all: the judge fails the
    # timing, and after_removal below fails it again if it never landed.
    echo "event removal_seen_all $(now_ms)" >>"$RECORD"
    say "WARNING: the removal was not seen by every survivor within $((MAX_SEEN_MS / 1000)) s"
fi
record_view after_removal 1

# Fall behind, then catch up holding no stake, survivors sampled throughout.
survivors=()
for n in $(seq 1 "$NODE_COUNT"); do [[ "$n" == "$VICTIM" ]] || survivors+=("$n"); done
tx_load_start 1 0.3
target=$(( $(best_head) + BEHIND_BLOCKS ))
# The runner restarted the victim without the subnet tracked. Let the
# survivors advance before asking the runner to restart that same managed
# node with the subnet tracked again. Launching the saved command ourselves
# leaves MNR's node status stopped, so its subsequent add-validator health
# check correctly rejects the network as unhealthy.
wait_head_at_least "$target" 900
sync_line="state sync finished, notifying engine"
sync_before="$(node_log_count "$VICTIM" "$sync_line")"
restart_help="$("$RUNNER_BIN" control restart-node --help 2>&1 || true)"
if grep -q -- '--metalgo-path' <<<"$restart_help"; then
    restart_node_flag=--metalgo-path
elif grep -q -- '--avalanchego-path' <<<"$restart_help"; then
    restart_node_flag=--avalanchego-path
else
    fail "metal-network-runner restart-node exposes no supported node-binary flag"
fi
say "node$VICTIM re-tracks subnet $SUBNET_ID with no stake; runner restarting it $BEHIND_BLOCKS+ blocks behind"
head_sampler_start "$TRACE" "${survivors[@]}"
"$RUNNER_BIN" control restart-node "node$VICTIM" --endpoint="$(runner_endpoint)" \
    "$restart_node_flag" "$METALGO_BIN" --plugin-dir "$WORK/plugins" \
    --whitelisted-subnets "$SUBNET_ID" --request-timeout=3m \
    >>"$WORK/evidence/retrack-node.log" 2>&1 \
    || { cat "$WORK/evidence/retrack-node.log" >&2; fail "runner restart-node could not re-track node$VICTIM"; }
caught=0
if wait_node_serving "$VICTIM" 180; then
    deadline=$((SECONDS + CATCHUP_SECS))
    while [[ $SECONDS -lt $deadline ]]; do
        mine="$(node_head "$VICTIM")"; best="$(best_head)"
        if [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]]; then caught=1; break; fi
        sleep 2
    done
fi
[[ "$caught" == 1 ]] || { head_sampler_stop "$TRACE"; tx_load_stop; explain_node "$VICTIM"; fail "the removed node$VICTIM did not catch up within $CATCHUP_SECS s"; }
expect_log_grew "$VICTIM" "$sync_line" "$sync_before" 1 "the removed node must recover through the state-sync path"
echo "event state_sync_finished $(now_ms)" >>"$RECORD"
say "the removed node completed a snapshot state sync; holding the survivor trace through a full 10 s window"
# Keep sampling until at least one full 10 s window spans the restart and its
# recovery. A very short successful sync still contributes to a complete
# window; stopping at the first caught-up RPC would make the no-stall result
# inconclusive by construction.
while [[ ! -s "$TRACE" ]]; do sleep 0.1; done
sample_first_ms="$(awk 'NR == 1 {print $1}' "$TRACE")"
while :; do
    sample_last_ms="$(tail -1 "$TRACE" | awk '{print $1}')"
    (( sample_last_ms - sample_first_ms >= 10000 )) && break
    sleep 0.2
done
head_sampler_stop "$TRACE"
tx_load_stop
say "the removed node caught up; survivor windows from $TRACE:"
w=0
while read -r fewest; do
    w=$((w + 1)); echo "window $w $fewest" >>"$RECORD"
done < <(durability_judge trace-windows "$TRACE" 10000)
cp "$TRACE" "$WORK/evidence/"

say "re-adding node$VICTIM with AddSubnetValidatorTx via the runner"
"$RUNNER_BIN" control add-subnet-validators \
    "[{\"subnet_id\":\"$SUBNET_ID\",\"node_names\":[\"node$VICTIM\"]}]" \
    --endpoint="$(runner_endpoint)" >>"$WORK/evidence/add-validator.log" 2>&1 \
    || { cat "$WORK/evidence/add-validator.log" >&2; fail "control add-subnet-validators failed (see add-validator.log)"; }
wait_validator_view 1 300 || say "WARNING: the re-add was not seen by every survivor within 300 s"
record_view after_readd 1
wait_converged 300 "after the re-add"
cp "$RECORD" "$WORK/evidence/"

status=0
durability_judge validator-removal "$RECORD" "$NODE_COUNT" "$MAX_SEEN_MS" || status=$?
case "$status" in
    0) say "PASS: the removal took effect, the removed node synced with 0 empty windows, and the re-add restored the set" ;;
    3) fail "no 10 s window closed during the removed node's catch-up: nothing was proved (raise REMOVAL_BEHIND_BLOCKS)" ;;
    *) fail "the removal, the catch-up, or the re-add failed its bound (see $RECORD)" ;;
esac
