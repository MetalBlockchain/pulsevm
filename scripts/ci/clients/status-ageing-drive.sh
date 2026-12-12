#!/usr/bin/env bash
# C16 live drive: boot the compat cluster, flood it past the tracked-status
# bound (status-ageing.mjs --flood), restart node1 through the compat-cluster
# helpers, sample the first transaction again, and judge. Run nightly by the
# client-idle workflow; needs the same env as the other compat checks
# (METALGO_EXEC_PATH, METAL_NETWORK_RUNNER_PATH, PULSEVM_PLUGIN_BIN,
# PULSEVM_PROBE_BIN, COMPAT_WORK_DIR).
set -euo pipefail

CHECK_NAME="${CHECK_NAME:-status-ageing}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == --self-test ]]; then
    node "$DIR/status-ageing.mjs" --self-test
    echo "status-ageing drive: self-test ok (judge plumbing only; the flood needs a live cluster)"
    exit 0
fi

# shellcheck source=../lib/compat-cluster.sh
source "$DIR/../lib/compat-cluster.sh"

trap cluster_teardown EXIT
make_throwaway_chain
cluster_boot "$PLUGIN_BIN"

v1_url="$(node_url 1)"; v1_url="${v1_url%/rpc}"
samples="$WORK/evidence/status-ageing-samples.json"
node "$DIR/status-ageing.mjs" --flood --url "$v1_url" --probe "$PROBE_BIN" \
    --wif-file "$WORK/producer.wif" --count "${STATUS_AGEING_COUNT:-11000}" \
    --sample-every "${STATUS_AGEING_SAMPLE_EVERY:-500}" --out "$samples"
first_txid="$(jq -er .first_txid "$samples")"

say "restarting node1; the first transaction must then read unknown"
node_stop_clean 1
node_start 1
wait_node_serving 1 180 || fail "node1 did not serve again within 180 s of the restart"
after="$(node "$DIR/status-ageing.mjs" --status --url "$v1_url" --txid "$first_txid")"
later="$(jq -er '.samples[-1].later_tracked' "$samples")"
jq --arg st "$after" --argjson later "$later" \
    '.samples += [{later_tracked: $later, status: $st, after_restart: true}]' \
    "$samples" >"$samples.next" && mv "$samples.next" "$samples"

node "$DIR/status-ageing.mjs" --judge "$samples"
say "PASS"
