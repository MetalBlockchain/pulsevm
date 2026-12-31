#!/usr/bin/env bash
# C22/C23 live drive on the 60000 ms heartbeat cluster: capture
# get_required_keys at LIVE, idle 70 s, capture the four client expiry
# outcomes, idle a further 300 s with no traffic, capture get_required_keys
# again, and judge both with idle-expiry.mjs. Needs the compat env
# (METALGO_EXEC_PATH, METAL_NETWORK_RUNNER_PATH, PULSEVM_PLUGIN_BIN,
# PULSEVM_PROBE_BIN, COMPAT_WORK_DIR) and the clients' npm deps installed.
# Run nightly by the client-idle workflow. The chain has no separate traffic
# account: eosio@active is the per-run producer key (compat-cluster genesis).
set -euo pipefail

CHECK_NAME="${CHECK_NAME:-client-idle}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == --self-test ]]; then
    node "$DIR/idle-expiry.mjs" --self-test
    node "$DIR/idle-capture.mjs" --self-test
    node "$DIR/required-keys.mjs" --self-test
    echo "idle drive: self-test ok (judges only; the idle windows need a live cluster)"
    exit 0
fi

export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=60000
# shellcheck source=../lib/compat-cluster.sh
source "$DIR/../lib/compat-cluster.sh"

trap cluster_teardown EXIT
make_throwaway_chain
cluster_boot "$PLUGIN_BIN"

v1_url="$(node_url 1)"; v1_url="${v1_url%/rpc}"
export SMOKE_WIF="$PRODUCER_WIF"
ev="$WORK/evidence"

say "C22 at LIVE: get_required_keys through eosjs and @proton/js"
node "$DIR/required-keys.mjs" --url "$v1_url" --account eosio --out "$ev/required-keys-live.json"

say "warming the 60 s chain to block 8 so blocksBehind:3 has a valid TAPOS block"
node "$DIR/idle-capture.mjs" --warmup --url "$v1_url" --account eosio
say "capturing the head time clients will cache before the idle gap"
node "$DIR/idle-capture.mjs" --head-snapshot --url "$v1_url" --account eosio --out "$ev/idle-head.json"

say "idling 70 s at the 60000 ms heartbeat"
sleep 70
node "$DIR/idle-capture.mjs" --url "$v1_url" --account eosio --head-json "$ev/idle-head.json" --out "$ev/idle-outcomes.json"

say "C22 after 300 s idle: no traffic, then get_required_keys again"
sleep 300
node "$DIR/required-keys.mjs" --url "$v1_url" --account eosio --out "$ev/required-keys-idle.json"

jq -s '.[0] + {required_keys: {
        eosjs: {live: .[1].required_keys.eosjs, after_idle: .[2].required_keys.eosjs},
        protonjs: {live: .[1].required_keys.protonjs, after_idle: .[2].required_keys.protonjs}}}' \
    "$ev/idle-outcomes.json" "$ev/required-keys-live.json" "$ev/required-keys-idle.json" \
    >"$ev/idle-judge.json"
signing_key="$(jq -er .signing_key "$ev/required-keys-live.json")"
PARITY_SIGNING_KEY="$signing_key" node "$DIR/idle-expiry.mjs" --judge "$ev/idle-judge.json"
say "PASS"
