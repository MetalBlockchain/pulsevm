#!/usr/bin/env bash
# Turn a passed handover rehearsal into the two endpoints the /v1 conformance run
# compares, and print where they are.
#
# Run after `docker/handover/run-handover.sh start` has printed `handover: PASS`.
# At that point the three Leap containers are stopped with their volumes intact
# (the halt froze them at the cut height H, give or take the few empty blocks the
# producer makes after the pause), and five PulseVM nodes run on the state imported
# at H. This script starts ONE Leap validator again. A validator does not produce,
# and the producer stays stopped, so that node serves a frozen chain at its head
# P >= H, which is the same state PulseVM started from. Then it finds PulseVM's
# native /v1 base on the five-node network.
#
# What is comparable after this: everything about accounts, keys, contracts and
# tables that existed at H (both sides hold the same rows), plus every answer that
# does not depend on state at all. Blocks above H are not: Leap's are empty
# burn-off blocks and PulseVM's are its own. PulseVM also keeps building blocks and
# took a few transactions after boot, so values that move with that are compared by
# shape, as the corpus says.
#
# Output: KEY=VALUE lines on stdout and in $GITHUB_ENV when set:
#   API_A_URL, API_A_HOST_HEADER, API_B_URL, API_B_RPC_URL, API_CUT_HEIGHT
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly REPO_ROOT
readonly WORK_DIR="${HANDOVER_WORK_DIR:-/tmp/pulsevm-handover}"
readonly COMPOSE_FILE="$REPO_ROOT/docker/handover/compose.yaml"
readonly LEAP_PORT="${LEAP_V1_HTTP_PORT:-18881}"
readonly LEAP_URL="http://127.0.0.1:$LEAP_PORT"
# Leap checks the Host header against its listen address; the port is remapped.
readonly LEAP_HOST_HEADER="0.0.0.0:8888"
# compose.yaml requires these to interpolate even for services we do not start.
export HANDOVER_WORK_DIR="$WORK_DIR"
export PULSEVM_REPLAY_BIN="${PULSEVM_REPLAY_BIN:-$REPO_ROOT/target/release/examples/xpr_blocklog_replay}"

die() { echo "api-conformance-rig: $*" >&2; exit 1; }

leap_info() {
    curl --fail --silent --max-time 10 -X POST "$LEAP_URL/v1/chain/get_info" \
        -H 'Content-Type: application/json' -H "Host: $LEAP_HOST_HEADER" -d '{}'
}
field() { python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }

[[ -s "$WORK_DIR/H" ]] || die "no $WORK_DIR/H: run docker/handover/run-handover.sh start first"
H="$(cat "$WORK_DIR/H")"

# ---- Leap: one validator, read only -------------------------------------------------
echo "api-conformance-rig: starting Leap validator 1 at the cut (H=$H)" >&2
docker compose -f "$COMPOSE_FILE" start xpr-validator-1 >&2
for _ in $(seq 1 90); do leap_info >/dev/null 2>&1 && break; sleep 2; done
info="$(leap_info)" || die "Leap validator 1 did not answer on $LEAP_URL"
head1="$(field head_block_num <<<"$info")"
[[ "$head1" -ge "$H" ]] || die "Leap validator 1 is at $head1, below H=$H: it does not hold the cut state"
sleep 6
head2="$(leap_info | field head_block_num)"
[[ "$head1" == "$head2" ]] || die "Leap head moved ($head1 -> $head2): something is still producing, the reference is not frozen"
echo "api-conformance-rig: Leap frozen at head $head1 (H=$H), chain $(field chain_id <<<"$info")" >&2

# ---- PulseVM: the native /v1 base on the five-node network ----------------------------
rpc_ok() {
    curl --fail --silent --max-time 5 -X POST "$1" -H 'Content-Type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}' 2>/dev/null \
        | python3 -I -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("result") else 1)' 2>/dev/null
}
find_rpc() {
    local url="" runner="${METAL_NETWORK_RUNNER_PATH:-}" netdir cand cfg port id
    if [[ -x "$runner" ]]; then
        url="$("$runner" control list-rpcs --endpoint="${METAL_NETWORK_RUNNER_ENDPOINT:-127.0.0.1:${PULSEVM_RUNNER_PORT:-18080}}" \
            --dial-timeout 5s --request-timeout 15s 2>/dev/null | sed $'s/\033\[[0-9;]*m//g' \
            | grep -oE 'http://127\.0\.0\.1:[0-9]+/ext/bc/[A-Za-z0-9]+/rpc' | head -1 || true)"
        [[ -n "$url" ]] && rpc_ok "$url" && { printf '%s' "$url"; return 0; }
    fi
    # The runner API can wedge while its nodes are healthy: ask the nodes directly.
    netdir=""
    for cand in "${TMPDIR:-/tmp}"/network-runner-root-data/network_* /tmp/network-runner-root-data/network_*; do
        [[ -d "$cand" ]] || continue
        [[ -z "$netdir" || "$(basename "$cand")" > "$(basename "$netdir")" ]] && netdir="$cand"
    done
    [[ -n "$netdir" ]] || return 1
    for cfg in "$netdir"/node*/configs/config.json; do
        port="$(jq -er '.["http-port"]' "$cfg" 2>/dev/null)" || continue
        for id in $(curl --fail --silent --max-time 3 -X POST "http://127.0.0.1:$port/ext/P" -H 'Content-Type: application/json' \
            -d '{"jsonrpc":"2.0","id":1,"method":"platform.getBlockchains"}' 2>/dev/null | jq -r '.result.blockchains[]?.id // empty'); do
            url="http://127.0.0.1:$port/ext/bc/$id/rpc"
            rpc_ok "$url" && { printf '%s' "$url"; return 0; }
        done
    done
    return 1
}
rpc_url=""
for _ in $(seq 1 30); do rpc_url="$(find_rpc || true)"; [[ -n "$rpc_url" ]] && break; sleep 2; done
[[ -n "$rpc_url" ]] || die "no PulseVM chain RPC answered on the five-node network"
b_url="${rpc_url%/rpc}"
b_info="$(curl --fail --silent --max-time 10 -X POST "$b_url/v1/chain/get_info" -H 'Content-Type: application/json' -d '{}')" \
    || die "PulseVM native /v1 did not answer at $b_url/v1/chain/get_info"
b_head="$(field head_block_num <<<"$b_info")"
[[ "$b_head" -gt "$H" ]] || die "PulseVM head $b_head is not above H=$H: the network did not continue from the cut"
echo "api-conformance-rig: PulseVM native /v1 at $b_url, head $b_head, chain $(field chain_id <<<"$b_info")" >&2

out="API_A_URL=$LEAP_URL
API_A_HOST_HEADER=$LEAP_HOST_HEADER
API_B_URL=$b_url
API_B_RPC_URL=$rpc_url
API_CUT_HEIGHT=$H"
echo "$out"
if [[ -n "${GITHUB_ENV:-}" ]]; then echo "$out" >>"$GITHUB_ENV"; fi
