#!/usr/bin/env bash
# Shared by the compat-and-timing checks in scripts/ci: boot a five-node
# PulseVM network under MetalGo from a given plugin binary, find its nodes,
# stop / kill -9 / start one of them, and send it transactions. Sourced, not
# run. Set CHECK_NAME before sourcing; it prefixes every line.
#
# Why not scripts/run-local.sh: it always builds and stages the current tree's
# plugin, and the upgrade check has to boot from a binary built at another
# commit. The runner flags and chain-config fields below follow run-local.sh
# (pebbledb, the same env names for the knobs) so the network has the same
# shape, and the boot ends with the same convergence gate
# (scripts/verify-five-node-replay.sh). Node handling follows
# docker/handover/run-handover.sh (stop_node / start_node / node_data_dir),
# which is not sourceable either: it runs a command when loaded.
#
# Keys: no key is read from the repository. A throwaway key pair is made at
# boot with make_probe_tx, written 0600 under the work dir, and the genesis
# copy names its public half. It controls nothing but this one test chain.
# It does reach the runner's command line and the node config files (that is
# how run-local.sh passes the producer key too), so evidence collection copies
# *.log files only, never configs.
#
# One check per host at a time: the runner hands out MetalGo's default ports.

: "${CHECK_NAME:=compat}"
CI_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$CI_LIB_DIR/../../.." && pwd)"
VM_ID="rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs"

WORK="${COMPAT_WORK_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/pulsevm-$CHECK_NAME}"
RUNNER_BIN="${METAL_NETWORK_RUNNER_PATH:-$REPO_ROOT/../metal-network-runner/bin/metal-network-runner}"
METALGO_BIN="${METALGO_EXEC_PATH:-}"
# shellcheck disable=SC2034  # read by the scripts that source this
PLUGIN_BIN="${PULSEVM_PLUGIN_BIN:-$REPO_ROOT/target/release/pulsevm}"
PROBE_BIN="${PULSEVM_PROBE_BIN:-$REPO_ROOT/target/release/examples/make_probe_tx}"
RUNNER_PORT="${COMPAT_RUNNER_PORT:-18380}"
NODE_COUNT="${COMPAT_NODE_COUNT:-5}"
NETDIR=""
CHAIN_BC_ID=""
PRODUCER_WIF=""

say() { echo "$CHECK_NAME: $*"; }
fail() {
    echo "$CHECK_NAME: FAIL: $*" >&2
    [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::error title=$CHECK_NAME::$*"
    exit 1
}
warn_annotation() {
    echo "$CHECK_NAME: WARNING: $*" >&2
    [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::warning title=$CHECK_NAME::$*"
    return 0
}
judge() { python3 -I "$CI_LIB_DIR/compat_judge.py" "$@"; }
now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }
runner_endpoint() { printf '127.0.0.1:%s' "$RUNNER_PORT"; }

require_tools() {
    local tool
    for tool in curl jq python3 pgrep; do
        command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
    done
    [[ -x "$RUNNER_BIN" ]] || fail "metal-network-runner is not executable: $RUNNER_BIN (set METAL_NETWORK_RUNNER_PATH)"
    [[ -n "$METALGO_BIN" && -x "$METALGO_BIN" ]] || fail "set METALGO_EXEC_PATH to a metalgo binary"
    [[ -x "$PROBE_BIN" ]] || fail "make_probe_tx is not executable: $PROBE_BIN (cargo build --release -p pulsevm_core --example make_probe_tx)"
}

# ---- keys and genesis ------------------------------------------------------

make_throwaway_chain() {
    local wif hex pub
    mkdir -p "$WORK"
    read -r wif hex <<<"$("$PROBE_BIN" newkey)" || fail "make_probe_tx newkey failed"
    [[ -n "$wif" && "$hex" =~ ^[0-9a-f]{66}$ ]] || fail "make_probe_tx newkey printed an unexpected shape"
    pub="$(judge pub-k1 "$hex")" || fail "could not encode the throwaway public key"
    (umask 077 && printf '%s\n' "$wif" >"$WORK/producer.wif")
    PRODUCER_WIF="$wif"
    jq --arg key "$pub" '.initial_key = $key' "$REPO_ROOT/genesis.json" >"$WORK/genesis.json" \
        || fail "could not write the test genesis"
    say "throwaway chain key made; genesis names $pub"
}

# ---- boot / teardown -------------------------------------------------------

# Replace the staged plugin by rename, never in place: running nodes keep the
# binary they loaded (and Linux refuses to write a running executable), and
# only a node started after this loads the new one.
stage_plugin() { # $1=binary
    mkdir -p "$WORK/plugins"
    if ! { cp "$1" "$WORK/plugins/.$VM_ID.next" && chmod +x "$WORK/plugins/.$VM_ID.next" \
        && mv -f "$WORK/plugins/.$VM_ID.next" "$WORK/plugins/$VM_ID"; }; then
        fail "could not stage $1"
    fi
    say "staged plugin $(judge sha256 "$1" | cut -c1-16) from $1"
}

cluster_boot() { # $1=plugin binary
    local chain_config specs node_flag start_help server_help
    local -a server_args
    require_tools
    [[ -n "$PRODUCER_WIF" ]] || make_throwaway_chain
    stage_plugin "$1"
    mkdir -p "$WORK/netroot" "$WORK/evidence"

    # system_account eosio: make_probe_tx authorizes newaccount as eosio@active,
    # and the native system contract serves eosio as well as pulse (see the
    # controller test custom_system_account_is_seeded_and_exposed_to_runtime).
    chain_config="$(jq -cn --arg key "$PRODUCER_WIF" \
        '{system_account: "eosio", native_system_contract: true, producer_name: "eosio", producer_key: $key}')"
    # Optional test-only state-sync profile. CI legs can lower these thresholds
    # to exercise snapshot selection on a short compat chain; normal fixtures
    # continue using the production defaults from NodeConfig.
    if [[ -n "${PULSEVM_STATE_SUMMARY_INTERVAL:-}" ]]; then
        chain_config="$(jq -c --argjson n "$PULSEVM_STATE_SUMMARY_INTERVAL" '. + {state_summary_interval: $n}' <<<"$chain_config")"
    fi
    if [[ -n "${PULSEVM_STATE_SUMMARY_MIN_AGE:-}" ]]; then
        chain_config="$(jq -c --argjson n "$PULSEVM_STATE_SUMMARY_MIN_AGE" '. + {state_summary_min_age: $n}' <<<"$chain_config")"
    fi
    if [[ -n "${PULSEVM_STATE_SYNC_MIN_BLOCKS_BEHIND:-}" ]]; then
        chain_config="$(jq -c --argjson n "$PULSEVM_STATE_SYNC_MIN_BLOCKS_BEHIND" '. + {state_sync_min_blocks_behind: $n}' <<<"$chain_config")"
    fi
    if [[ -n "${PULSEVM_EMPTY_BLOCK_INTERVAL_MS:-}" ]]; then
        chain_config="$(jq -c --argjson n "$PULSEVM_EMPTY_BLOCK_INTERVAL_MS" '. + {empty_block_interval_ms: $n}' <<<"$chain_config")"
    fi
    if [[ -n "${PULSEVM_LOG_LEVEL:-}" ]]; then
        chain_config="$(jq -c --arg l "$PULSEVM_LOG_LEVEL" '. + {log_level: $l}' <<<"$chain_config")"
    fi
    if [[ -n "${PULSEVM_STATE_ROOT_LOG_EVERY:-}" ]]; then
        chain_config="$(jq -c --argjson n "$PULSEVM_STATE_ROOT_LOG_EVERY" '. + {state_root_log_every: $n}' <<<"$chain_config")"
    fi
    if [[ -n "${PULSEVM_FAULT_BUILD_DELAY_FILE:-}" ]]; then
        chain_config="$(jq -c --arg f "$PULSEVM_FAULT_BUILD_DELAY_FILE" '. + {fault_build_delay_file: $f}' <<<"$chain_config")"
    fi
    if [[ "${COMPAT_MIXED_HEARTBEAT:-0}" == 1 || "${COMPAT_HISTORY_NODE:-0}" == 1 || -n "${COMPAT_FAULT_DELAY_NODE:-}" ]]; then
        # metal-network-runner expects per-node VM config objects keyed by its
        # stable node names. The mixed heartbeat profile makes node1 fast; the
        # history-provider profile keeps node5 on the default cadence but never
        # gives it a producer key or permission to build; COMPAT_FAULT_DELAY_NODE
        # arms fault_build_delay_file on that single node so sibling nodes in a
        # shared working directory cannot consume its delay file.
        local per_node="$WORK/per-node-chain-config.json" default_config history_config
        default_config="$(jq -c 'del(.empty_block_interval_ms)' <<<"$chain_config")"
        history_config="$(jq -c '. + {block_production_enabled:false, producer_key:null, state_sync_enabled:false, state_history_enabled:true, history_provider:true}' <<<"$default_config")"
        if [[ "${COMPAT_MIXED_HEARTBEAT:-0}" == 1 ]]; then
            if [[ "${COMPAT_HISTORY_NODE:-0}" == 1 ]]; then
                jq -cn --argjson base "$default_config" --argjson fast "$chain_config" --argjson history "$history_config" \
                    '{node1:$fast,node2:$base,node3:$base,node4:$base,node5:$history}' >"$per_node"
            else
                jq -cn --argjson base "$default_config" --argjson fast "$chain_config" \
                    '{node1:$fast,node2:$base,node3:$base,node4:$base,node5:$base}' >"$per_node"
            fi
        elif [[ "${COMPAT_HISTORY_NODE:-0}" == 1 ]]; then
            jq -cn --argjson base "$default_config" --argjson history "$history_config" \
                '{node1:$base,node2:$base,node3:$base,node4:$base,node5:$history}' >"$per_node"
        else
            jq -cn --argjson base "$chain_config" \
                '{node1:$base,node2:$base,node3:$base,node4:$base,node5:$base}' >"$per_node"
        fi
        if [[ -n "${COMPAT_FAULT_DELAY_NODE:-}" ]]; then
            local delay_node="node${COMPAT_FAULT_DELAY_NODE}" delay_file="${COMPAT_FAULT_DELAY_FILE:?set COMPAT_FAULT_DELAY_FILE with COMPAT_FAULT_DELAY_NODE}"
            jq --arg node "$delay_node" --arg f "$delay_file" \
                '.[$node] += {fault_build_delay_file: $f}' "$per_node" >"$per_node.next" \
                && mv "$per_node.next" "$per_node"
        fi
        specs="$(jq -cn --arg genesis "$WORK/genesis.json" --arg per_node "$per_node" \
            '[{vm_name: "pulsevm", genesis: $genesis, per_node_chain_config: $per_node}]')"
    else
        specs="$(jq -cn --arg genesis "$WORK/genesis.json" --arg cc "$chain_config" \
            '[{vm_name: "pulsevm", genesis: $genesis, chain_config: $cc}]')"
    fi

    start_help="$("$RUNNER_BIN" control start --help 2>&1 || true)"
    if grep -q -- '--metalgo-path' <<<"$start_help"; then node_flag="--metalgo-path"
    elif grep -q -- '--avalanchego-path' <<<"$start_help"; then node_flag="--avalanchego-path"
    else fail "metal-network-runner exposes no supported node-binary flag"; fi
    server_args=(--log-level info "--port=:$RUNNER_PORT")
    server_help="$("$RUNNER_BIN" server --help 2>&1 || true)"
    if grep -q -- '--disable-grpc-gateway' <<<"$server_help"; then server_args+=(--disable-grpc-gateway)
    else server_args+=("--grpc-gateway-port=:$((RUNNER_PORT + 1))"); fi

    "$RUNNER_BIN" server "${server_args[@]}" >>"$WORK/evidence/runner-server.log" 2>&1 &
    echo $! >"$WORK/runner-server.pid"
    sleep 3
    say "starting $NODE_COUNT nodes"
    "$RUNNER_BIN" control start --log-level info --endpoint="$(runner_endpoint)" \
        --number-of-nodes="$NODE_COUNT" "$node_flag" "$METALGO_BIN" \
        --plugin-dir "$WORK/plugins" --root-data-dir "$WORK/netroot" \
        --global-node-config '{"db-type":"pebbledb"}' \
        --blockchain-specs "$specs" >>"$WORK/evidence/runner-start.log" 2>&1 \
        || fail "control start failed; see $WORK/evidence/runner-start.log"
    # verify-five-node-replay.sh reads the nodes one after another and wants identical
    # heads at that instant, so a block landing between two reads fails it. Retry.
    local attempt booted=0 boot_out
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if boot_out="$(PULSEVM_FIVE_NODE_REPORT="$WORK/evidence/five-node-report.json" \
            PULSEVM_EXPECTED_NODES="$NODE_COUNT" METAL_NETWORK_RUNNER_PATH="$RUNNER_BIN" \
            "$REPO_ROOT/scripts/verify-five-node-replay.sh" "$(runner_endpoint)" 2>&1)"; then
            booted=1
        fi
        printf '%s\n' "$boot_out" | tee -a "$WORK/evidence/boot.log"
        [[ "$booted" == 1 ]] && break
        say "boot check attempt $attempt did not agree; retrying"
        sleep 4
    done
    [[ "$booted" == 1 ]] || fail "the network did not converge at boot"
    locate_network
    say "network up: $NETDIR, chain $CHAIN_BC_ID"
}

locate_network() {
    local first cand port chains id
    first="$(find "$WORK/netroot" -maxdepth 3 -type d -name node1 -print 2>/dev/null | head -1)"
    if [[ -z "$first" ]]; then
        # Runner builds that ignore --root-data-dir use their default root.
        for cand in "${TMPDIR:-/tmp}"/network-runner-root-data/network_* /tmp/network-runner-root-data/network_*; do
            [[ -d "$cand/node1" ]] || continue
            if [[ -z "$first" || "$cand" > "$(dirname "$first")" ]]; then first="$cand/node1"; fi
        done
    fi
    [[ -n "$first" ]] || fail "found no node directories for the network"
    NETDIR="$(dirname "$first")"
    port="$(node_http_port 1)" || fail "node1 has no http-port in its config"
    chains="$(curl --fail --silent --max-time 5 -X POST "http://127.0.0.1:$port/ext/P" \
        -H 'Content-Type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"platform.getBlockchains"}' | jq -r '.result.blockchains[]?.id // empty')"
    for id in $chains; do
        if curl --fail --silent --max-time 5 -X POST "http://127.0.0.1:$port/ext/bc/$id/rpc" \
            -H 'Content-Type: application/json' \
            -d '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}' | jq -e '.result.head_block_num' >/dev/null 2>&1; then
            CHAIN_BC_ID="$id"
            return 0
        fi
    done
    fail "no chain on node1 answers pulsevm.getInfo"
}

collect_evidence() {
    [[ -n "$NETDIR" ]] || return 0
    mkdir -p "$WORK/evidence"
    find "$NETDIR" -path '*/logs/*.log' -print 2>/dev/null | while IFS= read -r f; do
        cp "$f" "$WORK/evidence/$(printf '%s' "${f#"$NETDIR"/}" | tr / _)" 2>/dev/null || true
    done
    cp "$WORK"/node-*-restart.log "$WORK/evidence/" 2>/dev/null || true
}

cluster_teardown() {
    local n pid sampler_pid
    collect_evidence
    [[ "${COMPAT_KEEP_NETWORK:-0}" == 1 ]] && { say "COMPAT_KEEP_NETWORK=1: leaving the network up"; return 0; }
    [[ -f "$WORK/load.stop" ]] || touch "$WORK/load.stop" 2>/dev/null || true
    if [[ -f "$WORK/samplers.list" ]]; then
        while IFS= read -r sfile; do
            [[ -n "$sfile" ]] || continue
            touch "$sfile.stop" 2>/dev/null || true
            if [[ -f "$sfile.pid" ]]; then
                sampler_pid="$(cat "$sfile.pid" 2>/dev/null || true)"
                [[ -n "$sampler_pid" ]] && kill "$sampler_pid" 2>/dev/null || true
            fi
        done <"$WORK/samplers.list"
    fi
    # Never leave a SIGSTOPped process behind, and never pkill by bare name:
    # only processes whose command line names this network's directory.
    if [[ -n "$NETDIR" ]]; then
        for n in $(seq 1 "$NODE_COUNT"); do
            pid="$(node_pid "$n")"
            [[ -n "$pid" ]] || continue
            kill -CONT "$pid" $(pgrep -P "$pid" 2>/dev/null) 2>/dev/null || true
            pkill -9 -P "$pid" 2>/dev/null || true
            kill -9 "$pid" 2>/dev/null || true
        done
    fi
    # shellcheck disable=SC2046  # one pid per word
    [[ -f "$WORK/relaunched.pids" ]] && kill $(cat "$WORK/relaunched.pids") 2>/dev/null || true
    [[ -f "$WORK/runner-server.pid" ]] && kill "$(cat "$WORK/runner-server.pid")" 2>/dev/null || true
    return 0
}

# ---- nodes -----------------------------------------------------------------

node_http_port() { jq -er '.["http-port"]' "$NETDIR/node$1/configs/config.json" 2>/dev/null; }
node_url() { printf 'http://127.0.0.1:%s/ext/bc/%s/rpc' "$(node_http_port "$1")" "$CHAIN_BC_ID"; }
node_match() { printf '[m]etalgo.*%s/node%s/configs' "$(basename "$NETDIR")" "$1"; }
node_pid() { ps -eo pid,args | grep -E "$(node_match "$1")" | head -1 | awk '{print $1}'; }
node_cmd() { ps -eo pid,args | grep -E "$(node_match "$1")" | head -1 | sed -E 's/^ *[0-9]+ //'; }
node_plugin_pid() { local p; p="$(node_pid "$1")"; [[ -n "$p" ]] && pgrep -P "$p" | head -1; }

rpc() { # url method [params-json]
    local params="${3:-}"
    [[ -n "$params" ]] || params='{}'
    curl --fail --silent --max-time "${RPC_TIMEOUT:-5}" -X POST "$1" -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$params}"
}
node_head() { rpc "$(node_url "$1")" pulsevm.getInfo 2>/dev/null | jq -er '.result.head_block_num' 2>/dev/null || echo 0; }
all_heads() {
    local n dir pids=() out=""
    dir="$(mktemp -d "${TMPDIR:-/tmp}/all-heads.XXXXXX")"
    for n in $(seq 1 "$NODE_COUNT"); do
        node_head "$n" >"$dir/$n" &
        pids+=("$!")
    done
    for n in "${pids[@]}"; do wait "$n" 2>/dev/null || true; done
    for n in $(seq 1 "$NODE_COUNT"); do out="$out $(cat "$dir/$n" 2>/dev/null || echo 0)"; done
    rm -rf -- "$dir"
    echo "${out# }"
}
best_head() { all_heads | tr ' ' '\n' | sort -n | tail -1; }

# The plugin's data directory for a node (holds block_log.log and the
# chain_state_log sidecar).
node_data_dir() {
    local f
    f="$(find "$NETDIR/node$1" -name block_log.log -not -path '*state_sync_abandoned*' -print 2>/dev/null | head -1)"
    [[ -n "$f" ]] || fail "found no plugin data directory for node$1"
    dirname "$f"
}

# Every line of every log the node and its restarts wrote.
# Plain ASCII only: a node log can hold raw bytes (a damaged file's content is quoted),
# and grep then answers "binary file matches" instead of printing the line we asked for.
node_logs() {
    {
        find "$NETDIR/node$1" -name '*.log' -print0 2>/dev/null | xargs -0 -r cat 2>/dev/null || true
        [[ -f "$WORK/node-$1-restart.log" ]] && cat "$WORK/node-$1-restart.log" 2>/dev/null || true
    } | LC_ALL=C tr -c '\11\12\15\40-\176' '?'
}
node_log_count() { node_logs "$1" | grep -cF -- "$2" || true; }
expect_log_grew() { # node text before timeout-s what
    local deadline=$((SECONDS + $4))
    while [[ $SECONDS -lt $deadline ]]; do
        [[ "$(node_log_count "$1" "$2")" -gt "$3" ]] && return 0
        sleep 1
    done
    fail "node$1's log never shows '$2' ($5)"
}

save_node_cmd() {
    local cmd; cmd="$(node_cmd "$1")"
    [[ -n "$cmd" ]] || fail "node$1 is not running"
    printf '%s' "$cmd" >"$WORK/node-cmd-$1"
}
wait_node_gone() { # node timeout-s
    local deadline=$((SECONDS + $2))
    while [[ $SECONDS -lt $deadline ]]; do
        [[ -z "$(node_pid "$1")" ]] && return 0
        sleep 1
    done
    return 1
}
# Clean stop: SIGTERM to MetalGo, which shuts the chain (and the plugin) down
# in order. A node that needs kill -9 to stop did not stop cleanly, and the
# clean variant of a check must not quietly become the kill -9 one.
node_stop_clean() {
    local pid; save_node_cmd "$1"; pid="$(node_pid "$1")"
    kill -TERM "$pid" 2>/dev/null || true
    wait_node_gone "$1" "${CLEAN_STOP_SECS:-90}" || fail "node$1 did not stop within ${CLEAN_STOP_SECS:-90} s of SIGTERM"
}
node_kill9() {
    local pid; save_node_cmd "$1"; pid="$(node_pid "$1")"
    pkill -9 -P "$pid" 2>/dev/null || true
    kill -9 "$pid" 2>/dev/null || true
    wait_node_gone "$1" 30 || fail "node$1 survived kill -9"
}
# Stop whatever is left of a node whatever state it is in (a refused start may
# leave MetalGo running without the chain, or exited).
node_stop_any() {
    local pid; pid="$(node_pid "$1")"
    [[ -n "$pid" ]] || return 0
    kill -TERM "$pid" 2>/dev/null || true
    wait_node_gone "$1" 60 && return 0
    pkill -9 -P "$pid" 2>/dev/null || true
    kill -9 "$pid" 2>/dev/null || true
    wait_node_gone "$1" 30 || fail "node$1 could not be stopped"
}
node_start() {
    [[ -f "$WORK/node-cmd-$1" ]] || fail "no saved command line for node$1"
    bash -c "$(cat "$WORK/node-cmd-$1")" >>"$WORK/node-$1-restart.log" 2>&1 &
    echo $! >>"$WORK/relaunched.pids"
}

wait_node_serving() { # node timeout-s; 0 once its chain answers with a head
    local deadline=$((SECONDS + $2))
    while [[ $SECONDS -lt $deadline ]]; do
        [[ "$(node_head "$1")" -gt 0 ]] && return 0
        sleep 2
    done
    return 1
}
wait_caught_up() { # node timeout-s; within 2 blocks of the best other head
    local deadline=$((SECONDS + $2)) mine best
    while [[ $SECONDS -lt $deadline ]]; do
        mine="$(node_head "$1")"; best="$(best_head)"
        [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]] && return 0
        sleep 2
    done
    fail "node$1 did not catch up within $2 s (node$1 at $(node_head "$1"), heads: $(all_heads))"
}
wait_converged() { # timeout-s label
    local deadline=$((SECONDS + $1)) heads lo hi
    while [[ $SECONDS -lt $deadline ]]; do
        heads="$(all_heads)"
        lo="$(tr ' ' '\n' <<<"$heads" | sort -n | head -1)"
        hi="$(tr ' ' '\n' <<<"$heads" | sort -n | tail -1)"
        if [[ "$lo" -gt 0 && $((hi - lo)) -le 2 ]]; then say "$2: all $NODE_COUNT nodes at $lo..$hi"; return 0; fi
        sleep 3
    done
    fail "$2: the nodes did not converge within $1 s (heads: $(all_heads))"
}
wait_head_at_least() { # target timeout-s
    local deadline=$((SECONDS + $2)) h
    while [[ $SECONDS -lt $deadline ]]; do
        h="$(best_head)"
        [[ "$h" -ge "$1" ]] && return 0
        sleep 5
        say "head $h of $1"
    done
    fail "the chain did not reach block $1 within $2 s (heads: $(all_heads))"
}

# Print the last lines that look like why a node is not serving.
explain_node() {
    node_logs "$1" | grep -E 'could not initialize controller|is damaged|error creating chain|FATAL|panicked|refus' | tail -8 >&2 || true
}

# ---- transactions ----------------------------------------------------------

random_name() { local s=""; for _ in 1 2 3 4 5 6 7 8; do s="$s$((RANDOM % 5 + 1))"; done; printf '%s%s' "$1" "$s"; }

# Build and submit one newaccount to a node. Prints its tx id on admission;
# returns 1 if it was refused. $3 = seconds until expiration (default 1800).
send_newaccount() { # url name-prefix [expiry-secs]
    local url="$1" info chain head head_id ref_num ref_prefix exp tx out code body
    info="$(rpc "$url" pulsevm.getInfo)" || { echo "send_newaccount: getInfo failed at $url" >&2; return 1; }
    read -r chain head head_id <<<"$(jq -r '.result | "\(.chain_id) \(.head_block_num) \(.head_block_id)"' <<<"$info")"
    read -r ref_num ref_prefix <<<"$(judge tapos "$head" "$head_id")" || { echo "send_newaccount: could not compute TaPoS from head $head" >&2; return 1; }
    exp="$(($(date +%s) + ${3:-1800}))"
    tx="$("$PROBE_BIN" newaccount "$chain" "$PRODUCER_WIF" "$ref_num" "$ref_prefix" "$exp" "$(random_name "$2")")" \
        || { echo "send_newaccount: make_probe_tx failed" >&2; return 1; }
    out="$(curl --silent --max-time 10 -w '\n%{http_code}' -X POST "$url" -H 'Content-Type: application/json' -d "$tx")" \
        || { echo "send_newaccount: no answer from $url within 10 s" >&2; return 1; }
    code="${out##*$'\n'}"; body="${out%$'\n'*}"
    if [[ "$code" != 200 ]] || ! jq -er '.result.txID // .result.tx_id' <<<"$body" 2>/dev/null; then
        echo "send_newaccount: $url answered HTTP $code: $(head -c 400 <<<"$body")" >&2
        return 1
    fi
}

# Background load: one newaccount every $2 s to whichever node $WORK/load.target
# names (so a script can move it off a node it is about to stop), until
# $WORK/load.stop exists. Counts land in $WORK/load.count.
tx_load_start() { # node interval-s
    rm -f "$WORK/load.stop"
    echo "$1" >"$WORK/load.target"
    : >"$WORK/load.count"
    (
        while [[ ! -f "$WORK/load.stop" ]]; do
            if send_newaccount "$(node_url "$(cat "$WORK/load.target")")" load >/dev/null 2>&1; then
                echo ok >>"$WORK/load.count"
            else
                echo refused >>"$WORK/load.count"
            fi
            sleep "$2"
        done
    ) &
    echo $! >"$WORK/load.pid"
}
tx_load_target() { echo "$1" >"$WORK/load.target"; }
tx_load_stop() {
    touch "$WORK/load.stop"
    [[ -f "$WORK/load.pid" ]] && wait "$(cat "$WORK/load.pid")" 2>/dev/null || true
    say "load: $(grep -c ok "$WORK/load.count" 2>/dev/null || echo 0) admitted, $(grep -c refused "$WORK/load.count" 2>/dev/null || echo 0) refused"
}

# Sample the heads of the given nodes once a second into $1 until $1.stop
# exists: "t_ms head head ...". The stall judge reads it.
head_sampler_start() { # file nodes...
    local file="$1"; shift
    rm -f "$file.stop"; : >"$file"
    printf '%s\n' "$file" >>"$WORK/samplers.list"
    (
        exec >/dev/null 2>&1
        while [[ ! -f "$file.stop" ]]; do
            local line n
            line="$(now_ms)"
            for n in "$@"; do line="$line $(node_head "$n")"; done
            echo "$line" >>"$file"
            sleep 1
        done
    ) &
    echo $! >"$file.pid"
}
head_sampler_stop() { touch "$1.stop"; wait "$(cat "$1.pid")" 2>/dev/null || true; }
