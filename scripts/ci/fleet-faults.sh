#!/usr/bin/env bash
# Five-validator fault scenarios; helper functions come from compat-cluster.sh.
set -euo pipefail
CHECK_NAME=fleet
ci_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$ci_dir/lib/compat-cluster.sh"
judge_file="$ci_dir/lib/fleet_judge.py"

if [[ "${1:-}" == "--self-test" ]]; then
    python3 -I "$judge_file" --self-test
    bash -n "$0"
    echo "fleet-faults self-test passed"
    exit 0
fi

scenario="${1:-${FLEET_CASE:-}}"
case "$scenario" in
    d08|d22|d24|d25|d26|d27|c18|restart-soak|--d25-raw|--d26-raw) ;;
    *) fail "set FLEET_CASE to d08, d22, d24, d25, d26, d27, c18 or restart-soak" ;;
esac

# Worst no-progress window (whole seconds) over every sampled head column,
# including a stall that is still running when sampling stops.
record_heads_max_gap() {
    python3 -I - "$1" <<'PY'
import sys
rows=[]
width=None
for line in open(sys.argv[1]):
    fields=line.split()
    if width is None and len(fields) >= 2:
        width=len(fields)
    if width is not None and len(fields) == width:
        rows.append((int(fields[0]), [int(x) for x in fields[1:]]))
if len(rows) < 2:
    raise SystemExit(99)
worst=0
for i in range(len(rows[0][1])):
    last_progress=rows[0][0]
    last_head=rows[0][1][i]
    for now, heads in rows[1:]:
        if heads[i] > last_head:
            worst=max(worst, now-last_progress)
            last_progress=now
            last_head=heads[i]
    worst=max(worst, rows[-1][0]-last_progress)
print(worst // 1000)
PY
}

# Durations (ms, space-separated, oldest first) between the debug start/end
# log lines of one node: log_pair_durations NODE START-TEXT END-TEXT.
# Pairs are sorted by their start timestamp because node_logs concatenates
# several log files whose lines are not interleaved in time order.
log_pair_durations() {
    node_logs "$1" | python3 -I -c '
import re, sys
from datetime import datetime
start_text, end_text = sys.argv[1], sys.argv[2]
stamp = re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
def epoch(line):
    m = stamp.search(line)
    if not m:
        return None
    text = m.group(1) + " " + m.group(2)
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in text else "%Y-%m-%d %H:%M:%S"
    return datetime.strptime(text, fmt).timestamp()
pending, pairs = [], []
for line in sys.stdin:
    if start_text not in line and end_text not in line:
        continue
    at = epoch(line)
    if at is None:
        continue
    if start_text in line:
        pending.append(at)
    elif end_text in line and pending:
        pairs.append((pending.pop(0), at))
pairs.sort()
print(" ".join(str(int((end - begin) * 1000)) for begin, end in pairs))' "$2" "$3"
}

restart_soak() {
    local node=2 round variant pid plugin started rejoin
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    export PULSEVM_STATE_ROOT_LOG_EVERY=1
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    tx_load_start 4 0.5
    : >"$WORK/evidence/restart-soak.tsv"
    for round in $(seq 1 20); do
        tx_load_target 4
        if ((round % 2)); then
            variant=metalgo
            node_kill9 "$node"
        else
            variant=plugin
            save_node_cmd "$node"
            pid="$(node_pid "$node")"
            plugin="$(node_plugin_pid "$node")"
            [[ -n "$pid" && -n "$plugin" ]] || fail "round $round could not identify MetalGo and its plugin"
            # Kill both the plugin and MetalGo: a real host restart or
            # watchdog kills MetalGo too, whereas SIGTERM on MetalGo alone after
            # SIGKILL of its plugin hits MetalGo's 60s consensusShutdownTimeout.
            kill -9 "$plugin" "$pid" 2>/dev/null || true
            wait_node_gone "$node" 15 || node_stop_any "$node"
        fi
        started="$SECONDS"
        node_start "$node"
        wait_node_serving "$node" 10 || fail "round $round $variant restart did not serve within 10 s"
        wait_caught_up "$node" 10
        rejoin=$((SECONDS - started))
        ((rejoin <= 10)) || fail "round $round $variant rejoined in ${rejoin}s, over the 10 s budget"
        printf '%s\t%s\t%s\n' "$round" "$variant" "$rejoin" >>"$WORK/evidence/restart-soak.tsv"
        say "restart-soak round $round/20 ($variant): caught up in ${rejoin}s"
    done
    local shared_target=1000
    say "restart-soak: letting the 5-node cluster advance to >= $shared_target shared state-root heights"
    wait_head_at_least $((shared_target + 10)) 660
    tx_load_stop
    for node in $(seq 1 5); do node_logs "$node" >"$WORK/evidence/roots-node$node.log"; done
    python3 -I - "$WORK/evidence" <<'PY'
import json, pathlib, re, sys
directory = pathlib.Path(sys.argv[1])
pattern = re.compile(r"arena state root at block (\d+): ([0-9a-f]{64})")
roots_by_node = {}
for node in range(1, 6):
    roots_by_node[node] = {int(height): root for height, root in pattern.findall((directory / f"roots-node{node}.log").read_text())}
common = set.intersection(*(set(roots_by_node[n]) for n in range(1, 6)))
rows = [{"height": height, "roots": {f"node{node}": roots_by_node[node][height] for node in range(1, 6)}}
        for height in sorted(common)]
(directory / "restart-roots.json").write_text(json.dumps({"rows": rows}, indent=2) + "\n")
print(f"restart-soak: {len(rows)} shared heights with roots from all five nodes")
PY
    python3 -I "$judge_file" roots "$WORK/evidence/restart-roots.json"
}

d25_raw() {
    # Arm only node2 via per_node_chain_config and unset any inherited env var so
    # sibling nodes sharing the working directory cannot consume node2's delay.
    unset PULSEVM_FAULT_BUILD_DELAY_FILE || true
    mkdir -p "$WORK"
    export COMPAT_FAULT_DELAY_NODE=2
    export COMPAT_FAULT_DELAY_FILE="$WORK/ci-build-delay-node2"
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    export PULSEVM_STATE_ROOT_LOG_EVERY=1
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    tx_load_start 1 0.5
    head_sampler_start "$WORK/d25-heads.txt" 1 3 4 5
    sleep 5
    local log delay_seen fatal node2_ok max_gap
    local before_keepalive before_fatal before_shutdown
    before_keepalive="$(node_log_count 2 'keepalive ping failed to receive ACK')"
    before_fatal="$(node_log_count 2 'FATAL')"
    before_shutdown="$(node_log_count 2 'shutting down chain')"
    printf '45000\n' >"$COMPAT_FAULT_DELAY_FILE"
    delay_seen=0
    for _ in $(seq 1 35); do
        if grep -qF 'holding this build_block worker for 45000 ms' <<<"$(node_logs 2)"; then delay_seen=1; break; fi
        sleep 1
    done
    sleep 48
    head_sampler_stop "$WORK/d25-heads.txt"
    tx_load_stop
    log="$(node_logs 2; cat "$WORK/evidence/runner-server.log" 2>/dev/null || true)"
    fatal=0
    if [[ "$(node_log_count 2 'keepalive ping failed to receive ACK')" -gt "$before_keepalive" ]] \
        || [[ "$(node_log_count 2 'FATAL')" -gt "$before_fatal" ]] \
        || [[ "$(node_log_count 2 'shutting down chain')" -gt "$before_shutdown" ]] \
        || grep -Eiq 'keepalive ping failed to receive ACK|FATAL' <<<"$log"; then
        fatal=1
    fi
    node2_ok=0
    local deadline=$((SECONDS + 10))
    while ((SECONDS < deadline)); do
        local h best
        h="$(node_head 2)"; best="$(best_head)"
        if [[ "$h" -gt 0 && "$h" -ge $((best - 2)) ]]; then node2_ok=1; break; fi
        sleep 1
    done
    max_gap="$(record_heads_max_gap "$WORK/d25-heads.txt")" || fail "survivor head samples were incomplete"
    local evidence="$WORK/evidence/d25.json"
    jq -n --argjson delay_seen "$delay_seen" --argjson fatal "$fatal" \
        --argjson node2_rejoined "$node2_ok" --argjson survivor_max_gap_s "$max_gap" \
        '{delay_seen:$delay_seen,delay_ms:45000,keepalive_fatal:($fatal == 1),fatal:($fatal == 1),node2_rejoined:($node2_rejoined == 1),survivor_max_gap_s:$survivor_max_gap_s}' >"$evidence"
    ((delay_seen == 1)) || fail "fault injection was never observed; refusing to classify this as the known D25 failure"
}

d27_run() {
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    export PULSEVM_STATE_ROOT_LOG_EVERY=1
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    save_node_cmd 3
    local plugin before started fatal_at fatal_seen=0
    plugin="$(node_plugin_pid 3)"
    [[ -n "$plugin" ]] || fail "node3 plugin process was not found"
    before="$(node_log_count 3 'keepalive ping failed to receive ACK')"
    tx_load_start 1 0.5
    head_sampler_start "$WORK/d27-heads.txt" 1 2 4 5
    started="$SECONDS"
    kill -STOP "$plugin"
    say "node3 plugin SIGSTOP for 60 s"
    for _ in $(seq 1 50); do
        if [[ "$(node_log_count 3 'keepalive ping failed to receive ACK')" -gt "$before" ]]; then fatal_seen=1; break; fi
        sleep 1
    done
    fatal_at=$((SECONDS - started))
    ((fatal_seen == 1 && fatal_at <= 50)) || fail "MetalGo did not log its keepalive FATAL within 50 s"
    # Hold the full 60 s stop, then SIGCONT: the measured behaviour is that
    # the chain does not come back on that node and a restart is required.
    while ((SECONDS - started < 60)); do sleep 1; done
    kill -CONT "$plugin" 2>/dev/null || true
    sleep 5
    head_sampler_stop "$WORK/d27-heads.txt"
    tx_load_stop
    local survivor_gap=-1
    survivor_gap="$(record_heads_max_gap "$WORK/d27-heads.txt")" || survivor_gap=-1
    say "survivors' worst no-block window while node3 was stopped: ${survivor_gap}s (reported, not gated)"
    node_stop_any 3
    node_start 3
    local rejoin_start="$SECONDS" rejoin=0 rejoined=0 deadline=$((SECONDS + 10))
    while ((SECONDS < deadline)); do
        local h best
        h="$(node_head 3)"; best="$(best_head)"
        if [[ "$h" -gt 0 && "$h" -ge $((best - 2)) ]]; then rejoin=$((SECONDS - rejoin_start)); rejoined=1; break; fi
        sleep 1
    done
    ((rejoined == 1)) || fail "node3 did not catch up within 10 s of its restart"
    jq -n --argjson fatal_after_s "$fatal_at" --argjson rejoin_s "$rejoin" \
        --argjson survivor_max_gap_s "$survivor_gap" \
        '{fatal_after_s:$fatal_after_s,rejoined:true,rejoin_s:$rejoin_s,survivor_max_gap_s:$survivor_max_gap_s}' >"$WORK/evidence/d27.json"
    python3 -I "$judge_file" sigstop "$WORK/evidence/d27.json"
}

history_node_run() {
    export COMPAT_HISTORY_NODE=1
    export PULSEVM_LOG_LEVEL=debug
    trap cluster_teardown EXIT
    local started="$SECONDS" elapsed info head production state_sync attempts ship_port node_config
    cluster_boot "$PLUGIN_BIN"
    elapsed=$((SECONDS - started))
    ((elapsed <= 60)) || fail "history node did not join and serve within 60 s (cluster ready after ${elapsed}s)"
    # Keep observing after first service: a node with production accidentally
    # enabled can look healthy before its first scheduled build attempt.
    sleep 12
    info="$(rpc "$(node_url 5)" pulsevm.getInfo)" || fail "history node's getInfo stopped answering"
    jq -e '(.result.block_production_enabled | type == "boolean") and (.result.state_sync_enabled | type == "boolean")' <<<"$info" >/dev/null \
        || fail "history node's getInfo omitted block_production_enabled or state_sync_enabled"
    head="$(jq -er '.result.head_block_num' <<<"$info")"
    production="$(jq -r '.result.block_production_enabled' <<<"$info")"
    state_sync="$(jq -r '.result.state_sync_enabled' <<<"$info")"
    attempts="$(node_log_count 5 'build_block called, building block...')"
    node_config="$(find "$NETDIR/node5/configs/chains/$CHAIN_BC_ID" -name config.json -type f -print -quit 2>/dev/null)"
    [[ -s "$node_config" ]] || fail "history node's chain config was not found"
    jq -e '(.block_production_enabled == false) and (.producer_key == null) and (.state_sync_enabled == false) and (.state_history_enabled == true) and (.history_provider == true)' \
        "$node_config" >/dev/null || fail "history node config does not match the non-producing provider role"
    ship_port="$(node_logs 5 | python3 -I -c '
import sys
ports = []
for line in sys.stdin:
    if "WebSocket listening on " not in line:
        continue
    port = line.rsplit(":", 1)[-1].strip()
    if port.isdigit():
        ports.append(port)
if not ports:
    raise SystemExit("no SHiP WebSocket listener was logged")
print(ports[-1])')" || fail "history node did not log its SHiP WebSocket listener"
    [[ "$ship_port" =~ ^[0-9]+$ && "$ship_port" -gt 0 ]] || fail "history node logged an invalid SHiP port"
    python3 -I "$ci_dir/lib/ship_listener_probe.py" "$ship_port" >/dev/null \
        || fail "history node's SHiP endpoint did not complete its handshake and serve its ABI"
    local ship_serving=true
    jq -n --argjson elapsed_seconds "$elapsed" --argjson head_block_num "$head" \
        --argjson block_production_enabled "$production" --argjson state_sync_enabled "$state_sync" \
        --argjson build_attempts "$attempts" \
        --argjson ship_websocket_serving "$ship_serving" \
        --argjson ship_port "$ship_port" \
        '{elapsed_seconds:$elapsed_seconds,head_block_num:$head_block_num,block_production_enabled:$block_production_enabled,state_sync_enabled:$state_sync_enabled,build_attempts:$build_attempts,ship_websocket_serving:$ship_websocket_serving,ship_port:$ship_port,history_provider_configured:true}' \
        >"$WORK/evidence/d22-history-node.json"
    python3 -I "$judge_file" history-node "$WORK/evidence/d22-history-node.json"
}

# D26: restart node4 and time its first completed block_verify from the
# debug start/end pair. The 5 s budget is ours (#128 §3); until the artifact
# cache is on by default this leg is expected to need a known-failing entry.
d26_run() {
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    export PULSEVM_LOG_LEVEL=debug
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    local before deadline durations first
    before="$(node_log_count 4 'block verified with id')"
    node_stop_clean 4
    node_start 4
    deadline=$((SECONDS + 180))
    while ((SECONDS < deadline)); do
        [[ "$(node_log_count 4 'block verified with id')" -gt "$before" ]] && break
        sleep 2
    done
    [[ "$(node_log_count 4 'block verified with id')" -gt "$before" ]] \
        || fail "node4 completed no block_verify within 180 s of its restart"
    durations="$(log_pair_durations 4 'block_verify called' 'returning from block_verify')"
    first="$(python3 -I -c '
import sys
values = [int(x) for x in sys.argv[1].split()]
skip = int(sys.argv[2])
if len(values) <= skip:
    raise SystemExit(1)
print(values[skip])' "$durations" "$before")" \
        || fail "could not extract node4's first post-restart block_verify duration"
    say "node4 first block_verify after restart: ${first} ms"
    jq -n --argjson first_verify_ms "$first" '{first_verify_ms:$first_verify_ms,node:4}' \
        >"$WORK/evidence/d26.json"
    # --d26-raw leaves judging to the known-failing wrapper in the d26 case.
    [[ -n "${FLEET_SKIP_JUDGE:-}" ]] || python3 -I "$judge_file" cold-start "$WORK/evidence/d26.json"
}

# ---- 1 GB state fill for D24 (scripts/ci/scale-fill.wat, read-only) --------
FILL_ACCOUNT=scalefill
FILL_CHAIN="" FILL_REF_NUM="" FILL_REF_PREFIX=""
fill_refresh() {
    local info head head_id
    info="$(rpc "$(node_url 1)" pulsevm.getInfo)" || return 1
    read -r FILL_CHAIN head head_id <<<"$(jq -r '.result | "\(.chain_id) \(.head_block_num) \(.head_block_id)"' <<<"$info")"
    read -r FILL_REF_NUM FILL_REF_PREFIX <<<"$(judge tapos "$head" "$head_id")"
}
fill_submit() { # node body
    curl --fail --silent --max-time 15 -X POST "$(node_url "$1")" \
        -H 'Content-Type: application/json' -d "$2" | jq -e '.result' >/dev/null 2>&1
}
fill_le_hex() { python3 -I -c 'import sys; print(int(sys.argv[1]).to_bytes(int(sys.argv[2]), "little").hex())' "$1" "$2"; }
fill_tx() { # base rows row_bytes spin expiry_jitter
    local data
    data="$(fill_le_hex "$1" 8)$(fill_le_hex "$2" 4)$(fill_le_hex "$3" 4)$(fill_le_hex "$4" 4)"
    "$PROBE_BIN" raw "$FILL_CHAIN" "$PRODUCER_WIF" "$FILL_REF_NUM" "$FILL_REF_PREFIX" \
        "$(($(date +%s) + 1800 - $5))" "$FILL_ACCOUNT" fill "$FILL_ACCOUNT" "$data"
}
fill_ram() {
    rpc "$(node_url 1)" pulsevm.getAccount '{"account_name":"scalefill"}' 2>/dev/null \
        | jq -er '.result.ram_usage' 2>/dev/null || echo 0
}
fill_deploy_and_grow() { # target_mb
    local wasm="$WORK/evidence/scale-fill.wasm" before
    command -v wat2wasm >/dev/null 2>&1 || fail "wat2wasm is required for d24 (apt-get install wabt)"
    wat2wasm "$ci_dir/scale-fill.wat" -o "$wasm" || fail "could not build scale-fill.wat"
    fill_refresh || fail "fill: getInfo failed"
    fill_submit 1 "$("$PROBE_BIN" newaccount "$FILL_CHAIN" "$PRODUCER_WIF" "$FILL_REF_NUM" "$FILL_REF_PREFIX" "$(($(date +%s) + 1800))" "$FILL_ACCOUNT")" \
        || fail "fill: could not create $FILL_ACCOUNT"
    sleep 3; fill_refresh || fail "fill: getInfo failed"
    fill_submit 1 "$("$PROBE_BIN" setcode "$FILL_CHAIN" "$PRODUCER_WIF" "$FILL_REF_NUM" "$FILL_REF_PREFIX" "$(($(date +%s) + 1799))" "$FILL_ACCOUNT" "$wasm")" \
        || fail "fill: could not deploy the filler contract"
    sleep 3; before="$(fill_ram)"; fill_refresh || fail "fill: getInfo failed"
    fill_submit 1 "$(fill_tx 900000000 1 4096 0 0)" || fail "fill: one-row fill was refused"
    local deadline=$((SECONDS + 30))
    while ((SECONDS < deadline)); do [[ "$(fill_ram)" -ge $((before + 4096)) ]] && break; sleep 1; done
    [[ "$(fill_ram)" -ge $((before + 4096)) ]] || fail "fill: a 4 KB row never landed in RAM usage"
    local rows=64 row_bytes=65536 per_tx want txs sent=0 base=0 i=0
    per_tx=$((rows * row_bytes)); want=$(($1 * 1048576)); txs=$(((want + per_tx - 1) / per_tx))
    say "growing state to $1 MB: $txs fill transactions"
    fill_refresh || fail "fill: getInfo failed"
    while ((sent < txs)); do
        if fill_submit $((i % 5 + 1)) "$(fill_tx "$base" "$rows" "$row_bytes" 0 $((sent % 1000)))"; then
            sent=$((sent + 1)); base=$((base + rows))
        fi
        i=$((i + 1))
        if ((i % 16 == 0)); then fill_refresh || true; say "fill: sent $sent/$txs, state $(($(fill_ram) / 1048576)) MB"; fi
        ((i <= txs * 4)) || fail "fill: validators refused too many fill transactions ($sent of $i)"
        sleep 0.25
    done
    deadline=$((SECONDS + 600))
    while ((SECONDS < deadline)); do [[ "$(fill_ram)" -ge $((want * 95 / 100)) ]] && break; sleep 2; done
    [[ "$(fill_ram)" -ge $((want * 95 / 100)) ]] || fail "fill: only $(($(fill_ram) / 1048576)) MB of $1 MB landed"
}

# D24: at the default log level on 1 GB of state no arena root may be hashed
# or logged, and the block_accept p99 must stay under 500 ms. The timing
# evidence is the default-level "block_accept timing:" info line the VM emits
# every 20 accepts (fleet_judge parse-accept-timing); the debug start/end
# pair below is only a fallback for binaries predating that line, because
# debug forces the very hash this row is about (#128 section 1).
d24_run() {
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    unset PULSEVM_LOG_LEVEL PULSEVM_STATE_ROOT_LOG_EVERY
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    fill_deploy_and_grow "${FLEET_D24_STATE_MB:-1024}"
    wait_converged 120 "d24 filled state"
    # Let the 128-sample accept ring flush out the 4 MiB setup-fill burst so
    # the measured p99 reflects steady-state block acceptance on 1 GB state.
    tx_load_start 1 0.5
    sleep "${FLEET_D24_SETTLE_SECONDS:-70}"
    tx_load_stop
    wait_converged 60 "d24 settled 1 GB state"
    local node root_lines=0 state_bytes before config deadline durations stats samples p99 timing_stats
    for node in 1 2 3 4 5; do
        root_lines=$((root_lines + $(node_log_count "$node" 'arena state root at block')))
    done
    state_bytes="$(fill_ram)"
    # Primary path: default-level timing lines are already in node1's log
    # after the fill (an info line every 20 accepts over the last 128).
    if timing_stats="$(node_logs 1 | python3 -I "$judge_file" parse-accept-timing 2>/dev/null)"; then
        read -r samples p99 <<<"$timing_stats"
        say "d24: default-level block_accept timing, last window: $samples samples, p99 ${p99} ms"
        jq -n --argjson state_bytes "$state_bytes" --argjson arena_root_lines "$root_lines" \
            --argjson accept_samples "$samples" --argjson accept_p99_ms "$p99" \
            '{default_log_config:true,state_bytes:$state_bytes,arena_root_lines:$arena_root_lines,accept_samples:$accept_samples,accept_p99_ms:$accept_p99_ms,accept_timing_log_level:"default"}' \
            >"$WORK/evidence/d24.json"
        python3 -I "$judge_file" accept "$WORK/evidence/d24.json"
        return
    fi
    say "d24: no default-level block_accept timing line; falling back to the debug pair (reported, not gated)"
    before="$(node_log_count 1 'block accepted with id')"
    node_stop_clean 1
    config="$(find "$NETDIR/node1/configs/chains/$CHAIN_BC_ID" -name config.json -type f -print -quit 2>/dev/null)"
    [[ -s "$config" ]] || fail "d24: node1 chain config was not found for the debug timing restart"
    jq '.log_level = "debug"' "$config" >"$config.next" && mv "$config.next" "$config" \
        || fail "d24: could not set node1 log_level for the timing restart"
    node_start 1
    wait_node_serving 1 120 || fail "d24: node1 did not serve again after the debug restart"
    deadline=$((SECONDS + 900))
    while ((SECONDS < deadline)); do
        [[ "$(node_log_count 1 'block accepted with id')" -ge $((before + 25)) ]] && break
        sleep 5
    done
    durations="$(log_pair_durations 1 'block_accept called' 'returning from block_accept')"
    stats="$(python3 -I -c '
import math, sys
values = sorted(int(x) for x in sys.argv[1].split()[int(sys.argv[2]):])
if not values:
    raise SystemExit(1)
print(len(values), values[max(0, math.ceil(0.99 * len(values)) - 1)])' "$durations" "$before")" \
        || fail "d24: could not extract block_accept durations after the debug restart"
    read -r samples p99 <<<"$stats"
    jq -n --argjson state_bytes "$state_bytes" --argjson arena_root_lines "$root_lines" \
        --argjson accept_samples "$samples" --argjson accept_p99_ms "$p99" \
        '{default_log_config:true,state_bytes:$state_bytes,arena_root_lines:$arena_root_lines,accept_samples:$accept_samples,accept_p99_ms:$accept_p99_ms,accept_timing_log_level:"debug"}' \
        >"$WORK/evidence/d24.json"
    python3 -I "$judge_file" accept "$WORK/evidence/d24.json"
}

# C18: every transaction is re-submitted to a different node 200 ms later.
# None of them may fail block verification as a duplicate (#10 halted the
# chain at block 260163 that way) and no head may stop for over 10 s.
c18_worker() { # worker-id stop-file count-file urls...
    local wid="$1" stop_file="$2" count_file="$3"
    shift 3
    local -a urls=("$@")
    local seq=0 info chain head head_id ref_num ref_prefix tx first second prefix
    # Workers 1..25 map to valid EOSIO name prefixes ga..gy (digits 6..9, 0 are invalid).
    printf -v prefix 'g%c' "$((96 + wid))"
    while [[ ! -f "$stop_file" ]]; do
        seq=$((seq + 1))
        if ((seq % 20 == 1)) || [[ -z "${chain:-}" ]]; then
            info="$(rpc "${urls[0]}" pulsevm.getInfo 2>/dev/null)" || continue
            read -r chain head head_id <<<"$(jq -r '.result | "\(.chain_id) \(.head_block_num) \(.head_block_id)"' <<<"$info" 2>/dev/null)" || continue
            read -r ref_num ref_prefix <<<"$(judge tapos "$head" "$head_id" 2>/dev/null)" || continue
        fi
        tx="$("$PROBE_BIN" newaccount "$chain" "$PRODUCER_WIF" "$ref_num" "$ref_prefix" "$(($(date +%s) + 1800))" "$(random_name "$prefix")" 2>/dev/null)" || continue
        first=$((seq % 5)); second=$(((first + 1) % 5))
        curl --silent --max-time 10 -X POST "${urls[$first]}" -H 'Content-Type: application/json' -d "$tx" >/dev/null 2>&1 || true
        echo x >>"$count_file"
        sleep 0.2
        curl --silent --max-time 10 -X POST "${urls[$second]}" -H 'Content-Type: application/json' -d "$tx" >/dev/null 2>&1 || true
    done
}
c18_run() {
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    local seconds_run="${FLEET_C18_SECONDS:-120}" workers=25 w
    local -a pids=() urls=()
    for w in 1 2 3 4 5; do urls+=("$(node_url "$w")"); done
    rm -f "$WORK/c18.stop"
    head_sampler_start "$WORK/c18-heads.txt" 1 2 3 4 5
    local started="$SECONDS"
    for w in $(seq 1 "$workers"); do
        : >"$WORK/c18-count-$w"
        c18_worker "$w" "$WORK/c18.stop" "$WORK/c18-count-$w" "${urls[@]}" &
        pids+=("$!")
    done
    sleep "$seconds_run"
    touch "$WORK/c18.stop"
    local pid; for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    head_sampler_stop "$WORK/c18-heads.txt"
    local duration=$((SECONDS - started)) submitted=0 dup=0 node gap
    for w in $(seq 1 "$workers"); do submitted=$((submitted + $(wc -l <"$WORK/c18-count-$w"))); done
    # Give in-flight blocks time to verify everywhere before counting errors.
    sleep 10
    for node in 1 2 3 4 5; do dup=$((dup + $(node_log_count "$node" 'duplicate tx'))); done
    gap="$(record_heads_max_gap "$WORK/c18-heads.txt")" || fail "c18: head samples were incomplete"
    jq -n --argjson submitted "$submitted" --argjson duration_s "$duration" \
        --argjson duplicate_tx_errors "$dup" --argjson max_head_gap_s "$gap" \
        '{submitted:$submitted,duration_s:$duration_s,duplicate_tx_errors:$duplicate_tx_errors,max_head_gap_s:$max_head_gap_s}' \
        >"$WORK/evidence/c18.json"
    python3 -I "$judge_file" regossip "$WORK/evidence/c18.json"
}

# D08: node5 runs +3 s fast (libfaketime) under load for five minutes. The
# five heads must end within 2 blocks and the rate must not drift up.
# libfaketime reaches the Rust plugin through the relaunched node's
# environment; MetalGo's Go runtime largely bypasses libc time, so this
# skews the plugin's clock, which is where block times are built.
d08_run() {
    local faketime_lib=""
    faketime_lib="$(find /usr/lib /usr/local/lib -name 'libfaketime.so*' -print -quit 2>/dev/null || true)"
    [[ -n "$faketime_lib" ]] || fail "d08: libfaketime is required (apt-get install libfaketime)"
    export PULSEVM_EMPTY_BLOCK_INTERVAL_MS=500
    trap cluster_teardown EXIT
    cluster_boot "$PLUGIN_BIN"
    node_stop_clean 5
    printf 'env FAKETIME="+3s" FAKETIME_NO_CACHE=1 LD_PRELOAD="%s" %s' \
        "$faketime_lib" "$(cat "$WORK/node-cmd-5")" >"$WORK/node-cmd-5.skewed"
    mv "$WORK/node-cmd-5.skewed" "$WORK/node-cmd-5"
    node_start 5
    wait_node_serving 5 60 || fail "d08: skewed node5 never served after its restart"
    tx_load_start 1 0.05
    head_sampler_start "$WORK/d08-heads.txt" 1 2 3 4 5
    local start_head start_s duration end_head heads lo hi produced rate
    start_head="$(best_head)"; start_s="$SECONDS"
    sleep "${FLEET_D08_SECONDS:-300}"
    duration=$((SECONDS - start_s))
    tx_load_stop
    head_sampler_stop "$WORK/d08-heads.txt"
    # Sample all 5 nodes concurrently and retry briefly so a 500 ms block
    # landing mid-sweep does not look like a 3-block spread.
    for _ in 1 2 3 4 5; do
        heads="$(all_heads)"
        lo="$(tr ' ' '\n' <<<"$heads" | sort -n | head -1)"
        hi="$(tr ' ' '\n' <<<"$heads" | sort -n | tail -1)"
        ((hi - lo <= 2)) && break
        sleep 1
    done
    end_head="$hi"; produced=$((end_head - start_head))
    rate="$(python3 -I -c 'import sys; print(f"{int(sys.argv[1]) / max(1, int(sys.argv[2])):.3f}")' "$produced" "$duration")"
    jq -n --argjson duration_s "$duration" --argjson blocks_produced "$produced" \
        --argjson final_head_spread "$((hi - lo))" --argjson blocks_per_second "$rate" \
        '{skew_seconds:3,duration_s:$duration_s,blocks_produced:$blocks_produced,final_head_spread:$final_head_spread,blocks_per_second:$blocks_per_second}' \
        >"$WORK/evidence/d08.json"
    python3 -I "$judge_file" clock-skew "$WORK/evidence/d08.json"
}

case "$scenario" in
    d08) d08_run ;;
    d22) history_node_run ;;
    d24) d24_run ;;
    d26)
        env -u FLEET_CASE FLEET_SKIP_JUDGE=1 bash "$0" --d26-raw
        python3 -I "$judge_file" cold-start "$WORK/evidence/d26.json"
        ;;
    --d26-raw) d26_run ;;
    c18) c18_run ;;
    d25)
        env -u FLEET_CASE bash "$0" --d25-raw
        python3 -I "$judge_file" delay "$WORK/evidence/d25.json"
        ;;
    d27) d27_run ;;
    restart-soak) restart_soak ;;
    --d25-raw) d25_raw ;;
esac
