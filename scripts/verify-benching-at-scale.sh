#!/usr/bin/env bash
# What one failing validator does to the other validators' block production,
# on a real cluster (21 equal-weight validators in CI).
#
# Background, stated carefully because an earlier version of this comment got
# it wrong. MetalGo benches a validator whose consensus polls keep failing, but
# never more than a cap of the total stake: (1 - alpha_confidence/k) / 3. With
# the settings Paul's rehearsal reported that is 8.33%, and the cap does NOT
# depend on how many validators there are. What depends on the validator count
# is one node's weight: at five equal validators a node is 20%, above the cap,
# so it can never be benched and, while it fails polls, the others stall; at 21
# it is 4.76%, below the cap, so it can be benched and the others recover.
# That is the hypothesis this script tests. It is a measurement of a real
# cluster, not a proof about MetalGo's parameters on the real subnet.
#
# Scenarios (PULSEVM_BENCHING_SCENARIOS, comma separated, run in this order):
#   stop     SIGSTOP the victim (MetalGo, or its plugin) for a while, then
#            SIGCONT. The process is UP BUT NOT ANSWERING: its sockets stay
#            open and polls time out instead of being refused, which is what a
#            hung or swapped-out validator looks like. This is the case that
#            matters; a dead process is the easy one.
#   restart  kill -9 the victim, let the others get ahead, start it again with
#            the command line it had, and measure while it catches up (replay
#            or state sync). Paul measured a syncing validator at 0-12 blocks
#            per ~35 s window on five nodes.
#   kill     kill -9 the victim and leave it dead. Only shows that a dead node
#            is tolerated: at five validators a kill also made 92 blocks in
#            180 s. Passing here on a single block, as the first version of
#            this script did, proves very little.
#
# Every scenario is judged per window (WINDOW_SECS, default 10), not over the
# whole run: a validator that is dead for most of a long run and ticks over once
# near the end must fail. Every window, for every surviving node, has to show at
# least MIN_BLOCKS blocks (default 1; an idle chain still makes an empty block
# every few seconds, a stalled one makes none). The first GRACE_SECS after the
# fault are not judged, because benching needs a few failed polls to take
# effect; they are still printed.
#
# The check can fail: set PULSEVM_BENCHING_MIN_BLOCKS above what a healthy chain
# makes in one window and every scenario must go red; `--self-test` does the
# same against synthetic head readings without a cluster.
#
# Usage: scripts/verify-benching-at-scale.sh [runner-endpoint]
#        scripts/verify-benching-at-scale.sh --self-test
#
# PULSEVM_BENCHING_VICTIM_NODE      node to fail (default node21)
# PULSEVM_BENCHING_VICTIM_PATTERN   pgrep -f pattern for its process
#                                   (default "<victim node>/configs")
# PULSEVM_BENCHING_STOP_TARGET      metalgo (default) or plugin, for `stop`
# PULSEVM_BENCHING_WINDOW_SECS / _GRACE_SECS / _MEASURE_SECS / _MIN_BLOCKS
# PULSEVM_BENCHING_RESTART_GAP      blocks the others get ahead before the
#                                   restart scenario starts the victim (30)
# PULSEVM_BENCHING_ALLOW_SHORT_SYNC=1  accept a catch-up that ended before one
#                                   full window closed (it then proves nothing
#                                   and says so); default is to fail
set -euo pipefail

WINDOW_SECS="${PULSEVM_BENCHING_WINDOW_SECS:-10}"
GRACE_SECS="${PULSEVM_BENCHING_GRACE_SECS:-30}"
MEASURE_SECS="${PULSEVM_BENCHING_MEASURE_SECS:-90}"
MIN_BLOCKS="${PULSEVM_BENCHING_MIN_BLOCKS:-1}"

# Blocks every survivor made in a window: the minimum over the nodes, from
# parallel lists of heads at the window's start and end.
window_min_blocks() { # "start heads" "end heads" -> min of (end - start)
  local -a s e
  read -ra s <<<"$1"
  read -ra e <<<"$2"
  [[ "${#s[@]}" -gt 0 && "${#s[@]}" == "${#e[@]}" ]] || { echo -1; return; }
  local min="" i d
  for i in "${!s[@]}"; do
    d=$((e[i] - s[i]))
    if [[ -z "$min" || "$d" -lt "$min" ]]; then min="$d"; fi
  done
  echo "$min"
}

# 0 when a window made enough blocks.
window_ok() { # blocks min_blocks
  [[ "$1" -ge "$2" ]]
}

self_test() {
  local failures=0
  check() { # description, expected (0/1), command...
    local what="$1" want="$2"
    shift 2
    local got=0
    "$@" || got=1
    if [[ "$got" != "$want" ]]; then
      echo "self-test FAIL: $what (wanted exit $want, got $got)" >&2
      failures=$((failures + 1))
    else
      echo "self-test ok: $what"
    fi
  }
  [[ "$(window_min_blocks "100 100 100" "104 105 103")" == 3 ]] || { echo "self-test FAIL: min over nodes" >&2; failures=$((failures + 1)); }
  [[ "$(window_min_blocks "100 100" "104 100")" == 0 ]] || { echo "self-test FAIL: one stalled node must give 0" >&2; failures=$((failures + 1)); }
  [[ "$(window_min_blocks "100 100" "104")" == -1 ]] || { echo "self-test FAIL: mismatched lists must be refused" >&2; failures=$((failures + 1)); }
  check "a healthy window passes" 0 window_ok 3 1
  check "a window with no blocks fails" 1 window_ok 0 1
  check "one stalled survivor among healthy ones fails the window" 1 window_ok "$(window_min_blocks "10 10 10" "14 10 15")" 1
  check "a window that only ticks over once near the end still fails a stricter bar" 1 window_ok 1 2
  check "the same window passes the default bar" 0 window_ok 1 1
  check "an unreadable head (0) makes the window fail, not pass" 1 window_ok "$(window_min_blocks "100 100" "104 0")" 1
  [[ "$failures" == 0 ]] || { echo "self-test: $failures failure(s)" >&2; exit 1; }
  echo "self-test passed"
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNNER="${METAL_NETWORK_RUNNER_PATH:-${REPO_ROOT}/../metal-network-runner/bin/metal-network-runner}"
RUNNER_ENDPOINT="${1:-${METAL_NETWORK_RUNNER_ENDPOINT:-localhost:8080}}"
VICTIM_NODE="${PULSEVM_BENCHING_VICTIM_NODE:-node21}"
VICTIM_PATTERN="${PULSEVM_BENCHING_VICTIM_PATTERN:-${VICTIM_NODE}/configs}"
STOP_TARGET="${PULSEVM_BENCHING_STOP_TARGET:-metalgo}"
SCENARIOS="${PULSEVM_BENCHING_SCENARIOS:-stop,restart,kill}"
RESTART_GAP="${PULSEVM_BENCHING_RESTART_GAP:-30}"

if [[ ! -x "$RUNNER" ]]; then
  echo "error: metal-network-runner is not executable: $RUNNER" >&2
  exit 1
fi
command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "error: jq is required" >&2; exit 1; }

echo "==> Reading the custom-chain RPCs from the runner"
RPC_TEXT=$("$RUNNER" control list-rpcs --endpoint="$RUNNER_ENDPOINT")
RPC_TEXT_CLEAN=$(printf '%s\n' "$RPC_TEXT" | sed $'s/\033\\[[0-9;]*m//g')
RPCS=()          # every node's RPC
SURVIVOR_RPCS=() # every node except the victim
VICTIM_RPC=""
while IFS=' ' read -r node rpc; do
  [[ -n "$rpc" ]] || continue
  RPCS+=("$rpc")
  if [[ "$node" == "$VICTIM_NODE" ]]; then VICTIM_RPC="$rpc"; else SURVIVOR_RPCS+=("$rpc"); fi
done < <(printf '%s\n' "$RPC_TEXT_CLEAN" | sed -nE 's/.*(node[0-9]+): (https?:\/\/[^[:space:]]+).*/\1 \2/p' | sort -u)
[[ "${#RPCS[@]}" -ge 3 ]] || { echo "error: fewer than three custom-chain RPCs found" >&2; printf '%s\n' "$RPC_TEXT" >&2; exit 1; }
[[ -n "$VICTIM_RPC" ]] || { echo "error: no RPC listed for $VICTIM_NODE" >&2; printf '%s\n' "$RPC_TEXT" >&2; exit 1; }
echo "==> ${#RPCS[@]} node RPCs found, victim $VICTIM_NODE, ${#SURVIVOR_RPCS[@]} survivors"

head_of() { # $1=rpc, echoes the head block num or "0" on any failure
  curl --fail --silent --max-time 10 -X POST "$1" \
    -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":[]}' 2>/dev/null \
    | jq -er '.result.head_block_num' 2>/dev/null || echo 0
}

survivor_heads() { # space separated heads, in SURVIVOR_RPCS order (0 = unreadable)
  local out="" rpc
  for rpc in "${SURVIVOR_RPCS[@]}"; do out+="$(head_of "$rpc") "; done
  echo "${out% }"
}

# Every survivor must answer: a second node down means the run says nothing
# about one failing validator.
require_survivors_answering() {
  local heads h
  heads="$(survivor_heads)"
  for h in $heads; do
    [[ "$h" -gt 0 ]] || { echo "error: a survivor does not answer (heads: $heads): more than one validator is affected, so this run proves nothing about one" >&2; exit 1; }
  done
}

victim_pid() { pgrep -f "$VICTIM_PATTERN" | head -1 || true; }

# Judge consecutive windows. $1=label $2=seconds to measure $3=optional shell
# condition that ends the measurement early (checked once a second). Sets
# WINDOWS_JUDGED to the number of full windows that counted (after the grace
# period). Exits the script on the first window below MIN_BLOCKS.
WINDOWS_JUDGED=0
measure_windows() {
  local label="$1" total="$2" until_cmd="${3:-}"
  local start_heads end_heads blocks elapsed=0 window=1 in_window=0 judged=0 ended=0
  start_heads="$(survivor_heads)"
  while [[ "$elapsed" -lt "$total" ]]; do
    sleep 1
    elapsed=$((elapsed + 1))
    in_window=$((in_window + 1))
    if [[ -n "$until_cmd" ]] && eval "$until_cmd"; then ended=1; fi
    if [[ "$in_window" -ge "$WINDOW_SECS" ]]; then
      end_heads="$(survivor_heads)"
      blocks="$(window_min_blocks "$start_heads" "$end_heads")"
      if [[ "$elapsed" -le "$GRACE_SECS" ]]; then
        echo "    [$label] window $window (grace): fewest blocks on any survivor $blocks"
      else
        echo "    [$label] window $window: fewest blocks on any survivor $blocks (need $MIN_BLOCKS)"
        judged=$((judged + 1))
        if ! window_ok "$blocks" "$MIN_BLOCKS"; then
          if [[ "$label" == baseline ]]; then
            echo "error: the healthy cluster made $blocks block(s) in a ${WINDOW_SECS}s window, below $MIN_BLOCKS: the bar is above what the cluster does with no fault, so no scenario could pass" >&2
          else
            echo "error: [$label] the survivors made $blocks block(s) in window $window (${WINDOW_SECS}s), below $MIN_BLOCKS: one failing validator stalls the others at this committee size" >&2
          fi
          exit 1
        fi
      fi
      start_heads="$end_heads"
      window=$((window + 1))
      in_window=0
    fi
    [[ "$ended" == 1 ]] && break
  done
  WINDOWS_JUDGED="$judged"
}

baseline() {
  echo "==> Baseline: the healthy cluster, $((2 * WINDOW_SECS))s"
  local saved_grace="$GRACE_SECS"
  GRACE_SECS=0
  measure_windows baseline $((2 * WINDOW_SECS))
  GRACE_SECS="$saved_grace"
  [[ "$WINDOWS_JUDGED" -ge 1 ]] || { echo "error: the baseline closed no window" >&2; exit 1; }
}

wait_victim_caught_up() { # $1=seconds
  local deadline=$((SECONDS + $1)) mine best
  while [[ "$SECONDS" -lt "$deadline" ]]; do
    mine="$(head_of "$VICTIM_RPC")"
    best="$(survivor_heads | tr ' ' '\n' | sort -n | tail -1)"
    [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]] && return 0
    sleep 3
  done
  echo "error: $VICTIM_NODE did not catch up within $1s" >&2
  exit 1
}

scenario_stop() {
  local pid target
  pid="$(victim_pid)"
  [[ -n "$pid" ]] || { echo "error: no process matching '$VICTIM_PATTERN'" >&2; exit 1; }
  target="$pid"
  if [[ "$STOP_TARGET" == "plugin" ]]; then
    target="$(pgrep -P "$pid" | head -1 || true)"
    [[ -n "$target" ]] || { echo "error: $VICTIM_NODE (pid $pid) has no child plugin process" >&2; exit 1; }
  fi
  echo "==> [stop] SIGSTOP $STOP_TARGET pid $target of $VICTIM_NODE: up, not answering"
  kill -STOP "$target"
  # Whatever happens next, do not leave a stopped process behind.
  trap 'kill -CONT "$target" 2>/dev/null || true' EXIT
  require_survivors_answering
  measure_windows stop "$MEASURE_SECS"
  [[ "$WINDOWS_JUDGED" -ge 1 ]] || { echo "error: [stop] no window was judged: raise PULSEVM_BENCHING_MEASURE_SECS above the grace period" >&2; exit 1; }
  kill -CONT "$target"
  trap - EXIT
  echo "==> [stop] SIGCONT sent; waiting for $VICTIM_NODE to rejoin"
  wait_victim_caught_up 180
}

scenario_restart() {
  local pid cmd start_best best t0 caught_up_secs
  pid="$(victim_pid)"
  [[ -n "$pid" ]] || { echo "error: no process matching '$VICTIM_PATTERN'" >&2; exit 1; }
  cmd="$(ps -eo pid,args | grep "[m]etalgo.*${VICTIM_NODE}/configs" | head -1 | sed -E 's/^ *[0-9]+ //')"
  [[ -n "$cmd" ]] || { echo "error: cannot read the command line of $VICTIM_NODE" >&2; exit 1; }
  echo "==> [restart] kill -9 $VICTIM_NODE (pid $pid), let the others get $RESTART_GAP blocks ahead"
  pkill -9 -P "$pid" 2>/dev/null || true
  kill -9 "$pid"
  start_best="$(survivor_heads | tr ' ' '\n' | sort -n | tail -1)"
  for _ in $(seq 1 120); do
    best="$(survivor_heads | tr ' ' '\n' | sort -n | tail -1)"
    [[ "$best" -ge $((start_best + RESTART_GAP)) ]] && break
    sleep 3
  done
  [[ "$best" -ge $((start_best + RESTART_GAP)) ]] || { echo "error: the survivors did not get $RESTART_GAP blocks ahead; they are stalled even without the victim catching up" >&2; exit 1; }
  require_survivors_answering
  echo "==> [restart] starting $VICTIM_NODE again; judging the survivors while it catches up"
  bash -c "$cmd" >>"${TMPDIR:-/tmp}/benching-restart-${VICTIM_NODE}.log" 2>&1 &
  t0=$SECONDS
  # Judged only while the victim is behind: once it has caught up it is a
  # healthy validator again and says nothing about a syncing one.
  measure_windows restart "$MEASURE_SECS" '[[ "$(head_of "$VICTIM_RPC")" -ge $(( $(survivor_heads | tr " " "\n" | sort -n | tail -1) - 2 )) && "$(head_of "$VICTIM_RPC")" -gt 0 ]]'
  caught_up_secs=$((SECONDS - t0))
  if [[ "$WINDOWS_JUDGED" -lt 1 ]]; then
    # The catch-up ended before one window past the grace period closed, so
    # nothing was judged. Say so instead of passing on it: this is what made
    # the same check in the cutover rehearsal unable to fail at CI state size.
    echo "!!  [restart] $VICTIM_NODE caught up in ${caught_up_secs}s, before any window past the ${GRACE_SECS}s grace closed: nothing was judged." >&2
    echo "!!  This committee's state is too small for the sync to outlast a window. A syncing validator needs a sync longer than GRACE_SECS + WINDOW_SECS ($((GRACE_SECS + WINDOW_SECS))s): grow the state or lower PULSEVM_BENCHING_GRACE_SECS." >&2
    [[ "${PULSEVM_BENCHING_ALLOW_SHORT_SYNC:-0}" == "1" ]] || exit 1
  fi
  wait_victim_caught_up 300
}

scenario_kill() {
  local pid
  pid="$(victim_pid)"
  [[ -n "$pid" ]] || { echo "error: no process matching '$VICTIM_PATTERN'" >&2; exit 1; }
  echo "==> [kill] kill -9 $VICTIM_NODE (pid $pid): a dead node, refused connections (the easy case)"
  pkill -9 -P "$pid" 2>/dev/null || true
  kill -9 "$pid"
  require_survivors_answering
  measure_windows kill "$MEASURE_SECS"
  [[ "$WINDOWS_JUDGED" -ge 1 ]] || { echo "error: [kill] no window was judged: raise PULSEVM_BENCHING_MEASURE_SECS above the grace period" >&2; exit 1; }
}

require_survivors_answering
baseline
IFS=',' read -ra SCENARIO_LIST <<<"$SCENARIOS"
for scenario in "${SCENARIO_LIST[@]}"; do
  case "$scenario" in
    stop) scenario_stop ;;
    restart) scenario_restart ;;
    kill) scenario_kill ;;
    *) echo "error: unknown scenario '$scenario' (stop, restart, kill)" >&2; exit 1 ;;
  esac
  echo "==> [$scenario] passed"
done
echo "benching-at-scale passed: ${#SURVIVOR_RPCS[@]} survivors kept every ${WINDOW_SECS}s window at >= $MIN_BLOCKS block(s) in scenarios: $SCENARIOS"
