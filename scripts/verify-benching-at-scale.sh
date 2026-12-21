#!/usr/bin/env bash
# What one failing validator does to the other validators' block production,
# on a real cluster (21 equal-weight validators in CI).
#
# Background, stated carefully because an earlier version of this comment got
# it wrong. A consensus poll samples 20 stake-weighted slots and ends at 15
# votes, so it fails only when the silent validator holds 6 or more of them.
# At five equal validators one node is 20% and fails about one poll in five;
# at 21 it is 4.76% and rarely reaches 6 slots, so the others keep going.
# Benching is not the reason: a benched peer is still sampled, so benching
# removes the wait for its answer, not the failed poll (Paul's reading of
# MetalGo 1.14.2). That is the hypothesis this script tests. It is a
# measurement of a real cluster, not a proof about MetalGo's parameters on
# the real subnet.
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
#   kill     kill -9 the victim and leave it dead for the measurement. Only
#            shows that a dead node is tolerated: at five validators a kill also
#            made 92 blocks in 180 s. Passing here on a single block, as the
#            first version of this script did, proves very little. The victim
#            is started again afterwards so later scenarios have 21 nodes.
#   silent3  SIGSTOP three validators' MetalGo at once (the three highest-
#            numbered). Model: about 5.5% of polls fail and a block needs ~38
#            polls instead of 20, so the chain is DEGRADED, NOT STALLED: every
#            window must still show a block. Rate against the baseline is
#            printed.
#   silent4  four at once. Model: 16.6% of polls fail and a block needs ~220
#            polls; measured on one 8-vCPU host: 33-34% failed polls, 11-16
#            blocks in 90 s, 2 of 8 windows empty. A KNOWN LIMIT: empty windows
#            are allowed and reported. It fails only outside the envelope: more
#            than PULSEVM_BENCHING_SILENT4_MAX_EMPTY_PCT (50) percent of windows
#            empty, more than PULSEVM_BENCHING_SILENT4_MAX_RUN (3) empty windows
#            in a row (a chain that stopped, not one that slowed), or no
#            recovery once the four are resumed.
#   heavy    SIGSTOP the one validator that holds about 25% of the stake. Needs
#            a cluster booted with unequal weights (the workflow's `unequal`
#            leg patches the runner and sets METAL_NETWORK_RUNNER_SUBNET_WEIGHTS);
#            the scenario reads the weights back from the P-chain and refuses to
#            run on an equal-weight cluster. The model predicts a near-total
#            stall (a 25% node holds 6 of 20 slots in ~38% of polls), so this
#            REPORTS the windows and asserts only that the chain comes back once
#            the node resumes.
#   plugin   SIGSTOP the victim's PLUGIN (PULSEVM_BENCHING_PLUGIN_VICTIM, default
#            node20), not MetalGo. MetalGo's gRPC keepalive (30 s plus a 10 s
#            timeout) then fails and MetalGo shuts that chain down with a FATAL
#            "shutting down chain" line; it does not come back after SIGCONT.
#            Asserts the FATAL line appears 30-60 s after the stop and judges
#            the other 20 nodes per window as `stop` does (one dead chain of 21
#            is the one-silent case: no stall). Does not wait for the victim to
#            recover, so it must be the last scenario.
#
# Every scenario is judged per window (WINDOW_SECS, default 10), not over the
# whole run: a validator that is dead for most of a long run and ticks over once
# near the end must fail. The first GRACE_SECS after the fault are not judged,
# because benching needs a few failed polls to take effect; they are still
# printed. stop, restart, kill, silent3 and plugin are STRICT: every window, for
# every surviving node, has to show at least MIN_BLOCKS blocks (default 1; an
# idle chain still makes an empty block every few seconds, a stalled one makes
# none). silent4 and heavy characterise a known limit and are judged against the
# envelope described above.
#
# The check can fail: set PULSEVM_BENCHING_MIN_BLOCKS above what a healthy chain
# makes in one window and every strict scenario must go red; `--self-test` does
# the same against synthetic head readings and canned window series without a
# cluster.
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
# PULSEVM_BENCHING_SILENT4_MAX_EMPTY_PCT / _SILENT4_MAX_RUN   silent4 envelope
# PULSEVM_BENCHING_HEAVY_NODE       the ~25% node for `heavy` (default node21)
# PULSEVM_BENCHING_HEAVY_SHARE      accepted share range in percent ("20-30")
# PULSEVM_BENCHING_PLUGIN_VICTIM    node whose plugin `plugin` stops (node20)
# PULSEVM_BENCHING_PLUGIN_FATAL     log text that marks the shutdown
#                                   (default "shutting down chain")
# PULSEVM_BENCHING_PLUGIN_FATAL_WINDOW  accepted seconds after the stop ("30-60")
# PULSEVM_BENCHING_RECOVER_SECS     time a resumed committee has to make blocks
#                                   again (default 120)
set -euo pipefail

WINDOW_SECS="${PULSEVM_BENCHING_WINDOW_SECS:-10}"
GRACE_SECS="${PULSEVM_BENCHING_GRACE_SECS:-30}"
MEASURE_SECS="${PULSEVM_BENCHING_MEASURE_SECS:-90}"
MIN_BLOCKS="${PULSEVM_BENCHING_MIN_BLOCKS:-1}"
SILENT4_MAX_EMPTY_PCT="${PULSEVM_BENCHING_SILENT4_MAX_EMPTY_PCT:-50}"
SILENT4_MAX_RUN="${PULSEVM_BENCHING_SILENT4_MAX_RUN:-3}"
RECOVER_SECS="${PULSEVM_BENCHING_RECOVER_SECS:-120}"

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

# The verdict on a series of judged windows (fewest blocks on any survivor in
# each), for a scenario that characterises a known limit. Prints one summary
# line, returns 1 outside the envelope.
#   class   strict   every window >= min_blocks
#           bounded  at most max_pct % of windows empty and at most max_run
#                    empty in a row, and the committee recovered
#           report   only that something was judged and the committee recovered
envelope_verdict() { # class min_blocks max_pct max_run recovered window...
  local class="$1" min="$2" max_pct="$3" max_run="$4" recovered="$5"
  shift 5
  local judged=0 empty=0 run=0 longest=0 c ok=0
  for c in "$@"; do
    judged=$((judged + 1))
    if [[ "$c" -lt "$min" ]]; then
      empty=$((empty + 1)); run=$((run + 1))
      [[ "$run" -gt "$longest" ]] && longest="$run"
    else
      run=0
    fi
  done
  echo "windows judged $judged, empty $empty, longest empty run $longest, recovered $recovered"
  [[ "$judged" -ge 1 ]] || { echo "  outside envelope: nothing was judged"; return 1; }
  case "$class" in
    strict)
      [[ "$empty" -eq 0 ]] || { echo "  outside envelope: $empty empty window(s) where none are allowed"; ok=1; } ;;
    bounded)
      if [[ $((empty * 100)) -gt $((judged * max_pct)) ]]; then echo "  outside envelope: $empty of $judged windows empty, over ${max_pct}%"; ok=1; fi
      if [[ "$longest" -gt "$max_run" ]]; then echo "  outside envelope: $longest empty windows in a row, over $max_run (a chain that stopped, not one that slowed)"; ok=1; fi
      [[ "$recovered" == 1 ]] || { echo "  outside envelope: no recovery after the fault ended"; ok=1; } ;;
    report)
      [[ "$recovered" == 1 ]] || { echo "  outside envelope: no recovery after the fault ended"; ok=1; } ;;
    *) echo "  unknown envelope class '$class'"; ok=1 ;;
  esac
  return "$ok"
}

# #129 block-count envelopes, per 90 s, by how many validators are silent:
# baseline 60-70; 1 silent 67-71; 2 silent 47-48; 4 silent >= 11 (with 2 of
# 8 empty windows tolerated, which envelope_verdict's bounded class already
# holds). Measured on Paul's 8-vCPU host; on a smaller runner these counts
# are REPORTED, not gated (PULSEVM_BENCHING_COUNT_ENVELOPE=gate to enforce).
# Echoes "in"/"out"/"n/a" and returns 0 only for "in".
block_count_envelope() { # silent_count blocks_per_90s
  local silent="$1" blocks="$2"
  [[ "$blocks" =~ ^[0-9]+$ ]] || { echo n/a; return 1; }
  case "$silent" in
    0) [[ "$blocks" -ge 60 && "$blocks" -le 70 ]] && { echo in; return 0; } ;;
    1) [[ "$blocks" -ge 67 && "$blocks" -le 71 ]] && { echo in; return 0; } ;;
    2) [[ "$blocks" -ge 47 && "$blocks" -le 48 ]] && { echo in; return 0; } ;;
    4) [[ "$blocks" -ge 11 ]] && { echo in; return 0; } ;;
    *) echo n/a; return 1 ;;
  esac
  echo out
  return 1
}

# 0 when the plugin-shutdown line appeared inside the window ("lo-hi" seconds
# after the stop). An empty first argument means it never appeared.
plugin_fatal_ok() { # seconds_or_empty "lo-hi"
  local lo="${2%-*}" hi="${2#*-}"
  [[ -n "$1" && "$1" -ge "$lo" && "$1" -le "$hi" ]]
}

# 0 when weight/total is inside "lo-hi" percent.
share_ok() { # weight total "lo-hi"
  local lo="${3%-*}" hi="${3#*-}"
  [[ "$2" -gt 0 && $(($1 * 100)) -ge $(($2 * lo)) && $(($1 * 100)) -le $(($2 * hi)) ]]
}

self_test() {
  local failures=0
  check() { # description, expected (0/1), command...
    local what="$1" want="$2"
    shift 2
    local got=0
    "$@" >/dev/null || got=1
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

  # Canned per-window series (fewest blocks on any survivor, 10 s windows, after
  # the grace period), shaped like the 21-node measurements in the runbook.
  # silent3 (degraded, not stalled): slower than the 6-8 a window of the
  # baseline, but never empty.
  check "silent3: a slow but never empty series passes" 0 envelope_verdict strict 1 0 0 1 3 2 4 3 2 3
  check "silent3: one empty window fails (3 of 21 must not stall)" 1 envelope_verdict strict 1 0 0 1 3 2 0 3 2 3
  # silent4: the measured shape, 2 of 8 windows empty, apart.
  check "silent4: 2 of 8 empty, as measured, is inside the envelope" 0 envelope_verdict bounded 1 50 3 1 2 0 1 3 0 2 1 2
  check "silent4: 5 of 8 empty is outside it" 1 envelope_verdict bounded 1 50 3 1 0 1 0 0 2 0 1 0
  check "silent4: 4 empty in a row (40 s, a stop) is outside it" 1 envelope_verdict bounded 1 50 3 1 2 0 0 0 0 3 2 2 2 2
  check "silent4: a committee that never recovers is outside it" 1 envelope_verdict bounded 1 50 3 0 2 0 1 3 0 2 1 2
  check "silent4: all eight empty is outside it" 1 envelope_verdict bounded 1 50 3 1 0 0 0 0 0 0 0 0
  # heavy: report only, so even a total stall passes if the chain comes back.
  check "heavy: a total stall that recovers is reported, not failed" 0 envelope_verdict report 1 0 0 1 0 0 0 0 0 0
  check "heavy: no recovery fails" 1 envelope_verdict report 1 0 0 0 0 0 0 0 0 0
  check "any class: nothing judged fails" 1 envelope_verdict report 1 0 0 1
  check "an unknown class fails" 1 envelope_verdict lenient 1 0 0 1 3
  # plugin: the survivors are strict; the FATAL line has a timing window.
  check "plugin: 20 survivors with a block every window pass" 0 envelope_verdict strict 1 0 0 1 6 7 5 6 7 6
  check "plugin: FATAL at 42 s is inside 30-60" 0 plugin_fatal_ok 42 30-60
  check "plugin: FATAL at 12 s is too early (not the keepalive)" 1 plugin_fatal_ok 12 30-60
  check "plugin: FATAL at 75 s is too late" 1 plugin_fatal_ok 75 30-60
  check "plugin: no FATAL line at all fails" 1 plugin_fatal_ok "" 30-60
  # heavy needs a cluster that really is unequal: 6667 of 26667 is 25%.
  check "heavy: 6667 of 26667 is a 25% share" 0 share_ok 6667 26667 20-30
  check "heavy: 1000 of 21000 (equal weights) is refused" 1 share_ok 1000 21000 20-30
  check "heavy: an empty validator set is refused" 1 share_ok 0 0 20-30
  # #129 block-count envelopes per 90 s.
  check "counts: baseline 65/90s is inside 60-70" 0 block_count_envelope 0 65
  check "counts: baseline 55/90s is outside 60-70" 1 block_count_envelope 0 55
  check "counts: 1 silent at 69/90s is inside 67-71" 0 block_count_envelope 1 69
  check "counts: 1 silent at 60/90s is outside 67-71" 1 block_count_envelope 1 60
  check "counts: 2 silent at 48/90s is inside 47-48" 0 block_count_envelope 2 48
  check "counts: 2 silent at 40/90s is outside 47-48" 1 block_count_envelope 2 40
  check "counts: 4 silent at 11/90s is inside >=11" 0 block_count_envelope 4 11
  check "counts: 4 silent at 5/90s is outside >=11" 1 block_count_envelope 4 5
  check "counts: 3 silent has no #129 envelope (n/a, not a pass)" 1 block_count_envelope 3 50
  # E10/E11 judges live in compat_judge.py; their reds run here too.
  python3 -I "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ci/lib/compat_judge.py" self-test | grep -E 'failed-polls|summary-rate' \
    || { echo "self-test FAIL: compat_judge failed-polls/summary-rate self-tests did not run green" >&2; failures=$((failures + 1)); }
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
HEAVY_NODE="${PULSEVM_BENCHING_HEAVY_NODE:-node21}"
HEAVY_SHARE="${PULSEVM_BENCHING_HEAVY_SHARE:-20-30}"
PLUGIN_VICTIM="${PULSEVM_BENCHING_PLUGIN_VICTIM:-node20}"
PLUGIN_FATAL="${PULSEVM_BENCHING_PLUGIN_FATAL:-shutting down chain}"
PLUGIN_FATAL_WINDOW="${PULSEVM_BENCHING_PLUGIN_FATAL_WINDOW:-30-60}"

IFS=',' read -ra SCENARIO_LIST <<<"$SCENARIOS"
for i in "${!SCENARIO_LIST[@]}"; do
  if [[ "${SCENARIO_LIST[$i]}" == plugin && "$i" -ne $(( ${#SCENARIO_LIST[@]} - 1 )) ]]; then
    echo "error: 'plugin' leaves its victim's chain shut down for good, so it must be the last scenario" >&2
    exit 1
  fi
done

if [[ ! -x "$RUNNER" ]]; then
  echo "error: metal-network-runner is not executable: $RUNNER" >&2
  exit 1
fi
command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "error: jq is required" >&2; exit 1; }

echo "==> Reading the custom-chain RPCs from the runner"
RPC_TEXT=$("$RUNNER" control list-rpcs --endpoint="$RUNNER_ENDPOINT")
RPC_TEXT_CLEAN=$(printf '%s\n' "$RPC_TEXT" | sed $'s/\033\\[[0-9;]*m//g')
NODE_NAMES=()    # every node, in the order below
RPCS=()          # every node's RPC, parallel to NODE_NAMES
while IFS=' ' read -r node rpc; do
  [[ -n "$rpc" ]] || continue
  NODE_NAMES+=("$node")
  RPCS+=("$rpc")
done < <(printf '%s\n' "$RPC_TEXT_CLEAN" | sed -nE 's/.*(node[0-9]+): (https?:\/\/[^[:space:]]+).*/\1 \2/p' | sort -u)
[[ "${#RPCS[@]}" -ge 3 ]] || { echo "error: fewer than three custom-chain RPCs found" >&2; printf '%s\n' "$RPC_TEXT" >&2; exit 1; }

rpc_of() { local i; for i in "${!NODE_NAMES[@]}"; do [[ "${NODE_NAMES[$i]}" == "$1" ]] && { echo "${RPCS[$i]}"; return 0; }; done; return 1; }

# The nodes a scenario fails ("victims") and the ones it judges ("survivors").
VICTIMS=()
SURVIVOR_RPCS=()
VICTIM_RPC=""
set_victims() { # node names
  local i v skip
  VICTIMS=("$@")
  SURVIVOR_RPCS=()
  for i in "${!NODE_NAMES[@]}"; do
    skip=0
    for v in "${VICTIMS[@]}"; do [[ "${NODE_NAMES[$i]}" == "$v" ]] && skip=1; done
    [[ "$skip" == 1 ]] || SURVIVOR_RPCS+=("${RPCS[$i]}")
  done
  # Read by the condition strings handed to measure_windows, which are evaluated later.
  # shellcheck disable=SC2034
  VICTIM_RPC="$(rpc_of "$1")" || { echo "error: no RPC listed for $1" >&2; printf '%s\n' "$RPC_TEXT" >&2; exit 1; }
}
set_victims "$VICTIM_NODE"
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

best_survivor_head() { survivor_heads | tr ' ' '\n' | sort -n | tail -1; }

# Every survivor must answer: another node down means the run says nothing
# about the nodes this scenario failed.
require_survivors_answering() {
  local heads h
  heads="$(survivor_heads)"
  for h in $heads; do
    [[ "$h" -gt 0 ]] || { echo "error: a survivor does not answer (heads: $heads): more validators are affected than the scenario failed, so this run proves nothing about it" >&2; exit 1; }
  done
}

pid_of_node() { pgrep -f "/$1/configs" | head -1 || true; }
victim_pid() { pgrep -f "$VICTIM_PATTERN" | head -1 || true; }
cmd_of_node() { ps -eo pid,args | grep "[m]etalgo.*/$1/configs" | head -1 | sed -E 's/^ *[0-9]+ //'; }
node_dir_of() { ps -eo args | grep -oE "[^ =]*/$1/configs" | head -1 | sed -E 's#/configs$##'; }

# Judge consecutive windows. $1=label $2=seconds to measure $3=optional shell
# condition that ends the measurement early (checked once a second). Sets
# WINDOWS_JUDGED to the number of full windows that counted (after the grace
# period) and WINDOW_SERIES to their counts. In strict mode (the default) the
# script exits on the first window below MIN_BLOCKS; with MEASURE_COLLECT=1 it
# only records, for the scenarios judged against an envelope.
WINDOWS_JUDGED=0
WINDOW_SERIES=()
MEASURE_COLLECT=0
measure_windows() {
  local label="$1" total="$2" until_cmd="${3:-}"
  local start_heads end_heads blocks elapsed=0 window=1 in_window=0 judged=0 ended=0
  WINDOW_SERIES=()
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
        echo "    [$label] window $window: fewest blocks on any survivor $blocks (need $MIN_BLOCKS)$([[ "$blocks" -lt "$MIN_BLOCKS" ]] && echo '  EMPTY')"
        judged=$((judged + 1))
        WINDOW_SERIES+=("$blocks")
        if [[ "$MEASURE_COLLECT" != 1 ]] && ! window_ok "$blocks" "$MIN_BLOCKS"; then
          if [[ "$label" == baseline ]]; then
            echo "error: the healthy cluster made $blocks block(s) in a ${WINDOW_SECS}s window, below $MIN_BLOCKS: the bar is above what the cluster does with no fault, so no scenario could pass" >&2
          else
            echo "error: [$label] the survivors made $blocks block(s) in window $window (${WINDOW_SECS}s), below $MIN_BLOCKS: the failed validator(s) stall the others at this committee size" >&2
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
  # Fewest blocks any survivor made over the judged span, scaled to 90 s for
  # the #129 count envelopes (sum of the judged window minima is a lower
  # bound of that delta, and that is what is reported as such).
  MEASURE_BLOCKS_PER_90=""
  if [[ "$judged" -ge 1 ]]; then
    local sum=0 c
    for c in "${WINDOW_SERIES[@]}"; do [[ "$c" -gt 0 ]] && sum=$((sum + c)); done
    MEASURE_BLOCKS_PER_90=$((sum * 90 / (judged * WINDOW_SECS)))
  fi
}

BASELINE_SERIES=()
baseline() {
  echo "==> Baseline: the healthy cluster, $((2 * WINDOW_SECS))s"
  local saved_grace="$GRACE_SECS"
  GRACE_SECS=0
  measure_windows baseline $((2 * WINDOW_SECS))
  GRACE_SECS="$saved_grace"
  [[ "$WINDOWS_JUDGED" -ge 1 ]] || { echo "error: the baseline closed no window" >&2; exit 1; }
  BASELINE_SERIES=("${WINDOW_SERIES[@]}")
}

mean_of() { # numbers -> mean with one decimal, or n/a
  [[ "$#" -gt 0 ]] || { echo n/a; return; }
  printf '%s\n' "$@" | awk '{ s += $1; n++ } END { printf "%.1f", s / n }'
}

wait_node_caught_up() { # $1=node $2=seconds
  local deadline=$((SECONDS + $2)) rpc mine best
  rpc="$(rpc_of "$1")"
  while [[ "$SECONDS" -lt "$deadline" ]]; do
    mine="$(head_of "$rpc")"
    best="$(best_survivor_head)"
    [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]] && return 0
    sleep 3
  done
  echo "error: $1 did not catch up within $2s" >&2
  exit 1
}

wait_victim_caught_up() { wait_node_caught_up "$VICTIM_NODE" "$1"; }

# Once a fault ends, the committee has to make blocks again.
RECOVERED=0
await_recovery() {
  local before deadline=$((SECONDS + RECOVER_SECS))
  RECOVERED=0
  before="$(best_survivor_head)"
  while [[ "$SECONDS" -lt "$deadline" ]]; do
    if [[ "$(best_survivor_head)" -gt "$before" ]]; then RECOVERED=1; return 0; fi
    sleep 2
  done
}

# Report a scenario judged against an envelope and exit on a verdict outside it.
judge_envelope() { # label class
  local label="$1" class="$2" out rc=0
  echo "==> [$label] windows: ${WINDOW_SERIES[*]:-none}; baseline windows: ${BASELINE_SERIES[*]} (mean $(mean_of "${BASELINE_SERIES[@]}"), fault mean $(mean_of "${WINDOW_SERIES[@]}"))"
  out="$(envelope_verdict "$class" "$MIN_BLOCKS" "$SILENT4_MAX_EMPTY_PCT" "$SILENT4_MAX_RUN" "$RECOVERED" "${WINDOW_SERIES[@]}")" || rc=1
  printf '    [%s] %s\n' "$label" "$out"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '%s: windows %s | baseline mean %s | %s\n\n' "$label" "${WINDOW_SERIES[*]:-none}" "$(mean_of "${BASELINE_SERIES[@]}")" "$(head -1 <<<"$out")" >>"$GITHUB_STEP_SUMMARY"
  fi
  if [[ "$class" != strict ]] && grep -q 'empty [1-9]' <<<"$out"; then
    echo "::warning::[$label] $(head -1 <<<"$out"): a known limit, measured"
  fi
  [[ "$rc" == 0 ]] || { echo "error: [$label] outside its envelope" >&2; exit 1; }
}

scenario_stop() {
  local pid target
  set_victims "$VICTIM_NODE"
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
  set_victims "$VICTIM_NODE"
  pid="$(victim_pid)"
  [[ -n "$pid" ]] || { echo "error: no process matching '$VICTIM_PATTERN'" >&2; exit 1; }
  cmd="$(ps -eo pid,args | grep "[m]etalgo.*${VICTIM_NODE}/configs" | head -1 | sed -E 's/^ *[0-9]+ //')"
  [[ -n "$cmd" ]] || { echo "error: cannot read the command line of $VICTIM_NODE" >&2; exit 1; }
  echo "==> [restart] kill -9 $VICTIM_NODE (pid $pid), let the others get $RESTART_GAP blocks ahead"
  pkill -9 -P "$pid" 2>/dev/null || true
  kill -9 "$pid"
  start_best="$(best_survivor_head)"
  for _ in $(seq 1 120); do
    best="$(best_survivor_head)"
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
  local pid cmd
  set_victims "$VICTIM_NODE"
  pid="$(victim_pid)"
  [[ -n "$pid" ]] || { echo "error: no process matching '$VICTIM_PATTERN'" >&2; exit 1; }
  cmd="$(cmd_of_node "$VICTIM_NODE")"
  echo "==> [kill] kill -9 $VICTIM_NODE (pid $pid): a dead node, refused connections (the easy case)"
  pkill -9 -P "$pid" 2>/dev/null || true
  kill -9 "$pid"
  require_survivors_answering
  measure_windows kill "$MEASURE_SECS"
  [[ "$WINDOWS_JUDGED" -ge 1 ]] || { echo "error: [kill] no window was judged: raise PULSEVM_BENCHING_MEASURE_SECS above the grace period" >&2; exit 1; }
  # Start it again so a later scenario has the whole committee. Not judged: the
  # catch-up of a plain-genesis node is over in seconds (see `restart`).
  if [[ -n "$cmd" ]]; then
    echo "==> [kill] starting $VICTIM_NODE again for the scenarios after this one"
    bash -c "$cmd" >>"${TMPDIR:-/tmp}/benching-kill-${VICTIM_NODE}.log" 2>&1 &
    wait_victim_caught_up 300
  fi
}

# SIGSTOP several validators' MetalGo at once; resume them; judge.
silent_n() { # label count class
  local label="$1" count="$2" class="$3" name pid pids=() names=()
  # The highest-numbered nodes, whatever order the runner listed them in.
  mapfile -t names < <(printf '%s\n' "${NODE_NAMES[@]}" | sort -t e -k2 -n | tail -n "$count")
  set_victims "${names[@]}"
  for name in "${names[@]}"; do
    pid="$(pid_of_node "$name")"
    [[ -n "$pid" ]] || { echo "error: $name is not running" >&2; exit 1; }
    pids+=("$pid")
  done
  echo "==> [$label] SIGSTOP MetalGo of ${names[*]} (pids ${pids[*]}): $count of ${#NODE_NAMES[@]} up, not answering; judging ${#SURVIVOR_RPCS[@]}"
  kill -STOP "${pids[@]}"
  # shellcheck disable=SC2064  # the pids are meant to be fixed now
  trap "kill -CONT ${pids[*]} 2>/dev/null || true" EXIT
  require_survivors_answering
  MEASURE_COLLECT=1
  measure_windows "$label" "$MEASURE_SECS"
  MEASURE_COLLECT=0
  kill -CONT "${pids[@]}"
  trap - EXIT
  echo "==> [$label] SIGCONT sent"
  await_recovery
  judge_envelope "$label" "$class"
  report_count_envelope "$label" "$count"
  for name in "${names[@]}"; do wait_node_caught_up "$name" 300; done
}

# Print (and, with PULSEVM_BENCHING_COUNT_ENVELOPE=gate, enforce) the #129
# per-90 s block-count envelope for the last measurement. Default is
# report-only: the envelopes are Paul's 8-vCPU numbers and a 4-vCPU runner
# is expected to sit below them (benching-scale.yml sets SCALE_RUNNER_LABEL
# for a big enough runner; gate only there).
report_count_envelope() { # label silent_count
  local verdict
  verdict="$(block_count_envelope "$2" "${MEASURE_BLOCKS_PER_90:-}")" || true
  echo "==> [$1] blocks per 90 s (worst survivor, lower bound): ${MEASURE_BLOCKS_PER_90:-n/a}; #129 envelope for $2 silent: $verdict"
  if [[ "${PULSEVM_BENCHING_COUNT_ENVELOPE:-report}" == gate && "$verdict" == out ]]; then
    echo "error: [$1] outside the #129 block-count envelope" >&2; exit 1
  fi
}

# E10/E11, scraped after the scenarios from every node's MetalGo metrics and
# logs: failed polls <= 2% while a non-validator syncs during production
# (Paul: 1.8%), and <= 1 summary log line per 10 s from a node behind its
# peers (Paul: ~1.3M warnings in 2 h). Report-only by default for the same
# reason as the count envelopes; PULSEVM_BENCHING_POLLS_GATE=1 enforces.
scrape_polls_and_summary_rate() {
  local judge_py="$REPO_ROOT/scripts/ci/lib/compat_judge.py"
  local metrics="${TMPDIR:-/tmp}/benching-metrics.txt" stamps="${TMPDIR:-/tmp}/benching-summary-stamps.txt"
  : >"$metrics"; : >"$stamps"
  local i base
  for i in "${!RPCS[@]}"; do
    base="$(sed -E 's#(https?://[^/]+)/.*#\1#' <<<"${RPCS[$i]}")"
    curl --fail --silent --max-time 10 "$base/ext/metrics" >>"$metrics" 2>/dev/null \
      || echo "==> metrics scrape failed for ${NODE_NAMES[$i]} ($base/ext/metrics)"
    local dir; dir="$(node_dir_of "${NODE_NAMES[$i]}" || true)"
    [[ -n "$dir" ]] || continue
    grep -rh 'summary' "$dir" --include='*.log' 2>/dev/null \
      | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?' \
      | while IFS= read -r ts; do python3 -I "$judge_py" ts-ms "$ts" 2>/dev/null || true; done >>"$stamps" || true
  done
  echo "==> E10 failed polls (all nodes, bound <= 2%):"
  python3 -I "$judge_py" failed-polls "$metrics" 2 || {
    if [[ "${PULSEVM_BENCHING_POLLS_GATE:-0}" == 1 ]]; then echo "error: failed-poll bound violated or unproved (gated)" >&2; exit 1; fi
    echo "::warning::E10 failed-poll scrape is over bound or inconclusive (report-only without PULSEVM_BENCHING_POLLS_GATE=1)"
  }
  echo "==> E11 summary log rate (all nodes, bound <= 1 per 10 s):"
  python3 -I "$judge_py" summary-rate "$stamps" || {
    if [[ "${PULSEVM_BENCHING_POLLS_GATE:-0}" == 1 ]]; then echo "error: summary log-rate bound violated or unproved (gated)" >&2; exit 1; fi
    echo "::warning::E11 summary log rate is over bound or inconclusive (report-only without PULSEVM_BENCHING_POLLS_GATE=1)"
  }
}

scenario_heavy() {
  local rpc port subnet node_id total weight pid
  rpc="$(rpc_of "$HEAVY_NODE")" || { echo "error: no RPC for $HEAVY_NODE" >&2; exit 1; }
  port="$(sed -E 's#^https?://[^:]+:([0-9]+)/.*#\1#' <<<"$rpc")"
  subnet="$(curl --fail --silent --max-time 10 -X POST "http://127.0.0.1:$port/ext/P" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"platform.getBlockchains","params":{}}' \
    | jq -r --arg id "$(sed -E 's#.*/ext/bc/([^/]+)/rpc.*#\1#' <<<"$rpc")" '.result.blockchains[] | select(.id == $id) | .subnetID')"
  node_id="$(curl --fail --silent --max-time 10 -X POST "http://127.0.0.1:$port/ext/info" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"info.getNodeID","params":{}}' | jq -r '.result.nodeID')"
  read -r weight total <<<"$(curl --fail --silent --max-time 10 -X POST "http://127.0.0.1:$port/ext/P" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"platform.getCurrentValidators\",\"params\":{\"subnetID\":\"$subnet\"}}" \
    | jq -r --arg me "$node_id" '[.result.validators[] | {id: .nodeID, w: ((.weight // .stakeAmount) | tonumber)}] | "\((map(select(.id == $me)) | .[0].w) // 0) \(map(.w) | add // 0)"')"
  echo "==> [heavy] $HEAVY_NODE ($node_id) holds $weight of $total subnet weight on $subnet"
  share_ok "${weight:-0}" "${total:-0}" "$HEAVY_SHARE" || {
    echo "error: [heavy] $HEAVY_NODE's share is not within ${HEAVY_SHARE}%: boot the cluster with METAL_NETWORK_RUNNER_SUBNET_WEIGHTS (and the runner patch) for this scenario" >&2; exit 1; }
  set_victims "$HEAVY_NODE"
  pid="$(pid_of_node "$HEAVY_NODE")"
  [[ -n "$pid" ]] || { echo "error: $HEAVY_NODE is not running" >&2; exit 1; }
  echo "==> [heavy] SIGSTOP MetalGo of $HEAVY_NODE (pid $pid): one ~25% validator up, not answering"
  kill -STOP "$pid"
  # shellcheck disable=SC2064
  trap "kill -CONT $pid 2>/dev/null || true" EXIT
  require_survivors_answering
  MEASURE_COLLECT=1
  measure_windows heavy "$MEASURE_SECS"
  MEASURE_COLLECT=0
  kill -CONT "$pid"
  trap - EXIT
  await_recovery
  judge_envelope heavy report
  wait_node_caught_up "$HEAVY_NODE" 300
}

scenario_plugin() {
  local pid plugin dir before t0 now seen="" logs probe_bin tx_pid=""
  set_victims "$PLUGIN_VICTIM"
  pid="$(pid_of_node "$PLUGIN_VICTIM")"
  [[ -n "$pid" ]] || { echo "error: $PLUGIN_VICTIM is not running" >&2; exit 1; }
  plugin="$(pgrep -P "$pid" | head -1 || true)"
  [[ -n "$plugin" ]] || { echo "error: $PLUGIN_VICTIM (pid $pid) has no child plugin process" >&2; exit 1; }
  dir="$(node_dir_of "$PLUGIN_VICTIM")"
  [[ -d "$dir/logs" ]] || { echo "error: no log directory for $PLUGIN_VICTIM ($dir/logs)" >&2; exit 1; }
  logs="$dir/logs"
  before="$(grep -rh -- "$PLUGIN_FATAL" "$logs" 2>/dev/null | wc -l | tr -d ' ')"
  probe_bin="${PULSEVM_PROBE_BIN:-$REPO_ROOT/target/release/examples/make_probe_tx}"
  echo "==> [plugin] SIGSTOP the plugin (pid $plugin) of $PLUGIN_VICTIM; expecting MetalGo to shut the chain down in ${PLUGIN_FATAL_WINDOW}s"
  rm -f "${TMPDIR:-/tmp}/benching-plugin-fatal-secs"
  kill -STOP "$plugin"
  t0=$SECONDS
  # Send light transactions on survivors so AppGossip reaches the victim and
  # trips handler.StopWithError once MetalGo's 30+10 s keepalive fails
  # (BlockVerify swallows gRPC errors in snowman/engine.go).
  if [[ -x "$probe_bin" && "${#SURVIVOR_RPCS[@]}" -gt 0 ]]; then
    local judge_py="$REPO_ROOT/scripts/ci/lib/compat_judge.py"
    local tx_key="${PULSEVM_PRODUCER_KEY:-$(sed -nE 's/^PRODUCER_KEY="\$\{PULSEVM_PRODUCER_KEY:-([^}]+)\}"$/\1/p' "$REPO_ROOT/scripts/run-local.sh")}"
    local sys_acct="${PULSEVM_SYSTEM_ACCOUNT:-pulse}"
    local acct_hex
    acct_hex="$(python3 -I -c '
import sys
s = sys.argv[1]
val = 0
for i in range(12):
    val <<= 5
    if i < len(s):
        c = s[i]
        val |= (ord(c) - ord("a") + 6) if "a" <= c <= "z" else (ord(c) - ord("1") + 1 if "1" <= c <= "5" else 0)
val <<= 4
print(val.to_bytes(8, "little").hex() + "00")' "$sys_acct")"
    (
      seq=0
      while true; do
        seq=$((seq + 1))
        local tx_rpc="${SURVIVOR_RPCS[$((seq % ${#SURVIVOR_RPCS[@]}))]}"
        info="$(curl --fail --silent --max-time 5 -X POST "$tx_rpc" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}' 2>/dev/null || true)"
        read -r chain head head_id <<<"$(jq -r '.result | "\(.chain_id) \(.head_block_num) \(.head_block_id)"' <<<"$info" 2>/dev/null || true)"
        if [[ -n "${chain:-}" && "$chain" != null && -n "${tx_key:-}" ]]; then
          read -r ref_num ref_prefix <<<"$(python3 -I "$judge_py" tapos "$head" "$head_id" 2>/dev/null || true)"
          if [[ -n "${ref_num:-}" && -n "${ref_prefix:-}" ]]; then
            tx="$("$probe_bin" raw "$chain" "$tx_key" "$ref_num" "$ref_prefix" "$(($(date +%s) + 1800 + seq))" "$sys_acct" setabi "$sys_acct" "$acct_hex" 2>/dev/null || true)"
            [[ -n "$tx" ]] && curl --silent --max-time 5 -X POST "$tx_rpc" -H 'content-type: application/json' -d "$tx" >/dev/null 2>&1 || true
          fi
        fi
        sleep 0.25
      done
    ) >/dev/null 2>&1 &
    tx_pid=$!
  fi
  # shellcheck disable=SC2064
  trap "kill ${tx_pid:-} 2>/dev/null || true; kill -CONT $plugin 2>/dev/null || true" EXIT
  require_survivors_answering
  # The FATAL line is watched in the background while the survivors are judged.
  (
    while [[ $((SECONDS - t0)) -le 120 ]]; do
      now="$(grep -rh -- "$PLUGIN_FATAL" "$logs" 2>/dev/null | wc -l | tr -d ' ')"
      if [[ "$now" -gt "$before" ]]; then echo "$((SECONDS - t0))" >"${TMPDIR:-/tmp}/benching-plugin-fatal-secs"; exit 0; fi
      sleep 1
    done
  ) &
  local watcher=$!
  measure_windows plugin "$MEASURE_SECS"
  [[ "$WINDOWS_JUDGED" -ge 1 ]] || { echo "error: [plugin] no window was judged" >&2; exit 1; }
  wait "$watcher" || true
  if [[ -n "$tx_pid" ]]; then kill "$tx_pid" 2>/dev/null || true; wait "$tx_pid" 2>/dev/null || true; fi
  seen="$(cat "${TMPDIR:-/tmp}/benching-plugin-fatal-secs" 2>/dev/null || true)"
  kill -CONT "$plugin" 2>/dev/null || true
  trap - EXIT
  if [[ -n "$seen" ]]; then
    echo "==> [plugin] '$PLUGIN_FATAL' logged ${seen}s after the stop:"
    grep -rh -- "$PLUGIN_FATAL" "$logs" | tail -1 | cut -c1-400
  fi
  plugin_fatal_ok "$seen" "$PLUGIN_FATAL_WINDOW" || {
    echo "error: [plugin] MetalGo did not log '$PLUGIN_FATAL' within ${PLUGIN_FATAL_WINDOW}s of the plugin stop (seen: ${seen:-never}); the documented keepalive shutdown did not happen as described" >&2; exit 1; }
  echo "==> [plugin] SIGCONT sent; not waiting for $PLUGIN_VICTIM: its chain is shut down by design and needs a restart"
}

require_survivors_answering
baseline
report_count_envelope baseline 0
for scenario in "${SCENARIO_LIST[@]}"; do
  case "$scenario" in
    stop) scenario_stop ;;
    restart) scenario_restart ;;
    kill) scenario_kill ;;
    silent3) silent_n silent3 3 strict ;;
    silent4) silent_n silent4 4 bounded ;;
    heavy) scenario_heavy ;;
    plugin) scenario_plugin ;;
    *) echo "error: unknown scenario '$scenario' (stop, restart, kill, silent3, silent4, heavy, plugin)" >&2; exit 1 ;;
  esac
  echo "==> [$scenario] passed"
done
scrape_polls_and_summary_rate
echo "benching-at-scale passed: scenarios $SCENARIOS (strict ones kept every ${WINDOW_SECS}s window at >= $MIN_BLOCKS block(s); silent4/heavy inside their envelopes)"
