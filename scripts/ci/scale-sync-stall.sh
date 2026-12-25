#!/usr/bin/env bash
# What a validator that is catching up does to the other validators, measured on
# a real five-validator MetalGo+PulseVM committee, at a size where the catch-up
# lasts long enough to judge.
#
# Why this exists. The rehearsal on a real box measured two stalls that CI could
# not reproduce at its usual state size (docs/xpr-cutover-operations.md, "Why a
# syncing validator stalls the chain" and "What the rehearsal measured"): a state
# sync of about 2 GB took ~37 s and emptied every 10 s window inside it, and
# replay catch-ups of 1,115 / 1,741 / 4,156 blocks stalled five validators for
# 77 / 119 / 271 s. With the node taken out of the validator set first there was
# no stall. The cutover faults leg (run-handover.sh verify-restarts) syncs a few
# MB, which is over before a window closes. This script makes the catch-up long:
#
#   SCALE_KIND=statesync  grows the contract state to SCALE_STATE_MB (a filler
#                         contract, scripts/ci/scale-fill.wat, writes the bytes
#                         itself so the block log stays small), then makes a node
#                         far enough behind that it installs a snapshot.
#   SCALE_KIND=replay     makes peers produce SCALE_REPLAY_BLOCKS (>= 1,000)
#                         CPU-heavy blocks while the node is away, with state
#                         sync turned off (the workflow boots the cluster with
#                         state_sync_min_blocks_behind far above the chain), so
#                         it must fetch and apply every block.
#
# and judges every SYNC_STALL_WINDOW_SECS window across ALL validators while the
# node catches up, from a trace of their heads (scripts/ci/scale-lib.sh).
#
# What each mode proves:
#
#   SCALE_MODE=validator     node5, a full-weight validator, is killed, left
#                            behind and restarted. This REPRODUCES the known
#                            stall and measures it; it does not demand that it
#                            is gone (it cannot be: MetalGo drops polls while a
#                            chain is syncing or bootstrapping, and one of five
#                            equal validators holds too much stake for the others
#                            to finish polls without it). It fails only outside
#                            the documented envelope: a state-sync gap over
#                            SYNC_STALL_MAX_SECS (30 s), a replay gap longer than
#                            the replay itself plus SCALE_RECOVERY_SECS, a chain
#                            that does not come back once the node has caught
#                            up, or a catch-up too short to close one window.
#                            The window table it prints is the evidence.
#   SCALE_MODE=nonvalidator  a node with NO stake catches up instead. This is the
#                            operator procedure (remove the validator from the
#                            set before a long sync, add it back at the tip)
#                            EMULATED: a fresh non-validator node is added with
#                            `control add-node` and tracks the subnet, rather
#                            than removing node5 with a RemoveSubnetValidatorTx.
#                            The sampling is what matters and it is the same (a
#                            node with no weight is never polled), but this does
#                            not exercise the P-chain removal and re-add. It
#                            asserts ZERO empty windows: anything else means a
#                            non-validator's catch-up costs the validators
#                            liveness, which the model says it cannot.
#
# Why not the real removal: the runner's `remove-subnet-validator` also drops the
# subnet from the node's track-subnets and restarts it, so the node then never
# syncs the chain at all; doing the procedure for real means relaunching MetalGo
# by hand with the subnet re-tracked, which could not be tried here.
#
# Usage: scripts/ci/scale-sync-stall.sh            (against a running cluster)
#        scripts/ci/scale-sync-stall.sh --self-test (no cluster: judging only)
#
#   SCALE_MODE=removed       E03b, the real procedure: node5 is removed from
#                            the subnet validator set with a real
#                            RemoveSubnetValidatorTx (runner
#                            `control remove-subnet-validator`, as in
#                            validator-removal.sh), falls behind, re-tracks
#                            the subnet and catches up holding NO stake.
#                            ZERO empty windows (Paul: two syncs and a 233 s
#                            replay, 0 empty). This replaces the
#                            block_production_enabled:false emulation for
#                            the removal claim; nonvalidator remains the
#                            cheaper emulation of the same sampling shape.
#   SCALE_DUAL_RESTART=1     E01 (validator statesync only): two surviving
#                            validators are kill -9'd and relaunched together
#                            while the victim syncs; the peer no-block gap
#                            must stay <= 30 s (the verdict's gap bound) and
#                            both must finish without a manual restart.
# Replay legs run at ~1,100 and ~4,100 blocks (E04; SCALE_REPLAY_BLOCKS):
# stall <= replay duration + SCALE_RECOVERY_SECS for a validator (Paul:
# 77 s / 1,115 and 271 s / 4,156), 0 empty windows for removed/nonvalidator.
# State-sync legs run at the production state_sync_min_blocks_behind=1024
# (E03a/E05) in scale-faults.yml, with no short-sync allowance.
#
# SCALE_KIND / SCALE_MODE        as above (required)
# SCALE_STATE_MB                 state to create for statesync (default 512)
# SCALE_FILL_ROWS / _ROW_BYTES   rows per fill action and their size (64 x 65536,
#                                4 MiB per transaction)
# SCALE_REPLAY_BLOCKS            blocks the node must replay (default 1200)
# SCALE_REPLAY_SPIN              extra CPU passes per rewritten row (default 24)
# SYNC_STALL_WINDOW_SECS         window length (default 3 for statesync, 10 replay)
# SYNC_STALL_MIN_BLOCKS          blocks a window needs to count as not empty (1)
# SYNC_STALL_MAX_SECS            gap bound; default 30, except a validator replay,
#                                where unset means "the whole replay + slack"
# SCALE_RECOVERY_SECS            slack and post-catch-up window (default 30)
# SCALE_ALLOW_SHORT_SYNC=1       accept a catch-up that closed no window (proves
#                                nothing, says so); default is to fail
# SCALE_CATCHUP_TIMEOUT_SECS     give up on the catch-up after this (default 1200)
# SCALE_VICTIM                   validator to restart in validator mode (node5)
# SCALE_OBSERVER                 name of the added non-validator (scaleobs1)
# SCALE_EVIDENCE_DIR             where the trace and table go (default $TMPDIR)
# PULSEVM_PRODUCER_KEY           key that signs the filler's transactions; the
#                                cluster must be booted with system account and
#                                producer name `eosio` (the probe tool creates
#                                accounts as eosio), as the workflow does
# METAL_NETWORK_RUNNER_PATH / METAL_NETWORK_RUNNER_ENDPOINT / METALGO_EXEC_PATH
#                                for `control add-node` in nonvalidator mode
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/ci/scale-lib.sh
source "$SCRIPT_DIR/scale-lib.sh"

if [[ "${1:-}" == "--self-test" ]]; then
  scale_self_test
  exit 0
fi

KIND="${SCALE_KIND:?set SCALE_KIND to statesync or replay}"
MODE="${SCALE_MODE:?set SCALE_MODE to validator or nonvalidator}"
case "$KIND" in statesync|replay) ;; *) echo "error: SCALE_KIND must be statesync or replay" >&2; exit 2 ;; esac
case "$MODE" in validator|nonvalidator|removed) ;; *) echo "error: SCALE_MODE must be validator, nonvalidator or removed" >&2; exit 2 ;; esac

STATE_MB="${SCALE_STATE_MB:-512}"
FILL_ROWS="${SCALE_FILL_ROWS:-64}"
FILL_ROW_BYTES="${SCALE_FILL_ROW_BYTES:-65536}"
REPLAY_BLOCKS="${SCALE_REPLAY_BLOCKS:-1200}"
REPLAY_SPIN="${SCALE_REPLAY_SPIN:-24}"
if [[ "$KIND" == statesync ]]; then WINDOW_S="${SYNC_STALL_WINDOW_SECS:-3}"; else WINDOW_S="${SYNC_STALL_WINDOW_SECS:-10}"; fi
MIN_BLOCKS="${SYNC_STALL_MIN_BLOCKS:-1}"
if [[ "$KIND" == replay && "$MODE" == validator ]]; then MAX_GAP_S="${SYNC_STALL_MAX_SECS:-}"; else MAX_GAP_S="${SYNC_STALL_MAX_SECS:-30}"; fi
RECOVERY_S="${SCALE_RECOVERY_SECS:-30}"
ALLOW_SHORT="${SCALE_ALLOW_SHORT_SYNC:-0}"
CATCHUP_TIMEOUT_S="${SCALE_CATCHUP_TIMEOUT_SECS:-1200}"
VICTIM="${SCALE_VICTIM:-node5}"
OBSERVER="${SCALE_OBSERVER:-scaleobs1}"
EVIDENCE="${SCALE_EVIDENCE_DIR:-${TMPDIR:-/tmp}/scale-evidence}"
# The development key the cluster was booted with: run-local.sh's default unless
# overridden. Read from there so the repository holds one copy, not two.
KEY="${PULSEVM_PRODUCER_KEY:-$(sed -nE 's/^PRODUCER_KEY="\$\{PULSEVM_PRODUCER_KEY:-([^}]+)\}"$/\1/p' "$REPO_ROOT/scripts/run-local.sh")}"
PROBE="${SCALE_PROBE_BIN:-$REPO_ROOT/target/release/examples/make_probe_tx}"
FILL_ACCOUNT="scalefill"
mkdir -p "$EVIDENCE"
TAG="$KIND-$MODE"
TRACE="$EVIDENCE/trace-$TAG.txt"
: >"$TRACE"

log() { echo "scale[$TAG]: $*"; }
die() { echo "scale[$TAG]: error: $*" >&2; exit 1; }
for tool in curl jq awk python3; do command -v "$tool" >/dev/null || die "$tool is required"; done
[[ -n "$KEY" ]] || die "no signing key: set PULSEVM_PRODUCER_KEY (run-local.sh's default could not be read)"
[[ -x "$PROBE" ]] || (cd "$REPO_ROOT" && cargo build --locked --release -p pulsevm_core --example make_probe_tx) || die "probe tool build failed"

# ---- the cluster --------------------------------------------------------------
declare -a NAMES=() DIRS=() RPCS=()
while read -r name dir; do
  [[ -n "$name" ]] || continue
  NAMES+=("$name"); DIRS+=("$dir")
done < <(scale_running_nodes)
[[ "${#NAMES[@]}" -ge 3 ]] || die "found ${#NAMES[@]} running nodes; boot the cluster first"
CHAIN_ID=""; SUBNET_ID=""
read -r CHAIN_ID SUBNET_ID <<<"$(scale_chain_ids "$(scale_http_port "${DIRS[0]}")" || true)"
[[ -n "$CHAIN_ID" && -n "$SUBNET_ID" ]] || die "no PulseVM chain answers on ${NAMES[0]}"
for dir in "${DIRS[@]}"; do RPCS+=("http://127.0.0.1:$(scale_http_port "$dir")/ext/bc/$CHAIN_ID/rpc"); done
log "${#NAMES[@]} nodes (${NAMES[*]}), chain $CHAIN_ID on subnet $SUBNET_ID"

dir_of() { local i; for i in "${!NAMES[@]}"; do [[ "${NAMES[$i]}" == "$1" ]] && { echo "${DIRS[$i]}"; return; }; done; }
rpc_of() { local i; for i in "${!NAMES[@]}"; do [[ "${NAMES[$i]}" == "$1" ]] && { echo "${RPCS[$i]}"; return; }; done; }

# The validators whose production is judged: every node except, in validator
# mode, the one that is catching up.
declare -a PEER_RPCS=() PEER_NAMES=()
for i in "${!NAMES[@]}"; do
  [[ ( "$MODE" == validator || "$MODE" == removed ) && "${NAMES[$i]}" == "$VICTIM" ]] && continue
  [[ "${NAMES[$i]}" == "$OBSERVER" ]] && continue
  PEER_RPCS+=("${RPCS[$i]}"); PEER_NAMES+=("${NAMES[$i]}")
done
peer_heads() { local r out=""; for r in "${PEER_RPCS[@]}"; do out+="$(scale_head_of "$r") "; done; echo "${out% }"; }
best_peer_head() { peer_heads | tr ' ' '\n' | sort -n | tail -1; }
any_rpc() { echo "${PEER_RPCS[0]}"; }

# ---- transactions -------------------------------------------------------------
# TaPoS from the current head; the probe tool signs, curl submits.
TAPOS=""
refresh_tapos() {
  local info head id
  info="$(scale_rpc "$(any_rpc)" '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}')" || return 1
  head="$(jq -r '.result.head_block_num' <<<"$info")"; id="$(jq -r '.result.head_block_id' <<<"$info")"
  CHAIN_HEX="$(jq -r '.result.chain_id' <<<"$info")"
  TAPOS="$((head & 0xFFFF)) $(python3 -c "print(int.from_bytes(bytes.fromhex('$id')[8:12], 'little'))")"
}
submit() { # rpc, body -> 0 if the node took it
  local out
  out="$(scale_rpc "$1" "$2" 2>/dev/null || true)"
  jq -e '.result' >/dev/null 2>&1 <<<"$out"
}
le_hex() { # value, bytes
  python3 -c "import sys; print(int(sys.argv[1]).to_bytes(int(sys.argv[2]), 'little').hex())" "$1" "$2"
}
fill_tx() { # base rows row_bytes spin expiration_offset
  local data
  data="$(le_hex "$1" 8)$(le_hex "$2" 4)$(le_hex "$3" 4)$(le_hex "$4" 4)"
  # shellcheck disable=SC2086
  "$PROBE" raw "$CHAIN_HEX" "$KEY" $TAPOS "$(($(date +%s) + 1800 - $5))" "$FILL_ACCOUNT" fill "$FILL_ACCOUNT" "$data"
}
ram_usage() {
  scale_rpc "$(any_rpc)" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"pulsevm.getAccount\",\"params\":{\"account_name\":\"$FILL_ACCOUNT\"}}" \
    | jq -er '.result.ram_usage' 2>/dev/null || echo 0
}

deploy_filler() {
  local wasm="$EVIDENCE/scale-fill.wasm"
  if [[ -n "${SCALE_FILL_WASM:-}" ]]; then cp "$SCALE_FILL_WASM" "$wasm"
  else command -v wat2wasm >/dev/null || die "wat2wasm is required (apt-get install wabt)"
    wat2wasm "$SCRIPT_DIR/scale-fill.wat" -o "$wasm"; fi
  refresh_tapos || die "getInfo failed"
  # shellcheck disable=SC2086
  submit "$(any_rpc)" "$("$PROBE" newaccount "$CHAIN_HEX" "$KEY" $TAPOS "$(($(date +%s) + 1800))" "$FILL_ACCOUNT")" \
    || die "could not create $FILL_ACCOUNT (is the cluster booted with system account eosio and this key?)"
  sleep 3
  refresh_tapos
  # shellcheck disable=SC2086
  submit "$(any_rpc)" "$("$PROBE" setcode "$CHAIN_HEX" "$KEY" $TAPOS "$(($(date +%s) + 1799))" "$FILL_ACCOUNT" "$wasm")" \
    || die "could not deploy the filler contract"
  sleep 3
  # One small fill proves the contract runs before the long one starts: the
  # account's RAM must grow by at least the row (the account and code already
  # take a few KB, so an absolute threshold would pass with no row at all).
  local before
  before="$(ram_usage)"
  refresh_tapos
  submit "$(any_rpc)" "$(fill_tx 900000000 1 4096 0 0)" || die "the filler contract refused a one-row fill"
  for _ in $(seq 1 30); do [[ "$(ram_usage)" -ge $((before + 4096)) ]] && break; sleep 1; done
  [[ "$(ram_usage)" -ge $((before + 4096)) ]] || die "a 4 KB row never showed in $FILL_ACCOUNT's RAM usage ($before -> $(ram_usage))"
  log "filler contract deployed and running"
}

# Grow the state to STATE_MB, sending each transaction to a different validator.
grow_state() {
  local per_tx=$((FILL_ROWS * FILL_ROW_BYTES)) want=$((STATE_MB * 1048576)) sent=0 base=0 i=0 t0=$SECONDS ram
  local txs=$(( (want + per_tx - 1) / per_tx ))
  log "growing state to ${STATE_MB} MB: $txs transactions of $((per_tx / 1048576)) MiB"
  refresh_tapos
  while [[ "$sent" -lt "$txs" ]]; do
    if submit "${PEER_RPCS[$((i % ${#PEER_RPCS[@]}))]}" "$(fill_tx "$base" "$FILL_ROWS" "$FILL_ROW_BYTES" 0 $((sent % 1000)))"; then
      sent=$((sent + 1)); base=$((base + FILL_ROWS))
    fi
    i=$((i + 1))
    if (( i % 16 == 0 )); then refresh_tapos || true; log "  sent $sent/$txs, state $(( $(ram_usage) / 1048576 )) MB"; fi
    if (( i > txs * 4 )); then die "the validators refused too many fill transactions ($sent of $i taken)"; fi
    sleep 0.25
  done
  for _ in $(seq 1 300); do
    ram="$(ram_usage)"
    [[ "$ram" -ge $((want * 95 / 100)) ]] && break
    sleep 2
  done
  [[ "$ram" -ge $((want * 95 / 100)) ]] || die "only $((ram / 1048576)) MB of the ${STATE_MB} MB landed"
  log "state grown to $((ram / 1048576)) MB of contract rows in $((SECONDS - t0)) s"
  df -h "$(dir_of "${PEER_NAMES[0]}")" | tail -1
}

# CPU-heavy blocks that do not grow the state: rewrite the same 16 rows.
REWRITER_PID=""
start_rewriter() {
  (
    n=0
    while true; do
      refresh_tapos >/dev/null 2>&1 || { sleep 1; continue; }
      submit "${PEER_RPCS[$((n % ${#PEER_RPCS[@]}))]}" "$(fill_tx 0 16 65536 "$REPLAY_SPIN" $((n % 1700)))" || true
      n=$((n + 1))
      sleep 0.5
    done
  ) &
  REWRITER_PID=$!
}
stop_rewriter() {
  if [[ -n "$REWRITER_PID" ]]; then kill "$REWRITER_PID" 2>/dev/null || true; fi
  REWRITER_PID=""
}
trap 'stop_rewriter' EXIT

# ---- the node that catches up -----------------------------------------------
CATCHER_RPC=""
CATCHER_DIR=""
newest_summary_height() { # node dir
  { find "$1" -name '*.summary' 2>/dev/null | sed -E 's#.*/([0-9]+)\.summary$#\1#' | grep -E '^[0-9]+$' || true; } | sort -n | tail -1
}
newest_snapshot_bytes() { # node dir
  local f
  f="$(find "$1" -name '*.snapshot' 2>/dev/null | awk -F/ '{ h = $NF; sub(/\.snapshot$/, "", h); print h " " $0 }' \
    | sort -n | tail -1 | cut -d' ' -f2-)"
  if [[ -n "$f" ]]; then wc -c <"$f" | tr -d ' '; else echo 0; fi
}

# Wait until all surviving peers have written a summary >= $1 AND advanced at
# least state_summary_min_age blocks past it. `offer_latest(tip, min_age)` only
# serves a summary once tip >= height + min_age; checking the summary file on
# one peer plus a fixed sleep raced under heavy state when peers were only 1
# block past the summary, causing peers to offer the previous summary instead.
wait_for_offer_ready_summary() { # target_height timeout_secs context_msg
  local target="$1" wait_secs="$2" context="${3:-}"
  local chain_cfg min_age have=0 ready=0 peer_head peer_have min_peer_head
  chain_cfg="$(find "$(dir_of "${PEER_NAMES[0]}")/configs/chains/$CHAIN_ID" -name config.json | head -1)"
  min_age="$(jq -r '.state_summary_min_age // 8' "$chain_cfg" 2>/dev/null || echo 8)"
  log "waiting for all ${#PEER_NAMES[@]} peers to hold a summary >= $target and reach height + $min_age ${context}"
  local deadline=$((SECONDS + wait_secs))
  while [[ "$SECONDS" -lt "$deadline" ]]; do
    ready=1
    have=0
    min_peer_head=""
    for i in "${!PEER_NAMES[@]}"; do
      peer_have="$(newest_summary_height "$(dir_of "${PEER_NAMES[$i]}")")"
      peer_head="$(scale_head_of "${PEER_RPCS[$i]}")"
      if [[ "${peer_have:-0}" -lt "$target" ]]; then
        ready=0
        break
      fi
      if [[ "$have" -eq 0 || "$peer_have" -lt "$have" ]]; then
        have="$peer_have"
      fi
      if [[ -z "$min_peer_head" || "${peer_head:-0}" -lt "$min_peer_head" ]]; then
        min_peer_head="${peer_head:-0}"
      fi
    done
    if [[ "$ready" -eq 1 && "$have" -ge "$target" && "${min_peer_head:-0}" -ge $((have + min_age)) ]]; then
      return 0
    fi
    sleep 2
  done
  die "no offer-ready state summary >= $target (min_age $min_age) across peers within $((wait_secs / 60)) minutes (newest ${have:-none}, head ${min_peer_head:-0})"
}

prepare_validator_catchup() {
  local pid cmd behind_from target min_behind
  CATCHER_DIR="$(dir_of "$VICTIM")"; CATCHER_RPC="$(rpc_of "$VICTIM")"
  [[ -n "$CATCHER_DIR" ]] || die "no node named $VICTIM"
  cmd="$(scale_node_cmd "$VICTIM")"; pid="$(scale_node_pid "$VICTIM")"
  [[ -n "$cmd" && -n "$pid" ]] || die "$VICTIM is not running"
  printf '%s' "$cmd" >"$EVIDENCE/victim-cmd.txt"
  behind_from="$(scale_head_of "$CATCHER_RPC")"
  log "kill -9 $VICTIM (pid $pid) at head $behind_from"
  pkill -9 -P "$pid" 2>/dev/null || true
  kill -9 "$pid"
  if [[ "$KIND" == statesync ]]; then
    # Far enough behind that it installs a snapshot: a summary must exist more
    # than state_sync_min_blocks_behind past where it stopped, on the peers,
    # and peers must have advanced past summary + state_summary_min_age.
    min_behind="$(jq -r '.state_sync_min_blocks_behind // 1024' "$(find "$CATCHER_DIR/configs/chains/$CHAIN_ID" -name config.json | head -1)" 2>/dev/null || echo 1024)"
    target=$((behind_from + min_behind + 1))
    wait_for_offer_ready_summary "$target" "${SCALE_SUMMARY_WAIT_SECS:-3600}" "(state_sync_min_blocks_behind $min_behind)"
  else
    target=$((behind_from + REPLAY_BLOCKS))
    local produce_timeout="${SCALE_PRODUCE_TIMEOUT_SECS:-7200}"
    log "peers produce $REPLAY_BLOCKS heavy blocks while $VICTIM is down (to $target)"
    start_rewriter
    for _ in $(seq 1 "$produce_timeout"); do [[ "$(best_peer_head)" -ge "$target" ]] && break; sleep 1; done
    [[ "$(best_peer_head)" -ge "$target" ]] || die "the peers did not reach $target within $((produce_timeout / 60)) minutes"
  fi
  log "peers at $(best_peer_head); $VICTIM is $(( $(best_peer_head) - behind_from )) blocks behind"
}

launch_validator() {
  bash -c "$(cat "$EVIDENCE/victim-cmd.txt")" >>"$EVIDENCE/victim-relaunch.log" 2>&1 &
}

# E03b: the real operator procedure. Remove the victim from the subnet
# validator set with a real RemoveSubnetValidatorTx (the runner's
# `control remove-subnet-validator`, the proven path in
# scripts/ci/validator-removal.sh), let it fall behind exactly as in
# validator mode, then re-track the subnet in its node config -- the runner
# drops track-subnets on removal, which an operator restores by hand -- and
# relaunch it holding no stake. This replaces the nonvalidator mode's
# block_production_enabled:false emulation for the removal claim; the
# sampling and judging (ZERO empty windows) are scale_verdict's `removed`.
prepare_removed_catchup() {
  [[ -x "${METAL_NETWORK_RUNNER_PATH:-}" ]] || die "METAL_NETWORK_RUNNER_PATH must point at the runner for remove-subnet-validator"
  CATCHER_DIR="$(dir_of "$VICTIM")"; CATCHER_RPC="$(rpc_of "$VICTIM")"
  [[ -n "$CATCHER_DIR" ]] || die "no node named $VICTIM"
  printf '%s' "$(scale_node_cmd "$VICTIM")" >"$EVIDENCE/victim-cmd.txt"
  [[ -s "$EVIDENCE/victim-cmd.txt" ]] || die "could not save $VICTIM's command line for the relaunch"
  log "issuing RemoveSubnetValidatorTx for $VICTIM on subnet $SUBNET_ID via the runner"
  "$METAL_NETWORK_RUNNER_PATH" control remove-subnet-validator \
    "[{\"subnet_id\":\"$SUBNET_ID\",\"node_names\":[\"$VICTIM\"]}]" \
    --endpoint="${METAL_NETWORK_RUNNER_ENDPOINT:-localhost:8080}" >>"$EVIDENCE/remove-validator.log" 2>&1 \
    || { cat "$EVIDENCE/remove-validator.log" >&2; die "control remove-subnet-validator failed"; }
  # The removal must be visible on a surviving peer's P-chain view before
  # the fall-behind starts, or the node may still be polled while it syncs.
  local port victim_id seen=0
  port="$(scale_http_port "$(dir_of "${PEER_NAMES[0]}")")"
  victim_id="$(scale_rpc "http://127.0.0.1:$(scale_http_port "$CATCHER_DIR")" '{"jsonrpc":"2.0","id":1,"method":"info.getNodeID","params":{}}' 2>/dev/null | jq -r '.result.nodeID // empty' || true)"
  # The victim may already be restarted by the runner; its node id is also in
  # its staking files, but the P-chain check below only needs absence: poll
  # getCurrentValidators until the set shrinks by one. Count-only is enough
  # here because validator-removal.sh already pins identity precisely.
  local want=$(( ${#NAMES[@]} - 1 )) count=""
  for _ in $(seq 1 120); do
    count="$(scale_rpc "http://127.0.0.1:$port/ext/P" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"platform.getCurrentValidators\",\"params\":{\"subnetID\":\"$SUBNET_ID\"}}" 2>/dev/null | jq -r '.result.validators | length' 2>/dev/null || echo "")"
    if [[ "$count" == "$want" ]]; then seen=1; break; fi
    sleep 1
  done
  [[ "$seen" == 1 ]] || die "the removal was not seen on ${PEER_NAMES[0]} within 120 s (validators=$count, want $want${victim_id:+; victim $victim_id})"
  log "removal seen: $count validators remain; $VICTIM now falls behind with no stake"
  # Fall behind exactly as a validator would, then re-track for relaunch.
  local pid; pid="$(scale_node_pid "$VICTIM" || true)"
  if [[ -n "$pid" ]]; then pkill -9 -P "$pid" 2>/dev/null || true; kill -9 "$pid" 2>/dev/null || true; fi
  local behind_from target min_behind
  behind_from="$(scale_head_of "$CATCHER_RPC")"
  if [[ "$KIND" == statesync ]]; then
    min_behind="$(jq -r '.state_sync_min_blocks_behind // 1024' "$(find "$CATCHER_DIR/configs/chains/$CHAIN_ID" -name config.json | head -1)" 2>/dev/null || echo 1024)"
    target=$((behind_from + min_behind + 1))
    wait_for_offer_ready_summary "$target" "${SCALE_SUMMARY_WAIT_SECS:-3600}" "(state_sync_min_blocks_behind $min_behind; production legs pin 1024)"
  else
    target=$((behind_from + REPLAY_BLOCKS))
    log "peers produce $REPLAY_BLOCKS heavy blocks while removed $VICTIM is down (to $target)"
    start_rewriter
    for _ in $(seq 1 2400); do [[ "$(best_peer_head)" -ge "$target" ]] && break; sleep 1; done
    [[ "$(best_peer_head)" -ge "$target" ]] || die "the peers did not reach $target within 40 minutes"
  fi
  local cfg="$CATCHER_DIR/configs/config.json"
  [[ -f "$cfg" ]] || die "no config.json for $VICTIM at $cfg; cannot re-track the subnet"
  jq --arg s "$SUBNET_ID" '.["track-subnets"] = $s' "$cfg" >"$cfg.retrack" && mv "$cfg.retrack" "$cfg" \
    || die "could not restore track-subnets in $cfg"
  log "$VICTIM re-tracks subnet $SUBNET_ID with no stake, $(( $(best_peer_head) - behind_from )) blocks behind"
}

# E01: restart two surviving validators together while the catcher syncs.
# Saved command lines only; a peer that does not come back fails the run.
dual_restart_peers() {
  local n
  for n in $SCALE_DUAL_RESTART_NODES; do
    printf '%s' "$(scale_node_cmd "$n")" >"$EVIDENCE/dual-cmd-$n.txt"
    [[ -s "$EVIDENCE/dual-cmd-$n.txt" ]] || die "dual-restart: $n is not running"
  done
  for n in $SCALE_DUAL_RESTART_NODES; do
    local pid; pid="$(scale_node_pid "$n")"
    log "dual-restart (E01): kill -9 $n (pid $pid) while the catcher syncs"
    pkill -9 -P "$pid" 2>/dev/null || true
    kill -9 "$pid"
  done
  for n in $SCALE_DUAL_RESTART_NODES; do
    bash -c "$(cat "$EVIDENCE/dual-cmd-$n.txt")" >>"$EVIDENCE/dual-relaunch-$n.log" 2>&1 &
    log "dual-restart (E01): relaunched $n"
  done
}

observer_flag() { # the runner's node-binary flag for add-node
  local help
  help="$("$METAL_NETWORK_RUNNER_PATH" control add-node --help 2>&1)"
  if grep -q -- '--metalgo-path' <<<"$help"; then echo --metalgo-path
  elif grep -q -- '--avalanchego-path' <<<"$help"; then echo --avalanchego-path
  else die "metal-network-runner add-node has no node-binary flag"; fi
}

launch_observer() {
  local chain_cfg node_cfg chain_cfgs
  [[ -x "${METAL_NETWORK_RUNNER_PATH:-}" ]] || die "METAL_NETWORK_RUNNER_PATH must point at the runner for add-node"
  [[ -x "${METALGO_EXEC_PATH:-}" ]] || die "METALGO_EXEC_PATH must point at metalgo for add-node"
  chain_cfg="$(find "$(dir_of "${PEER_NAMES[0]}")/configs/chains/$CHAIN_ID" -name config.json | head -1)"
  [[ -f "$chain_cfg" ]] || die "cannot find the chain config of ${PEER_NAMES[0]}"
  # Same chain settings as the validators, but it never builds a block: it must
  # be a pure observer, or it would be a producer that happens to hold no stake.
  chain_cfgs="$(jq -c --arg id "$CHAIN_ID" '{($id): (. + {block_production_enabled: false} | tojson)}' "$chain_cfg")"
  node_cfg="$(jq -cn --arg subnet "$SUBNET_ID" '{"track-subnets": $subnet, "db-type": "pebbledb", "throttler-inbound-bandwidth-refill-rate": 67108864, "throttler-inbound-bandwidth-max-burst-size": 4194304}')"
  log "adding $OBSERVER: tracks subnet $SUBNET_ID, holds no stake, never polled"
  "$METAL_NETWORK_RUNNER_PATH" control add-node "$OBSERVER" \
    --endpoint="${METAL_NETWORK_RUNNER_ENDPOINT:-localhost:8080}" \
    "$(observer_flag)" "$METALGO_EXEC_PATH" \
    --plugin-dir "${PULSEVM_PLUGIN_DIR:-$REPO_ROOT/build/plugins}" \
    --node-config "$node_cfg" --chain-configs "$chain_cfgs" >>"$EVIDENCE/observer-add.log" 2>&1 \
    || { cat "$EVIDENCE/observer-add.log" >&2; die "control add-node $OBSERVER failed"; }
}

observer_found() { # sets CATCHER_DIR/CATCHER_RPC once the process is up
  local name dir port
  while read -r name dir; do
    [[ "$name" == "$OBSERVER" ]] || continue
    port="$(scale_http_port "$dir" || true)"
    [[ -n "$port" ]] || return 1
    CATCHER_DIR="$dir"; CATCHER_RPC="http://127.0.0.1:$port/ext/bc/$CHAIN_ID/rpc"
    return 0
  done < <(scale_running_nodes)
  return 1
}

# ---- measure -------------------------------------------------------------------
main() {
  deploy_filler
  if [[ "$KIND" == statesync ]]; then grow_state; fi

  if [[ "$MODE" == validator ]]; then
    prepare_validator_catchup
  elif [[ "$MODE" == removed ]]; then
    prepare_removed_catchup
  elif [[ "$KIND" == statesync ]]; then
    # In nonvalidator mode there is no killed validator to fall behind, so the
    # peers must first reach at least state_sync_min_blocks_behind + 1 and
    # publish a summary before the fresh observer joins — otherwise it joins
    # <1024 blocks behind and replays blocks instead of state-syncing.
    local chain_cfg min_behind target summary_wait_secs="${SCALE_SUMMARY_WAIT_SECS:-3600}"
    chain_cfg="$(find "$(dir_of "${PEER_NAMES[0]}")/configs/chains/$CHAIN_ID" -name config.json | head -1)"
    min_behind="$(jq -r '.state_sync_min_blocks_behind // 1024' "$chain_cfg" 2>/dev/null || echo 1024)"
    target=$((min_behind + 1))
    wait_for_offer_ready_summary "$target" "$summary_wait_secs" "before $OBSERVER joins (state_sync_min_blocks_behind $min_behind)"
  elif [[ "$KIND" == replay ]]; then
    # A fresh observer replays the whole chain; at least REPLAY_BLOCKS of it
    # are heavy blocks made from here on.
    local from; from="$(best_peer_head)"
    start_rewriter
    log "peers produce $REPLAY_BLOCKS heavy blocks (past $from) before $OBSERVER joins"
    for _ in $(seq 1 2400); do [[ "$(best_peer_head)" -ge $((from + REPLAY_BLOCKS)) ]] && break; sleep 1; done
    [[ "$(best_peer_head)" -ge $((from + REPLAY_BLOCKS)) ]] || die "the chain did not make $REPLAY_BLOCKS blocks within 40 minutes"
  fi

  local finished_before=0 applied_before=0 started_before=0 t_launch t_caught="" mine best sample_t
  if [[ -n "$CATCHER_DIR" ]]; then
    finished_before="$(scale_log_count "$CATCHER_DIR" 'state sync finished')"
    applied_before="$(scale_log_count "$CATCHER_DIR" 'state sync applied')"
    started_before="$(scale_log_count "$CATCHER_DIR" 'starting state sync')"
  fi
  # Peers keep producing heavy blocks during a replay, as they would on a live chain.
  if [[ "$KIND" == replay && -z "$REWRITER_PID" ]]; then start_rewriter; fi
  echo "# peers: ${PEER_NAMES[*]}" >"$TRACE.header"

  t_launch="$(scale_now_ms)"
  if [[ "$MODE" == validator || "$MODE" == removed ]]; then launch_validator; else launch_observer; fi
  # E01: two more validators restart together while this one syncs. The
  # assertion is the peer no-block gap (<= 30 s, Paul D37): scale_verdict's
  # gap bound for a statesync validator leg is exactly that, and both
  # restarted peers must be answering again by the time the catcher is up
  # (the trace records 0 for a peer that never returns, which can never
  # pass a window). Restricted to validator statesync: in stake-less modes
  # a deliberately killed peer would empty windows by construction.
  if [[ "${SCALE_DUAL_RESTART:-0}" == 1 ]]; then
    [[ "$MODE" == validator && "$KIND" == statesync ]] || die "SCALE_DUAL_RESTART=1 is only defined for SCALE_MODE=validator SCALE_KIND=statesync (E01)"
    SCALE_DUAL_RESTART_NODES="${SCALE_DUAL_RESTART_NODES:-${PEER_NAMES[0]} ${PEER_NAMES[1]:-}}"
    dual_restart_peers
  fi
  log "catch-up started; sampling ${#PEER_RPCS[@]} validators"
  while true; do
    sample_t="$(scale_now_ms)"
    echo "$sample_t $(peer_heads)" >>"$TRACE"
    if [[ -z "$CATCHER_RPC" ]]; then observer_found || true; fi
    if [[ -n "$CATCHER_RPC" ]]; then
      mine="$(scale_head_of "$CATCHER_RPC")"
      best="$(tail -1 "$TRACE" | tr ' ' '\n' | tail -n +2 | sort -n | tail -1)"
      if [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]]; then t_caught="$sample_t"; break; fi
    fi
    if (( sample_t - t_launch > CATCHUP_TIMEOUT_S * 1000 )); then die "the node did not catch up within ${CATCHUP_TIMEOUT_S} s (trace: $TRACE)"; fi
    sleep 0.25
  done
  local catchup_ms=$((t_caught - t_launch))
  # The peers must make blocks again once the node is back.
  cp "$TRACE" "$TRACE.catchup"
  local head_at_catchup recovered=0
  head_at_catchup="$(best_peer_head)"
  for _ in $(seq 1 "$RECOVERY_S"); do
    if [[ "$(best_peer_head)" -gt "$head_at_catchup" ]]; then recovered=1; break; fi
    sleep 1
  done
  stop_rewriter

  # What path the node took.
  local finished_after applied_after started_after
  finished_after="$(scale_log_count "$CATCHER_DIR" 'state sync finished')"
  applied_after="$(scale_log_count "$CATCHER_DIR" 'state sync applied')"
  started_after="$(scale_log_count "$CATCHER_DIR" 'starting state sync')"
  if [[ "$KIND" == statesync ]]; then
    [[ "$applied_after" -gt "$applied_before" && "$finished_after" -gt "$finished_before" ]] || die "the node caught up without applying a state sync ('state sync applied' never logged): it downloaded/replayed instead, so this measured the wrong thing"
  else
    [[ "$finished_after" -eq "$finished_before" ]] || die "the node state-synced instead of replaying: the cluster must be booted with state sync out of reach (PULSEVM_STATE_SYNC_MIN_BLOCKS_BEHIND)"
  fi

  # ---- judge ---------------------------------------------------------------
  local windows judged empty fewest gap_ms chain_gap_ms k=0 c
  mapfile -t windows < <(scale_windows_from_trace $((WINDOW_S * 1000)) "$TRACE.catchup")
  read -r judged empty fewest <<<"$(scale_count_windows "$MIN_BLOCKS" "${windows[@]}")"
  gap_ms="$(scale_worst_peer_gap_ms "$TRACE.catchup")"
  chain_gap_ms="$(scale_chain_gap_ms "$TRACE.catchup")"
  {
    echo "== $KIND catch-up, $MODE mode: ${#PEER_RPCS[@]} validators judged (${PEER_NAMES[*]})"
    echo "   catch-up ${catchup_ms} ms; state sync logged: started $((started_after - started_before)), finished $((finished_after - finished_before))"
    if [[ "$KIND" == statesync ]]; then
      local moved; moved="$(newest_snapshot_bytes "$(dir_of "${PEER_NAMES[0]}")")"
      echo "   snapshot a peer serves: $((moved / 1048576)) MB; at this rate a 10 s window needs $(scale_needed_mb "$moved" "$catchup_ms" 10) MB and a ${WINDOW_S} s one $(scale_needed_mb "$moved" "$catchup_ms" "$WINDOW_S") MB"
    fi
    echo "   window (${WINDOW_S} s) | fewest blocks on any validator"
    for c in "${windows[@]}"; do
      k=$((k + 1))
      printf '   %15d | %d%s\n' "$k" "$c" "$([[ "$c" -lt "$MIN_BLOCKS" ]] && echo '  EMPTY')"
    done
    echo "   windows judged $judged, empty $empty, fewest ${fewest}"
    echo "   longest gap: worst validator ${gap_ms} ms, whole chain ${chain_gap_ms} ms"
    echo "   blocks within ${RECOVERY_S} s after the catch-up: $([[ "$recovered" == 1 ]] && echo yes || echo NO)"
  } | tee "$EVIDENCE/table-$TAG.txt"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    { echo '```'; cat "$EVIDENCE/table-$TAG.txt"; echo '```'; } >>"$GITHUB_STEP_SUMMARY"
  fi
  if [[ "$MODE" == validator && "$empty" -gt 0 ]]; then
    echo "::warning::$KIND of a validator emptied $empty of $judged ${WINDOW_S}s windows (longest gap ${gap_ms} ms): the documented MetalGo validator stall, measured"
  fi
  if [[ "$judged" -lt 1 && "$KIND" == statesync ]]; then
    echo "::warning::the state sync was over before one ${WINDOW_S}s window closed; raise SCALE_STATE_MB"
  fi
  if scale_verdict "$KIND" "$MODE" "$judged" "$empty" "$gap_ms" "$catchup_ms" "$MAX_GAP_S" "$RECOVERY_S" "$recovered" "$ALLOW_SHORT" | tee -a "$EVIDENCE/table-$TAG.txt"; then
    log "PASS"
  else
    die "FAIL (trace: $TRACE.catchup)"
  fi
}

main
