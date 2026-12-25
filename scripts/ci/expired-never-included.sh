#!/usr/bin/env bash
# Expired never becomes included: a transaction a node has reported as
# `expired` must never later be reported as `included`.
#
# Why (Paul's case): a client re-signs and resubmits when it is told
# `expired`. A node used to say `expired` by wall clock, while a block stamped
# before the expiration, built in time but accepted late, could still land and
# include the original. The client then paid twice. `expired` is now only said
# once the node has accepted a block stamped at or after the expiration.
#
# How the slow block is made: three of the five validators are frozen with
# SIGSTOP (up, not answering), so the two left can still build a block but the
# network cannot accept it. A transaction with a short expiration
# (EXPIRY_LEAD_SECS, default 20) goes to node 1 while the network is frozen;
# node 1 or 2 builds a block carrying it before the expiration; the freeze is
# held until EXPIRY_HOLD_PAST_SECS (default 20) after the expiration (and so
# past the pool's own deadline for it, which is the expiration); then the
# three are released and the block lands. node 1's getTransactionStatus is
# polled every half second the whole time.
#
# Fails if: expired is ever followed by included; expired is said before the
# expiration by wall clock; included turns into anything else; or the
# inclusion is in a block stamped after the expiration.
# An attempt only counts if it built the slow-block case (included from a
# block stamped before the expiration, first seen included after the
# expiration had passed, with an `admitted` poll in between). Proposer slots
# decide whether node 1 or 2 may build in time, so up to EXPIRY_ATTEMPTS
# (default 4) are made; if none built the case the check fails as having
# proved nothing, unless EXPIRY_ALLOW_INCONCLUSIVE=1 (then a warning).
#
# Variant (matrix C15, EXPIRY_VARIANT=syncing): the node whose word is
# judged is *state-syncing* while the transaction reaches it by gossip from
# a peer. The target (EXPIRY_TARGET_NODE, default 5) is stopped, its peers
# run EXPIRY_SYNC_BEHIND_BLOCKS (default 120) ahead under load, a short-
# expiry transaction is submitted to a peer (never to the target), and the
# target is restarted so it catches up through the blocks that decide the
# transaction's fate. The C15 workflow creates a summary baseline, then uses
# an interval longer than the transaction window so the inclusion stays in
# replay after that snapshot instead of being skipped by a newer snapshot.
# The target's getTransactionStatus is polled from
# before its restart (errors while down are recorded as `error`; the judge
# ignores them). Since the syncing RPC can be unavailable until the block is
# replayed, this variant counts `unknown` or `admitted` after wall-clock
# expiration as inconclusive, provided a pre-expiry inclusion is first seen
# after expiration. It still rejects any `expired` -> `included` sequence.
#
# Usage: scripts/ci/expired-never-included.sh | --self-test
#   EXPIRY_VARIANT=slowblock (default) | syncing
set -euo pipefail
CHECK_NAME=expiry
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

if [[ "${1:-}" == "--self-test" ]]; then
    python3 -I "$CI_LIB_DIR/compat_judge.py" self-test | grep -E 'expired|included|admitted|stamped'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    printf '90000 admitted - -\n101000 expired - -\n115000 included 7 95000\n' >"$tmp/bad"
    if judge status-sequence 100000 "$tmp/bad" >/dev/null 2>&1; then echo "self-test FAIL: expired->included passed" >&2; exit 1; fi
    echo "self-test ok: the shell path fails expired followed by included"
    printf '90000 admitted - -\n130000 expired - -\n' >"$tmp/nothing"
    rc=0; judge status-sequence 100000 "$tmp/nothing" >/dev/null 2>&1 || rc=$?
    [[ "$rc" == 3 ]] || { echo "self-test FAIL: an attempt with no slow block was not inconclusive (rc $rc)" >&2; exit 1; }
    echo "self-test ok: an attempt that never built the slow block is inconclusive, not a pass"
    # C15 syncing-target sequences: the target is unreachable, then syncs.
    printf '90000 error - -\n101000 expired - -\n115000 included 7 95000\n' >"$tmp/syncbad"
    if judge status-sequence-sync 100000 "$tmp/syncbad" >/dev/null 2>&1; then echo "self-test FAIL: syncing target expired->included passed" >&2; exit 1; fi
    echo "self-test ok: a syncing target that says expired then included fails"
    printf '90000 error - -\n101000 unknown - -\n115000 included 7 95000\n120000 included 7 95000\n' >"$tmp/syncgood"
    judge status-sequence-sync 100000 "$tmp/syncgood" >/dev/null || { echo "self-test FAIL: a clean syncing-target sequence did not pass" >&2; exit 1; }
    echo "self-test ok: a syncing target that stays unknown after expiration then sees a pre-expiry inclusion passes and is exercised"
    printf '90000 error - -\n130000 expired - -\n' >"$tmp/syncnothing"
    rc=0; judge status-sequence-sync 100000 "$tmp/syncnothing" >/dev/null 2>&1 || rc=$?
    [[ "$rc" == 3 ]] || { echo "self-test FAIL: a syncing attempt with no inclusion was not inconclusive (rc $rc)" >&2; exit 1; }
    echo "self-test ok: a syncing attempt that never included the tx is inconclusive, not a pass"
    echo "self-test passed"
    exit 0
fi

LEAD="${EXPIRY_LEAD_SECS:-20}"
HOLD_PAST="${EXPIRY_HOLD_PAST_SECS:-20}"
ATTEMPTS="${EXPIRY_ATTEMPTS:-4}"
FROZEN="${EXPIRY_FROZEN_NODES:-3 4 5}"
POLL_NODE=1

frozen_pids() { local n p; for n in $FROZEN; do p="$(node_pid "$n")"; [[ -n "$p" ]] && echo "$p $(pgrep -P "$p" | tr '\n' ' ')"; done; }
freeze() { # shellcheck disable=SC2046
    kill -STOP $(frozen_pids) || fail "could not freeze nodes $FROZEN"; }
thaw() { # shellcheck disable=SC2046
    kill -CONT $(frozen_pids) 2>/dev/null || true; }
trap 'thaw; cluster_teardown' EXIT

cluster_boot "$PLUGIN_BIN"
wait_converged 180 "before the first attempt"
url="$(node_url "$POLL_NODE")"

poll_status() { # tx-id -> "status block block_ts_ms"
    local out status block ts="-"
    out="$(RPC_TIMEOUT=3 rpc "$url" pulsevm.getTransactionStatus "{\"tx_id\":\"$1\"}" 2>/dev/null)" || { echo "error - -"; return; }
    status="$(jq -r '.result.status // "error"' <<<"$out")"
    block="$(jq -r '.result.block_num // "-"' <<<"$out")"
    if [[ "$block" != "-" && "$block" != null ]]; then
        ts="$(rpc "$url" pulsevm.getBlock "{\"block_num_or_id\":\"$block\"}" 2>/dev/null | jq -r '.result.timestamp // empty')"
        ts="$( [[ -n "$ts" ]] && judge ts-ms "$ts" || echo -)"
    else
        block="-"
    fi
    echo "$status $block $ts"
}

attempt() { # n -> 0 exercised, 3 not exercised; exits on failure
    local a="$1" tx exp_s exp_ms timeline="$WORK/expiry-attempt-$1.txt" release_at end_at rc=0
    : >"$timeline"
    say "attempt $a: freezing nodes $FROZEN"
    freeze
    exp_s=$(( $(date +%s) + LEAD ))
    tx="$(send_newaccount "$url" exp "$LEAD")" || { thaw; fail "attempt $a: node$POLL_NODE refused the transaction"; }
    exp_ms=$((exp_s * 1000))
    say "attempt $a: tx $tx admitted, expires at $exp_s (in ${LEAD} s)"
    release_at=$(( (exp_s + HOLD_PAST) * 1000 ))
    end_at=$((release_at + 60000))
    local thawed=0 now
    while :; do
        now="$(now_ms)"
        echo "$now $(poll_status "$tx")" >>"$timeline"
        if [[ "$thawed" == 0 && "$now" -ge "$release_at" ]]; then
            thaw; thawed=1
            say "attempt $a: released nodes $FROZEN, $HOLD_PAST s past the expiration"
        fi
        # After the release, stop once the status is final (or a minute passed).
        if [[ "$thawed" == 1 ]]; then
            case "$(tail -1 "$timeline" | awk '{print $2}')" in
                included|expired) [[ "$now" -ge $((release_at + 15000)) ]] && break ;;
            esac
            [[ "$now" -ge "$end_at" ]] && break
        fi
        sleep 0.5
    done
    cp "$timeline" "$WORK/evidence/"
    # A node that stopped answering proves nothing: the dangerous case is
    # that the *judged node* saw a pre-expiry inclusion after the expiration
    # had passed, so it has to still be answering when the window closes
    # (Paul, 2026-12-13: a powered-off node must not pass this).
    if [[ "$(node_head "$POLL_NODE")" == 0 ]]; then
        fail "attempt $a: judged node$POLL_NODE stopped answering; a powered-off node cannot prove the C15 rule"
    fi
    # Each change of status, relative to the expiration.
    awk -v e="$exp_ms" '$2 " " $3 != last {printf "  %+8.1f s  %s%s\n", ($1 - e) / 1000, $2, ($3 == "-" ? "" : " in block " $3); last = $2 " " $3}' "$timeline"
    judge status-sequence "$exp_ms" "$timeline" || rc=$?
    case "$rc" in
        0) return 0 ;;
        3) return 3 ;;
        *) fail "attempt $a: node$POLL_NODE's status for $tx went from expired to included (or another final status changed); timeline in $timeline" ;;
    esac
}

# C15 syncing-target attempt: like attempt(), but the judged node learns of
# the transaction by gossip while it catches up from far behind. Polls the
# target from before its restart; `error` rows while it is down are honest
# (the judge ignores them). The syncing-specific judge requires an
# inconclusive poll after expiration before the late-observed inclusion. Keep
# the target down through expiration so a fast snapshot cannot report the
# pre-expiry inclusion before the expiry boundary being tested.
attempt_syncing() { # n -> 0 exercised, 3 not exercised; exits on failure
    local a="$1" target="${EXPIRY_TARGET_NODE:-5}" behind="${EXPIRY_SYNC_BEHIND_BLOCKS:-120}"
    local tx exp_s exp_ms timeline="$WORK/expiry-syncing-attempt-$1.txt" rc=0 now end_at peer_url target_url stopped_head saved_url hold_ms baseline summary_file peer_target
    peer_url="$(node_url "$POLL_NODE")"; target_url="$(node_url "$target")"
    [[ "$target" != "$POLL_NODE" ]] || fail "EXPIRY_TARGET_NODE must differ from the submitting peer (node$POLL_NODE)"
    : >"$timeline"
    say "syncing attempt $a: stopping target node$target before the baseline snapshot; peers will run at least $behind blocks ahead under load"
    stopped_head="$(node_head "$target")"
    node_stop_clean "$target"

    # Stop the target before the baseline is produced. If it is already at
    # the baseline, it can replay forward without applying a snapshot, which
    # would leave the C15 state-sync path untested.
    baseline="${EXPIRY_SYNC_BASE_HEIGHT:-${PULSEVM_STATE_SUMMARY_INTERVAL:-0}}"
    if [[ "$baseline" =~ ^[1-9][0-9]*$ ]]; then
        # Warming to the baseline is the slowest setup step: it runs with the
        # target already stopped, so four validators carry the chain, and a
        # loaded runner can take several slots per block. 1500 s absorbs that
        # (a 0.12 block/s run needed ~900 s for 105 blocks at the old 512
        # baseline) without letting a wedged chain hang the job.
        wait_head_at_least "$baseline" "${EXPIRY_SYNC_WARM_TIMEOUT:-1500}"
        summary_file=""
        summary_dir="$(node_data_dir "$POLL_NODE")"
        for _ in $(seq 1 60); do
            summary_file="$(find "$summary_dir" -type f -name "${baseline}.summary" -print -quit 2>/dev/null)"
            [[ -n "$summary_file" ]] && break
            sleep 1
        done
        [[ -n "$summary_file" ]] || fail "syncing baseline summary at height $baseline was not built"
        say "syncing baseline summary available at height $baseline while target node$target is offline"
    fi

    tx_load_start "$POLL_NODE" 0.3
    peer_target=$((stopped_head + behind))
    if [[ "$baseline" =~ ^[1-9][0-9]*$ ]] && (( baseline + behind > peer_target )); then
        peer_target=$((baseline + behind))
    fi
    wait_head_at_least "$peer_target" "${EXPIRY_SYNC_WARM_TIMEOUT:-1500}"
    exp_s=$(( $(date +%s) + LEAD )); exp_ms=$((exp_s * 1000))
    tx="$(send_newaccount "$peer_url" exp "$LEAD")" || { tx_load_stop; fail "syncing attempt $a: peer node$POLL_NODE refused the transaction"; }
    say "syncing attempt $a: tx $tx gossiped via peer node$POLL_NODE (expires at $exp_s); keeping target node$target offline through expiry"
    end_at=$((exp_ms + ${EXPIRY_SYNC_CATCHUP_SECS:-360} * 1000))
    local final_since=0
    # poll_status reads the global $url (the slow-block path's node); point it
    # at the syncing target, including honest transport errors while it is down.
    saved_url="$url"; url="$target_url"
    hold_ms=$(( ${EXPIRY_SYNC_HOLD_PAST_SECS:-1} * 1000 ))
    while :; do
        now="$(now_ms)"
        echo "$now $(poll_status "$tx")" >>"$timeline"
        [[ "$now" -gt $((exp_ms + hold_ms)) ]] && break
        sleep 0.5
    done
    say "syncing attempt $a: expiry passed while target node$target was offline; restarting it for snapshot sync"
    node_start "$target"
    while :; do
        now="$(now_ms)"
        echo "$now $(poll_status "$tx")" >>"$timeline"
        case "$(tail -1 "$timeline" | awk '{print $2}')" in
            included|expired) [[ "$final_since" == 0 ]] && final_since="$now"; [[ $((now - final_since)) -ge 15000 ]] && break ;;
            *) final_since=0 ;;
        esac
        [[ "$now" -ge "$end_at" ]] && break
        sleep 0.5
    done
    url="$saved_url"
    tx_load_stop
    cp "$timeline" "$WORK/evidence/"
    if ! node_logs "$target" | grep -F 'state sync applied at height' >/dev/null; then
        fail "syncing attempt $a: target node$target did not apply a state snapshot; C15 was not exercised"
    fi
    # Same rule as the slow-block variant: the target has to be answering
    # when the window closes, or the "late observation" came from nothing.
    if [[ "$(node_head "$target")" == 0 ]]; then
        fail "syncing attempt $a: target node$target stopped answering; a powered-off node cannot prove the C15 rule"
    fi
    say "syncing attempt $a: target node$target applied a state snapshot"
    awk -v e="$exp_ms" '$2 " " $3 != last {printf "  %+8.1f s  %s%s\n", ($1 - e) / 1000, $2, ($3 == "-" ? "" : " in block " $3); last = $2 " " $3}' "$timeline"
    judge status-sequence-sync "$exp_ms" "$timeline" || rc=$?
    case "$rc" in
        0) return 0 ;;
        3) return 3 ;;
        *) fail "syncing attempt $a: syncing target node$target's status for $tx went from expired to included (or another final status changed); timeline in $timeline" ;;
    esac
}

VARIANT="${EXPIRY_VARIANT:-slowblock}"
exercised=0
for a in $(seq 1 "$ATTEMPTS"); do
    rc=0
    case "$VARIANT" in
        slowblock) attempt "$a" || rc=$? ;;
        syncing) attempt_syncing "$a" || rc=$? ;;
        *) fail "unknown EXPIRY_VARIANT $VARIANT (slowblock or syncing)" ;;
    esac
    wait_converged 300 "after attempt $a"
    if [[ "$rc" == 0 ]]; then exercised=1; break; fi
    say "attempt $a ($VARIANT) did not build the dangerous case; trying again"
done
if [[ "$exercised" != 1 ]]; then
    msg="no attempt in $ATTEMPTS ($VARIANT) built a block stamped before the expiration that landed after it: nothing was proved"
    [[ "${EXPIRY_ALLOW_INCONCLUSIVE:-0}" == 1 ]] || fail "$msg"
    warn_annotation "$msg"
    exit 0
fi
say "PASS: ($VARIANT) a late block carried the transaction past its expiration and the judged node never said expired first"
