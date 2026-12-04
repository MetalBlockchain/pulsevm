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
# Usage: scripts/ci/expired-never-included.sh | --self-test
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
    # Each change of status, relative to the expiration.
    awk -v e="$exp_ms" '$2 " " $3 != last {printf "  %+8.1f s  %s%s\n", ($1 - e) / 1000, $2, ($3 == "-" ? "" : " in block " $3); last = $2 " " $3}' "$timeline"
    judge status-sequence "$exp_ms" "$timeline" || rc=$?
    case "$rc" in
        0) return 0 ;;
        3) return 3 ;;
        *) fail "attempt $a: node$POLL_NODE's status for $tx went from expired to included (or another final status changed); timeline in $timeline" ;;
    esac
}

exercised=0
for a in $(seq 1 "$ATTEMPTS"); do
    rc=0; attempt "$a" || rc=$?
    wait_converged 300 "after attempt $a"
    if [[ "$rc" == 0 ]]; then exercised=1; break; fi
    say "attempt $a did not build the slow-block case; trying again"
done
if [[ "$exercised" != 1 ]]; then
    msg="no attempt in $ATTEMPTS built a block stamped before the expiration that landed after it: nothing was proved"
    [[ "${EXPIRY_ALLOW_INCONCLUSIVE:-0}" == 1 ]] || fail "$msg"
    warn_annotation "$msg"
    exit 0
fi
say "PASS: a late block carried the transaction past its expiration and node$POLL_NODE never said expired first"
