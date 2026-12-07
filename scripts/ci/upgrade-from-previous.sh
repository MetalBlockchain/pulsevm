#!/usr/bin/env bash
# Upgrade from the previous build: a network written by an earlier plugin build
# has to keep running when its nodes are restarted on the current one.
#
# Why: a data directory written by a552c519 refused to start on the next head
# (its chain-state checksum sidecar was in the header-less format, and the new
# build took it for damage). Nothing in CI ran an old binary's data dir under
# a new binary, so a human found it. The current head is expected to move such
# a sidecar aside to chain_state_log.sums.old-format, say so in a warning, and
# start.
#
# What it does: boot five validators on PULSEVM_PREVIOUS_PLUGIN_BIN, make
# UPGRADE_PREV_BLOCKS blocks under transaction load, then restart the nodes
# one at a time on PULSEVM_PLUGIN_BIN (a rolling upgrade, mixed versions in
# between). Node 1 is stopped cleanly (SIGTERM) and node 2 with kill -9; the
# rest cleanly. For every restarted node it asserts:
#   - it starts on the current binary and catches up with the others;
#   - if the previous build left a header-less sidecar: a warning naming the
#     moved-aside file (chain_state_log.sums.old-format[.N]), that file holds
#     exactly the bytes the previous build left, and the new sidecar starts
#     with the PVSHSUM2 header and only self-consistent records; if the
#     previous build already wrote the current format: no move, file intact;
#   - no refusal line ("is damaged", "could not initialize controller");
#   - no chain stall: the validators that are not restarting each make at
#     least STALL_MIN_BLOCKS blocks in every STALL_WINDOW_SECS window while it
#     restarts and catches up.
# Then all five must agree and keep making blocks, and (on Linux) every plugin
# process must be running the current binary.
#
# Usage: scripts/ci/upgrade-from-previous.sh | --self-test
# Needs METALGO_EXEC_PATH, METAL_NETWORK_RUNNER_PATH, PULSEVM_PLUGIN_BIN (the
# current build), PULSEVM_PREVIOUS_PLUGIN_BIN, PULSEVM_PROBE_BIN.
set -euo pipefail
CHECK_NAME=upgrade
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

PREV_BLOCKS="${UPGRADE_PREV_BLOCKS:-200}"
MODES="${UPGRADE_MODES:-clean kill9 clean clean clean}"
STALL_WINDOW_SECS="${STALL_WINDOW_SECS:-10}"
STALL_MIN_BLOCKS="${STALL_MIN_BLOCKS:-1}"
MOVED_WARNING="header-less format of earlier builds"
REFUSALS=("is damaged" "could not initialize controller")

if [[ "${1:-}" == "--self-test" ]]; then
    # The verdicts this script leans on, on canned input: the stall windows
    # and the sidecar format recognition.
    python3 -I "$CI_LIB_DIR/compat_judge.py" self-test | grep -E 'stall|survivor|sidecar|old-format|header'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    printf '0 10 10 10\n1000 11 11 11\n11000 12 13 12\n22000 12 13 12\n' >"$tmp/stalled"
    if judge stall "$tmp/stalled" 10 1 0 >/dev/null 2>&1; then echo "self-test FAIL: a stalled window passed" >&2; exit 1; fi
    echo "self-test ok: a window in which a survivor made no block fails the upgrade"
    # D18 summaries-enabled verdicts, through the shell path.
    python3 -I "$CI_LIB_DIR/compat_judge.py" self-test | grep -E 'upgrade-summaries|v4-refusal'
    printf 'node 1 warnings=1 old_present=0 serving=1\n' >"$tmp/summaries"
    judge upgrade-summaries "$tmp/summaries" >/dev/null || { echo "self-test FAIL: one warning + deleted + serving did not pass" >&2; exit 1; }
    echo "self-test ok: exactly one PVMSUM warning, old summary deleted, serving passes"
    printf 'node 1 warnings=2 old_present=0 serving=1\n' >"$tmp/summaries"
    if judge upgrade-summaries "$tmp/summaries" >/dev/null 2>&1; then echo "self-test FAIL: two warnings from one process passed" >&2; exit 1; fi
    echo "self-test ok: two PVMSUM warnings from one process fails"
    printf 'node 1 warnings=1 old_present=1 serving=1\n' >"$tmp/summaries"
    if judge upgrade-summaries "$tmp/summaries" >/dev/null 2>&1; then echo "self-test FAIL: a surviving old summary passed" >&2; exit 1; fi
    echo "self-test ok: an old summary that was not deleted fails"
    # B19 previous-build-refuses-v4 verdicts, through the shell path.
    printf 'error: protocol version 4 is not supported by this build; refusing to start\n' >"$tmp/v4log"
    judge v4-refusal "$tmp/v4log" >/dev/null || { echo "self-test FAIL: an explicit v4 refusal did not pass" >&2; exit 1; }
    echo "self-test ok: a previous build refusing v4 passes"
    printf 'started fine\nserving=1\n' >"$tmp/v4log"
    if judge v4-refusal "$tmp/v4log" >/dev/null 2>&1; then echo "self-test FAIL: a previous build serving on v4 data passed" >&2; exit 1; fi
    echo "self-test ok: a previous build serving on v4 data fails"
    echo "self-test passed"
    exit 0
fi

PREV_BIN="${PULSEVM_PREVIOUS_PLUGIN_BIN:?set PULSEVM_PREVIOUS_PLUGIN_BIN to the previous build}"
[[ -x "$PREV_BIN" ]] || fail "previous plugin is not executable: $PREV_BIN"
[[ -x "$PLUGIN_BIN" ]] || fail "current plugin is not executable: $PLUGIN_BIN"
[[ "$(judge sha256 "$PREV_BIN")" != "$(judge sha256 "$PLUGIN_BIN")" ]] \
    || fail "the previous and current plugins are the same binary: an upgrade between them proves nothing"

trap cluster_teardown EXIT
# A 500 ms heartbeat so an idle stretch still makes blocks the stall windows
# can see; the load below makes most of them anyway.
export PULSEVM_EMPTY_BLOCK_INTERVAL_MS="${PULSEVM_EMPTY_BLOCK_INTERVAL_MS:-500}"
cluster_boot "$PREV_BIN"

say "making $PREV_BLOCKS blocks on the previous build, with transactions"
tx_load_start 5 0.3
wait_head_at_least "$PREV_BLOCKS" "${UPGRADE_PREV_TIMEOUT:-900}"
say "previous build reached $(best_head)"

stage_plugin "$PLUGIN_BIN"
upgraded=0

upgrade_node() { # node mode
    local n="$1" mode="$2" dir sums before_format pre_sha survivors="" s samples moved moved_sha new_info r
    local -a refusal_before
    dir="$(node_data_dir "$n")"
    sums="$dir/chain_state_log.sums"
    for s in $(seq 1 "$NODE_COUNT"); do [[ "$s" != "$n" ]] && survivors="$survivors $s"; done
    # Move the load off the node that is about to go down.
    tx_load_target "$(awk '{print $NF}' <<<"$survivors")"
    samples="$WORK/samples-node$n.txt"
    # shellcheck disable=SC2086
    head_sampler_start "$samples" $survivors
    sleep 2

    case "$mode" in
        clean) node_stop_clean "$n" ;;
        kill9) node_kill9 "$n" ;;
        *) fail "unknown restart mode $mode" ;;
    esac
    # What the current build will find, read after the previous one stopped.
    before_format="$(judge sidecar-inspect "$sums" | jq -r .state)"
    pre_sha=""
    [[ -f "$sums" ]] && pre_sha="$(judge sha256 "$sums")"
    say "node$n stopped ($mode) on the previous build; its sidecar is $before_format"
    [[ "$before_format" != absent && "$before_format" != empty ]] \
        || fail "node$n has no chain-state sidecar after the previous build ran: there is nothing for the upgrade to read, so this proves nothing"
    local count_moved_before; count_moved_before="$(node_log_count "$n" "$MOVED_WARNING")"
    refusal_before=()
    for r in "${REFUSALS[@]}"; do refusal_before+=("$(node_log_count "$n" "$r")"); done

    node_start "$n"
    if ! wait_node_serving "$n" "${UPGRADE_START_SECS:-300}"; then
        explain_node "$n"
        fail "node$n did not start on the current build over a data dir the previous build wrote ($mode stop)"
    fi
    wait_caught_up "$n" 300
    sleep "$STALL_WINDOW_SECS"
    head_sampler_stop "$samples"

    local i=0
    for r in "${REFUSALS[@]}"; do
        [[ "$(node_log_count "$n" "$r")" -le "${refusal_before[$i]}" ]] || { explain_node "$n"; fail "node$n logged '$r' while upgrading"; }
        i=$((i + 1))
    done

    if [[ "$before_format" == old-format ]]; then
        expect_log_grew "$n" "$MOVED_WARNING" "$count_moved_before" 30 "the move of the old sidecar must be said, not silent"
        moved_line="$(node_logs "$n" | grep -F -- "$MOVED_WARNING" | tail -1 || true)"
        grep -qF "chain_state_log.sums.old-format" <<<"$moved_line" \
            || fail "node$n's warning does not name the moved-aside file: $moved_line"
        moved="$(find "$dir" -maxdepth 1 -name 'chain_state_log.sums.old-format*' -newer "$WORK/node-cmd-$n" -print | head -1)"
        [[ -z "$moved" ]] && moved="$(ls -t "$dir"/chain_state_log.sums.old-format* 2>/dev/null | head -1 || true)"
        [[ -n "$moved" ]] || fail "node$n warned of a move but there is no chain_state_log.sums.old-format* in $dir"
        moved_sha="$(judge sha256 "$moved")"
        [[ "$moved_sha" == "$pre_sha" ]] || fail "node$n's moved-aside sidecar ($moved) is not the file the previous build left"
        say "node$n moved its old sidecar aside to $(basename "$moved"), bytes unchanged"
    else
        [[ "$(node_log_count "$n" "$MOVED_WARNING")" -le "$count_moved_before" ]] \
            || fail "node$n moved aside a sidecar that was already in the current format"
    fi
    # The sidecar written from here on must be the current format and sound.
    wait_head_at_least "$(( $(node_head "$n") + 5 ))" 120
    new_info="$(judge sidecar-inspect "$sums")"
    jq -e '.state == "current" and (.bad_records | length == 0) and .records >= 1' <<<"$new_info" >/dev/null \
        || fail "node$n's sidecar after the upgrade is not a sound current-format file: $new_info"

    if judge stall "$samples" "$STALL_WINDOW_SECS" "$STALL_MIN_BLOCKS" 0; then
        say "node$n: the other validators kept making blocks while it restarted"
    else
        case $? in
            3) fail "node$n restarted too fast for one ${STALL_WINDOW_SECS} s window to close: the stall check judged nothing" ;;
            *) fail "the chain stalled while node$n restarted on the current build" ;;
        esac
    fi
    upgraded=$((upgraded + 1))
    say "node$n upgraded ($mode)"
}

n=1
for mode in $MODES; do
    [[ "$n" -le "$NODE_COUNT" ]] || break
    upgrade_node "$n" "$mode"
    n=$((n + 1))
done
[[ "$upgraded" -eq "$NODE_COUNT" ]] || fail "only $upgraded of $NODE_COUNT nodes were upgraded (UPGRADE_MODES has too few entries)"

tx_load_target 1
start="$(best_head)"
wait_head_at_least $((start + 30)) 300
wait_converged 180 "after the rolling upgrade"
tx_load_stop

# A plugin still running the replaced binary shows its executable as deleted.
if [[ -d /proc ]]; then
    for n in $(seq 1 "$NODE_COUNT"); do
        p="$(node_plugin_pid "$n")"
        [[ -n "$p" ]] || fail "node$n has no plugin process"
        exe="$(readlink "/proc/$p/exe" || true)"
        [[ "$exe" != *"(deleted)"* ]] || fail "node$n's plugin still runs the previous binary ($exe)"
    done
    say "all $NODE_COUNT plugin processes run the current binary"
fi
say "PASS: $NODE_COUNT nodes upgraded from $(judge sha256 "$PREV_BIN" | cut -c1-16) to $(judge sha256 "$PLUGIN_BIN" | cut -c1-16) (modes: $MODES), head $(best_head)"

# ---- D18: summaries enabled -------------------------------------------------
# An older-format (PVMSUM02) summary left in a restarted process's summary
# store is deleted at open with exactly one line naming both formats
# (summary_store::log_removed_summary). Plant one beside its snapshot on a
# stopped upgraded node -- the previous release's exact on-disk shape (see
# summary_store's an_old_format_summary_is_deleted_at_open test) -- restart,
# and judge the count. Skipped only when UPGRADE_SUMMARIES_LEG=0; if the
# node kept no summaries directory the leg fails as proving nothing.
if [[ "${UPGRADE_SUMMARIES_LEG:-1}" == 1 ]]; then
    say "---- D18 summaries leg: one PVMSUM02/03 warning per process, old summary deleted"
    snode=1
    summary_format_warning_count() { # $1=node, $2=planted summary height
        # The same tracing line is mirrored in the node log and captured
        # restart stdout; count distinct records, not copies across sinks.
        node_logs "$1" \
            | grep -F "deleted state summary" \
            | grep -F "PVMSUM02" \
            | grep -F "PVMSUM03" \
            | grep -F "$2.summary" \
            | sort -u \
            | wc -l || true
    }
    sdir="$(find "$(node_data_dir "$snode")/.." -maxdepth 4 -type d -name summaries 2>/dev/null | head -1)"
    [[ -n "$sdir" ]] || sdir="$(find "$NETDIR/node$snode" -type d -name summaries 2>/dev/null | head -1)"
    [[ -n "$sdir" ]] || fail "node$snode has no summaries directory: summaries are not enabled on this network, so the D18 leg proves nothing"
    node_stop_clean "$snode"
    height=999999001
    python3 -c '
import json, sys
meta = {"height": int(sys.argv[2]), "id": "01" * 32,
        "summary": (b"PVMSUM02 and whatever followed").hex(),
        "hash": "02" * 32, "len": 10, "chunk_merkle_leaves": []}
open(sys.argv[1], "w").write(json.dumps(meta))' "$sdir/$height.summary" "$height" \
        || fail "could not plant the older-format summary meta"
    printf '0123456789' >"$sdir/$height.snapshot"
    warn_before="$(summary_format_warning_count "$snode" "$height")"
    node_start "$snode"
    serving=0; wait_node_serving "$snode" 300 && serving=1
    [[ "$serving" == 1 ]] || explain_node "$snode"
    warnings=$(( $(summary_format_warning_count "$snode" "$height") - warn_before )); [[ "$warnings" -lt 0 ]] && warnings=0
    old_present=0; [[ -e "$sdir/$height.summary" || -e "$sdir/$height.snapshot" ]] && old_present=1
    printf 'node %s warnings=%s old_present=%s serving=%s\n' "$snode" "$warnings" "$old_present" "$serving" >"$WORK/upgrade-summaries.txt"
    cp "$WORK/upgrade-summaries.txt" "$WORK/evidence/"
    judge upgrade-summaries "$WORK/upgrade-summaries.txt" \
        || fail "D18: the summaries-enabled restart did not warn exactly once and delete the old summary (see upgrade-summaries.txt)"
    wait_caught_up "$snode" 300
    say "D18 ok: exactly one PVMSUM02/03 warning in the restarted process, old summary deleted, node$snode serving"
fi

# ---- B19: the previous build refuses a v4 activation ------------------------
# Needs a v4-activated network to point the previous build at; this harness
# cannot activate v4 itself (activation is a scheduled on-chain upgrade, not
# a chain-config knob). UPGRADE_V4_LOG_CMD is an operator command that starts
# the previous build on v4-activated data and prints its log (it receives
# PULSEVM_PREVIOUS_PLUGIN_BIN in its environment). Without it the leg is
# BLOCKED, said out loud; with UPGRADE_REQUIRE_V4=1 that fails the run.
if [[ -n "${UPGRADE_V4_LOG_CMD:-}" ]]; then
    say "---- B19 leg: previous build on v4-activated data via UPGRADE_V4_LOG_CMD"
    v4log="$WORK/v4-refusal.log"
    PULSEVM_PREVIOUS_PLUGIN_BIN="$PREV_BIN" timeout "${UPGRADE_V4_TIMEOUT_SECS:-300}" bash -c "$UPGRADE_V4_LOG_CMD" >"$v4log" 2>&1 || true
    cp "$v4log" "$WORK/evidence/"
    judge v4-refusal "$v4log" || fail "B19: the previous build did not refuse the v4 activation (see v4-refusal.log)"
    say "B19 ok: the previous build refuses to start on an unsupported protocol version"
else
    msg="B19 leg BLOCKED: no v4-activated fixture is available to this harness (set UPGRADE_V4_LOG_CMD to a command that starts the previous build on v4-activated data and prints its log); the previous-build-refuses-v4 case was NOT exercised"
    if [[ "${UPGRADE_REQUIRE_V4:-0}" == 1 ]]; then fail "$msg"; else warn_annotation "$msg"; fi
fi
