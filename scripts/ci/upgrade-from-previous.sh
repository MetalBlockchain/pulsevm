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
