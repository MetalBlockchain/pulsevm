#!/usr/bin/env bash
# Sidecar damage matrix: what a node does at start-up with each kind of damage
# to its chain-state checksum sidecar (chain_state_log.sums: the PVSHSUM2
# header, then 60-byte records), driven through the real binary on a real
# network, not through the unit tests in state_history/log.rs.
#
# Why: rehearsals found three stray bytes, one flipped byte and a lost file
# each handled wrongly (a refusal that blamed the log, or a check that quietly
# stopped checking). The unit tests pin the library; this pins what the node
# actually does when MetalGo starts it.
#
# Expectations (case: what is done to a cleanly stopped node -> what must happen):
#   stray3       3 stray bytes after the last record -> warns ("ended in 3 bytes
#                that are not a whole record"), cuts the file back to the record
#                grid, starts and rejoins.
#   flip-record  one flipped byte inside the newest whole record -> refuses to
#                start, naming chain_state_log.sums as damaged; the sidecar and
#                the chain-state log are left byte for byte as they were.
#   torn         the last record cut short (a power cut) -> warns, cuts back to
#                the grid, starts and rejoins.
#   bad-header   one flipped bit in the PVSHSUM2 header -> refuses, names the
#                sidecar, files untouched.
#   deleted      sidecar removed -> starts, with a line saying how many of the
#                newest entries had no checksum record ("N of the M newest
#                chain-state entries ... have no checksum record"), N > 0.
#   kill -9      KILL_CYCLES (default 20) kill -9s of the node at random
#                moments under transaction load -> every one is a clean restart:
#                it serves, catches up, and logs no refusal.
# stray3, torn and deleted describe the behaviour being landed alongside this
# check (warn + truncate + start; the "no checksum record" count). On a build
# without it those cases fail here, by design.
# After each refusal the good sidecar is put back and the node must rejoin, so
# one network carries the whole matrix.
#
# Usage: scripts/ci/sidecar-damage.sh | --self-test
set -euo pipefail
CHECK_NAME=sidecar
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

if [[ "${1:-}" == "--self-test" ]]; then
    python3 -I "$CI_LIB_DIR/compat_judge.py" self-test | grep -E 'sidecar|damage|header|old-format'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    # A real-shaped sidecar through the same shell calls the check makes.
    python3 -c '
import hashlib, sys
out = bytearray(b"PVSHSUM2")
for b in range(1, 6):
    body = b.to_bytes(4, "little") + (b * 88).to_bytes(8, "little") + (40).to_bytes(8, "little") + hashlib.sha256(bytes([b])).digest()
    out += body + hashlib.sha256(body).digest()[:8]
open(sys.argv[1], "wb").write(out)' "$tmp/s"
    cp "$tmp/s" "$tmp/good"
    for kind in stray3 flip-record torn bad-header; do
        cp "$tmp/good" "$tmp/s"
        judge sidecar-damage "$tmp/s" "$kind" >/dev/null
        state="$(judge sidecar-inspect "$tmp/s")"
        case "$kind" in
            stray3) jq -e '.tail == 3' <<<"$state" >/dev/null ;;
            torn) jq -e '.tail == 43' <<<"$state" >/dev/null ;;
            flip-record) jq -e '.bad_records | length == 1' <<<"$state" >/dev/null ;;
            bad-header) jq -e '.state == "bad-header"' <<<"$state" >/dev/null ;;
        esac || { echo "self-test FAIL: $kind gave $state" >&2; exit 1; }
        echo "self-test ok: $kind through the shell path gives $state"
    done
    cp "$tmp/good" "$tmp/s"
    judge sidecar-damage "$tmp/s" torn >/dev/null
    if judge sidecar-damage "$tmp/s" torn >/dev/null 2>&1; then echo "self-test FAIL: damaged twice" >&2; exit 1; fi
    echo "self-test ok: a sidecar that is not clean is not damaged again"
    echo "self-test passed"
    exit 0
fi

VICTIM="${SIDECAR_VICTIM_NODE:-4}"
CASES="${SIDECAR_CASES:-stray3 flip-record torn bad-header deleted}"
KILL_CYCLES="${KILL_CYCLES:-20}"
REFUSE_LINE="chain_state_log.sums is damaged"
REFUSALS=("is damaged" "could not initialize controller" "altered, not cut short")

trap cluster_teardown EXIT
cluster_boot "$PLUGIN_BIN"
other=1
[[ "$VICTIM" == 1 ]] && other=2
tx_load_start "$other" 0.3
wait_head_at_least $(( $(best_head) + 60 )) 600
say "history built: head $(best_head)"

# Hash the chain-state log's own files (everything chain_state_log* except
# moved-aside copies) so "left untouched" is checked, not assumed.
state_files_sha() {
    local dir="$1" f out=""
    for f in "$dir"/chain_state_log*; do
        [[ -f "$f" ]] || continue
        case "$f" in *.old-format*|*.good) continue ;; esac
        out="$out $(basename "$f")=$(judge sha256 "$f")"
    done
    echo "$out"
}

run_case() {
    local kind="$1" dir sums good info before_files after_files before what line count
    say "---- case $kind"
    node_stop_clean "$VICTIM"
    dir="$(node_data_dir "$VICTIM")"
    sums="$dir/chain_state_log.sums"
    info="$(judge sidecar-inspect "$sums")"
    jq -e '.state == "current" and .on_grid and (.bad_records | length == 0) and .records >= 1' <<<"$info" >/dev/null \
        || fail "$kind: after a clean stop node$VICTIM's sidecar is not clean to begin with: $info"
    good="$WORK/sidecar.good"
    cp "$sums" "$good"
    if [[ "$kind" == deleted ]]; then
        rm -f "$sums"; what="deleted the sidecar"
    else
        what="$(judge sidecar-damage "$sums" "$kind")" || fail "$kind: could not apply the damage"
    fi
    say "$kind: $what"
    before_files="$(state_files_sha "$dir")"

    case "$kind" in
        flip-record|bad-header)
            count="$(node_log_count "$VICTIM" "$REFUSE_LINE")"
            node_start "$VICTIM"
            expect_log_grew "$VICTIM" "$REFUSE_LINE" "$count" 180 "a damaged sidecar must be refused by name"
            sleep 5
            [[ "$(node_head "$VICTIM")" -eq 0 ]] || fail "$kind: node$VICTIM serves its chain despite refusing its sidecar"
            after_files="$(state_files_sha "$dir")"
            [[ "$after_files" == "$before_files" ]] \
                || fail "$kind: a refused start changed the chain-state files (before:$before_files after:$after_files)"
            say "$kind: refused by name, files untouched: $(node_logs "$VICTIM" | grep -F "$REFUSE_LINE" | tail -1 | cut -c1-300)"
            node_stop_any "$VICTIM"
            cp "$good" "$sums"
            node_start "$VICTIM"
            wait_node_serving "$VICTIM" 300 || { explain_node "$VICTIM"; fail "$kind: node$VICTIM did not start once its sidecar was put back"; }
            ;;
        stray3|torn)
            line="bytes that are not a whole record"
            count="$(node_log_count "$VICTIM" "$line")"
            node_start "$VICTIM"
            wait_node_serving "$VICTIM" 300 || { explain_node "$VICTIM"; fail "$kind: node$VICTIM refused a sidecar whose only damage is a partial tail"; }
            expect_log_grew "$VICTIM" "$line" "$count" 30 "cutting the sidecar back must be said"
            if [[ "$kind" == stray3 ]]; then
                warn_line="$(node_logs "$VICTIM" | grep -F "$line" | tail -1 || true)"
                grep -qF "ended in 3 bytes" <<<"$warn_line" \
                    || fail "stray3: the warning does not say 3 bytes: $warn_line"
            fi
            ;;
        deleted)
            line="have no checksum record in"
            count="$(node_log_count "$VICTIM" "$line")"
            node_start "$VICTIM"
            wait_node_serving "$VICTIM" 300 || { explain_node "$VICTIM"; fail "deleted: node$VICTIM refused to start without its sidecar"; }
            expect_log_grew "$VICTIM" "$line" "$count" 30 "an operator must see that the newest entries went unchecked"
            count_line="$(node_logs "$VICTIM" | grep -F "$line" | tail -1 || true)"
            grep -qE '[1-9][0-9]* of the [0-9]+ newest chain-state entries' <<<"$count_line" \
                || fail "deleted: the line does not give a positive count: $count_line"
            say "deleted: $(node_logs "$VICTIM" | grep -F "$line" | tail -1 | grep -oE '[0-9]+ of the [0-9]+ newest[^:]*')"
            ;;
        *) fail "unknown case $kind" ;;
    esac
    wait_caught_up "$VICTIM" 300
    # Whatever it started with, the file it writes from here must be on the
    # grid and sound, or every later record would miss.
    wait_head_at_least $(( $(node_head "$VICTIM") + 3 )) 120
    info="$(judge sidecar-inspect "$sums")"
    jq -e '.state == "current" and (.bad_records | length == 0)' <<<"$info" >/dev/null \
        || fail "$kind: node$VICTIM's sidecar is unsound after it started: $info"
    say "$kind: ok (sidecar now $(jq -c '{records, tail}' <<<"$info"))"
}

for kind in $CASES; do run_case "$kind"; done

say "---- $KILL_CYCLES kill -9 cycles of node$VICTIM under load"
clean=0
for i in $(seq 1 "$KILL_CYCLES"); do
    # A random moment: anywhere from mid-append to idle.
    sleep "$(python3 -c 'import random; print(round(random.uniform(0.3, 6.0), 2))')"
    wait_node_serving "$VICTIM" 120 || fail "kill $i: node$VICTIM was not serving before the kill"
    before=()
    for r in "${REFUSALS[@]}"; do before+=("$(node_log_count "$VICTIM" "$r")"); done
    node_kill9 "$VICTIM"
    node_start "$VICTIM"
    t0=$SECONDS
    wait_node_serving "$VICTIM" 300 || { explain_node "$VICTIM"; fail "kill $i of $KILL_CYCLES: node$VICTIM did not come back"; }
    wait_caught_up "$VICTIM" 300
    j=0
    for r in "${REFUSALS[@]}"; do
        [[ "$(node_log_count "$VICTIM" "$r")" -le "${before[$j]}" ]] || { explain_node "$VICTIM"; fail "kill $i: node$VICTIM logged '$r'"; }
        j=$((j + 1))
    done
    clean=$((clean + 1))
    say "kill $i/$KILL_CYCLES: back and caught up in $((SECONDS - t0)) s"
done
[[ "$clean" -eq "$KILL_CYCLES" ]] || fail "$clean of $KILL_CYCLES kill -9 restarts were clean"
tx_load_stop
wait_converged 180 "after the matrix"
say "PASS: cases [$CASES] as expected, $clean/$KILL_CYCLES kill -9 restarts clean"
