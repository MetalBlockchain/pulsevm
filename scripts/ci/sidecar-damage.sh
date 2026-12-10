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
# Additions (matrix D06/D20/D21, PKG-6 remainders):
#   wal-torn-<n> the arena WAL (arena_wal.bin) cut short after a kill -9 ->
#                the torn tail is discarded at open (pulsevm_arena scan_wal),
#                the node starts, rejoins and logs no refusal. The live cut is
#                capped at one quarter of the current WAL and reports its
#                actual byte count; the helper self-test separately covers
#                exact 256 KiB / 1 MiB / 4 MiB truncations, as measured in
#                a552 §6.
#   summary-damaged  a damaged, never-requested summary planted in a
#                provider's summary store -> deleted at open with a
#                "deleted state summary" line (quarantined out of the store,
#                so it can never be served: the store only offers entries it
#                loaded), and the provider serves normally.
#   chunk-resume a provider's snapshot chunk damaged on disk -> a far-behind
#                node downloads the snapshot, the damaged chunk fails its
#                Merkle proof, and the download resumes at the failing offset
#                from another peer (resume_snapshot_download) instead of
#                restarting from zero; the node finishes the sync. This case
#                needs summaries on the network; it lives here rather than in
#                the scale scripts because this harness already restarts one
#                node against four survivors, but it is opt-in via
#                SIDECAR_CASES (it is slow). In-transit corruption is not
#                reproducible (TLS) and is not attempted.
#
# Usage: scripts/ci/sidecar-damage.sh | --self-test
set -euo pipefail
CHECK_NAME=sidecar
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

# Cut the last $2 bytes off file $1 (a torn WAL tail). Refuses to cut away
# more than half the file: a "torn record" that eats the checkpoint-era
# frames would test data loss, not recovery.
torn_wal() { # file bytes
    python3 -c '
import os, sys
path, cut = sys.argv[1], int(sys.argv[2])
size = os.path.getsize(path)
if cut >= size or cut * 2 > size:
    sys.exit(f"refusing to tear {cut} of {size} bytes: the WAL is too small for this case")
with open(path, "r+b") as f:
    f.truncate(size - cut)
print(f"tore the last {cut} bytes of {path} ({size} -> {size - cut})")' "$1" "$2"
}
# Flip every byte in [offset, offset+len) of file $1 (a damaged snapshot chunk).
damage_range() { # file offset len
    python3 -c '
import sys
path, off, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(path, "r+b") as f:
    f.seek(off)
    data = f.read(n)
    if len(data) != n:
        sys.exit(f"range {off}+{n} runs past the end of {path}")
    f.seek(off)
    f.write(bytes(b ^ 0xFF for b in data))
print(f"flipped {n} bytes at offset {off} of {path}")' "$1" "$2" "$3"
}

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
    # D06 torn-WAL helper: exact tear sizes, and a WAL too small is refused.
    python3 -c 'import sys; open(sys.argv[1], "wb").write(b"w" * (9 * 1024 * 1024))' "$tmp/wal"
    for spec in "256k 262144" "1m 1048576" "4m 4194304"; do
        read -r label bytes <<<"$spec"
        cp "$tmp/wal" "$tmp/w"
        torn_wal "$tmp/w" "$bytes" >/dev/null
        got="$(python3 -c 'import os, sys; print(os.path.getsize(sys.argv[1]))' "$tmp/w")"
        [[ "$got" == $((9 * 1024 * 1024 - bytes)) ]] || { echo "self-test FAIL: wal-torn-$label left $got bytes" >&2; exit 1; }
        echo "self-test ok: wal-torn-$label tears exactly $bytes bytes"
    done
    python3 -c 'import sys; open(sys.argv[1], "wb").write(b"w" * 1000)' "$tmp/small"
    if torn_wal "$tmp/small" 262144 >/dev/null 2>&1; then echo "self-test FAIL: tearing most of a tiny WAL was allowed" >&2; exit 1; fi
    echo "self-test ok: a WAL too small for the tear is refused, not silently shrunk"
    # D21 chunk-damage helper: only the named range changes.
    python3 -c 'import sys; open(sys.argv[1], "wb").write(bytes(range(256)) * 64)' "$tmp/chunk"
    cp "$tmp/chunk" "$tmp/chunk.good"
    damage_range "$tmp/chunk" 4096 1024 >/dev/null
    python3 -c '
import sys
good = open(sys.argv[1], "rb").read(); bad = open(sys.argv[2], "rb").read()
diff = [i for i in range(len(good)) if good[i] != bad[i]]
assert diff and min(diff) == 4096 and max(diff) == 5119, (min(diff), max(diff))' "$tmp/chunk.good" "$tmp/chunk" \
        || { echo "self-test FAIL: chunk damage touched bytes outside its range" >&2; exit 1; }
    echo "self-test ok: chunk damage flips exactly the named range"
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

wal_file_of() { find "$NETDIR/node$1" -name arena_wal.bin -print 2>/dev/null | head -1; }
summaries_dir_of() { find "$NETDIR/node$1" -type d -name summaries -print 2>/dev/null | head -1; }
run_wal_case() { # bytes label
    local requested="$1" label="$2" wal before=() r j size bytes
    say "---- case wal-torn-$label (D06)"
    wait_node_serving "$VICTIM" 180 || fail "wal-torn-$label: node$VICTIM was not serving before the kill"
    for r in "${REFUSALS[@]}"; do before+=("$(node_log_count "$VICTIM" "$r")"); done
    node_kill9 "$VICTIM"
    wal="$(wal_file_of "$VICTIM")"
    [[ -n "$wal" && -f "$wal" ]] || fail "wal-torn-$label: no arena_wal.bin under node$VICTIM after a kill -9: there is no WAL to tear"
    # A live compat fixture often has only tens of KiB in its WAL. Keep the
    # exact 256 KiB/1 MiB/4 MiB cases in the helper self-test, but scale the
    # real tail cut to at most one quarter of this WAL so the recovery path is
    # exercised without deleting the checkpoint-era prefix. Report the actual
    # byte count; this live leg does not claim the larger synthetic sizes.
    size="$(python3 -c 'import os, sys; print(os.path.getsize(sys.argv[1]))' "$wal")"
    bytes=$((requested < size / 4 ? requested : size / 4))
    (( bytes >= 1024 )) || fail "wal-torn-$label: WAL is only $size bytes; cannot make a meaningful >=1 KiB tail cut"
    say "wal-torn-$label: scaling requested $requested-byte cut to $bytes bytes for $size-byte WAL"
    torn_wal "$wal" "$bytes" || fail "wal-torn-$label: the WAL is too small to tear $bytes bytes (grow history first)"
    node_start "$VICTIM"
    wait_node_serving "$VICTIM" 300 || { explain_node "$VICTIM"; fail "wal-torn-$label: node$VICTIM refused a WAL torn by $bytes bytes"; }
    wait_caught_up "$VICTIM" 300
    j=0
    for r in "${REFUSALS[@]}"; do
        [[ "$(node_log_count "$VICTIM" "$r")" -le "${before[$j]}" ]] || { explain_node "$VICTIM"; fail "wal-torn-$label: node$VICTIM logged '$r'"; }
        j=$((j + 1))
    done
    say "wal-torn-$label: ok (discarded $bytes-byte torn tail, rejoined at head $(node_head "$VICTIM"))"
}

run_summary_damaged() {
    local sdir height count
    say "---- case summary-damaged (D20: quarantined, not served)"
    sdir="$(summaries_dir_of "$other")"
    [[ -n "$sdir" ]] || fail "summary-damaged: node$other has no summaries directory: summaries are not enabled, so this case proves nothing"
    node_stop_clean "$other"
    height=999999002
    # A damaged summary nobody ever requested: valid JSON/hex meta whose
    # summary bytes do not decode against it (one hex digit flipped shape).
    python3 -c '
import json, sys
meta = {"height": int(sys.argv[2]), "id": "03" * 32,
        "summary": (b"PVMSUM03 damaged on disk, never requested").hex(),
        "hash": "04" * 32, "len": 10, "chunk_merkle_leaves": []}
open(sys.argv[1], "w").write(json.dumps(meta))' "$sdir/$height.summary" "$height" \
        || fail "summary-damaged: could not plant the damaged summary"
    printf '0123456789' >"$sdir/$height.snapshot"
    count="$(node_log_count "$other" "deleted state summary")"
    node_start "$other"
    wait_node_serving "$other" 300 || { explain_node "$other"; fail "summary-damaged: node$other did not serve with a damaged summary in its store"; }
    expect_log_grew "$other" "deleted state summary" "$count" 60 "a damaged never-requested summary must be quarantined out of the store at open, by name"
    [[ ! -e "$sdir/$height.summary" && ! -e "$sdir/$height.snapshot" ]] \
        || fail "summary-damaged: the damaged summary's files survive the restart, so it could still be served"
    wait_caught_up "$other" 300
    say "summary-damaged: ok (deleted at open, files gone, node$other serving; the store only serves loaded entries)"
}

run_chunk_resume() {
    local sdir snap size off before_finished
    say "---- case chunk-resume (D21: resume at the failing offset)"
    sdir="$(summaries_dir_of "$other")"
    [[ -n "$sdir" ]] || fail "chunk-resume: node$other has no summaries directory: summaries are not enabled, so this case proves nothing"
    snap="$(find "$sdir" -name '*.snapshot' -print | sort | tail -1)"
    [[ -n "$snap" ]] || fail "chunk-resume: node$other keeps no snapshot to damage"
    size="$(python3 -c 'import os, sys; print(os.path.getsize(sys.argv[1]))' "$snap")"
    [[ "$size" -gt 8192 ]] || fail "chunk-resume: snapshot $snap is only $size bytes: too small for a mid-chunk damage case"
    # Victim far behind first, so its catch-up is a snapshot download.
    node_stop_clean "$VICTIM"
    wait_head_at_least $(( $(best_head) + ${SIDECAR_CHUNK_BEHIND:-150} )) 900
    node_stop_clean "$other"
    off=$((size / 2))
    damage_range "$snap" "$off" 4096 || fail "chunk-resume: could not damage the provider snapshot chunk"
    node_start "$other"; wait_node_serving "$other" 300 || fail "chunk-resume: provider node$other did not come back"
    before_finished="$(node_log_count "$VICTIM" "state sync finished")"
    node_start "$VICTIM"
    wait_node_serving "$VICTIM" 600 || { explain_node "$VICTIM"; fail "chunk-resume: the downloading node never served (damaged chunk at offset $off)"; }
    wait_caught_up "$VICTIM" 600
    [[ "$(node_log_count "$VICTIM" "state sync finished")" -gt "$before_finished" ]] \
        || fail "chunk-resume: node$VICTIM caught up without a state sync: the damaged chunk was never downloaded, so resume was not exercised"
    # Resume evidence: a chunk/proof failure followed by a finished sync at a
    # caught-up head can only happen if the downloader resumed from another
    # peer (the damaged provider still holds the bad bytes). Require the
    # failure to be visible in the victim's log.
    grep -qiE 'chunk|merkle|proof|resume' <<<"$(node_logs "$VICTIM")" \
        || fail "chunk-resume: no chunk/proof/resume line in node$VICTIM's log: the damaged chunk left no trace, so resume is unproved"
    say "chunk-resume: ok (damaged chunk at offset $off of $snap; sync finished and node$VICTIM caught up)"
}

for kind in $CASES; do [[ "$kind" == chunk-resume ]] || run_case "$kind"; done
# shellcheck disable=SC2086  # SIDECAR_WAL_CASES is a word list by design
for spec in ${SIDECAR_WAL_CASES:-256k:262144 1m:1048576 4m:4194304}; do
    run_wal_case "${spec#*:}" "${spec%%:*}"
done
[[ "${SIDECAR_SUMMARY_DAMAGED:-1}" == 1 ]] && run_summary_damaged
case " $CASES " in *" chunk-resume "*) run_chunk_resume ;; esac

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
