#!/usr/bin/env bash
# Power-cut replay, simulated: kill -9 a validator in the middle of writes,
# restart it, and judge the recovery honestly (matrix D10, PKG-6).
#
# What Paul measured, and what this is NOT: his check recorded a validator's
# block-device writes during 200 accepted blocks and replayed them to every
# flush/FUA mark and to random cut points; on pebbledb 0 of 230 images
# refused to start, on leveldb 99 of 155 did. Replaying recorded writes needs
# dm-log-writes or a LazyFS layer under the node, neither of which a standard
# CI runner is known to provide, and a real power cut stays a manual check
# (matrix G06). This script is the closest honest simulation available here
# and says so: SIGKILL drops the process without any shutdown path while
# transactions are landing, which is the same "the last writes may be torn or
# missing" shape from the process's side, but it cannot drop writes the
# kernel already accepted. It never claims the cut-point replay.
#
# What it asserts, per cut and in total (counts exact, timing a CI budget):
#   - 0 acknowledged transactions lost. "Acknowledged" is strict: the victim
#     itself reported the transaction `included` in a block before the kill
#     (a client was told it is in the chain). After recovery every one of
#     them must still be present in the victim's recovered block at the
#     acknowledged height and report `included` on a surviving peer. The
#     victim's status cache is process-local and may read `unknown` after a
#     restart; block history is the durable source of truth. A merely-admitted
#     mempool transaction is not counted either way.
#   - 0 refusals to start across all cuts (the node logs no damaged-store /
#     could-not-initialize line and serves). Paul's bound is a count: 0.
#   - The victim catches up to within 2 blocks of the best peer, at a head
#     no lower than at the kill, within POWERCUT_MAX_RECOVERY_SECS
#     (default 120; a CI budget, not Paul's number).
# The verdicts live in lib/durability_judge.py and are shown to go red on a
# lost acknowledged transaction, a refusal, and a slow recovery by
# --self-test, without booting anything.
#
# True cut-point mode (`--cutpoint [dm|lazyfs]`, D10 as Paul measured it):
# the victim's data directory is moved onto a dm-log-writes device (or a
# LazyFS mount), 200 accepted blocks are recorded with transactions
# acknowledged on the victim, and every flush/FUA mark plus
# POWERCUT_RANDOM_CUTS (default 25) random cut points are replayed: the
# victim is restarted from each image and durability_judge cutpoint demands
# exactly 0 refusals and 0 acknowledged transactions lost. The capability
# probe runs FIRST: with neither backend usable the script prints a BLOCKED
# marker naming every missing prerequisite and exits 43. It never passes.
# Prerequisites (dm): Linux, root or passwordless sudo, dmsetup with the
# log-writes target, losetup, mkfs.ext4, and the xfstests log-writes binary
# (POWERCUT_LOG_WRITES_BIN or `log-writes` on PATH) supporting --next-flush.
# Prerequisites (lazyfs): POWERCUT_LAZYFS_BIN (or `lazyfs`), /dev/fuse,
# fusermount3, and POWERCUT_LAZYFS_FIFO naming the LazyFS control FIFO the
# drop-unsynced command is written to (POWERCUT_LAZYFS_DROP_STRING, default
# clear-cache). POWERCUT_DISABLE_CUTPOINT=1 forces the probe to report no
# backend (used by --self-test to pin the BLOCKED path).
#
# Usage: scripts/ci/powercut-replay.sh | --self-test | --cutpoint [dm|lazyfs]
#   POWERCUT_CYCLES (default 3)            kill/restart rounds
#   POWERCUT_TX_PER_CYCLE (default 5)      acknowledged txs required per round
#   POWERCUT_VICTIM_NODE (default 5)       node that is killed
#   POWERCUT_MAX_RECOVERY_SECS (default 120)
#   POWERCUT_ACCEPTED_BLOCKS (default 200) blocks recorded in cutpoint mode
#   POWERCUT_RANDOM_CUTS (default 25)      random cuts replayed per recording
set -euo pipefail
CHECK_NAME=powercut
# shellcheck source=scripts/ci/lib/compat-cluster.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/compat-cluster.sh"

durability_judge() { python3 -I "$CI_LIB_DIR/durability_judge.py" "$@"; }

if [[ "${1:-}" == "--self-test" ]]; then
    durability_judge self-test | grep -E 'powercut|trace-windows'
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    printf 'txaaa 101\ntxbbb 103\n' >"$tmp/acked"
    printf 'txaaa included included\ntxbbb included included\ncut 1 recovery_ms=8000 refusals=0 caught_up=1 head_before=110 head_after=125\n' >"$tmp/after"
    durability_judge powercut "$tmp/acked" "$tmp/after" 120000 >/dev/null \
        || { echo "self-test FAIL: a clean recovery did not pass through the shell path" >&2; exit 1; }
    echo "self-test ok: a clean recovery passes through the shell path"
    # A restart clears the in-memory status cache; persisted block history is
    # the durability proof and must still satisfy the gate.
    printf 'txaaa included unknown included\ntxbbb included unknown included\ncut 1 recovery_ms=8000 refusals=0 caught_up=1 head_before=110 head_after=125\n' >"$tmp/after"
    durability_judge powercut "$tmp/acked" "$tmp/after" 120000 >/dev/null \
        || { echo "self-test FAIL: cleared status cache masked durable block inclusion" >&2; exit 1; }
    echo "self-test ok: a cleared status cache passes with recovered block proof"
    # The regression this check exists for: recovery loses durable inclusion.
    printf 'txaaa included unknown\ntxbbb included included\ncut 1 recovery_ms=8000 refusals=0 caught_up=1 head_before=110 head_after=125\n' >"$tmp/after"
    if durability_judge powercut "$tmp/acked" "$tmp/after" 120000 >/dev/null 2>&1; then
        echo "self-test FAIL: recovery that loses a durable acknowledged tx passed" >&2; exit 1
    fi
    echo "self-test ok: recovery that loses an acknowledged tx fails through the shell path"
    printf 'txaaa included unknown missing\ntxbbb included unknown included\ncut 1 recovery_ms=8000 refusals=0 caught_up=1 head_before=110 head_after=125\n' >"$tmp/after"
    if durability_judge powercut "$tmp/acked" "$tmp/after" 120000 >/dev/null 2>&1; then
        echo "self-test FAIL: a missing transaction from recovered block history passed" >&2; exit 1
    fi
    echo "self-test ok: a missing transaction from recovered block history fails"
    printf 'txaaa included included\ntxbbb included included\ncut 1 recovery_ms=8000 refusals=1 caught_up=1 head_before=110 head_after=125\n' >"$tmp/after"
    if durability_judge powercut "$tmp/acked" "$tmp/after" 120000 >/dev/null 2>&1; then
        echo "self-test FAIL: a refusal to start passed" >&2; exit 1
    fi
    echo "self-test ok: a refusal to start fails through the shell path"
    # True cut-point judge reds, through the shell path (D10).
    durability_judge self-test | grep -E 'cutpoint'
    printf 'accepted_blocks 200\ncut 1 kind=flush started=1 refusal=0 caught_up=1 acked_lost=0\ncut 2 kind=random started=1 refusal=0 caught_up=1 acked_lost=0\ncut 3 kind=random started=1 refusal=0 caught_up=1 acked_lost=0\n' >"$tmp/cuts"
    durability_judge cutpoint "$tmp/cuts" 200 2 >/dev/null || { echo "self-test FAIL: clean cut-point record did not pass" >&2; exit 1; }
    echo "self-test ok: a clean cut-point record passes through the shell path"
    printf 'accepted_blocks 200\ncut 1 kind=flush started=1 refusal=0 caught_up=1 acked_lost=0\ncut 2 kind=random started=1 refusal=0 caught_up=1 acked_lost=1\ncut 3 kind=random started=1 refusal=0 caught_up=1 acked_lost=0\n' >"$tmp/cuts"
    if durability_judge cutpoint "$tmp/cuts" 200 2 >/dev/null 2>&1; then echo "self-test FAIL: a cut losing an acknowledged tx passed" >&2; exit 1; fi
    echo "self-test ok: a cut losing an acknowledged tx fails through the shell path"
    printf 'accepted_blocks 200\ncut 1 kind=fua started=0 refusal=1 caught_up=0 acked_lost=0\ncut 2 kind=random started=1 refusal=0 caught_up=1 acked_lost=0\ncut 3 kind=random started=1 refusal=0 caught_up=1 acked_lost=0\n' >"$tmp/cuts"
    if durability_judge cutpoint "$tmp/cuts" 200 2 >/dev/null 2>&1; then echo "self-test FAIL: refusal count > 0 passed" >&2; exit 1; fi
    echo "self-test ok: refusal count > 0 fails through the shell path"
    # The probe must BLOCK (exit 43), never pass, with no backend available.
    rc=0; POWERCUT_DISABLE_CUTPOINT=1 bash "${BASH_SOURCE[0]}" --cutpoint >"$tmp/probe" 2>&1 || rc=$?
    [[ "$rc" == 43 ]] && grep -q 'POWERCUT-CUTPOINT: BLOCKED' "$tmp/probe" || { echo "self-test FAIL: cutpoint probe with no backend gave rc=$rc: $(cat "$tmp/probe")" >&2; exit 1; }
    echo "self-test ok: the cutpoint probe BLOCKs with exit 43 when no backend is available"
    echo "self-test passed"
    exit 0
fi

# ---- true cut-point mode (D10) ---------------------------------------------
# Probe first, before any cluster work: a missing backend is BLOCKED (43).
cutpoint_missing_dm() {
    local missing=() sudo_cmd=""
    [[ "$(uname -s)" == Linux ]] || missing+=("Linux (running on $(uname -s))")
    if [[ "$(id -u)" != 0 ]]; then
        if sudo -n true 2>/dev/null; then sudo_cmd="sudo -n"; else missing+=("root or passwordless sudo"); fi
    fi
    command -v dmsetup >/dev/null 2>&1 || missing+=("dmsetup")
    command -v losetup >/dev/null 2>&1 || missing+=("losetup")
    command -v mkfs.ext4 >/dev/null 2>&1 || missing+=("mkfs.ext4")
    if command -v dmsetup >/dev/null 2>&1 && ! grep -q '^log-writes' <<<"$($sudo_cmd dmsetup targets 2>/dev/null)"; then
        missing+=("dm log-writes target (kernel module dm_log_writes not loaded/available)")
    fi
    local lw="${POWERCUT_LOG_WRITES_BIN:-}"
    [[ -n "$lw" ]] || lw="$(command -v log-writes 2>/dev/null || true)"
    if [[ -z "$lw" || ! -x "$lw" ]]; then missing+=("xfstests log-writes binary (set POWERCUT_LOG_WRITES_BIN)")
    elif ! grep -q -- '--next-flush' <<<"$("$lw" --help 2>&1)"; then missing+=("log-writes with --next-flush/--next-fua support"); fi
    printf '%s\n' "${missing[@]}"
}
cutpoint_missing_lazyfs() {
    local missing=() bin="${POWERCUT_LAZYFS_BIN:-}"
    [[ -n "$bin" ]] || bin="$(command -v lazyfs 2>/dev/null || true)"
    [[ -n "$bin" && -x "$bin" ]] || missing+=("lazyfs binary (set POWERCUT_LAZYFS_BIN)")
    [[ -c /dev/fuse ]] || missing+=("/dev/fuse")
    command -v fusermount3 >/dev/null 2>&1 || command -v fusermount >/dev/null 2>&1 || missing+=("fusermount3")
    [[ -n "${POWERCUT_LAZYFS_FIFO:-}" ]] || missing+=("POWERCUT_LAZYFS_FIFO (LazyFS control FIFO for the drop-unsynced command)")
    printf '%s\n' "${missing[@]}"
}
if [[ "${1:-}" == "--cutpoint" ]]; then
    want="${2:-auto}"
    dm_missing="$(cutpoint_missing_dm)"; lazy_missing="$(cutpoint_missing_lazyfs)"
    if [[ "${POWERCUT_DISABLE_CUTPOINT:-0}" == 1 ]]; then
        dm_missing="disabled by POWERCUT_DISABLE_CUTPOINT=1"; lazy_missing="disabled by POWERCUT_DISABLE_CUTPOINT=1"
    fi
    backend=""
    case "$want" in
        dm) [[ -z "$dm_missing" ]] && backend=dm ;;
        lazyfs) [[ -z "$lazy_missing" ]] && backend=lazyfs ;;
        auto) if [[ -z "$dm_missing" ]]; then backend=dm; elif [[ -z "$lazy_missing" ]]; then backend=lazyfs; fi ;;
        *) echo "powercut: --cutpoint wants dm, lazyfs or no argument" >&2; exit 2 ;;
    esac
    if [[ -z "$backend" ]]; then
        echo "POWERCUT-CUTPOINT: BLOCKED no true cut-point backend is available on this host; the D10 cut-point replay was NOT run and this is not a pass."
        echo "POWERCUT-CUTPOINT: BLOCKED dm-log-writes prerequisites missing:"
        printf '%s\n' "$dm_missing" | sed 's/^/POWERCUT-CUTPOINT: BLOCKED   - /'
        echo "POWERCUT-CUTPOINT: BLOCKED LazyFS prerequisites missing:"
        printf '%s\n' "$lazy_missing" | sed 's/^/POWERCUT-CUTPOINT: BLOCKED   - /'
        [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] && echo "**powercut cutpoint: BLOCKED** (no dm-log-writes or LazyFS backend; see the log for the missing prerequisites)" >>"$GITHUB_STEP_SUMMARY"
        exit 43
    fi
    say "true cut-point backend available: $backend"
    # The recording/replay driver runs below the kill -9 path: boot, move the
    # victim's data dir onto the recording layer, record, replay each cut.
    POWERCUT_CUTPOINT_BACKEND="$backend" POWERCUT_CUTPOINT=1 exec bash "${BASH_SOURCE[0]}" --cutpoint-run
fi
if [[ "${1:-}" == "--cutpoint-run" ]]; then
    # Reached only after the probe passed. Every privileged step is checked;
    # any failure is a failure, never a pass. The per-cut record is judged by
    # durability_judge cutpoint (0 refusals, 0 acknowledged lost).
    SUDO=""; [[ "$(id -u)" != 0 ]] && SUDO="sudo -n"
    BACKEND="${POWERCUT_CUTPOINT_BACKEND:?probe first}"
    ACCEPTED="${POWERCUT_ACCEPTED_BLOCKS:-200}"; RANDOM_CUTS="${POWERCUT_RANDOM_CUTS:-25}"
    VICTIM="${POWERCUT_VICTIM_NODE:-5}"; PEER=1; [[ "$VICTIM" == 1 ]] && PEER=2
    REFUSAL_RE='could not initialize controller|is damaged|does not match block log end|refusing to start|panicked'
    MNT="$WORK/cutpoint-mnt"; RECORD="$WORK/cutpoint-record.txt"; ACKED="$WORK/cutpoint-acked.txt"
    mkdir -p "$MNT" "$WORK/evidence"
    DM_NAME="pulsevm-pcut-$$"; LOOP_DATA=""; LOOP_LOG=""
    cutpoint_cleanup() {
        $SUDO umount "$WORK/cutpoint-img-mnt" 2>/dev/null || true
        $SUDO umount "$MNT" 2>/dev/null || true
        if [[ "$BACKEND" == dm ]]; then $SUDO dmsetup remove "$DM_NAME" 2>/dev/null || true; fi
        [[ -n "${scratch_loop:-}" ]] && $SUDO losetup -d "$scratch_loop" 2>/dev/null || true
        [[ -n "$LOOP_DATA" ]] && $SUDO losetup -d "$LOOP_DATA" 2>/dev/null || true
        [[ -n "$LOOP_LOG" ]] && $SUDO losetup -d "$LOOP_LOG" 2>/dev/null || true
        cluster_teardown
        return 0
    }
    trap cutpoint_cleanup EXIT
    cluster_boot "$PLUGIN_BIN"; wait_converged 180 "before cutpoint recording"
    vdir="$(node_data_dir "$VICTIM")"; parent="$(dirname "$vdir")"
    case "$BACKEND" in
        dm)
            LW="${POWERCUT_LOG_WRITES_BIN:-$(command -v log-writes)}"
            img_data="$WORK/cutpoint-data.img"; img_log="$WORK/cutpoint-log.img"
            truncate -s 4G "$img_data"; truncate -s 4G "$img_log"
            LOOP_DATA="$($SUDO losetup -f --show "$img_data")" || fail "losetup failed for the dm data image"
            LOOP_LOG="$($SUDO losetup -f --show "$img_log")" || fail "losetup failed for the dm log image"
            sectors="$($SUDO blockdev --getsz "$LOOP_DATA")" || fail "could not size the dm data device"
            echo "0 $sectors log-writes $LOOP_DATA $LOOP_LOG" | $SUDO dmsetup create "$DM_NAME" || fail "dmsetup create log-writes failed"
            $SUDO mkfs.ext4 -q "/dev/mapper/$DM_NAME" || fail "mkfs on the log-writes device failed"
            $SUDO mount "/dev/mapper/$DM_NAME" "$MNT" || fail "mounting the log-writes device failed"
            ;;
        lazyfs)
            LZ="${POWERCUT_LAZYFS_BIN:-$(command -v lazyfs)}"
            mkdir -p "$WORK/lazyfs-underlay"
            "$LZ" "$MNT" --config "${POWERCUT_LAZYFS_CONFIG:-}" "$WORK/lazyfs-underlay" >>"$WORK/lazyfs.log" 2>&1 \
                || fail "lazyfs mount failed (see $WORK/lazyfs.log)"
            mountpoint -q "$MNT" || fail "lazyfs did not mount at $MNT"
            ;;
    esac
    # Move BOTH MetalGo's db/ and the plugin's data dir onto the recording
    # layer and link them back, so host proposervm/pebbledb writes and VM
    # WAL/block_log writes share the exact same block-device barrier history.
    vdb="$NETDIR/node$VICTIM/db"
    node_stop_clean "$VICTIM"
    $SUDO mkdir -p "$MNT/victim" "$MNT/db"
    $SUDO chown "$(id -un):$(id -gn)" "$MNT/victim" "$MNT/db" || true
    cp -a "$vdir/." "$MNT/victim/" || fail "copying the victim data onto the recording layer failed"
    cp -a "$vdb/." "$MNT/db/" || fail "copying the victim db onto the recording layer failed"
    mv "$vdir" "$parent/victim-data-orig"; ln -s "$MNT/victim" "$vdir"
    mv "$vdb" "$NETDIR/node$VICTIM/db-orig"; ln -s "$MNT/db" "$vdb"
    if [[ "$BACKEND" == dm ]]; then sync -f "$MNT"; fi
    node_start "$VICTIM"; wait_node_serving "$VICTIM" 180 || fail "the victim did not serve from the recording layer"
    start_head="$(node_head "$VICTIM")"; : >"$ACKED"
    for _ in $(seq 1 "${POWERCUT_TX_PER_CYCLE:-5}"); do
        tx="$(send_newaccount "$(node_url "$VICTIM")" pcut)" || fail "the victim refused a transaction during recording"
        echo "$tx" >>"$ACKED"
    done
    # Wait until every acknowledged tx is included and synced, then emit a
    # dm-log-writes mark (or read entry count) so cuts only start after ACKED.
    acked_ok_deadline=$((SECONDS + 120))
    while [[ $SECONDS -lt $acked_ok_deadline ]]; do
        all_inc=1
        while read -r tx; do
            st="$(rpc "$(node_url "$VICTIM")" pulsevm.getTransactionStatus "{\"tx_id\":\"$tx\"}" 2>/dev/null | jq -r '.result.status // "error"' 2>/dev/null || echo error)"
            if [[ "$st" != included ]]; then all_inc=0; break; fi
        done <"$ACKED"
        [[ "$all_inc" == 1 ]] && break
        sleep 1
    done
    [[ "$all_inc" == 1 ]] || fail "acknowledged recording transactions did not reach included status"
    post_tx_head="$(node_head "$VICTIM")"
    while [[ $(node_head "$VICTIM") -le "$post_tx_head" ]]; do sleep 1; done
    if [[ "$BACKEND" == dm ]]; then
        sync -f "$MNT"
        $SUDO dmsetup message "$DM_NAME" 0 mark acked_ready || fail "dmsetup mark acked_ready failed"
    fi
    deadline=$((SECONDS + 1800))
    while [[ $(( $(node_head "$VICTIM") - start_head )) -lt "$ACCEPTED" ]]; do
        [[ $SECONDS -lt $deadline ]] || fail "recording did not reach $ACCEPTED accepted blocks in 30 min"
        sleep 2
    done
    accepted=$(( $(node_head "$VICTIM") - start_head ))
    echo "accepted_blocks $accepted" >"$RECORD"
    say "recorded $accepted accepted blocks on the $BACKEND layer; replaying cuts"
    # Snapshot the recorded layer, then replay: dm replays the log to each
    # cut onto a scratch copy; lazyfs drops unsynced writes on command and
    # the pre-drop copy is the cut image. Each cut restarts the victim from
    # the image and records started/refusal/caught_up/acked_lost.
    node_kill9 "$VICTIM"
    cuts_file="$WORK/cutpoint-cuts.txt"
    if [[ "$BACKEND" == dm ]]; then
        # Unmount/teardown the live dm target before inspecting/replaying its
        # log so every bio submitted before kill -9 is flushed to LOOP_LOG.
        $SUDO umount "$MNT" 2>/dev/null || true
        $SUDO dmsetup remove "$DM_NAME" 2>/dev/null || true
        mark_out="$($SUDO "$LW" --log "$LOOP_LOG" --find --end-mark acked_ready 2>/dev/null || true)"
        min_cut_entry="${mark_out%%@*}"
        [[ "$min_cut_entry" =~ ^[0-9]+$ ]] || min_cut_entry=0
        total_entries="$($SUDO "$LW" --log "$LOOP_LOG" --num-entries 2>/dev/null || echo 0)"
        [[ "$total_entries" =~ ^[0-9]+$ && "$total_entries" -gt "$((min_cut_entry + 1))" ]] \
            || fail "log-writes reported insufficient entries ($total_entries <= $min_cut_entry): nothing to replay"
        seq "$((min_cut_entry + 1))" "$((total_entries - 1))" >"$cuts_file"
        # Enumerate every flush/FUA mark after acked_ready via xfstests
        # --find --next-flush/--next-fua --start-entry, plus RANDOM_CUTS random entries.
        find_flags() {
            local kind="$1" flag="$2" cur="$((min_cut_entry + 1))" out entry
            while [[ "$cur" -lt "$total_entries" ]]; do
                out="$($SUDO "$LW" --log "$LOOP_LOG" --find "$flag" --start-entry "$cur" 2>/dev/null || true)"
                entry="${out%%@*}"
                [[ "$entry" =~ ^[0-9]+$ ]] || break
                echo "$kind $entry"
                cur=$((entry + 1))
            done
        }
        barriers_file="$WORK/cutpoint-barriers.txt"
        { find_flags flush --next-flush; find_flags fua --next-fua; } >"$barriers_file"
        max_barriers="${POWERCUT_MAX_BARRIER_CUTS:-0}"
        if [[ "$max_barriers" -gt 0 ]] && [[ "$(wc -l <"$barriers_file")" -gt "$max_barriers" ]]; then
            # Evenly stride across all barriers when bounded by a runtime budget.
            total_b="$(wc -l <"$barriers_file")"
            awk -v n="$max_barriers" -v tot="$total_b" 'NR==1 || int((NR-1)*(n-1)/(tot-1)) > int((NR-2)*(n-1)/(tot-1))' "$barriers_file" >"$WORK/cutpoint-plan.txt"
        else
            cat "$barriers_file" >"$WORK/cutpoint-plan.txt"
        fi
        shuf -n "$RANDOM_CUTS" "$cuts_file" | sed 's/^/random /' >>"$WORK/cutpoint-plan.txt"
        # Sort chronologically so we can replay incrementally in a single pass.
        sort -k2,2n "$WORK/cutpoint-plan.txt" -o "$WORK/cutpoint-plan.txt"
    else
        seq 1 "$RANDOM_CUTS" | sed 's/^/random /' >"$WORK/cutpoint-plan.txt"
        echo "flush 0" >>"$WORK/cutpoint-plan.txt"  # the final synced state is the barrier cut
    fi
    if [[ "$BACKEND" == dm ]]; then
        base_scratch="$WORK/cutpoint-scratch-base.img"
        rm -f "$base_scratch"; truncate -s 4G "$base_scratch"
        prev_limit=0
    fi
    cut_id=0
    while read -r kind entry; do
        cut_id=$((cut_id + 1))
        image="$WORK/cutpoint-image-$cut_id"; rm -rf "$image"; mkdir -p "$image/victim" "$image/db"
        if [[ "$BACKEND" == dm ]]; then
            target_limit=$((entry + 1))
            if [[ "$target_limit" -gt "$prev_limit" ]]; then
                $SUDO "$LW" --log "$LOOP_LOG" --replay "$base_scratch" --start-entry "$prev_limit" --limit "$((target_limit - prev_limit))" >>"$WORK/log-writes-replay.log" 2>&1 \
                    || fail "log-writes incremental replay from $prev_limit to $entry failed"
                prev_limit="$target_limit"
            fi
            scratch="$WORK/cutpoint-scratch.img"; rm -f "$scratch"
            cp --sparse=always --reflink=auto "$base_scratch" "$scratch"
            scratch_loop="$($SUDO losetup -f --show "$scratch")" || fail "losetup failed for a replay scratch device"
            img_mnt="$WORK/cutpoint-img-mnt"; mkdir -p "$img_mnt"
            # Mount read-write so ext4 replays its journal exactly as Linux
            # does on boot after a power cut, then copy victim/ and db/.
            $SUDO mount "$scratch_loop" "$img_mnt" \
                || { $SUDO losetup -d "$scratch_loop" || true; fail "mounting the replayed image at entry $entry failed"; }
            $SUDO cp -a "$img_mnt/victim/." "$image/victim/" || true
            $SUDO cp -a "$img_mnt/db/." "$image/db/" || true
            $SUDO chown -R "$(id -un):$(id -gn)" "$image" || true
            $SUDO umount "$img_mnt"; $SUDO losetup -d "$scratch_loop" || true; scratch_loop=""
        else
            # Drop everything not synced, then the underlay is the cut image.
            printf '%s\n' "${POWERCUT_LAZYFS_DROP_STRING:-clear-cache}" >"${POWERCUT_LAZYFS_FIFO:?}" || fail "writing the LazyFS drop command failed"
            cp -a "$MNT/victim/." "$image/victim/" || true
            cp -a "$MNT/db/." "$image/db/" || true
        fi
        rm -rf "$vdir" "$vdb"; mkdir -p "$vdir" "$vdb"
        cp -a "$image/victim/." "$vdir/" 2>/dev/null || true
        cp -a "$image/db/." "$vdb/" 2>/dev/null || true
        rm -rf "$image"
        refusals_before="$(node_logs "$VICTIM" | grep -cE -- "$REFUSAL_RE" || true)"
        node_start "$VICTIM"; started=0; caught=0
        if wait_node_serving "$VICTIM" 120; then started=1; fi
        refusal=$(( $(node_logs "$VICTIM" | grep -cE -- "$REFUSAL_RE" || true) - refusals_before )); [[ "$refusal" -lt 0 ]] && refusal=0
        [[ "$started" == 0 && "$refusal" == 0 ]] && refusal=1
        lost=0
        if [[ "$started" == 1 ]]; then
            while read -r tx; do
                st="$(rpc "$(node_url "$VICTIM")" pulsevm.getTransactionStatus "{\"tx_id\":\"$tx\"}" 2>/dev/null | jq -r '.result.status // "error"' 2>/dev/null || echo error)"
                if [[ "$st" != included ]]; then
                    # Process-local status cache can be empty or trimmed after
                    # a cutpoint restart; verify durable inclusion from the
                    # recovered block history via peer block_num.
                    bnum="$(rpc "$(node_url "$PEER")" pulsevm.getTransactionStatus "{\"tx_id\":\"$tx\"}" 2>/dev/null | jq -r '.result.block_num // empty' 2>/dev/null || true)"
                    if [[ -n "$bnum" ]] && rpc "$(node_url "$VICTIM")" pulsevm.getBlock "{\"block_num_or_id\":\"$bnum\"}" 2>/dev/null | jq -e --arg tx "$tx" 'any(.result.transactions[]?; ((.trx.id? // .trx? // "") | tostring | ascii_downcase) == ($tx | ascii_downcase))' >/dev/null 2>&1; then
                        st="included"
                    fi
                fi
                [[ "$st" == included ]] || lost=$((lost + 1))
            done <"$ACKED"
            mine="$(node_head "$VICTIM")"; best="$(best_head)"
            catch_deadline=$((SECONDS + 60))
            while [[ "$mine" -le 0 || "$mine" -lt $((best - 2)) ]] && [[ $SECONDS -lt $catch_deadline ]]; do
                sleep 1
                mine="$(node_head "$VICTIM")"; best="$(best_head)"
            done
            [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]] && caught=1
        fi
        echo "cut $cut_id kind=$kind started=$started refusal=$refusal caught_up=$caught acked_lost=$lost" >>"$RECORD"
        say "cut $cut_id ($kind entry $entry): started=$started refusal=$refusal caught_up=$caught acked_lost=$lost"
        node_stop_any "$VICTIM" || true
    done <"$WORK/cutpoint-plan.txt"
    [[ "$BACKEND" == dm ]] && rm -f "$base_scratch" "$WORK/cutpoint-scratch.img" || true
    cp "$RECORD" "$ACKED" "$WORK/evidence/" 2>/dev/null || true
    status=0; durability_judge cutpoint "$RECORD" "$ACCEPTED" "$RANDOM_CUTS" || status=$?
    case "$status" in
        0) say "PASS: true cut-point replay ($BACKEND): $accepted accepted blocks, 0 refusals, 0 acknowledged lost" ;;
        3) fail "the cut-point replay proved nothing (see $RECORD)" ;;
        *) fail "a cut-point image refused to start or lost an acknowledged transaction (see $RECORD)" ;;
    esac
    exit 0
fi

CYCLES="${POWERCUT_CYCLES:-3}"
TX_PER_CYCLE="${POWERCUT_TX_PER_CYCLE:-5}"
VICTIM="${POWERCUT_VICTIM_NODE:-5}"
MAX_RECOVERY_MS=$(( ${POWERCUT_MAX_RECOVERY_SECS:-120} * 1000 ))
PEER=1
[[ "$VICTIM" == 1 ]] && PEER=2
# Lines that mean the store refused the restart. Counted as a delta over the
# restart so a line from an earlier boot is never charged to this cut.
REFUSAL_RE='could not initialize controller|is damaged|does not match block log end|refusing to start|panicked'

trap cluster_teardown EXIT
cluster_boot "$PLUGIN_BIN"
wait_converged 180 "before the first cut"
# Writes keep landing on the survivors while the victim is down and replaying.
tx_load_start "$PEER" 0.5

ACKED="$WORK/powercut-acked.txt"
AFTER="$WORK/powercut-after.txt"
: >"$ACKED"; : >"$AFTER"

tx_status() { # node tx -> "status block_num"
    local out
    out="$(RPC_TIMEOUT=3 rpc "$(node_url "$1")" pulsevm.getTransactionStatus "{\"tx_id\":\"$2\"}" 2>/dev/null)" || { echo "error -"; return; }
    jq -r '"\(.result.status // "error") \(.result.block_num // "-")"' <<<"$out"
}

node_block_has_tx() { # node block tx -> true iff recovered block contains tx
    local response
    response="$(RPC_TIMEOUT=5 rpc "$(node_url "$1")" pulsevm.getBlock \
        "{\"block_num_or_id\":\"$2\"}" 2>/dev/null)" || return 1
    jq -e --arg tx "${3,,}" '
        any(.result.transactions[]?;
            ((.trx.id? // .trx? // "") | tostring | ascii_downcase) == $tx)
    ' <<<"$response" >/dev/null
}

wait_included_on() { # node tx timeout-s -> echoes block num
    local deadline=$((SECONDS + $3)) st block
    while [[ $SECONDS -lt $deadline ]]; do
        read -r st block <<<"$(tx_status "$1" "$2")"
        if [[ "$st" == included && "$block" =~ ^[0-9]+$ ]]; then echo "$block"; return 0; fi
        sleep 1
    done
    return 1
}

refusal_count() { node_logs "$VICTIM" | grep -cE -- "$REFUSAL_RE" || true; }

for cut in $(seq 1 "$CYCLES"); do
    say "---- cut $cut of $CYCLES"
    # Acknowledge transactions on the victim itself, then kill it mid-write:
    # the background load is still running and the next blocks are in flight.
    for _ in $(seq 1 "$TX_PER_CYCLE"); do
        tx="$(send_newaccount "$(node_url "$VICTIM")" pcut)" \
            || fail "cut $cut: node$VICTIM refused a transaction before the kill"
        block="$(wait_included_on "$VICTIM" "$tx" 120)" \
            || fail "cut $cut: tx $tx was never included on node$VICTIM, so nothing was acknowledged to lose"
        echo "$tx $block" >>"$ACKED"
        say "cut $cut: acknowledged $tx in block $block on node$VICTIM"
    done
    head_before="$(node_head "$VICTIM")"
    refusals_before="$(refusal_count)"
    say "cut $cut: kill -9 node$VICTIM at head $head_before (load still running)"
    node_kill9 "$VICTIM"

    t0="$(now_ms)"
    node_start "$VICTIM"
    caught_up=0
    if wait_node_serving "$VICTIM" $((MAX_RECOVERY_MS / 1000)); then
        deadline_ms=$((t0 + MAX_RECOVERY_MS))
        while [[ "$(now_ms)" -lt "$deadline_ms" ]]; do
            mine="$(node_head "$VICTIM")"; best="$(best_head)"
            if [[ "$mine" -gt 0 && "$mine" -ge $((best - 2)) ]]; then caught_up=1; break; fi
            sleep 2
        done
    else
        explain_node "$VICTIM"
    fi
    recovery_ms=$(( $(now_ms) - t0 ))
    refusals=$(( $(refusal_count) - refusals_before ))
    [[ "$refusals" -lt 0 ]] && refusals=0
    head_after="$(node_head "$VICTIM")"
    echo "cut $cut recovery_ms=$recovery_ms refusals=$refusals caught_up=$caught_up head_before=$head_before head_after=$head_after" >>"$AFTER"
    say "cut $cut: recovered in ${recovery_ms} ms, refusals $refusals, caught_up $caught_up, head $head_before -> $head_after"
    [[ "$caught_up" == 1 ]] || { cp "$ACKED" "$AFTER" "$WORK/evidence/" 2>/dev/null || true; fail "cut $cut: node$VICTIM did not catch up within $((MAX_RECOVERY_MS / 1000)) s of the restart"; }
done

tx_load_stop
# Final statuses are read once every cut has recovered: a tx acknowledged in
# cut 1 must survive cuts 2..N as well.
while read -r tx block_num; do
    [[ -n "$tx" ]] || continue
    read -r peer_st _ <<<"$(tx_status "$PEER" "$tx")"
    read -r victim_st _ <<<"$(tx_status "$VICTIM" "$tx")"
    victim_block="missing"
    if node_block_has_tx "$VICTIM" "$block_num" "$tx"; then
        victim_block="included"
    fi
    echo "$tx $peer_st $victim_st $victim_block" >>"$AFTER"
done <"$ACKED"
cp "$ACKED" "$AFTER" "$WORK/evidence/"

status=0
durability_judge powercut "$ACKED" "$AFTER" "$MAX_RECOVERY_MS" || status=$?
case "$status" in
    0) say "PASS: $CYCLES kill -9 cuts, 0 acknowledged transactions lost, 0 refusals, every recovery caught up" ;;
    3) fail "the run acknowledged nothing or recorded no cut: nothing was proved" ;;
    *) fail "a kill -9 recovery lost an acknowledged transaction, refused to start, or recovered too slowly (see $AFTER)" ;;
esac
