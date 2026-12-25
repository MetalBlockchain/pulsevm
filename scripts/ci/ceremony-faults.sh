#!/usr/bin/env bash
# Ceremony fault scenarios (PKG-5): partition / abort / return / rollback.
#
#   ceremony-faults.sh --self-test
#       The parts that need no node: ceremony_judge's self-test, then the
#       #113 split-brain record (Paul: 33 user transactions accepted on the
#       old chain after H) fed through the judge under the known-failing
#       id ceremony-faults:b06-partition, proving the B06 rule goes red on
#       the real recorded failure and that the gate flips the day it stops.
#
#   CEREMONY_RECORD_JSON=<path> ceremony-faults.sh --judge-record
#       Judge a record emitted by a live rig against every row.
#
#   ceremony-faults.sh --live
#       Run contracts/cutover/test-ceremony-faults.sh (N=5 Leap producers,
#       real producer_api pauses, real voters, Python coordinator, docker
#       network partition), then judge its record: G01 and B16 must pass,
#       B06 is judged through the known-failing gate (#113) so the gate
#       flips the day the split-brain fix lands.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JUDGE="$DIR/lib/ceremony_judge.py"

fail() { echo "ceremony-faults: FAIL: $*" >&2; exit 1; }

self_test() {
    python3 -I "$JUDGE" --self-test

    local work record
    work="$(mktemp -d /tmp/ceremony-faults-selftest.XXXXXX)"
    # EXIT, not RETURN: a RETURN trap fires on nested function returns too.
    # shellcheck disable=SC2064
    trap "rm -rf '$work'" EXIT
    record="$work/split-brain.json"
    # Paul's #113 observation as a judge record: quorum 4/5, voter 5 cut off
    # from the coordinator and its peers before chain creation, and 33 user
    # transactions still landed on Leap above H after a successor block.
    python3 -I - "$record" <<'PYEOF'
import json, sys
json.dump({
    "partition": {
        "leap_user_tx_above_h_after_successor": 33,
        "successor_tx_before_certificate": 0,
        "old_head": 500,
        "p_agreed": 500,
        "latched_alarm_raised": False,
    }
}, open(sys.argv[1], "w"))
PYEOF
    "$DIR/known-failing.sh" run ceremony-faults:b06-partition -- \
        python3 -I "$JUDGE" "$record" --require=B06 \
        || fail "B06 known-failing gate misjudged the #113 split-brain record"

    # The same shape with zero post-H transactions must PASS unlisted-style:
    # run the judge directly so a passing record is proven acceptable.
    python3 -I - "$record" <<'PYEOF'
import json, sys
rec = json.load(open(sys.argv[1]))
rec["partition"]["leap_user_tx_above_h_after_successor"] = 0
json.dump(rec, open(sys.argv[1], "w"))
PYEOF
    python3 -I "$JUDGE" "$record" --require=B06 >/dev/null \
        || fail "B06 judge rejected a record with no post-H Leap transactions"
    echo "ceremony-faults self-test: PASS"
}

case "${1:-}" in
    --self-test) self_test ;;
    --judge-record)
        [[ -n "${CEREMONY_RECORD_JSON:-}" && -f "${CEREMONY_RECORD_JSON:-}" ]] \
            || fail "--judge-record needs CEREMONY_RECORD_JSON pointing at a record file"
        # Judge exactly the rows whose sections the record carries; a rig
        # record (G01/B06/B16) must not fail on rows it never claimed.
        # Sections with no row of their own are ignored here, never passed.
        require_rows="$(python3 -I - "$CEREMONY_RECORD_JSON" <<'PYEOF'
import json, sys
record = json.load(open(sys.argv[1]))
sections = {"source_pin": "B09", "format1_marker": "B13",
            "operator_order": "G01", "partition": "B06",
            "abort_return": "B16", "rollback": "B04",
            "multikey": "B07", "timing": "B08"}
print(",".join(row for section, row in sections.items() if section in record))
PYEOF
)" || fail "--judge-record: cannot read $CEREMONY_RECORD_JSON"
        [[ -n "$require_rows" ]] \
            || fail "--judge-record: record carries no judgeable section"
        exec python3 -I "$JUDGE" "$CEREMONY_RECORD_JSON" --require="$require_rows"
        ;;
    --live)
        repo_root="$(cd "$DIR/../.." && pwd)"
        record="${CEREMONY_RECORD_JSON:-$(mktemp /tmp/ceremony-record.XXXXXX.json)}"
        CEREMONY_RECORD_JSON="$record" bash "$repo_root/contracts/cutover/test-ceremony-faults.sh" \
            || fail "live ceremony rig failed (record: $record)"
        [[ -s "$record" ]] || fail "rig produced no judge record at $record"
        python3 -I "$JUDGE" "$record" --require=G01,B16 \
            || fail "G01/B16 judged red on the live record $record"
        "$DIR/known-failing.sh" run ceremony-faults:b06-partition -- \
            python3 -I "$JUDGE" "$record" --require=B06 \
            || fail "B06 known-failing gate misjudged the live record $record"
        echo "ceremony-faults --live: PASS (record $record)"
        ;;
    *)
        echo "usage: $0 --self-test | --judge-record | --live" >&2
        exit 2
        ;;
esac
