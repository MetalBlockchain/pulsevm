#!/usr/bin/env bash
# B08 pause->LIVE timing: budget 189 s (3x Paul's 62.9 s; a hosted 4-core CI
# runner measures 112-122 s for the same ceremony), judged by
# scripts/ci/lib/ceremony_judge.py.
#
#   ceremony-timing.sh <timestamped-handover-log>
#       run-handover.sh emits NO timestamps itself (verified: its pause line
#       "handover: producer paused; network frozen at P=..." and its
#       "handover: LIVE: ..." line are bare). cutover-e2e.yml therefore
#       prefixes every line with epoch seconds via a python3 prefixer while
#       teeing the log; that epoch-prefixed stream is the real format this
#       parser consumes (an ISO-8601 prefix is also accepted). The pause
#       line is "producer paused; network frozen at P=" and the LIVE line
#       is "handover: LIVE:" after H+1 continuity is confirmed (override
#       with CEREMONY_LIVE_PATTERN). Post-live hooks do not extend the B08 window.
#       Prints the measured seconds and writes a judge record
#       (<log>.timing.json); also appends to GITHUB_STEP_SUMMARY when set.
#
#   ceremony-timing.sh --self-test
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JUDGE="$DIR/lib/ceremony_judge.py"

fail() { echo "ceremony-timing: FAIL: $*" >&2; exit 1; }

measure() { # $1=log -> prints record path on stdout
    local log="$1" record="$1.timing.json"
    python3 -I - "$log" "$record" "${CEREMONY_LIVE_PATTERN:-handover: LIVE:}" <<'PYEOF'
import datetime, json, sys
log_path, record_path, live_pattern = sys.argv[1:4]
def stamp(line):
    head = line.split(None, 1)
    if not head:
        return None
    try:
        return float(head[0])
    except ValueError:
        pass
    try:
        return datetime.datetime.fromisoformat(head[0].rstrip("Z")).timestamp()
    except ValueError:
        return None
pause_at = live_at = None
for line in open(log_path):
    t = stamp(line)
    if t is None:
        continue
    if pause_at is None and "producer paused; network frozen at P=" in line:
        pause_at = t
    if live_pattern in line:
        live_at = t
        break
if pause_at is None:
    sys.exit("no timestamped pause line ('producer paused; network frozen at P=') in log")
if live_at is None:
    sys.exit(f"no timestamped LIVE line ({live_pattern!r}) in log")
if live_at < pause_at:
    sys.exit("LIVE timestamp precedes the pause timestamp")
json.dump({"timing": {"pause_to_live_secs": round(live_at - pause_at, 3)}},
          open(record_path, "w"))
print(record_path)
PYEOF
}

judge_log() { # $1=log
    local record secs
    record="$(measure "$1")" || fail "could not measure pause->LIVE in $1"
    secs="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["timing"]["pause_to_live_secs"])' "$record")"
    echo "ceremony-timing: pause->LIVE ${secs}s (budget 189s = 3x Paul's 62.9s; hosted CI 112-122s)"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        echo "pause->LIVE: ${secs}s (budget 189s = 3x Paul's 62.9s; hosted CI 112-122s)" >>"$GITHUB_STEP_SUMMARY"
    fi
    python3 -I "$JUDGE" "$record" --require=B08 >/dev/null \
        || fail "pause->LIVE ${secs}s exceeds the 189s budget (B08)"
    echo "ceremony-timing: PASS"
}

self_test() {
    local work
    work="$(mktemp -d /tmp/ceremony-timing-selftest.XXXXXX)"
    # EXIT, not RETURN: a RETURN trap fires on every nested function return
    # (measure/judge_log) and would delete the work dir mid-test.
    # shellcheck disable=SC2064
    trap "rm -rf '$work'" EXIT
    # Real format: epoch prefix added by cutover-e2e.yml's python prefixer
    # around run-handover.sh's exact pause/LIVE line shapes.
    cat >"$work/good.log" <<'EOF'
1765000000.000 handover: producer paused; network frozen at P=500 (snapshot holds exact H=480)
1765000062.900 handover: LIVE: successor produced H+1=481 on parent abc
EOF
    judge_log "$work/good.log" >"$work/good.out" 2>&1 \
        || fail "self-test: good log was rejected: $(cat "$work/good.out")"
    grep -q "pause->LIVE 62.9s" "$work/good.out" \
        || fail "self-test: good log not measured at 62.9s: $(cat "$work/good.out")"
    cat >"$work/slow.log" <<'EOF'
1000.0 handover: producer paused; network frozen at P=500 (snapshot holds exact H=480)
1200.0 handover: LIVE: successor produced H+1=501 on parent abc
EOF
    # Subprocess: judge_log's fail() exits, which an in-process if cannot catch.
    if bash "${BASH_SOURCE[0]}" "$work/slow.log" >"$work/slow.out" 2>&1; then
        fail "self-test: a 200s pause->LIVE was accepted"
    fi
    grep -q "exceeds the 189s budget" "$work/slow.out" \
        || fail "self-test: slow log failed for the wrong reason: $(cat "$work/slow.out")"
    # A hosted-runner measurement just under the old 126 s budget is accepted
    # but still reported, so the CI margin is visible instead of silent.
    cat >"$work/ci-slow.log" <<'EOF'
1765000000.000 handover: producer paused; network frozen at P=500 (snapshot holds exact H=480)
1765000122.400 handover: LIVE: successor produced H+1=481 on parent abc
EOF
    judge_log "$work/ci-slow.log" >"$work/ci-slow.out" 2>&1 \
        || fail "self-test: a hosted-runner 122.4 s measurement was rejected: $(cat "$work/ci-slow.out")"
    grep -q "pause->LIVE 122.4s" "$work/ci-slow.out" \
        || fail "self-test: hosted-runner measurement not reported: $(cat "$work/ci-slow.out")"
    cat >"$work/unstamped.log" <<'EOF'
handover: producer paused; network frozen at P=500 (snapshot holds exact H=480)
handover: PASS
EOF
    if bash "${BASH_SOURCE[0]}" "$work/unstamped.log" >"$work/unstamped.out" 2>&1; then
        fail "self-test: an unstamped log was accepted"
    fi
    echo "ceremony-timing self-test: PASS"
}

case "${1:-}" in
    --self-test) self_test ;;
    "") echo "usage: $0 --self-test | <timestamped-handover-log>" >&2; exit 2 ;;
    *) [[ -f "$1" ]] || fail "log not found: $1"; judge_log "$1" ;;
esac
