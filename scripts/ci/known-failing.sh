#!/usr/bin/env bash
# Known-failing gate. See scripts/ci/known-failing.txt for the list format.
#
#   known-failing.sh run <id> -- <cmd ...>   run cmd, apply the rule to its status
#   known-failing.sh is-listed <id>          exit 0 if <id> is listed
#   known-failing.sh judge <results.tsv>     apply the rule to recorded results
#                                            (lines: <id><TAB><exit-status>[<TAB>...])
#   known-failing.sh check-list              validate the list itself
#   known-failing.sh --self-test
#
# The rule: listed + failed -> pass with ::warning; listed + passed -> fail with
# ::error (delete the line, the bug is fixed); unlisted -> its own status.
# KNOWN_FAILING_LIST overrides the list path (the self-test uses it).
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
list_path() { printf "%s" "${KNOWN_FAILING_LIST:-$DIR/known-failing.txt}"; }

# Prints "<id> <issue>" for every entry; fails on a malformed line.
entries() {
    local LIST; LIST="$(list_path)"
    [[ -f "$LIST" ]] || { echo "known-failing: list not found: $LIST" >&2; return 2; }
    local n=0 line id issue rest
    while IFS= read -r line || [[ -n "$line" ]]; do
        n=$((n + 1))
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        read -r id issue rest <<<"$line"
        if [[ ! "$id" =~ ^[A-Za-z0-9_.:/-]+$ || ! "$issue" =~ ^#[0-9]+(§[0-9]+)?$ || -z "$rest" ]]; then
            echo "known-failing: $LIST:$n: expected '<id> #<issue> <reason>', got: $line" >&2
            return 2
        fi
        printf '%s %s\n' "$id" "$issue"
    done <"$LIST"
}

issue_of() { # $1=id; prints the issue, exit 1 when unlisted
    local all
    all="$(entries)" || return 2
    awk -v id="$1" '$1 == id { print $2; found = 1 } END { exit found ? 0 : 1 }' <<<"$all"
}

# Apply the rule to one result. Prints the annotation; returns the verdict.
verdict() { # $1=id $2=status
    local id="$1" status="$2" issue rc=0
    issue="$(issue_of "$id")" || rc=$?
    [[ "$rc" -le 1 ]] || return 2
    if [[ "$rc" == 1 ]]; then
        if [[ "$status" == 0 ]]; then
            echo "known-failing: $id passed"
            return 0
        fi
        echo "::error title=$id failed::$id exited $status"
        return 1
    fi
    if [[ "$status" == 0 ]]; then
        echo "::error title=$id now passes::$id is listed in scripts/ci/known-failing.txt as reproducing $issue but it passed. If $issue is fixed, delete its line so the gate enforces it from now on."
        return 1
    fi
    echo "::warning title=$id known failing ($issue)::$id failed (exit $status) as expected while $issue is open; not failing the job."
    return 0
}

cmd_run() {
    local id="${1:?id required}"
    shift
    [[ "${1:-}" == "--" ]] && shift
    [[ $# -gt 0 ]] || { echo "known-failing: run $id: no command" >&2; return 2; }
    local status=0
    "$@" || status=$?
    verdict "$id" "$status"
}

cmd_judge() {
    local file="${1:?results file required}" bad=0 id status _rest
    [[ -f "$file" ]] || { echo "known-failing: no results file $file" >&2; return 2; }
    while IFS=$'\t' read -r id status _rest || [[ -n "${id:-}" ]]; do
        [[ -n "${id:-}" && "${id:0:1}" != "#" ]] || continue
        [[ "$status" =~ ^[0-9]+$ ]] || { echo "known-failing: bad status for $id: $status" >&2; return 2; }
        verdict "$id" "$status" || bad=1
    done <"$file"
    return "$bad"
}

self_test() {
    local tmp out rc
    tmp="$(mktemp -d)"
    # A RETURN trap would fire as soon as any helper returns; clean up on exit.
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" EXIT
    cat >"$tmp/list" <<'EOF'
# comment
suite:open-bug   #1   reproduces an open bug

suite:section    #2§3 a sectioned issue
EOF
    export KNOWN_FAILING_LIST="$tmp/list"
    expect() { # $1=want-rc $2=desc rest=cmd
        local want="$1" desc="$2"; shift 2
        rc=0; out="$("$@" 2>&1)" || rc=$?
        if [[ "$rc" != "$want" ]]; then
            echo "self-test FAIL: $desc: exit $rc, want $want; output: $out" >&2
            exit 1
        fi
        echo "self-test ok: $desc (exit $rc)"
    }
    expect 0 "listed test that fails passes the job" cmd_run suite:open-bug -- false
    grep -q '::warning' <<<"$out" || { echo "self-test FAIL: no ::warning" >&2; exit 1; }
    expect 1 "listed test that passes fails the job (list cannot go stale)" cmd_run suite:open-bug -- true
    grep -q 'now passes' <<<"$out" || { echo "self-test FAIL: no stale-entry error" >&2; exit 1; }
    expect 1 "unlisted test that fails fails the job" cmd_run suite:other -- false
    expect 0 "unlisted test that passes passes" cmd_run suite:other -- true
    expect 0 "sectioned issue entries parse" cmd_run suite:section -- false
    expect 0 "is-listed finds an entry" issue_of suite:open-bug
    expect 1 "is-listed rejects an absent id" issue_of suite:absent
    printf 'hook:post-live/10-x\t0\nsuite:open-bug\t1\n' >"$tmp/ok.tsv"
    expect 0 "judge: clean results pass" cmd_judge "$tmp/ok.tsv"
    printf 'suite:open-bug\t0\n' >"$tmp/stale.tsv"
    expect 1 "judge: a listed result that passed fails" cmd_judge "$tmp/stale.tsv"
    printf 'suite:other\t3\n' >"$tmp/red.tsv"
    expect 1 "judge: an unlisted failure fails" cmd_judge "$tmp/red.tsv"
    printf 'suite:other\tabc\n' >"$tmp/bad.tsv"
    expect 2 "judge: an unparseable status is a usage error" cmd_judge "$tmp/bad.tsv"
    printf 'suite:no-issue   just a reason\n' >"$tmp/list"
    expect 2 "an entry without an issue reference is refused" entries
    printf 'suite:no-reason  #4\n' >"$tmp/list"
    expect 2 "an entry without a reason is refused" entries
    unset KNOWN_FAILING_LIST
    expect 0 "the committed list is well formed" entries
    echo "known-failing self-test passed"
}

case "${1:-}" in
    run) shift; cmd_run "$@" ;;
    is-listed) shift; issue_of "${1:?id required}" >/dev/null ;;
    judge) shift; cmd_judge "$@" ;;
    check-list) entries >/dev/null && echo "known-failing: list ok ($(list_path))" ;;
    --self-test|self-test) self_test ;;
    *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac
