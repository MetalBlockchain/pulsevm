#!/usr/bin/env bash
# Validate the open-regression list and reject duplicate ids.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
runner="$repo/scripts/ci/known-failing.sh"
list="${KNOWN_FAILING_LIST:-$repo/scripts/ci/known-failing.txt}"

"$runner" check-list >/dev/null
python3 -I - "$list" <<'PY'
import sys

seen = set()
for number, line in enumerate(open(sys.argv[1]), 1):
    text = line.strip()
    if not text or text.startswith("#"):
        continue
    case = text.split(None, 1)[0]
    if case in seen:
        print(f"known-failing: duplicate test id at line {number}: {case}", file=sys.stderr)
        raise SystemExit(1)
    seen.add(case)
print(f"known-failing: {len(seen)} unique entries")
PY
python3 -I "$repo/scripts/ci/lib/post_cut_judge.py" --self-test >/dev/null
