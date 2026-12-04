#!/usr/bin/env bash
# Everything about the compat-and-timing checks that can be checked without a
# network: the scripts parse, shellcheck is clean where it is installed, and
# every verdict goes red on canned input built to be a regression. Run before
# the network jobs so a broken judge never gets to call a real run a pass.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS=(
    "$DIR/lib/compat-cluster.sh"
    "$DIR/upgrade-from-previous.sh"
    "$DIR/heartbeat-timing.sh"
    "$DIR/sidecar-damage.sh"
    "$DIR/expired-never-included.sh"
    "$DIR/self-test.sh"
)
for s in "${SCRIPTS[@]}"; do
    bash -n "$s"
    echo "syntax ok: ${s#"$DIR"/}"
done
python3 -I -m py_compile "$DIR/lib/compat_judge.py"
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -x -S warning "${SCRIPTS[@]}"
    echo "shellcheck ok (warnings and above)"
else
    echo "shellcheck not installed: skipped"
fi
python3 -I "$DIR/lib/compat_judge.py" self-test
for s in upgrade-from-previous heartbeat-timing sidecar-damage expired-never-included; do
    echo "== $s --self-test"
    "$DIR/$s.sh" --self-test
done
echo "compat-and-timing self-test passed"
