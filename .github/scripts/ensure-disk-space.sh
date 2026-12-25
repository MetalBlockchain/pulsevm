#!/usr/bin/env bash
# ensure-disk-space.sh MIN_FREE_GB
#
# Delete the hosted runner's unused toolchains only when / has less than
# MIN_FREE_GB free. On the current ubuntu-24.04 image / is 145 GB with well over
# 70 GB free, and the cutover run peaks at about 10 GB of its own, so the delete
# (2-4 minutes of `rm -rf`, serially) was paid on every run for room no job used.
# If an image change or a larger job ever leaves too little room, the same
# directories are removed as before, in parallel, and the step says so.
#
# The free-space floor the jobs care about is the rehearsal's own (12% free,
# about 17 GB on this disk, checked by run-handover.sh before it starts); pick
# MIN_FREE_GB as that floor plus what the job writes.
set -euo pipefail

min_gb="${1:?usage: ensure-disk-space.sh MIN_FREE_GB}"
[[ "$min_gb" =~ ^[0-9]+$ ]] || { echo "MIN_FREE_GB must be a whole number" >&2; exit 2; }

free_gb() { df -BG --output=avail / | tail -1 | tr -dc '0-9'; }

df -h /
before="$(free_gb)"
if (( before >= min_gb )); then
  echo "disk: ${before} GB free on /, need ${min_gb} GB: nothing to delete"
  exit 0
fi

echo "::notice::disk: ${before} GB free on /, need ${min_gb} GB: deleting unused toolchains"
pids=()
for dir in /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/share/boost "${AGENT_TOOLSDIRECTORY:-}"; do
  [[ -n "$dir" && -e "$dir" ]] || continue
  sudo rm -rf "$dir" &
  pids+=("$!")
done
sudo docker image prune -af >/dev/null 2>&1 &
pids+=("$!")
for pid in "${pids[@]}"; do wait "$pid" || true; done

after="$(free_gb)"
df -h /
if (( after < min_gb )); then
  # Not fatal here: run-handover.sh and the nodes enforce their own floor and
  # fail with the real cause. This makes the shortfall visible up front.
  echo "::warning::disk: only ${after} GB free on / after cleanup, wanted ${min_gb} GB"
fi
