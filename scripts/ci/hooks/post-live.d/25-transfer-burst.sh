#!/usr/bin/env bash
set -euo pipefail
exec "${REPO_ROOT:?run-handover hook is missing REPO_ROOT}/scripts/ci/postcut-transfer-burst.sh"
