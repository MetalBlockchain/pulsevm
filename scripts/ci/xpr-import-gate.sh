#!/usr/bin/env bash
# Run the regression for the sidecar action-sequence invariant (#101).
set -euo pipefail

cargo test --locked -p pulsevm_database --lib -- \
    xpr_import::tests::refuses_sidecar_recv_sequences_that_exceed_global_action_sequence \
    --exact
