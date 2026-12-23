#!/usr/bin/env bash
# One genesis recipe for both the ceremony and the nodes it authorizes.
# Optional sealed-start activation gate (#113):
#   PULSEVM_ACTIVATION_SIGNERS   comma-separated PUB_K1_/EOS public keys
#   PULSEVM_ACTIVATION_THRESHOLD integer threshold (required with signers)
build_migration_genesis() {
  local base="$1" output="$2" checkpoint="$3" schedule="$4" initial_key="$5"
  local signing_id="${PULSEVM_SIGNING_CHAIN_ID:-}"
  local act_signers="${PULSEVM_ACTIVATION_SIGNERS:-}"
  local act_threshold="${PULSEVM_ACTIVATION_THRESHOLD:-}"
  if [[ -n "$signing_id" && ! "$signing_id" =~ ^[[:xdigit:]]{64}$ ]]; then
    echo 'error: PULSEVM_SIGNING_CHAIN_ID must be 64 hexadecimal characters' >&2
    return 1
  fi
  if [[ -n "$act_signers" || -n "$act_threshold" ]]; then
    if [[ -z "$act_signers" || -z "$act_threshold" ]]; then
      echo 'error: PULSEVM_ACTIVATION_SIGNERS and PULSEVM_ACTIVATION_THRESHOLD must be set together' >&2
      return 1
    fi
    if [[ ! "$act_threshold" =~ ^[1-9][0-9]*$ ]]; then
      echo 'error: PULSEVM_ACTIVATION_THRESHOLD must be a positive integer' >&2
      return 1
    fi
  fi
  jq --arg checkpoint "$checkpoint" --arg schedule "$schedule" \
    --arg initial_key "$initial_key" --arg signing_id "$signing_id" \
    --arg act_signers "$act_signers" --arg act_threshold "$act_threshold" \
    '. + {migration_checkpoint_sha256: $checkpoint, migration_schedule_sha256: $schedule}
     | if $initial_key == "" then . else . + {initial_key: $initial_key} end
     | if $signing_id == "" then . else . + {chain_id: $signing_id} end
     | if $act_signers == "" then . else . + {
         activation_signers: ($act_signers | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))),
         activation_threshold: ($act_threshold | tonumber)
       } end' \
    "$base" > "$output"
}
