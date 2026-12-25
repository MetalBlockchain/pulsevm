#!/usr/bin/env bash
#
# Spin up a local PulseVM cluster with metal-network-runner, so a real node
# writes a real block_log we can replay against the Rust database.
#
# Prerequisites you must supply:
#   * METALGO_EXEC_PATH  — a compiled `metalgo` binary whose rpcchainvm
#     protocol version matches this VM's PLUGIN_VERSION (currently 43; see
#     crates/pulsevm_core/src/chain/config/mod.rs). A mismatch fails the
#     plugin handshake.
#   * PULSEVM_MIGRATION_CHECKPOINT (optional) — an Arena checkpoint emitted by
#     `xpr_import_check`. When set, every VM node restores this state instead
#     of authoring normal Arena genesis state. Also set
#     PULSEVM_LOCAL_CHECKPOINT_SHA256 to the checkpoint hash you derived
#     yourself (from your own Leap snapshot at H); the node refuses to
#     restore otherwise.
#   * PULSEVM_GENESIS_PATH (optional) — genesis JSON to use. Set this to
#     tools/xpr-chainbase-export/xpr-mainnet-genesis.json for XPR Mainnet.
#   * PULSEVM_GENESIS_INITIAL_KEY (optional) — overrides the migration
#     genesis initial key, which seeds the new chain's producer schedule.
#     Required for migration boots unless the genesis file already names a
#     key the producing nodes hold.
#   * go, protoc, and LLVM 22 (`LLVM_SYS_221_PREFIX`) for the plugin build.
#
# This script automates the deterministic setup (build + stage the plugin,
# install metal-network-runner, start the cluster from genesis.json), then runs
# the five-node RPC convergence/replay gate. Historical XPR replay remains a
# separate corpus-driven test because a local network does not contain XPR's
# historical block stream.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VM_ID="rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs"
BUILD_DIR="$REPO/build"
PLUGIN_DIR="${PULSEVM_PLUGIN_DIR:-$BUILD_DIR/plugins}"
NETWORK_RUNNER="${METAL_NETWORK_RUNNER_PATH:-$REPO/../metal-network-runner/bin/metal-network-runner}"
RUNNER_PORT="${METAL_NETWORK_RUNNER_PORT:-:8080}"
RUNNER_GATEWAY_PORT="${METAL_NETWORK_RUNNER_GATEWAY_PORT:-:8081}"
RUNNER_ENDPOINT="${METAL_NETWORK_RUNNER_ENDPOINT:-0.0.0.0$RUNNER_PORT}"
RUNNER_ROOT_DATA_DIR="${METAL_NETWORK_RUNNER_ROOT_DATA_DIR:-}"
RUNNER_REASSIGN_PORTS_IF_USED="${METAL_NETWORK_RUNNER_REASSIGN_PORTS_IF_USED:-false}"
MIGRATION_GENESIS=""
RUNNER_START_ARGS=()
RUNNER_SERVER_ARGS=()
RUNNER_NODE_BINARY_FLAG=""
GENESIS_PATH="${PULSEVM_GENESIS_PATH:-$REPO/genesis.json}"

# Logging for the VM travels in the per-chain config: MetalGo starts the plugin
# with a minimal environment, so a variable set here never reaches it.
add_vm_logging_config() { # $1=chain config json -> stdout
  local config="$1"
  if [[ -n "${PULSEVM_STATE_ROOT_LOG_EVERY:-}" ]]; then
    config="$(jq -c --argjson n "$PULSEVM_STATE_ROOT_LOG_EVERY" '. + {state_root_log_every: $n}' <<<"$config")"
  fi
  if [[ -n "${PULSEVM_LOG_LEVEL:-}" ]]; then
    config="$(jq -c --arg level "$PULSEVM_LOG_LEVEL" '. + {log_level: $level}' <<<"$config")"
  fi
  # How far behind a node must be before it state-syncs rather than fetching the
  # missing blocks. The default (1024) is right for a real network; a test
  # network lowers it so both paths can be exercised in minutes.
  if [[ -n "${PULSEVM_STATE_SYNC_MIN_BLOCKS_BEHIND:-}" ]]; then
    config="$(jq -c --argjson n "$PULSEVM_STATE_SYNC_MIN_BLOCKS_BEHIND" '. + {state_sync_min_blocks_behind: $n}' <<<"$config")"
  fi
  # How often an idle chain builds an empty block (ms). The production default is
  # 5000; a test that judges "did the peers make a block in this 3 s window" needs
  # a chain that makes one far more often than that, or an idle healthy chain
  # looks stalled.
  if [[ -n "${PULSEVM_EMPTY_BLOCK_INTERVAL_MS:-}" ]]; then
    config="$(jq -c --argjson n "$PULSEVM_EMPTY_BLOCK_INTERVAL_MS" '. + {empty_block_interval_ms: $n}' <<<"$config")"
  fi
  # How often a state summary is built (every N blocks, at heights every validator
  # shares) and how old one must be to be offered. Production default is 4096; a
  # test network lowers it so a node that falls behind can state-sync in minutes.
  if [[ -n "${PULSEVM_STATE_SUMMARY_INTERVAL:-}" ]]; then
    config="$(jq -c --argjson n "$PULSEVM_STATE_SUMMARY_INTERVAL" '. + {state_summary_interval: $n}' <<<"$config")"
  fi
  if [[ -n "${PULSEVM_STATE_SUMMARY_MIN_AGE:-}" ]]; then
    config="$(jq -c --argjson n "$PULSEVM_STATE_SUMMARY_MIN_AGE" '. + {state_summary_min_age: $n}' <<<"$config")"
  fi
  printf '%s' "$config"
}

if [[ -n "$RUNNER_ROOT_DATA_DIR" ]]; then
  RUNNER_START_ARGS+=(--root-data-dir "$RUNNER_ROOT_DATA_DIR")
fi
if [[ "$RUNNER_REASSIGN_PORTS_IF_USED" == "true" ]]; then
  RUNNER_START_ARGS+=(--reassign-ports-if-used)
fi
# MetalGo's default database (leveldb) writes without fsync, while this VM
# fsyncs every accepted block. After a power loss the host's proposervm index
# can then be BEHIND the VM, and MetalGo refuses to start ("proposervm height
# index should never be lower than the inner height index"). pebbledb syncs each
# write, and proposervm persists its own index before the VM accepts, so the host
# can never fall behind. See docs/xpr-cutover-operations.md, "Power loss".
NODE_COUNT="${PULSEVM_NODE_COUNT:-5}"
NODE_DB_TYPE="${PULSEVM_NODE_DB_TYPE:-pebbledb}"
if [[ "$NODE_COUNT" -gt 5 ]]; then
  # MetalGo's default peer-list gossip sends 15 validator IPs per round with a
  # 60 s bloom-filter reset and a 10 s per-IP inbound upgrade cooldown on
  # loopback. On a 21-node local cluster, three defaults also cause spurious
  # peer drops during the sequential subnet-creation restart and on
  # oversubscribed 4-vCPU runners:
  #   - benchlist-duration (15m default) keeps any restarting peer marked
  #     disconnected on ALL chains via ChainRouter.benched when P/C/X gossip or
  #     queries time out during the ~22s rolling restart. In unequal weights a
  #     single benched 25%-stake node prevents StartupTracker from reaching 75%,
  #     and in equal weights 3 startup-benched peers plus 3 SIGSTOPped peers in
  #     silent3 drop connected stake to 15/21 (71.4% < 75% AlphaConfidence/K).
  #     A 20s bench duration still lets stop/silent3/silent4/heavy observe
  #     benching while clearing startup-induced benches well before bootstrap
  #     timeouts or scenarios.
  #   - network-ping-frequency (22.5s vs 30s ping-pong timeout) leaves only one
  #     ping per timeout window; 5s avoids spurious read-deadline disconnects.
  #   - throttler-inbound-cpu-validator-alloc defaults to NumCPU (4 on CI
  #     runners), which gives each of 21 validators 0.19 cores and stalls
  #     readMessages past the 30s socket deadline under startup burst load.
  GLOBAL_NODE_CONFIG="$(jq -cn --arg db "$NODE_DB_TYPE" --argjson ips "$((NODE_COUNT + 4))" --argjson cpu "$((NODE_COUNT * 2))" \
    '{"db-type":$db,"network-peer-list-num-validator-ips":$ips,"network-peer-list-bloom-reset-frequency":"5s","network-inbound-connection-throttling-cooldown":"0s","network-ping-frequency":"5s","benchlist-duration":"20s","throttler-inbound-cpu-validator-alloc":$cpu,"throttler-inbound-bandwidth-refill-rate":67108864,"throttler-inbound-bandwidth-max-burst-size":4194304}')"
else
  # Raise MetalGo's default 512 KiB/s inbound bandwidth throttler on local
  # multi-node test clusters so 512 MiB state sync transfers over AppRequest
  # do not take 1,024 seconds and time out summary retention windows.
  GLOBAL_NODE_CONFIG="$(jq -cn --arg db "$NODE_DB_TYPE" \
    '{"db-type":$db,"throttler-inbound-bandwidth-refill-rate":67108864,"throttler-inbound-bandwidth-max-burst-size":4194304}')"
fi
RUNNER_START_ARGS+=(--global-node-config "$GLOBAL_NODE_CONFIG")
# Space-separated extra flags appended to `control start` (e.g.
# "--dynamic-ports" for shared hosts). Empty by default; no behavior change.
if [[ -n "${PULSEVM_RUNNER_START_EXTRA_ARGS:-}" ]]; then
  # shellcheck disable=SC2206
  RUNNER_START_ARGS+=(${PULSEVM_RUNNER_START_EXTRA_ARGS})
fi

if [[ -z "${METALGO_EXEC_PATH:-}" || ! -x "${METALGO_EXEC_PATH:-}" ]]; then
  echo "error: set METALGO_EXEC_PATH to a metalgo binary (rpcchainvm protocol 43)." >&2
  echo "       releases: https://github.com/MetalBlockchain/metalgo/releases" >&2
  exit 1
fi

echo "==> Building the PulseVM plugin (release)"
( cd "$REPO" && cargo build --release -p pulsevm )

echo "==> Staging the plugin as $VM_ID"
mkdir -p "$PLUGIN_DIR"
cp "$REPO/target/release/pulsevm" "$PLUGIN_DIR/$VM_ID"
chmod +x "$PLUGIN_DIR/$VM_ID"

echo "==> Locating metal-network-runner"
if [[ ! -x "$NETWORK_RUNNER" ]]; then
  if command -v metal-network-runner >/dev/null 2>&1; then
    NETWORK_RUNNER="$(command -v metal-network-runner)"
  else
    go install github.com/MetalBlockchain/metal-network-runner@latest
    NETWORK_RUNNER="$(go env GOPATH)/bin/metal-network-runner"
  fi
fi

# Metal Network Runner renamed the node-binary option while retaining
# compatibility with MetalGo. Accept both CLI generations so the migration
# harness does not depend on a particular runner release.
RUNNER_START_HELP="$("$NETWORK_RUNNER" control start --help 2>&1)"
if grep -q -- '--metalgo-path' <<<"$RUNNER_START_HELP"; then
  RUNNER_NODE_BINARY_FLAG="--metalgo-path"
elif grep -q -- '--avalanchego-path' <<<"$RUNNER_START_HELP"; then
  RUNNER_NODE_BINARY_FLAG="--avalanchego-path"
else
  echo "error: metal-network-runner exposes no supported node-binary flag." >&2
  exit 1
fi

RUNNER_SERVER_ARGS=(--log-level info --port="$RUNNER_PORT")
RUNNER_SERVER_HELP="$("$NETWORK_RUNNER" server --help 2>&1)"
if grep -q -- '--disable-grpc-gateway' <<<"$RUNNER_SERVER_HELP"; then
  # The validation harness uses the native gRPC control endpoint. Disabling the
  # unused gateway also avoids runner versions that incorrectly prepend
  # "localhost" to an already host-qualified loopback listener.
  RUNNER_SERVER_ARGS+=(--disable-grpc-gateway)
else
  RUNNER_SERVER_ARGS+=(--grpc-gateway-port="$RUNNER_GATEWAY_PORT")
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "error: jq is required to construct the runner chain configuration." >&2
  exit 1
fi
PRODUCER_NAME="${PULSEVM_PRODUCER_NAME:-pulse}"
PRODUCER_KEY="${PULSEVM_PRODUCER_KEY:-PVT_K1_2pjSqJxTbRHq8h8aHHTux81Ypscb36Q2syB8UJbZcUmxbfZdnT}"
SYSTEM_ACCOUNT="${PULSEVM_SYSTEM_ACCOUNT:-pulse}"
NATIVE_SYSTEM_CONTRACT="${PULSEVM_NATIVE_SYSTEM_CONTRACT:-true}"
if [[ ! -f "$GENESIS_PATH" ]]; then
  echo "error: genesis does not exist: $GENESIS_PATH" >&2
  exit 1
fi
case "$NATIVE_SYSTEM_CONTRACT" in
  true|false) ;;
  *)
    echo "error: PULSEVM_NATIVE_SYSTEM_CONTRACT must be true or false" >&2
    exit 1
    ;;
esac
# Always pass a node config. Without this field, metal-network-runner sends an
# empty config to the VM on clean (non-migration) starts, which fails before
# controller initialization with an opaque JSON EOF error.
CHAIN_CONFIG="$(jq -cn \
  --arg system_account "$SYSTEM_ACCOUNT" \
  --argjson native_system_contract "$NATIVE_SYSTEM_CONTRACT" \
  --arg producer_name "$PRODUCER_NAME" \
  --arg producer_key "$PRODUCER_KEY" \
  '{system_account: $system_account, native_system_contract: $native_system_contract, producer_name: $producer_name, producer_key: $producer_key}')"
CHAIN_CONFIG="$(add_vm_logging_config "$CHAIN_CONFIG")"
BLOCKCHAIN_SPECS="$(jq -cn \
  --arg genesis "$GENESIS_PATH" \
  --arg chain_config "$CHAIN_CONFIG" \
  '[{vm_name: "pulsevm", genesis: $genesis, chain_config: $chain_config}]')"
if [[ -n "${PULSEVM_MIGRATION_CHECKPOINT:-}" ]]; then
  if [[ ! -f "$PULSEVM_MIGRATION_CHECKPOINT" ]]; then
    echo "error: PULSEVM_MIGRATION_CHECKPOINT does not exist: $PULSEVM_MIGRATION_CHECKPOINT" >&2
    exit 1
  fi
  MIGRATION_MANIFEST="${PULSEVM_MIGRATION_MANIFEST:-${PULSEVM_MIGRATION_CHECKPOINT}.manifest.json}"
  if [[ ! -f "$MIGRATION_MANIFEST" ]]; then
    echo "error: migration manifest does not exist: $MIGRATION_MANIFEST" >&2
    exit 1
  fi
  # The node refuses a migration restore unless the operator supplies the
  # checkpoint hash it derived itself (from its own Leap snapshot at H, via
  # xpr_import_check --leap-snapshot), independent of the delivered bundle.
  if [[ -z "${PULSEVM_LOCAL_CHECKPOINT_SHA256:-}" ]]; then
    echo "error: PULSEVM_LOCAL_CHECKPOINT_SHA256 is required: the checkpoint hash you derived yourself" >&2
    exit 1
  fi
  # The committee is pinned by the published source schedule hash, a fact from
  # outside the bundle. The genesis creator supplies it (see
  # xpr_snapshot_schedule); the node refuses a restore without it.
  if [[ -z "${PULSEVM_SCHEDULE_SHA256:-}" ]]; then
    echo "error: PULSEVM_SCHEDULE_SHA256 is required: the published hash of the source chain's active schedule" >&2
    exit 1
  fi
  CHECKPOINT_SHA256="$(jq -er '.checkpoint_sha256 | select(type == "string" and test("^[[:xdigit:]]{64}$"))' "$MIGRATION_MANIFEST")"
  MIGRATION_GENESIS="$(mktemp "${TMPDIR:-/tmp}/pulsevm-xpr-migration-genesis.XXXXXX")"
  # A migration restore starts a new producer schedule seeded from the
  # migration genesis initial key. PULSEVM_GENESIS_INITIAL_KEY overrides that
  # key (e.g. with the source fixture's key for rehearsals, or the real
  # producer key in a migration ceremony): without it the schedule names a
  # key no node holds and every build fails closed at the signing gate.
  source "$REPO/scripts/lib/migration-genesis.sh"
  build_migration_genesis "$GENESIS_PATH" "$MIGRATION_GENESIS" \
    "$CHECKPOINT_SHA256" "$PULSEVM_SCHEDULE_SHA256" "${PULSEVM_GENESIS_INITIAL_KEY:-}"
  # This development key corresponds to genesis.json's initial_key. Override it
  # for a real producer deployment; it is part of the node-local VM config.
  CHAIN_CONFIG="$(jq -cn \
    --arg checkpoint "$PULSEVM_MIGRATION_CHECKPOINT" \
    --arg manifest "$MIGRATION_MANIFEST" \
    --arg local_sha "$PULSEVM_LOCAL_CHECKPOINT_SHA256" \
    --arg producer_key "$PRODUCER_KEY" \
    --arg producer_name "$PRODUCER_NAME" \
    --arg system_account "$SYSTEM_ACCOUNT" \
    --argjson native_system_contract "$NATIVE_SYSTEM_CONTRACT" \
    --arg activation_cert "${PULSEVM_ACTIVATION_CERTIFICATE:-}" \
    '{system_account: $system_account, native_system_contract: $native_system_contract, producer_name: $producer_name, producer_key: $producer_key, migration_checkpoint: $checkpoint, migration_manifest: $manifest, migration_local_checkpoint_sha256: $local_sha}
     | if $activation_cert == "" then . else . + {migration_activation_certificate: $activation_cert} end')"
  CHAIN_CONFIG="$(add_vm_logging_config "$CHAIN_CONFIG")"
  BLOCKCHAIN_SPECS="$(jq -cn \
    --arg genesis "$MIGRATION_GENESIS" \
    --arg chain_config "$CHAIN_CONFIG" \
    '[{vm_name: "pulsevm", genesis: $genesis, chain_config: $chain_config, blockchain_alias: "pulse-xpr-migration"}]')"
  echo "==> Configured all VM nodes to restore $PULSEVM_MIGRATION_CHECKPOINT"
  echo "==> Generated migration-specific genesis committed to $CHECKPOINT_SHA256"
fi

if [[ -n "${PULSEVM_UPGRADE_PATH:-}" ]]; then
  [[ -f "$PULSEVM_UPGRADE_PATH" ]] || { echo "error: PULSEVM_UPGRADE_PATH is not a file" >&2; exit 1; }
  BLOCKCHAIN_SPECS="$(jq -c --arg upgrade "$PULSEVM_UPGRADE_PATH" 'map(. + {network_upgrade: $upgrade})' <<<"$BLOCKCHAIN_SPECS")"
fi

echo "==> Starting metal-network-runner server (background)"
"$NETWORK_RUNNER" server "${RUNNER_SERVER_ARGS[@]}" &
ANR_PID=$!
trap 'rm -f -- "$MIGRATION_GENESIS"; kill $ANR_PID 2>/dev/null || true' EXIT
sleep 3

echo "==> Launching a $NODE_COUNT-node cluster running PulseVM"
"$NETWORK_RUNNER" control start --log-level info \
  --endpoint="$RUNNER_ENDPOINT" \
  --number-of-nodes="$NODE_COUNT" \
  "$RUNNER_NODE_BINARY_FLAG" "$METALGO_EXEC_PATH" \
  --plugin-dir "$PLUGIN_DIR" \
  "${RUNNER_START_ARGS[@]}" \
  --blockchain-specs "$BLOCKCHAIN_SPECS"

echo
if [[ "${PULSEVM_VERIFY_FIVE_NODE:-true}" == "true" ]]; then
  echo "==> Verifying all $NODE_COUNT custom-chain RPCs and replaying the common head"
  verified=0
  for verify_attempt in 1 2 3 4 5; do
    if PULSEVM_FIVE_NODE_REPORT="${PULSEVM_FIVE_NODE_REPORT:-$BUILD_DIR/five-node-replay.json}" \
      PULSEVM_EXPECTED_NODES="$NODE_COUNT" \
      "$REPO/scripts/verify-five-node-replay.sh" \
      "$RUNNER_ENDPOINT"; then
      verified=1
      break
    fi
    echo "verify attempt $verify_attempt did not agree; retrying"
    sleep 2
  done
  [[ "$verified" == 1 ]] || exit 1
else
  echo "Cluster starting; node-count verification disabled (PULSEVM_VERIFY_FIVE_NODE=false)."
fi
echo
echo "The live gate proves five nodes independently decode and converge on one"
echo "PulseVM head. The block_log written by this local network is not an XPR"
echo "historical corpus. Full historical replay uses the ignored replay_testnet_blocks"
echo "test and JSON get_block fixtures fetched by scripts/fetch-blocks.sh:"
echo
echo "  PULSEVM_RPC_BLOCKS_DIR=/tmp/xpr-blocks \\"
echo "    cargo test -p pulsevm_core replay_testnet_blocks -- --ignored --nocapture"
echo
echo "An imported checkpoint starts the new Arena chain at its migration boundary;"
echo "full XPR historical parity additionally requires a captured block corpus and"
echo "system-contract replay validation."
wait $ANR_PID
