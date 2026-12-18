# Operating ICM (cross-chain messaging) on PulseVM

This guide is for operators running a PulseVM chain that needs Avalanche
Interchain Messaging (ICM, formerly Warp). It covers what the feature needs from
the node, how to bring it up on a local network and on a testnet, how to verify
it works, and what to watch.

For the protocol and wire format, see
[cross-chain-messaging.md](./cross-chain-messaging.md).

---

## 1. What ICM needs from the node

PulseVM does not hold the validator's BLS secret key and does not speak the
ACP-118 peer-to-peer protocol itself. It uses three services that MetalGo serves
on the address given at `Initialize` (`server_addr`):

| Service | Used for |
|---|---|
| `warp.Signer` | Sign an unsigned message with this node's BLS key |
| `warp.Aggregator` | Collect signatures from the subnet's validators until a quorum has signed |
| `validatorstate.ValidatorState` | Resolve a chain to its subnet and fetch the canonical warp validator set at a P-chain height |

**The node must serve `warp.Aggregator`.** That service is added by
[MetalBlockchain/metalgo#78](https://github.com/MetalBlockchain/metalgo/pull/78).
A stock MetalGo release does not have it, and a node without it fails
aggregation with `unknown service warp.Aggregator`.

The plugin and the node must also agree on the rpcchainvm protocol version.
PulseVM declares `PLUGIN_VERSION = 45`, which pairs with MetalGo v1.14.2.

### What each node needs

- A **BLS signing key**. MetalGo supplies the public key at `Initialize`; the
  secret key stays inside the node. A node without a key can still verify
  inbound messages but cannot sign or answer ACP-118 requests.
- **Peers that answer ACP-118.** Aggregation asks the subnet's validators to
  sign. Every validator that should contribute must run a node that answers
  ACP-118 signature requests — PulseVM does this itself (see §4), and MetalGo's
  P-Chain does too.
- **A P-chain height.** Verification resolves the source subnet's validator set
  at the block's P-chain height, which MetalGo supplies in
  `BuildBlockRequest` / `BlockVerifyRequest`. Two nodes verifying the same block
  therefore agree even if their P-chain tips differ.

---

## 2. Local network

### Option A — Docker Compose (recommended for a first look)

The repository's Compose stack runs a Metal Network Runner, five MetalGo
validators with the current PulseVM source, Elasticsearch, Hyperion, and the
Bloks explorer. See [docker-localnet.md](./docker-localnet.md) for the full
setup.

The stack pins MetalGo to `v1.14.2-tahoe`, which does **not** include
`warp.Aggregator`. To exercise ICM locally you need a MetalGo built from
[PR #78](https://github.com/MetalBlockchain/metalgo/pull/78):

```sh
git clone https://github.com/blasrodri/metalgo.git
cd metalgo
git checkout feat/l1-warp-aggregator
./scripts/build.sh          # produces build/metalgo
```

The Compose stack downloads MetalGo from a release tarball in
`docker/localnet/network-runner.Dockerfile` (`ARG METALGO_VERSION=v1.14.2-tahoe`).
To use the binary you built, replace that download stage with a `COPY` of your
local `build/metalgo` (or point `METALGO_VERSION` at a release that includes
PR #78 once one exists), then start as usual:

```sh
GENESIS_FILE=/absolute/path/to/genesis.json docker compose up --build -d
```

### Option B — `scripts/run-local.sh`

`scripts/run-local.sh` builds the plugin, stages it under its VM ID, and starts
a cluster with `metal-network-runner` (installed automatically via `go install`
if it is not on `PATH`). It needs:

```sh
export METALGO_EXEC_PATH=/path/to/metalgo/build/metalgo   # from PR #78
export LLVM_SYS_221_PREFIX=/usr/lib/llvm-22               # or your LLVM 22 prefix
./scripts/run-local.sh
```

The script stages the plugin at `build/plugins/rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs`
and starts the cluster from `genesis.json`. Note its error message still says
"rpcchainvm protocol 43"; the plugin now declares 45, so use a MetalGo v1.14.2
binary.

### Option C — the e2e test (fastest way to confirm the whole path)

The repository has an end-to-end test that drives the full relayer flow on a
real multi-node network: deploy a contract that emits a warp message, emit,
fetch it from the outbox, ask the validators to sign it, and verify the
aggregate signature.

```sh
# Build the plugin and the fixtures
cargo build -p pulsevm -p pulsevm_e2e_boot --locked

# Stage the plugin under its VM ID
mkdir -p build
cp target/debug/pulsevm build/rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs
chmod +x build/rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs

# Run it against the MetalGo from PR #78
cd tests/e2e
METALGO_PATH=/path/to/metalgo/build/metalgo go test -run TestWarpEmitAndFetch -v -timeout 15m
```

A passing run prints the steps:

```
newaccount       tx=...
setcode          tx=...
emit             tx=...
fetch            message=...
fetch_by_id      message=...
aggregate        message=...
--- PASS: TestWarpEmitAndFetch
```

If `aggregate` is reported as `aggregate_skipped`, the reason is printed — the
usual cause is a MetalGo binary without `warp.Aggregator`.

---

## 3. Testnet

A testnet is the same as a local network except that the nodes are real
processes on real hosts. The requirements are the same:

1. **MetalGo with `warp.Aggregator`** (PR #78) on every node.
2. **PulseVM with `PLUGIN_VERSION = 45`** installed at the plugin path MetalGo
   resolves the VM by:
   `<plugin-dir>/rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs`.
3. **A genesis** whose `initial_key` matches the producer key in the chain
   config, and a chain config with `producer_name` / `producer_key`.
4. **Peers that answer ACP-118.** Every validator that should contribute to an
   aggregate signature must run a node that answers ACP-118 requests. PulseVM
   answers them itself; a node running a different VM must implement the same
   handler.

### Bringing up a node

```sh
# 1. Build the plugin
cargo build --release -p pulsevm --locked

# 2. Install it under its VM ID
mkdir -p "$PLUGIN_DIR"
cp target/release/pulsevm "$PLUGIN_DIR/rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs"
chmod +x "$PLUGIN_DIR/rXcAFxZvio99epp6TzEwYfexCfPAbJuBTMsjUUoiT7PkVykNs"

# 3. Start MetalGo with the plugin directory on its path
metalgo --plugin-dir "$PLUGIN_DIR" ...
```

The chain config passed to the VM must include `producer_name` and
`producer_key`; PulseVM refuses to initialize without them.

### Verifying a testnet node

```sh
# The chain is up and the VM is answering
curl -fsS http://<node>:9650/ext/bc/<chain-id>/rpc \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}'

# The outbox is reachable (empty until a contract emits)
curl -fsS http://<node>:9650/ext/bc/<chain-id>/rpc \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getWarpMessages","params":{}}'
```

---

## 4. The relayer flow

A relayer drives a cross-chain message in four steps. All four are JSON-RPC
methods on the PulseVM chain.

1. **A contract emits a message.** It calls `pulse_send_warp_message` with a
   payload. The VM wraps it in an `AddressedCall` naming the calling contract
   account, stamps it with this chain's network and blockchain id, and records
   it. The message is published to the outbox when its block is **accepted** —
   a built-but-unaccepted block does not expose it.

2. **Fetch the message by id.**

   ```sh
   curl -fsS http://<node>:9650/ext/bc/<chain-id>/rpc \
     -H 'Content-Type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"pulsevm.getWarpMessage","params":{"message_id":"<hex>"}}'
   ```

   `pulsevm.getWarpMessages` lists the outbox, paginated with `after` (the last
   id seen) and `limit` (default 100).

3. **Ask the subnet's validators to sign it.**

   ```sh
   curl -fsS http://<node>:9650/ext/bc/<chain-id>/rpc \
     -H 'Content-Type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"pulsevm.aggregateWarpMessage","params":{"message_id":"<hex>"}}'
   ```

   The node performs the ACP-118 requests on the relayer's behalf and returns
   the serialized signed message. Pass `p_chain_height` to pin the height the
   signing subnet's validator set is read at; omit it to use the node's current
   P-chain height.

4. **Deliver the signed message** to the destination chain, which verifies the
   aggregate signature against the source subnet's validator set.

### What the node does on its own

- **Answers ACP-118 signature requests.** When a peer asks this node to sign a
  warp message, PulseVM validates that the message is for this network and
  names this chain as its source, signs it with the node's BLS key, and replies.
  This is what lets the subnet reach a quorum.
- **Verifies inbound messages.** A contract calls `pulse_verify_warp_message`
  with a signed message; the VM checks the aggregate signature against the
  source subnet's validator set at the block's P-chain height and returns the
  authenticated payload. Verification is stateless — replay protection is the
  contract's job, keyed on the returned message id.

---

## 4a. Registering an L1 validator (ACP-77)

An ACP-77 L1 is a subnet converted to an L1 whose validator set is managed by a
contract on a PulseVM chain. The Validator Manager contract
(`contracts/validator_manager/`) is that contract: it stores the validator set
and emits the warp messages the P-Chain accepts.

The flow, mirroring `tests/e2e/l1_test.go`:

1. **Convert the subnet.** Issue `ConvertSubnetToL1Tx` on the P-Chain naming the
   PulseVM chain as `ChainID` and the Validator Manager contract account as
   `Address`. The P-Chain records the conversion and emits a
   `SubnetToL1Conversion` attestation.

2. **Deploy and initialize the manager.** Deploy the contract, then call `init`
   with the conversion ID, the subnet ID, the admin account, and the signed
   `SubnetToL1Conversion` attestation. The contract verifies the attestation
   against the primary network's validator set before storing anything.

3. **Register a validator.** The admin calls `register` with the node ID, BLS
   public key, expiry, weight, the two P-Chain owners, and the validator's
   manager account. The contract emits a `RegisterL1Validator` warp message.

4. **Aggregate and submit.** Fetch the message with `pulsevm.getWarpMessages`,
   aggregate a quorum signature with `pulsevm.aggregateWarpMessage`, and issue
   `RegisterL1ValidatorTx` on the P-Chain with the signed message and the
   validator's proof of possession.

5. **Confirm.** Fetch the P-Chain's `L1ValidatorRegistration` attestation and
   relay it to the contract's `confirm` action. `confirm` is permissionless: the
   P-Chain's signature is the authority. Until it runs, the contract treats the
   validator as pending and refuses weight updates.

6. **Update weight.** The validator's manager (or the admin) calls `setweight`
   with the validation ID, the next nonce, and the new weight. The contract
   emits an `L1ValidatorWeight` message; aggregate it and issue
   `SetL1ValidatorWeightTx`. The P-Chain requires `nonce >= MinNonce` and sets
   `MinNonce = nonce + 1` after each update.

7. **Remove.** `remove` emits an `L1ValidatorWeight` with `nonce = MaxUint64`
   and `weight = 0`. The contract refuses to remove the last validator, because
   the P-Chain rejects that too.

### Permissions

The contract cannot enumerate which accounts authorized an action, so the admin
is named in `init` and each validator's manager in `register`. `register`
requires the admin; `setweight`, `remove`, `increasebalance`, and `disable`
require the validator's manager or the admin; `confirm`, `applyweight`, and
`verify` are permissionless.

### What the relayer does

The relayer (`tests/e2e/cmd/relayer/`) watches the outbox, aggregates a quorum
signature for each emitted message, and submits the matching P-Chain
transaction:

```sh
go run ./cmd/relayer \
  --pulsevm-url http://127.0.0.1:9650/ext/bc/<chain-id>/rpc \
  --p-chain-url http://127.0.0.1:9650 \
  --key <hex private key> \
  --subnet-id <id>
```

It relays `L1ValidatorWeight` messages (weight updates and removals).
`RegisterL1Validator` is left to the operator because the P-Chain transaction
needs the validator's proof of possession, which only the operator has.

---

## 5. Operational notes

### The outbox is a cache, not an archive

The outbox holds at most 4096 entries. When it exceeds that, entries are evicted
in message-id order (the map is keyed by id, not by emission order), so the
evicted set is deterministic but not strictly "oldest first". It is persisted
beside the chain logs (`warp_outbox.bin` in the chain data directory) and
reloaded on restart. A relayer that misses a message can re-derive it from the
block.

### Aggregation is a network round trip

`pulsevm.aggregateWarpMessage` asks the subnet's validators to sign and waits
for a quorum. It can take seconds and depends on peers being reachable. It is
deliberately **not** reachable from contract execution: aggregation is not
consensus state.

### Verification is deterministic

Block validity is a function of the block's execution context alone. The
validator set is fetched at the block's P-chain height, which MetalGo supplies;
two nodes verifying the same block resolve the same set regardless of how far
their P-chain tips have advanced. A transport failure while resolving a
validator set is an error, not "unknown chain".

### What to watch

- **`warp_aggregation_failed`** in RPC responses. The message includes the
  underlying cause: `unknown service warp.Aggregator` (node lacks the service),
  `source subnet not found` (the subnet has no warp validator set at that
  height), or `aggregated stake did not reach the requested quorum` (peers did
  not answer).
- **ACP-118 requests failing.** If a validator's node does not answer ACP-118,
  the quorum cannot be reached. Check that every validator runs a node that
  answers signature requests.
- **P-chain height lag.** A node whose P-chain tip is behind cannot resolve a
  validator set at a height it has not reached.

### Security

- The node signs only messages for its own network and chain. A peer cannot use
  it as a signing oracle for arbitrary messages.
- The signature returned by the remote signer is verified against the public
  key MetalGo supplied before it is used.
- ACP-118 request bodies are bounded before decoding.

---

## 6. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `unknown service warp.Aggregator` | MetalGo binary predates PR #78 | Build MetalGo from `feat/l1-warp-aggregator` |
| `source subnet not found` | The subnet has no warp validator set at that height | Check the subnet is registered and the P-chain has reached the height |
| `aggregated stake did not reach the requested quorum` | Peers did not answer ACP-118 | Check every validator answers signature requests |
| `node has no warp signing key` | The node was started without a BLS key | Start MetalGo with a staking BLS key |
| `cross-chain messaging is not configured` | The VM was not configured with its network context | Check `Initialize` supplied `network_id` and `server_addr` |
| Plugin handshake fails | rpcchainvm protocol mismatch | PulseVM declares 45; use MetalGo v1.14.2 |
| `invalid BLS public key` | MetalGo supplied a malformed key | Check the node's staking key |

---

## 7. Reference

- Protocol and wire format: [cross-chain-messaging.md](./cross-chain-messaging.md)
- Docker localnet: [docker-localnet.md](./docker-localnet.md)
- MetalGo side: [MetalBlockchain/metalgo#78](https://github.com/MetalBlockchain/metalgo/pull/78)
- PulseVM side: [MetalBlockchain/pulsevm#140](https://github.com/MetalBlockchain/pulsevm/pull/140)
