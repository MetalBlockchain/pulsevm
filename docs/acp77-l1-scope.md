# ACP-77 L1 on PulseVM

MetalGo implements ACP-77 (the P-Chain side). PulseVM has the ICM plumbing
ACP-77 needs, the **Validator Manager contract**, and an **L1 e2e test** that
drives the full lifecycle against a real PulseVM chain. This document records
what exists and what remains.

---

## 1. What already exists

### MetalGo (P-Chain) — complete, on `master`

| Piece | Where |
|---|---|
| `ConvertSubnetToL1Tx` | `vms/platformvm/txs/convert_subnet_to_l1_tx.go` |
| `RegisterL1ValidatorTx` | `vms/platformvm/txs/register_l1_validator_tx.go` |
| `SetL1ValidatorWeightTx` | `vms/platformvm/txs/set_l1_validator_weight_tx.go` |
| `IncreaseL1ValidatorBalanceTx` | `vms/platformvm/txs/increase_l1_validator_balance_tx.go` |
| `DisableL1ValidatorTx` | `vms/platformvm/txs/disable_l1_validator_tx.go` |
| Warp payloads | `vms/platformvm/warp/message/{subnet_to_l1_conversion,register_l1_validator,l1_validator_registration,l1_validator_weight}.go` |
| L1 validator state | `vms/platformvm/state/l1_validator.go` |
| ACP-77 fee accounting | `vms/platformvm/validators/fee/fee.go` |
| ACP-118 verifier for L1 messages | `vms/platformvm/network/warp.go` |
| E2E lifecycle test | `tests/e2e/p/l1.go` |

Activation is Etna (already active on mainnet and fuji).

### PulseVM — the ICM plumbing

| Piece | Where |
|---|---|
| `pulse_send_warp_message` | `crates/pulsevm_core/src/chain/webassembly/warp.rs` |
| `pulse_verify_warp_message` | same |
| ACP-118 signature handler | `crates/pulsevm_core/src/chain/warp/acp118.rs` |
| Aggregation RPC | `pulsevm.aggregateWarpMessage` |
| Validator sets at a P-chain height | `crates/pulsevm_core/src/chain/warp/grpc.rs` |
| Outbox + relayer fetch | `pulsevm.getWarpMessage(s)` |

---

## 2. What was built

### 2.1 The Validator Manager contract

A PulseVM contract that implements the ACP-77 state machine. It is the
`ManagerAddress` named in `ConvertSubnetToL1Tx` and the `source_address` of the
warp messages the P-Chain accepts.

It must:

- **Store the validator set** — for each `validationID`: node ID, BLS public
  key, weight, `minNonce`, active flag, remaining balance owner, deactivation
  owner.
- **Track the conversion** — the `SubnetToL1ConversionID` from the P-Chain's
  `SubnetToL1Conversion` attestation, so it can verify the conversion happened.
- **Handle registration** — accept a `RegisterL1Validator` request, build the
  `RegisterL1Validator` warp message, and expose it for the relayer to
  aggregate.
- **Handle weight updates** — build `L1ValidatorWeight` messages with the
  correct `nonce`. The P-Chain requires `nonce >= MinNonce` and sets
  `MinNonce = nonce + 1` after each update, so the contract must track the next
  nonce per validator. `MaxUint64` is reserved for removal.
- **Handle removal** — set weight to 0 with `nonce = MaxUint64`. The P-Chain
  rejects removing the last validator of a converted subnet, so the contract
  should refuse to build that message.
- **Enforce permissions** — who may register, update weight, or remove a
  validator (the `DeactivationOwner` / `RemainingBalanceOwner` from the
  registration message).
- **Verify inbound P-Chain messages** — `L1ValidatorRegistration` (is this
  validationID registered?) and `L1ValidatorWeight` (the P-Chain's confirmation
  of a weight change) via `pulse_verify_warp_message`.

This is a contract, not VM code. It needs no consensus change.

**Status: implemented** in `contracts/validator_manager/`. See its README for
the action table, wire format, and permissions model.

### 2.2 The registration flow

The sequence a relayer or operator drives, mirroring `tests/e2e/p/l1.go`:

1. **Convert the subnet to an L1.** Issue `ConvertSubnetToL1Tx` on the P-Chain
   naming the PulseVM chain as `ChainID` and the Validator Manager contract as
   `Address`. The P-Chain records the conversion and emits a
   `SubnetToL1Conversion` attestation.
2. **Initialize the manager.** Deliver the `SubnetToL1Conversion` attestation to
   the contract (signed by the P-Chain's validators). The contract verifies it
   and stores the conversion ID.
3. **Register a validator.** The operator builds a `RegisterL1Validator`
   message (subnet ID, node ID, BLS public key, expiry, owners, weight), the
   contract emits it as a warp message, a relayer aggregates a quorum signature
   from the subnet's validators, and the operator issues `RegisterL1ValidatorTx`
   on the P-Chain with the signed message and a proof of possession.
4. **Confirm registration.** The P-Chain emits `L1ValidatorRegistration`
   (registered = true); the contract verifies it.
5. **Update weight.** The contract emits `L1ValidatorWeight` with the next
   nonce; the relayer aggregates; the operator issues `SetL1ValidatorWeightTx`.
6. **Remove.** Same with `nonce = MaxUint64`, `weight = 0`.

**Status: implemented** in `crates/pulsevm_e2e_boot/src/l1.rs` (the fixture that
drives the sequence) and `tests/e2e/l1_test.go` (the test that asserts it).

### 2.3 The relayer

A process that watches the contract's emitted messages, calls
`pulsevm.aggregateWarpMessage` to get a quorum signature, and submits the
resulting P-Chain transaction.

**Status: implemented** in `tests/e2e/cmd/relayer/`. It polls the outbox,
aggregates a quorum signature for each `L1ValidatorWeight` message, and submits
`SetL1ValidatorWeightTx`. `RegisterL1Validator` is left to the operator because
the P-Chain transaction needs the validator's proof of possession, which only
the operator has.

### 2.4 An L1 e2e test on PulseVM

**Status: implemented** in `tests/e2e/l1_test.go`. It converts a fresh subnet to
an L1, deploys and initializes the Validator Manager, registers a validator,
confirms it, updates its weight, and asserts the last-validator removal guard.

---

## 3. What the Validator Manager contract needs from the VM

Everything it needs is already there:

| Need | Provided by |
|---|---|
| Emit a warp message | `pulse_send_warp_message` |
| Verify an inbound warp message | `pulse_verify_warp_message` |
| Get a quorum signature | `pulsevm.aggregateWarpMessage` (relayer) |
| Resolve the source subnet's validator set | `validatorstate` gRPC at the block's P-chain height |
| Answer ACP-118 requests | PulseVM's handler |

No new host functions are required.

---

## 4. Work breakdown

| Item | Status | Notes |
|---|---|---|
| Validator Manager contract (state, permissions, message building) | done | `contracts/validator_manager/` |
| Registration flow orchestration (relayer) | done | `tests/e2e/cmd/relayer/` |
| L1 e2e test on PulseVM | done | `tests/e2e/l1_test.go` |
| Adversarial tests (replay, stale nonce, wrong owner, last validator) | done | `validator_manager_*` tests in `crates/pulsevm_core/src/chain/controller.rs` |

---

## 5. What is explicitly out of scope

- **PoS / staking / delegation** — ACP-77 is pay-as-you-go; PoS is a separate
  ACP.
- **A formal security audit** — the contract handles validator membership and
  should be audited before mainnet.
- **Cost calibration** — done; `warp_send` / `warp_verify` are measured (see
  `docs/intrinsic-cost-model.md`).

---

## 6. Reference

- ACP-77: https://github.com/avalanche-foundation/ACPs/tree/main/ACPs/77-reinventing-subnets
- MetalGo L1 e2e: `tests/e2e/p/l1.go`
- PulseVM ICM: [cross-chain-messaging.md](./cross-chain-messaging.md)
- Operator guide: [icm-operator-guide.md](./icm-operator-guide.md)
