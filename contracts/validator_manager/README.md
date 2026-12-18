# ACP-77 Validator Manager contract

The PulseVM contract named as `Address` in `ConvertSubnetToL1Tx`. It owns the
L1's validator set and builds the warp messages the P-Chain accepts.

## Build

```sh
rustup target add wasm32-unknown-unknown
./build.sh
```

Produces `target/wasm32-unknown-unknown/release/pulsevm_validator_manager.wasm`.

This is a separate Cargo workspace, so `cargo build` at the repository root does
not build it. The controller tests and the L1 e2e test read the wasm from that
path, so it must be built before they run; CI does this explicitly. The `target`
directory is gitignored.

The linker is told to place data segments in the first 64 KiB
(`--global-base=1024 --no-stack-first`), which PulseVM's WASM validator
requires.

## Actions

| Action | Data | Authority | Effect |
|---|---|---|---|
| `init` | `conversion_id[32] \|\| subnet_id[32] \|\| admin u64 \|\| attestation` | contract account | Record the conversion and the admin |
| `register` | `node_id[20] \|\| bls_public_key[48] \|\| expiry u64 \|\| weight u64 \|\| remaining_balance_owner \|\| disable_owner \|\| manager u64` | admin | Emit `RegisterL1Validator` |
| `setweight` | `validation_id[32] \|\| nonce u64 \|\| weight u64` | validator manager or admin | Emit `L1ValidatorWeight` |
| `remove` | `validation_id[32]` | validator manager or admin | Emit `L1ValidatorWeight` with `nonce = MaxUint64`, `weight = 0` |
| `confirm` | `attestation` | permissionless | Verify a P-Chain `L1ValidatorRegistration` and set the active flag |
| `applyweight` | `attestation` | permissionless | Verify a P-Chain `L1ValidatorWeight` and update weight and nonce |
| `verify` | `attestation` | permissionless | Verify an inbound `L1ValidatorRegistration` |

All integers are big-endian, matching MetalGo's warp codec.

## Permissions

The contract cannot enumerate which accounts authorized an action, so the admin
is named explicitly in `init` and each validator's manager is named in
`register`. `has_auth` checks whether a given account authorized the current
action.

- `register` requires the admin.
- `setweight`, `remove`, `increasebalance`, and `disable` require the
  validator's manager or the admin.
- `confirm`, `applyweight`, and `verify` are permissionless: the P-Chain's
  signature is the authority, so any account may relay the attestation.

The contract account itself is always authorized, so the admin can be handed to
an operator without giving up the contract's own authority.

## Owners

`remaining_balance_owner` and `disable_owner` are encoded as
`threshold u32 || count u32 || addresses[20]*`, matching MetalGo's
`message.PChainOwner`.

## Wire format

The emitted payloads match MetalGo's `vms/platformvm/warp/message` codec:
`uint16` version (0), `uint32` type id, then the fields. Type ids are the
registration order in `message/codec.go`:

| type | payload |
|---|---|
| 0 | `SubnetToL1Conversion` |
| 1 | `RegisterL1Validator` |
| 2 | `L1ValidatorRegistration` |
| 3 | `L1ValidatorWeight` |

The validation ID of a `RegisterL1Validator` payload is `sha256(payload)`.
