# ACP-77 Validator Manager contract

The PulseVM contract named as `Address` in `ConvertSubnetToL1Tx`. It owns the
L1's validator set and builds the warp messages the P-Chain accepts.

## Build

```sh
./build.sh
```

Produces `target/wasm32-unknown-unknown/release/pulsevm_validator_manager.wasm`.

The linker is told to place data segments in the first 64 KiB
(`--global-base=1024 --no-stack-first`), which PulseVM's WASM validator
requires.

## Actions

| Action | Data | Effect |
|---|---|---|
| `init` | `conversion_id[32] \|\| subnet_id[32]` | Record the conversion |
| `register` | `node_id[20] \|\| bls_public_key[48] \|\| expiry u64 \|\| weight u64` | Emit `RegisterL1Validator` |
| `setweight` | `validation_id[32] \|\| nonce u64 \|\| weight u64` | Emit `L1ValidatorWeight` |
| `remove` | `validation_id[32]` | Emit `L1ValidatorWeight` with `nonce = MaxUint64`, `weight = 0` |
| `confirm` | `validation_id[32] \|\| registered u8` | Update the record from a P-Chain confirmation |
| `applyweight` | `validation_id[32] \|\| nonce u64 \|\| weight u64` | Update the record from a P-Chain weight message |
| `verify` | `validation_id[32] \|\| registered u8` | Verify an inbound `L1ValidatorRegistration` |

All integers are big-endian, matching MetalGo's warp codec.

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
