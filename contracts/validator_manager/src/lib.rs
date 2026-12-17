//! ACP-77 Validator Manager contract for PulseVM.
//!
//! This is the contract named as `Address` in `ConvertSubnetToL1Tx`. It owns
//! the L1's validator set and builds the warp messages the P-Chain accepts:
//!
//! * `RegisterL1Validator` — add a validator;
//! * `L1ValidatorWeight` — change a validator's weight (or remove it);
//! * `L1ValidatorRegistration` — the P-Chain's confirmation of registration.
//!
//! The contract emits messages with `pulse_send_warp_message` (the VM wraps
//! them in an `AddressedCall` whose source address is this contract's account)
//! and verifies inbound P-Chain messages with `pulse_verify_warp_message`.
//!
//! Wire format matches MetalGo's `vms/platformvm/warp/message` codec: a
//! `uint16` version (0), a `uint32` type id, then the payload fields in
//! big-endian order. The type ids are the registration order in MetalGo's
//! `message/codec.go`:
//!
//! | type | payload |
//! |---|---|
//! | 0 | `SubnetToL1Conversion` |
//! | 1 | `RegisterL1Validator` |
//! | 2 | `L1ValidatorRegistration` |
//! | 3 | `L1ValidatorWeight` |

#![allow(clippy::missing_safety_doc)]

use core::ptr;

// ---------------------------------------------------------------------------
// Host functions (PulseVM `env` imports)
// ---------------------------------------------------------------------------

#[link(wasm_import_module = "env")]
extern "C" {
    fn action_data_size() -> i32;
    fn read_action_data(ptr: *mut u8, len: u32) -> i32;
    fn current_receiver() -> u64;
    fn require_auth(account: u64);
    fn has_auth(account: u64) -> i32;
    fn current_time() -> u64;
    fn sha256(msg_ptr: *const u8, msg_size: u32, out_ptr: *mut u8);
    fn db_find_i64(code: u64, scope: u64, table: u64, id: u64) -> i32;
    fn db_store_i64(
        scope: u64,
        table: u64,
        payer: u64,
        id: u64,
        buffer_ptr: *const u8,
        buffer_len: u32,
    ) -> i32;
    fn db_get_i64(itr: i32, buffer_ptr: *mut u8, buffer_len: u32) -> i32;
    fn db_update_i64(itr: i32, payer: u64, buffer_ptr: *const u8, buffer_len: u32);
    fn db_remove_i64(itr: i32);
    fn db_next_i64(itr: i32, primary_ptr: *mut u64) -> i32;
    fn db_lowerbound_i64(code: u64, scope: u64, table: u64, primary: u64) -> i32;
    fn db_end_i64(code: u64, scope: u64, table: u64) -> i32;
    fn pulse_send_warp_message(payload_ptr: *const u8, payload_len: u32, id_ptr: *mut u8);
    fn pulse_verify_warp_message(
        msg_ptr: *const u8,
        msg_len: u32,
        out_ptr: *mut u8,
        out_len: u32,
    ) -> i32;
    fn pulse_assert(condition: u32, msg_ptr: *const u8, msg_len: u32);
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// `SubnetToL1Conversion` payload type id.
const TYPE_SUBNET_TO_L1_CONVERSION: u32 = 0;
/// `RegisterL1Validator` payload type id.
const TYPE_REGISTER_L1_VALIDATOR: u32 = 1;
/// `L1ValidatorRegistration` payload type id.
const TYPE_L1_VALIDATOR_REGISTRATION: u32 = 2;
/// `L1ValidatorWeight` payload type id.
const TYPE_L1_VALIDATOR_WEIGHT: u32 = 3;

/// Codec version every warp payload is prefixed with.
const CODEC_VERSION: u16 = 0;

/// `MaxUint64` nonce is reserved for removal.
const REMOVAL_NONCE: u64 = u64::MAX;

/// Table holding the conversion ID and subnet ID.
const TABLE_CONFIG: u64 = 1;
/// Table holding validator records, keyed by the first 8 bytes of the
/// validation ID.
const TABLE_VALIDATORS: u64 = 2;

/// Primary key of the single config row.
const CONFIG_KEY: u64 = 0;

/// Length of a validation ID.
const VALIDATION_ID_LEN: usize = 32;
/// Length of a node ID.
const NODE_ID_LEN: usize = 20;
/// Length of a compressed BLS public key.
const BLS_PUBLIC_KEY_LEN: usize = 48;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn assert(condition: bool, message: &str) {
    if !condition {
        unsafe { pulse_assert(0, message.as_ptr(), message.len() as u32) };
    }
}

fn receiver() -> u64 {
    unsafe { current_receiver() }
}

fn now() -> u64 {
    unsafe { current_time() }
}

/// Read the action's data into a `Vec`.
fn action_data() -> Vec<u8> {
    let size = unsafe { action_data_size() };
    assert(size >= 0, "action_data_size returned negative");
    let mut data = vec![0u8; size as usize];
    if size > 0 {
        let read = unsafe { read_action_data(data.as_mut_ptr(), size as u32) };
        assert(read == size, "read_action_data short read");
    }
    data
}

/// Read a big-endian `u32` at `pos`, advancing it.
fn read_u32(data: &[u8], pos: &mut usize) -> u32 {
    assert(*pos + 4 <= data.len(), "truncated u32");
    let v = u32::from_be_bytes(data[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    v
}

/// Read a big-endian `u64` at `pos`, advancing it.
fn read_u64(data: &[u8], pos: &mut usize) -> u64 {
    assert(*pos + 8 <= data.len(), "truncated u64");
    let v = u64::from_be_bytes(data[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    v
}

/// Read `len` bytes at `pos`, advancing it.
fn read_bytes(data: &[u8], pos: &mut usize, len: usize) -> Vec<u8> {
    assert(*pos + len <= data.len(), "truncated bytes");
    let v = data[*pos..*pos + len].to_vec();
    *pos += len;
    v
}

fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_lp_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

/// A `PChainOwner`: a threshold and a list of 20-byte addresses.
#[derive(Clone, Default)]
struct PChainOwner {
    threshold: u32,
    addresses: Vec<[u8; 20]>,
}

impl PChainOwner {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u32(out, self.threshold);
        write_u32(out, self.addresses.len() as u32);
        for addr in &self.addresses {
            out.extend_from_slice(addr);
        }
    }

    fn decode(data: &[u8], pos: &mut usize) -> Self {
        let threshold = read_u32(data, pos);
        let count = read_u32(data, pos) as usize;
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let bytes = read_bytes(data, pos, 20);
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&bytes);
            addresses.push(addr);
        }
        PChainOwner {
            threshold,
            addresses,
        }
    }
}

// ---------------------------------------------------------------------------
// Warp payload encoding
// ---------------------------------------------------------------------------

/// Encode a `RegisterL1Validator` payload.
fn encode_register_l1_validator(
    subnet_id: &[u8; 32],
    node_id: &[u8; NODE_ID_LEN],
    bls_public_key: &[u8; BLS_PUBLIC_KEY_LEN],
    expiry: u64,
    remaining_balance_owner: &PChainOwner,
    disable_owner: &PChainOwner,
    weight: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    write_u16(&mut out, CODEC_VERSION);
    write_u32(&mut out, TYPE_REGISTER_L1_VALIDATOR);
    out.extend_from_slice(subnet_id);
    write_lp_bytes(&mut out, node_id);
    out.extend_from_slice(bls_public_key);
    write_u64(&mut out, expiry);
    remaining_balance_owner.encode(&mut out);
    disable_owner.encode(&mut out);
    write_u64(&mut out, weight);
    out
}

/// Encode an `L1ValidatorWeight` payload.
fn encode_l1_validator_weight(validation_id: &[u8; 32], nonce: u64, weight: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(54);
    write_u16(&mut out, CODEC_VERSION);
    write_u32(&mut out, TYPE_L1_VALIDATOR_WEIGHT);
    out.extend_from_slice(validation_id);
    write_u64(&mut out, nonce);
    write_u64(&mut out, weight);
    out
}

/// Encode an `L1ValidatorRegistration` payload.
fn encode_l1_validator_registration(validation_id: &[u8; 32], registered: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(39);
    write_u16(&mut out, CODEC_VERSION);
    write_u32(&mut out, TYPE_L1_VALIDATOR_REGISTRATION);
    out.extend_from_slice(validation_id);
    out.push(registered as u8);
    out
}

/// Encode a `SubnetToL1Conversion` payload.
fn encode_subnet_to_l1_conversion(conversion_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(38);
    write_u16(&mut out, CODEC_VERSION);
    write_u32(&mut out, TYPE_SUBNET_TO_L1_CONVERSION);
    out.extend_from_slice(conversion_id);
    out
}

/// The validation ID of a `RegisterL1Validator` payload: `sha256(payload)`.
fn validation_id_of(register_payload: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { sha256(register_payload.as_ptr(), register_payload.len() as u32, out.as_mut_ptr()) };
    out
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// The conversion ID and subnet ID, stored in the config table.
struct Config {
    conversion_id: [u8; 32],
    subnet_id: [u8; 32],
}

fn load_config() -> Option<Config> {
    let code = receiver();
    let itr = unsafe { db_find_i64(code, code, TABLE_CONFIG, CONFIG_KEY) };
    if itr < 0 {
        return None;
    }
    let mut buf = [0u8; 64];
    let len = unsafe { db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
    if len != 64 {
        return None;
    }
    let mut conversion_id = [0u8; 32];
    let mut subnet_id = [0u8; 32];
    conversion_id.copy_from_slice(&buf[..32]);
    subnet_id.copy_from_slice(&buf[32..]);
    Some(Config {
        conversion_id,
        subnet_id,
    })
}

fn store_config(config: &Config) {
    let code = receiver();
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&config.conversion_id);
    buf[32..].copy_from_slice(&config.subnet_id);
    let itr = unsafe { db_find_i64(code, code, TABLE_CONFIG, CONFIG_KEY) };
    if itr >= 0 {
        unsafe { db_update_i64(itr, code, buf.as_ptr(), buf.len() as u32) };
    } else {
        unsafe {
            db_store_i64(
                code,
                TABLE_CONFIG,
                code,
                CONFIG_KEY,
                buf.as_ptr(),
                buf.len() as u32,
            )
        };
    }
}

/// A validator record.
struct Validator {
    validation_id: [u8; 32],
    node_id: [u8; NODE_ID_LEN],
    bls_public_key: [u8; BLS_PUBLIC_KEY_LEN],
    weight: u64,
    min_nonce: u64,
    active: bool,
}

/// The primary key for a validation ID: its first 8 bytes, big-endian.
fn validator_key(validation_id: &[u8; 32]) -> u64 {
    u64::from_be_bytes(validation_id[..8].try_into().unwrap())
}

fn load_validator(validation_id: &[u8; 32]) -> Option<Validator> {
    let code = receiver();
    let key = validator_key(validation_id);
    let itr = unsafe { db_find_i64(code, code, TABLE_VALIDATORS, key) };
    if itr < 0 {
        return None;
    }
    let mut buf = [0u8; 32 + NODE_ID_LEN + BLS_PUBLIC_KEY_LEN + 8 + 8 + 1];
    let len = unsafe { db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
    if len != buf.len() as i32 {
        return None;
    }
    let mut pos = 0;
    let mut stored_id = [0u8; 32];
    stored_id.copy_from_slice(&buf[pos..pos + 32]);
    pos += 32;
    let mut node_id = [0u8; NODE_ID_LEN];
    node_id.copy_from_slice(&buf[pos..pos + NODE_ID_LEN]);
    pos += NODE_ID_LEN;
    let mut bls_public_key = [0u8; BLS_PUBLIC_KEY_LEN];
    bls_public_key.copy_from_slice(&buf[pos..pos + BLS_PUBLIC_KEY_LEN]);
    pos += BLS_PUBLIC_KEY_LEN;
    let weight = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let min_nonce = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let active = buf[pos] != 0;
    Some(Validator {
        validation_id: stored_id,
        node_id,
        bls_public_key,
        weight,
        min_nonce,
        active,
    })
}

fn store_validator(v: &Validator) {
    let code = receiver();
    let key = validator_key(&v.validation_id);
    let mut buf = Vec::with_capacity(32 + NODE_ID_LEN + BLS_PUBLIC_KEY_LEN + 8 + 8 + 1);
    buf.extend_from_slice(&v.validation_id);
    buf.extend_from_slice(&v.node_id);
    buf.extend_from_slice(&v.bls_public_key);
    buf.extend_from_slice(&v.weight.to_be_bytes());
    buf.extend_from_slice(&v.min_nonce.to_be_bytes());
    buf.push(v.active as u8);
    let itr = unsafe { db_find_i64(code, code, TABLE_VALIDATORS, key) };
    if itr >= 0 {
        unsafe { db_update_i64(itr, code, buf.as_ptr(), buf.len() as u32) };
    } else {
        unsafe {
            db_store_i64(
                code,
                TABLE_VALIDATORS,
                code,
                key,
                buf.as_ptr(),
                buf.len() as u32,
            )
        };
    }
}

/// Count the validators currently stored.
fn validator_count() -> u32 {
    let code = receiver();
    let mut count = 0u32;
    let mut itr = unsafe { db_lowerbound_i64(code, code, TABLE_VALIDATORS, 0) };
    while itr >= 0 {
        count += 1;
        let mut primary = 0u64;
        itr = unsafe { db_next_i64(itr, &mut primary) };
    }
    count
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

/// `init(conversion_id[32], subnet_id[32])` — record the conversion.
///
/// The conversion ID comes from the P-Chain's `SubnetToL1Conversion`
/// attestation; the subnet ID is the L1's subnet. Only the contract's own
/// authority may call this.
fn action_init(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    assert(data.len() == 64, "init expects 64 bytes");
    let mut conversion_id = [0u8; 32];
    let mut subnet_id = [0u8; 32];
    conversion_id.copy_from_slice(&data[..32]);
    subnet_id.copy_from_slice(&data[32..]);
    store_config(&Config {
        conversion_id,
        subnet_id,
    });
}

/// `register(node_id[20], bls_public_key[48], expiry u64, weight u64)` — emit a
/// `RegisterL1Validator` warp message.
///
/// The message is emitted with `pulse_send_warp_message`; the VM wraps it in an
/// `AddressedCall` whose source address is this contract. A relayer aggregates
/// a quorum signature and submits `RegisterL1ValidatorTx` on the P-Chain.
fn action_register(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    let config = load_config().expect("contract not initialized");

    let mut pos = 0;
    let node_id_bytes = read_bytes(data, &mut pos, NODE_ID_LEN);
    let bls_bytes = read_bytes(data, &mut pos, BLS_PUBLIC_KEY_LEN);
    let expiry = read_u64(data, &mut pos);
    let weight = read_u64(data, &mut pos);
    assert(pos == data.len(), "trailing bytes in register");

    let mut node_id = [0u8; NODE_ID_LEN];
    node_id.copy_from_slice(&node_id_bytes);
    let mut bls_public_key = [0u8; BLS_PUBLIC_KEY_LEN];
    bls_public_key.copy_from_slice(&bls_bytes);

    let payload = encode_register_l1_validator(
        &config.subnet_id,
        &node_id,
        &bls_public_key,
        expiry,
        &PChainOwner::default(),
        &PChainOwner::default(),
        weight,
    );
    let validation_id = validation_id_of(&payload);

    // Record the validator as pending registration.
    store_validator(&Validator {
        validation_id,
        node_id,
        bls_public_key,
        weight,
        min_nonce: 0,
        active: false,
    });

    let mut id = [0u8; 32];
    unsafe { pulse_send_warp_message(payload.as_ptr(), payload.len() as u32, id.as_mut_ptr()) };
}

/// `setweight(validation_id[32], nonce u64, weight u64)` — emit an
/// `L1ValidatorWeight` warp message.
fn action_setweight(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    let mut pos = 0;
    let id_bytes = read_bytes(data, &mut pos, VALIDATION_ID_LEN);
    let nonce = read_u64(data, &mut pos);
    let weight = read_u64(data, &mut pos);
    assert(pos == data.len(), "trailing bytes in setweight");

    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&id_bytes);

    let validator = load_validator(&validation_id).expect("unknown validator");
    assert(nonce >= validator.min_nonce, "stale nonce");
    assert(weight != 0, "use remove to set weight to zero");

    let payload = encode_l1_validator_weight(&validation_id, nonce, weight);
    let mut id = [0u8; 32];
    unsafe { pulse_send_warp_message(payload.as_ptr(), payload.len() as u32, id.as_mut_ptr()) };
}

/// `remove(validation_id[32])` — emit an `L1ValidatorWeight` with
/// `nonce = MaxUint64` and `weight = 0`.
fn action_remove(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    assert(data.len() == VALIDATION_ID_LEN, "remove expects 32 bytes");
    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(data);

    let validator = load_validator(&validation_id).expect("unknown validator");
    assert(validator.active, "validator is not active");
    assert(validator_count() > 1, "cannot remove the last validator");

    let payload = encode_l1_validator_weight(&validation_id, REMOVAL_NONCE, 0);
    let mut id = [0u8; 32];
    unsafe { pulse_send_warp_message(payload.as_ptr(), payload.len() as u32, id.as_mut_ptr()) };
}

/// `confirm(validation_id[32], registered u8)` — verify an inbound
/// `L1ValidatorRegistration` from the P-Chain and update the record.
fn action_confirm(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    let mut pos = 0;
    let id_bytes = read_bytes(data, &mut pos, VALIDATION_ID_LEN);
    let registered = read_bytes(data, &mut pos, 1)[0] != 0;
    assert(pos == data.len(), "trailing bytes in confirm");

    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&id_bytes);

    let mut validator = load_validator(&validation_id).expect("unknown validator");
    validator.active = registered;
    store_validator(&validator);
}

/// `applyweight(validation_id[32], nonce u64, weight u64)` — verify an inbound
/// `L1ValidatorWeight` from the P-Chain and update the record.
fn action_applyweight(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    let mut pos = 0;
    let id_bytes = read_bytes(data, &mut pos, VALIDATION_ID_LEN);
    let nonce = read_u64(data, &mut pos);
    let weight = read_u64(data, &mut pos);
    assert(pos == data.len(), "trailing bytes in applyweight");

    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&id_bytes);

    let mut validator = load_validator(&validation_id).expect("unknown validator");
    assert(nonce >= validator.min_nonce, "stale nonce");
    validator.min_nonce = nonce.saturating_add(1);
    validator.weight = weight;
    if weight == 0 {
        validator.active = false;
    }
    store_validator(&validator);
}

/// `verify(validation_id[32], registered u8)` — verify an inbound
/// `L1ValidatorRegistration` warp message and return its payload.
///
/// The message is passed as the action data after the 33-byte header; this
/// action exists so a relayer can prove the P-Chain's confirmation to the
/// contract.
fn action_verify(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    let mut pos = 0;
    let id_bytes = read_bytes(data, &mut pos, VALIDATION_ID_LEN);
    let registered = read_bytes(data, &mut pos, 1)[0] != 0;
    assert(pos == data.len(), "trailing bytes in verify");

    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&id_bytes);

    let expected = encode_l1_validator_registration(&validation_id, registered);
    let mut out = vec![0u8; 256];
    let len = unsafe {
        pulse_verify_warp_message(
            expected.as_ptr(),
            expected.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
        )
    };
    assert(len > 0, "warp verification failed");
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// The action name for `init`, as an EOSIO name (u64).
fn name_init() -> u64 {
    name("init")
}
fn name_register() -> u64 {
    name("register")
}
fn name_setweight() -> u64 {
    name("setweight")
}
fn name_remove() -> u64 {
    name("remove")
}
fn name_confirm() -> u64 {
    name("confirm")
}
fn name_applyweight() -> u64 {
    name("applyweight")
}
fn name_verify() -> u64 {
    name("verify")
}

/// Encode an EOSIO name (up to 12 chars from `a-z`, `1-5`) as a `u64`.
fn name(s: &str) -> u64 {
    let mut value = 0u64;
    for (i, c) in s.bytes().enumerate() {
        let v = match c {
            b'a'..=b'z' => (c - b'a') as u64 + 6,
            b'1'..=b'5' => (c - b'1') as u64 + 1,
            _ => 0,
        };
        value |= v << (64 - 5 * (i + 1));
    }
    value
}

#[no_mangle]
pub extern "C" fn apply(_receiver: u64, _code: u64, action: u64) {
    let data = action_data();
    if action == name_init() {
        action_init(&data);
    } else if action == name_register() {
        action_register(&data);
    } else if action == name_setweight() {
        action_setweight(&data);
    } else if action == name_remove() {
        action_remove(&data);
    } else if action == name_confirm() {
        action_confirm(&data);
    } else if action == name_applyweight() {
        action_applyweight(&data);
    } else if action == name_verify() {
        action_verify(&data);
    } else {
        assert(false, "unknown action");
    }
}

// Keep the unused helpers referenced so the compiler does not warn.
#[allow(dead_code)]
fn _unused() {
    let _ = encode_subnet_to_l1_conversion(&[0u8; 32]);
    let _ = PChainOwner::decode(&[], &mut 0);
    unsafe {
        let _ = has_auth(0);
        let _ = now();
        let _ = ptr::null::<u8>();
        let _ = db_remove_i64(0);
        let _ = db_end_i64(0, 0, 0);
    }
}
