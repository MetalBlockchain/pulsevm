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
    fn db_next_i64(itr: i32, primary_ptr: *mut u64) -> i32;
    fn db_lowerbound_i64(code: u64, scope: u64, table: u64, primary: u64) -> i32;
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

/// The P-Chain's blockchain id. Inbound L1 messages must come from it.
///
/// The P-Chain's id is the empty id (all zeros); its CB58 form is the
/// `11111111111111111111111111111111LpoYY` string.
const P_CHAIN_ID: [u8; 32] = [0u8; 32];

/// Maximum size of a signed warp message the contract will verify.
const MAX_WARP_MESSAGE_LEN: usize = 4096;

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

/// Whether the action was authorized by `account`.
fn is_authorized(account: u64) -> bool {
    unsafe { has_auth(account) != 0 }
}

/// Require that the action was authorized by the admin or by the contract
/// account itself.
fn require_admin(config: &Config) {
    assert(
        is_authorized(config.admin) || is_authorized(receiver()),
        "missing admin authority",
    );
}

/// Require that the action was authorized by the validator's manager, the
/// admin, or the contract account itself.
fn require_validator_auth(config: &Config, validator: &Validator) {
    assert(
        is_authorized(validator.manager)
            || is_authorized(config.admin)
            || is_authorized(receiver()),
        "missing validator authority",
    );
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

/// The validation ID of a `RegisterL1Validator` payload: `sha256(payload)`.
fn validation_id_of(register_payload: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { sha256(register_payload.as_ptr(), register_payload.len() as u32, out.as_mut_ptr()) };
    out
}

/// A warp message that `pulse_verify_warp_message` authenticated.
struct VerifiedWarp {
    source_chain_id: [u8; 32],
    /// The sending address on the source chain. Retained so a caller can check
    /// it; the P-Chain messages this contract accepts are checked by chain id.
    #[allow(dead_code)]
    source_address: Vec<u8>,
    payload: Vec<u8>,
}

/// Verify a signed warp message and return its authenticated contents.
///
/// Traps if the message is malformed, the signature does not meet the source
/// subnet's quorum, or the message is for another network. The caller must
/// still check the source chain and address.
fn verify_warp(message: &[u8]) -> VerifiedWarp {
    assert(
        message.len() <= MAX_WARP_MESSAGE_LEN,
        "warp message too large",
    );
    let mut out = vec![0u8; MAX_WARP_MESSAGE_LEN];
    let len = unsafe {
        pulse_verify_warp_message(
            message.as_ptr(),
            message.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
        )
    };
    assert(len > 0, "warp verification failed");
    let len = len as usize;
    assert(len >= 68, "verified warp message too short");

    let mut source_chain_id = [0u8; 32];
    source_chain_id.copy_from_slice(&out[32..64]);
    let address_len = u32::from_le_bytes(out[64..68].try_into().unwrap()) as usize;
    assert(68 + address_len <= len, "verified warp message truncated");
    let source_address = out[68..68 + address_len].to_vec();
    let payload = out[68 + address_len..len].to_vec();

    VerifiedWarp {
        source_chain_id,
        source_address,
        payload,
    }
}

/// Verify an inbound message from the P-Chain and return its payload.
///
/// Traps unless the message was signed by the P-Chain's validators and came
/// from the P-Chain itself.
fn verify_p_chain_message(message: &[u8]) -> Vec<u8> {
    let verified = verify_warp(message);
    assert(
        verified.source_chain_id == P_CHAIN_ID,
        "warp message is not from the P-Chain",
    );
    verified.payload
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// The conversion ID, subnet ID, and admin account, stored in the config table.
struct Config {
    conversion_id: [u8; 32],
    subnet_id: [u8; 32],
    /// The account allowed to register validators. Set to the `init` caller.
    admin: u64,
}

fn load_config() -> Option<Config> {
    let code = receiver();
    let itr = unsafe { db_find_i64(code, code, TABLE_CONFIG, CONFIG_KEY) };
    if itr < 0 {
        return None;
    }
    let mut buf = [0u8; 72];
    let len = unsafe { db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
    if len != 72 {
        return None;
    }
    let mut conversion_id = [0u8; 32];
    let mut subnet_id = [0u8; 32];
    conversion_id.copy_from_slice(&buf[..32]);
    subnet_id.copy_from_slice(&buf[32..64]);
    let admin = u64::from_be_bytes(buf[64..72].try_into().unwrap());
    Some(Config {
        conversion_id,
        subnet_id,
        admin,
    })
}

fn store_config(config: &Config) {
    let code = receiver();
    let mut buf = [0u8; 72];
    buf[..32].copy_from_slice(&config.conversion_id);
    buf[32..64].copy_from_slice(&config.subnet_id);
    buf[64..72].copy_from_slice(&config.admin.to_be_bytes());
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
    /// The account allowed to change this validator's weight or remove it.
    manager: u64,
    remaining_balance_owner: PChainOwner,
    disable_owner: PChainOwner,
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
    // The row is variable length because the owners carry address lists. Ask
    // for the size first, then read the whole row.
    let size = unsafe { db_get_i64(itr, core::ptr::null_mut(), 0) };
    if size < 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let len = unsafe { db_get_i64(itr, buf.as_mut_ptr(), buf.len() as u32) };
    if len != size {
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
    pos += 1;
    let manager = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let remaining_balance_owner = PChainOwner::decode(&buf, &mut pos);
    let disable_owner = PChainOwner::decode(&buf, &mut pos);
    Some(Validator {
        validation_id: stored_id,
        node_id,
        bls_public_key,
        weight,
        min_nonce,
        active,
        manager,
        remaining_balance_owner,
        disable_owner,
    })
}

fn store_validator(v: &Validator) {
    let code = receiver();
    let key = validator_key(&v.validation_id);
    let mut buf = Vec::with_capacity(32 + NODE_ID_LEN + BLS_PUBLIC_KEY_LEN + 8 + 8 + 1 + 8 + 64);
    buf.extend_from_slice(&v.validation_id);
    buf.extend_from_slice(&v.node_id);
    buf.extend_from_slice(&v.bls_public_key);
    buf.extend_from_slice(&v.weight.to_be_bytes());
    buf.extend_from_slice(&v.min_nonce.to_be_bytes());
    buf.push(v.active as u8);
    buf.extend_from_slice(&v.manager.to_be_bytes());
    v.remaining_balance_owner.encode(&mut buf);
    v.disable_owner.encode(&mut buf);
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

/// `init(conversion_id[32], subnet_id[32], attestation)` — record the
/// conversion after verifying the P-Chain's `SubnetToL1Conversion` attestation.
///
/// The attestation is a signed warp message from the P-Chain whose payload is a
/// `SubnetToL1Conversion`. Its `ID` must equal `conversion_id`, which binds the
/// contract to the conversion the P-Chain actually performed.
fn action_init(data: &[u8]) {
    unsafe { require_auth(receiver()) };
    assert(
        data.len() > 72,
        "init expects conversion id, subnet id, admin, and attestation",
    );
    let mut conversion_id = [0u8; 32];
    let mut subnet_id = [0u8; 32];
    conversion_id.copy_from_slice(&data[..32]);
    subnet_id.copy_from_slice(&data[32..64]);
    let admin = u64::from_be_bytes(data[64..72].try_into().unwrap());
    let attestation = &data[72..];

    // The attestation must be a P-Chain `SubnetToL1Conversion` naming this
    // conversion.
    let payload = verify_p_chain_message(attestation);
    assert(payload.len() == 38, "malformed conversion attestation");
    assert(
        u16::from_be_bytes(payload[0..2].try_into().unwrap()) == CODEC_VERSION,
        "wrong attestation codec version",
    );
    assert(
        u32::from_be_bytes(payload[2..6].try_into().unwrap()) == TYPE_SUBNET_TO_L1_CONVERSION,
        "attestation is not a SubnetToL1Conversion",
    );
    assert(
        payload[6..38] == conversion_id,
        "attestation conversion id does not match",
    );

    // The admin is named explicitly: the contract cannot enumerate which
    // accounts authorized the action, so it cannot infer the caller. The
    // contract account itself is always authorized, so the admin can be handed
    // to an operator without giving up the contract's own authority.
    store_config(&Config {
        conversion_id,
        subnet_id,
        admin,
    });
}

/// `register(node_id[20], bls_public_key[48], expiry u64, weight u64,
///           remaining_balance_owner, disable_owner)` — emit a
/// `RegisterL1Validator` warp message.
///
/// The owners are encoded as `threshold u32 || count u32 || addresses[20]*`.
/// The message is emitted with `pulse_send_warp_message`; the VM wraps it in an
/// `AddressedCall` whose source address is this contract. A relayer aggregates
/// a quorum signature and submits `RegisterL1ValidatorTx` on the P-Chain.
fn action_register(data: &[u8]) {
    let config = load_config().expect("contract not initialized");
    require_admin(&config);

    let mut pos = 0;
    let node_id_bytes = read_bytes(data, &mut pos, NODE_ID_LEN);
    let bls_bytes = read_bytes(data, &mut pos, BLS_PUBLIC_KEY_LEN);
    let expiry = read_u64(data, &mut pos);
    let weight = read_u64(data, &mut pos);
    let remaining_balance_owner = PChainOwner::decode(data, &mut pos);
    let disable_owner = PChainOwner::decode(data, &mut pos);
    let manager = read_u64(data, &mut pos);
    assert(pos == data.len(), "trailing bytes in register");
    assert(weight != 0, "weight must be non-zero");

    let mut node_id = [0u8; NODE_ID_LEN];
    node_id.copy_from_slice(&node_id_bytes);
    let mut bls_public_key = [0u8; BLS_PUBLIC_KEY_LEN];
    bls_public_key.copy_from_slice(&bls_bytes);

    let payload = encode_register_l1_validator(
        &config.subnet_id,
        &node_id,
        &bls_public_key,
        expiry,
        &remaining_balance_owner,
        &disable_owner,
        weight,
    );
    let validation_id = validation_id_of(&payload);

    // A validation ID identifies one validator; re-registering it would create
    // a second record for the same validator.
    assert(
        load_validator(&validation_id).is_none(),
        "validator already registered",
    );

    // Record the validator as pending registration.
    store_validator(&Validator {
        validation_id,
        node_id,
        bls_public_key,
        weight,
        min_nonce: 0,
        active: false,
        manager,
        remaining_balance_owner,
        disable_owner,
    });

    let mut id = [0u8; 32];
    unsafe { pulse_send_warp_message(payload.as_ptr(), payload.len() as u32, id.as_mut_ptr()) };
}

/// `setweight(validation_id[32], nonce u64, weight u64)` — emit an
/// `L1ValidatorWeight` warp message.
///
/// The nonce must be at least the validator's `min_nonce` and is recorded as
/// emitted, so the same nonce cannot be used twice.
fn action_setweight(data: &[u8]) {
    let config = load_config().expect("contract not initialized");
    let mut pos = 0;
    let id_bytes = read_bytes(data, &mut pos, VALIDATION_ID_LEN);
    let nonce = read_u64(data, &mut pos);
    let weight = read_u64(data, &mut pos);
    assert(pos == data.len(), "trailing bytes in setweight");

    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&id_bytes);

    let mut validator = load_validator(&validation_id).expect("unknown validator");
    require_validator_auth(&config, &validator);
    assert(validator.active, "validator is not active");
    assert(nonce >= validator.min_nonce, "stale nonce");
    assert(weight != 0, "use remove to set weight to zero");

    // Record the emitted nonce so it cannot be reused.
    validator.min_nonce = nonce.saturating_add(1);
    store_validator(&validator);

    let payload = encode_l1_validator_weight(&validation_id, nonce, weight);
    let mut id = [0u8; 32];
    unsafe { pulse_send_warp_message(payload.as_ptr(), payload.len() as u32, id.as_mut_ptr()) };
}

/// `remove(validation_id[32])` — emit an `L1ValidatorWeight` with
/// `nonce = MaxUint64` and `weight = 0`.
fn action_remove(data: &[u8]) {
    let config = load_config().expect("contract not initialized");
    assert(data.len() == VALIDATION_ID_LEN, "remove expects 32 bytes");
    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(data);

    let validator = load_validator(&validation_id).expect("unknown validator");
    require_validator_auth(&config, &validator);
    assert(validator.active, "validator is not active");
    assert(validator_count() > 1, "cannot remove the last validator");

    let payload = encode_l1_validator_weight(&validation_id, REMOVAL_NONCE, 0);
    let mut id = [0u8; 32];
    unsafe { pulse_send_warp_message(payload.as_ptr(), payload.len() as u32, id.as_mut_ptr()) };
}

/// `confirm(attestation)` — verify a P-Chain `L1ValidatorRegistration` and
/// update the validator's active flag.
///
/// The attestation is a signed warp message from the P-Chain whose payload is
/// an `L1ValidatorRegistration`. The contract trusts only the P-Chain's
/// signature, never the caller's claim.
fn action_confirm(data: &[u8]) {
    // The P-Chain's signature is the authority here: a valid attestation cannot
    // be forged, so any caller may relay it.
    let payload = verify_p_chain_message(data);
    assert(payload.len() == 39, "malformed registration attestation");
    assert(
        u32::from_be_bytes(payload[2..6].try_into().unwrap()) == TYPE_L1_VALIDATOR_REGISTRATION,
        "attestation is not an L1ValidatorRegistration",
    );
    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&payload[6..38]);
    let registered = payload[38] != 0;

    let mut validator = load_validator(&validation_id).expect("unknown validator");
    validator.active = registered;
    store_validator(&validator);
}

/// `applyweight(attestation)` — verify a P-Chain `L1ValidatorWeight` and update
/// the validator's weight and nonce.
fn action_applyweight(data: &[u8]) {
    // The P-Chain's signature is the authority here: a valid attestation cannot
    // be forged, so any caller may relay it.
    let payload = verify_p_chain_message(data);
    assert(payload.len() == 54, "malformed weight attestation");
    assert(
        u32::from_be_bytes(payload[2..6].try_into().unwrap()) == TYPE_L1_VALIDATOR_WEIGHT,
        "attestation is not an L1ValidatorWeight",
    );
    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&payload[6..38]);
    let nonce = u64::from_be_bytes(payload[38..46].try_into().unwrap());
    let weight = u64::from_be_bytes(payload[46..54].try_into().unwrap());

    let mut validator = load_validator(&validation_id).expect("unknown validator");
    assert(nonce >= validator.min_nonce, "stale nonce");
    validator.min_nonce = nonce.saturating_add(1);
    validator.weight = weight;
    if weight == 0 {
        validator.active = false;
    }
    store_validator(&validator);
}

/// `verify(attestation)` — verify a P-Chain `L1ValidatorRegistration` and trap
/// unless it is authentic. Exists so a relayer can prove the P-Chain's
/// confirmation to the contract without changing state.
fn action_verify(data: &[u8]) {
    // The P-Chain's signature is the authority here: a valid attestation cannot
    // be forged, so any caller may relay it.
    let payload = verify_p_chain_message(data);
    assert(payload.len() == 39, "malformed registration attestation");
    assert(
        u32::from_be_bytes(payload[2..6].try_into().unwrap()) == TYPE_L1_VALIDATOR_REGISTRATION,
        "attestation is not an L1ValidatorRegistration",
    );
}

/// `increasebalance(validation_id[32], balance u64)` — record an intent to add
/// to a validator's continuous-fee balance.
///
/// The P-Chain's `IncreaseL1ValidatorBalanceTx` carries the balance directly,
/// so the contract only needs to confirm the validator exists and is active.
fn action_increasebalance(data: &[u8]) {
    let config = load_config().expect("contract not initialized");
    let mut pos = 0;
    let id_bytes = read_bytes(data, &mut pos, VALIDATION_ID_LEN);
    let balance = read_u64(data, &mut pos);
    assert(pos == data.len(), "trailing bytes in increasebalance");
    assert(balance != 0, "balance must be greater than zero");

    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(&id_bytes);
    let validator = load_validator(&validation_id).expect("unknown validator");
    require_validator_auth(&config, &validator);
    assert(validator.active, "validator is not active");
}

/// `disable(validation_id[32])` — mark a validator inactive.
///
/// The P-Chain's `DisableL1ValidatorTx` is authorized by the validator's
/// `DeactivationOwner`, not by this contract, so the contract only records the
/// resulting state.
fn action_disable(data: &[u8]) {
    let config = load_config().expect("contract not initialized");
    assert(data.len() == VALIDATION_ID_LEN, "disable expects 32 bytes");
    let mut validation_id = [0u8; 32];
    validation_id.copy_from_slice(data);

    let mut validator = load_validator(&validation_id).expect("unknown validator");
    require_validator_auth(&config, &validator);
    assert(validator.active, "validator is not active");
    validator.active = false;
    store_validator(&validator);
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
fn name_increasebalance() -> u64 {
    name("increasebal")
}
fn name_disable() -> u64 {
    name("disable")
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
    } else if action == name_increasebalance() {
        action_increasebalance(&data);
    } else if action == name_disable() {
        action_disable(&data);
    } else {
        assert(false, "unknown action");
    }
}
