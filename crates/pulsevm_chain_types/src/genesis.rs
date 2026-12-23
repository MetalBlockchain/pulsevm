//! Pure-Rust `genesis_state` parsing.
//!
//! The node receives `genesis.json` from AvalancheGo and needs three things out
//! of it to author the chain's initial state: the initial timestamp, the initial
//! block-signing key, and the initial chain configuration. This mirrors what the
//! C++ `genesis_state` (parsed by fc's reflection) yields, without the bridge:
//!
//!   * the timestamp is an ISO-8601 UTC datetime (optionally with a fractional second), read to
//!     microseconds since the 1970 epoch exactly as `fc::time_point::from_iso_string` does;
//!   * the key is a modern `PUB_K1_` string or the legacy `EOS` K1 form used by XPR;
//!   * `initial_configuration` overlays onto the C++ struct defaults, so a `genesis.json` that
//!     omits `max_transaction_delay` / `deferred_trx_expiration_window` (both value-initialised to
//!     0 in the `genesis_state` aggregate initialiser) leaves them 0.

use std::collections::BTreeSet;

use pulsevm_crypto::k1::K1PublicKey;
use pulsevm_error::ChainError;
use serde::Deserialize;

use crate::config::ChainConfigV0;

/// The runtime default for `max_action_return_value_size` (config.hpp).
const DEFAULT_MAX_ACTION_RETURN_VALUE_SIZE: u32 = 256;
/// Upper bound on migration activation signers committed in genesis.
const MAX_ACTIVATION_SIGNERS: usize = 1024;

/// The subset of `genesis_state` the chain actually consumes at initialization.
#[derive(Clone, Debug)]
pub struct GenesisState {
    /// Microseconds since the 1970 epoch (the fc `time_point` count).
    pub initial_timestamp_micros: i64,
    /// The genesis block-signing / system-account key.
    pub initial_key: K1PublicKey,
    /// The initial chain configuration.
    pub initial_configuration: ChainConfigV0,
    /// `max_action_return_value_size`: not part of `ChainConfigV0` (the runtime
    /// does not track it), but part of the genesis serialization the chain id is
    /// computed over, so it is carried here.
    pub max_action_return_value_size: u32,
    /// Whether `max_action_return_value_size` was present in the genesis JSON.
    /// EOSIO 2.0-era chains such as XPR predate this configuration field, so
    /// their chain ID is computed using the older 17-field packed layout.
    pub chain_id_includes_max_action_return_value_size: bool,
    /// Optional Pulse migration extension. It is the SHA-256 of the Arena
    /// checkpoint committed by a migration manifest. Normal XPR-compatible
    /// genesis files omit it and retain their original packed chain-id layout.
    pub migration_checkpoint_sha256: Option<[u8; 32]>,
    /// Migration extension: the hash of the source chain's published active
    /// producer schedule (`pack_schedule_hash` over its version and
    /// producers). The schedule can be read from any XPR node and published
    /// weeks ahead, so it is a fact from outside the bundle: the converter,
    /// the restore gate, the offline verifier and every voter compare the
    /// committee they hold against it. Only valid together with
    /// `migration_checkpoint_sha256`.
    pub migration_schedule_sha256: Option<[u8; 32]>,
    /// Optional operator-pinned chain id (U-1). When present, nodes use it
    /// instead of the computed hash, so wallets and exchanges can ship the
    /// successor id at T-14, before the checkpoint it names exists. The
    /// confirmation still binds the checkpoint unconditionally, so a pinned
    /// id never lets a wrong state through the gate. Absent by default:
    /// derivation is bit-for-bit unchanged.
    pub chain_id_override: Option<[u8; 32]>,
    /// Optional sealed-start validator activation signers (#113). When set
    /// alongside `activation_threshold`, the successor stays sealed at H
    /// (admitting no transactions and refusing H+1 blocks) until a threshold
    /// COMMIT activation certificate is loaded and carried in H+1.
    pub activation_signers: Option<Vec<K1PublicKey>>,
    /// Minimum distinct signatures from `activation_signers` required to
    /// unseal H+1 (#113).
    pub activation_threshold: Option<u32>,
}

impl GenesisState {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChainError> {
        let s = std::str::from_utf8(bytes)
            .map_err(|e| ChainError::ParseError(format!("genesis is not UTF-8: {e}")))?;
        Self::from_json(s)
    }

    pub fn from_json(json: &str) -> Result<Self, ChainError> {
        let raw: RawGenesis = serde_json::from_str(json)
            .map_err(|e| ChainError::ParseError(format!("failed to parse genesis json: {e}")))?;

        let initial_timestamp_micros = iso_to_micros(&raw.initial_timestamp)?;
        let initial_key = K1PublicKey::from_string(&raw.initial_key)
            .map_err(|e| ChainError::GenesisError(format!("invalid genesis key: {e:?}")))?;
        let chain_id_includes_max_action_return_value_size = raw
            .initial_configuration
            .max_action_return_value_size
            .is_some();
        let max_action_return_value_size = raw
            .initial_configuration
            .max_action_return_value_size
            .unwrap_or(DEFAULT_MAX_ACTION_RETURN_VALUE_SIZE);
        let initial_configuration = raw.initial_configuration.into();
        let migration_checkpoint_sha256 = raw
            .migration_checkpoint_sha256
            .as_deref()
            .map(|value| decode_hex_32("migration_checkpoint_sha256", value))
            .transpose()?;
        let migration_schedule_sha256 = raw
            .migration_schedule_sha256
            .as_deref()
            .map(|value| decode_hex_32("migration_schedule_sha256", value))
            .transpose()?;
        if migration_schedule_sha256.is_some() && migration_checkpoint_sha256.is_none() {
            return Err(ChainError::GenesisError(
                "migration_schedule_sha256 is only valid with migration_checkpoint_sha256".into(),
            ));
        }
        let chain_id_override = raw
            .chain_id
            .as_deref()
            .map(|value| decode_hex_32("chain_id", value))
            .transpose()?;
        let activation_signers = match raw.activation_signers {
            Some(values) => {
                if migration_checkpoint_sha256.is_none() {
                    return Err(ChainError::GenesisError(
                        "activation_signers is only valid with migration_checkpoint_sha256".into(),
                    ));
                }
                if values.is_empty() || values.len() > MAX_ACTIVATION_SIGNERS {
                    return Err(ChainError::GenesisError(format!(
                        "activation_signers count {} out of range [1, {MAX_ACTIVATION_SIGNERS}]",
                        values.len()
                    )));
                }
                let mut seen = BTreeSet::new();
                let mut parsed = Vec::with_capacity(values.len());
                for value in values {
                    let key = K1PublicKey::from_string(&value).map_err(|e| {
                        ChainError::GenesisError(format!("invalid activation signer key: {e:?}"))
                    })?;
                    if !seen.insert(key.compressed()) {
                        return Err(ChainError::GenesisError(format!(
                            "duplicate activation signer key {}",
                            key
                        )));
                    }
                    parsed.push(key);
                }
                Some(parsed)
            }
            None => None,
        };
        let activation_threshold = raw.activation_threshold;
        match (&activation_signers, activation_threshold) {
            (Some(signers), Some(threshold)) => {
                if threshold == 0 || threshold as usize > signers.len() {
                    return Err(ChainError::GenesisError(format!(
                        "activation_threshold {threshold} out of range [1, {}]",
                        signers.len()
                    )));
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(ChainError::GenesisError(
                    "activation_signers and activation_threshold must be configured together"
                        .into(),
                ));
            }
            (None, None) => {}
        }

        Ok(GenesisState {
            initial_timestamp_micros,
            initial_key,
            initial_configuration,
            max_action_return_value_size,
            chain_id_includes_max_action_return_value_size,
            migration_checkpoint_sha256,
            migration_schedule_sha256,
            chain_id_override,
            activation_signers,
            activation_threshold,
        })
    }

    /// The initial key packed to its 34-byte on-chain form.
    pub fn initial_key_packed(&self) -> [u8; 34] {
        self.initial_key.to_packed()
    }

    /// The chain id: the operator-pinned `chain_id` override when present
    /// (U-1), else `sha256(fc::raw::pack(genesis_state))`, reproducing
    /// `genesis_state::compute_chain_id`. fc packs the reflected members in
    /// declaration order — the timestamp as an i64 microsecond count, the key in
    /// its 34-byte form, then each `chain_config` field as its little-endian
    /// integer. Modern genesis files end with
    /// `max_action_return_value_size`; EOSIO 2.0-era files use the historical
    /// 17-field layout and omit it.
    pub fn compute_chain_id(&self) -> [u8; 32] {
        if let Some(pinned) = self.chain_id_override {
            return pinned;
        }
        self.compute_ceremony_chain_id()
    }

    /// The id wallets sign transactions under on the successor chain: the
    /// pinned override when the genesis has one, else the platform
    /// (blockchain) id, which is `None` while it is still unknown. One
    /// definition, so the restore gate, the offline verifier, the voter and
    /// the ceremony tool cannot disagree about which id must differ from the
    /// source chain's.
    pub fn successor_signing_id(&self, platform_chain_id: Option<[u8; 32]>) -> Option<[u8; 32]> {
        self.chain_id_override.or(platform_chain_id)
    }

    /// The chain id the cutover ceremony binds: the hash of the genesis fields
    /// (initial key, timestamp, configuration, the migration checkpoint hash,
    /// the published schedule hash) and, when present, the `chain_id`
    /// override. `compute_chain_id` with an override is just a pinned number
    /// that commits nothing about the genesis, so binding the ceremony to it
    /// alone would let a bundle keep the pinned id and swap the initial key
    /// (which seeds the new chain's producer schedule); binding the fields
    /// without the override would let whoever creates the chain choose the id
    /// wallets sign for after the quorum signed. This id covers both, and is
    /// what the declaration, confirmation, voter and restore gate use.
    pub fn compute_ceremony_chain_id(&self) -> [u8; 32] {
        let mut buf: Vec<u8> = Vec::with_capacity(34 + 8 + 19 * 4 + 32);
        let c = &self.initial_configuration;

        buf.extend_from_slice(&self.initial_timestamp_micros.to_le_bytes());
        buf.extend_from_slice(&self.initial_key.to_packed());

        buf.extend_from_slice(&c.max_block_net_usage.to_le_bytes());
        buf.extend_from_slice(&c.target_block_net_usage_pct.to_le_bytes());
        buf.extend_from_slice(&c.max_transaction_net_usage.to_le_bytes());
        buf.extend_from_slice(&c.base_per_transaction_net_usage.to_le_bytes());
        buf.extend_from_slice(&c.net_usage_leeway.to_le_bytes());
        buf.extend_from_slice(&c.context_free_discount_net_usage_num.to_le_bytes());
        buf.extend_from_slice(&c.context_free_discount_net_usage_den.to_le_bytes());
        buf.extend_from_slice(&c.max_block_cpu_usage.to_le_bytes());
        buf.extend_from_slice(&c.target_block_cpu_usage_pct.to_le_bytes());
        buf.extend_from_slice(&c.max_transaction_cpu_usage.to_le_bytes());
        buf.extend_from_slice(&c.min_transaction_cpu_usage.to_le_bytes());
        buf.extend_from_slice(&c.max_transaction_lifetime.to_le_bytes());
        buf.extend_from_slice(&c.deferred_trx_expiration_window.to_le_bytes());
        buf.extend_from_slice(&c.max_transaction_delay.to_le_bytes());
        buf.extend_from_slice(&c.max_inline_action_size.to_le_bytes());
        buf.extend_from_slice(&c.max_inline_action_depth.to_le_bytes());
        buf.extend_from_slice(&c.max_authority_depth.to_le_bytes());
        if self.chain_id_includes_max_action_return_value_size {
            buf.extend_from_slice(&self.max_action_return_value_size.to_le_bytes());
        }

        // Pulse uses a trailing binary extension only for migration chains,
        // which preserves ordinary XPR-compatible chain ids while ensuring
        // every migration checkpoint has a distinct target chain identity.
        if let Some(checkpoint_sha256) = self.migration_checkpoint_sha256 {
            buf.extend_from_slice(&checkpoint_sha256);
        }
        // Later migration extensions carry a one-byte tag so no combination
        // of present fields can produce another combination's preimage.
        if let Some(schedule_sha256) = self.migration_schedule_sha256 {
            buf.push(0x01);
            buf.extend_from_slice(&schedule_sha256);
        }
        // The override is the id wallets sign for, so it is part of what the
        // ceremony commits to whenever it is present: whoever creates the
        // chain cannot choose it after the quorum signed.
        if let Some(pinned) = self.chain_id_override {
            buf.push(0x02);
            buf.extend_from_slice(&pinned);
        }
        // Sealed-start activation signers and threshold (#113): committed into
        // the ceremony id so changing the gate signers or quorum changes the
        // chain identity the cutover confirmation signs.
        if let (Some(signers), Some(threshold)) =
            (&self.activation_signers, self.activation_threshold)
        {
            buf.push(0x03);
            buf.extend_from_slice(&threshold.to_le_bytes());
            buf.extend_from_slice(&(signers.len() as u32).to_le_bytes());
            for signer in signers {
                buf.extend_from_slice(&signer.compressed());
            }
        }

        pulsevm_crypto::Digest::hash(&buf).0
    }
}

#[derive(Deserialize)]
struct RawGenesis {
    initial_timestamp: String,
    initial_key: String,
    initial_configuration: RawConfig,
    #[serde(default)]
    migration_checkpoint_sha256: Option<String>,
    #[serde(default)]
    migration_schedule_sha256: Option<String>,
    /// U-1 operator-pinned chain id. Independent of the checkpoint: the
    /// pin names the chain early, the checkpoint still binds the state.
    #[serde(default)]
    chain_id: Option<String>,
    #[serde(default)]
    activation_signers: Option<Vec<String>>,
    #[serde(default)]
    activation_threshold: Option<u32>,
}

fn decode_hex_32(field: &str, value: &str) -> Result<[u8; 32], ChainError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ChainError::GenesisError(format!(
            "{field} must be 64 hexadecimal characters"
        )));
    }
    let mut bytes = [0u8; 32];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (hex_nibble(chunk[0]) << 4) | hex_nibble(chunk[1]);
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("validated hexadecimal input"),
    }
}

/// The genesis `chain_config` fields. `max_action_return_value_size` is retained
/// for chain-ID packing even though `ChainConfigV0` does not track it at runtime;
/// `deferred_trx_expiration_window` and `max_transaction_delay` default to 0 to
/// match the C++ `genesis_state` aggregate initialiser, which omits them.
#[derive(Deserialize)]
struct RawConfig {
    max_block_net_usage: u64,
    target_block_net_usage_pct: u32,
    max_transaction_net_usage: u32,
    base_per_transaction_net_usage: u32,
    net_usage_leeway: u32,
    context_free_discount_net_usage_num: u32,
    context_free_discount_net_usage_den: u32,
    max_block_cpu_usage: u32,
    target_block_cpu_usage_pct: u32,
    max_transaction_cpu_usage: u32,
    min_transaction_cpu_usage: u32,
    max_transaction_lifetime: u32,
    #[serde(default)]
    deferred_trx_expiration_window: u32,
    #[serde(default)]
    max_transaction_delay: u32,
    max_inline_action_size: u32,
    max_inline_action_depth: u16,
    max_authority_depth: u16,
    #[serde(default)]
    max_action_return_value_size: Option<u32>,
}

impl From<RawConfig> for ChainConfigV0 {
    fn from(c: RawConfig) -> Self {
        ChainConfigV0 {
            max_block_net_usage: c.max_block_net_usage,
            target_block_net_usage_pct: c.target_block_net_usage_pct,
            max_transaction_net_usage: c.max_transaction_net_usage,
            base_per_transaction_net_usage: c.base_per_transaction_net_usage,
            net_usage_leeway: c.net_usage_leeway,
            context_free_discount_net_usage_num: c.context_free_discount_net_usage_num,
            context_free_discount_net_usage_den: c.context_free_discount_net_usage_den,
            max_block_cpu_usage: c.max_block_cpu_usage,
            target_block_cpu_usage_pct: c.target_block_cpu_usage_pct,
            max_transaction_cpu_usage: c.max_transaction_cpu_usage,
            min_transaction_cpu_usage: c.min_transaction_cpu_usage,
            max_transaction_lifetime: c.max_transaction_lifetime,
            deferred_trx_expiration_window: c.deferred_trx_expiration_window,
            max_transaction_delay: c.max_transaction_delay,
            max_inline_action_size: c.max_inline_action_size,
            max_inline_action_depth: c.max_inline_action_depth,
            max_authority_depth: c.max_authority_depth,
        }
    }
}

/// Parse an ISO-8601 UTC datetime (`YYYY-MM-DDTHH:MM:SS`, with an optional
/// `.fraction`) to microseconds since 1970-01-01, matching
/// `fc::time_point::from_iso_string`. No timezone offset is accepted (fc treats
/// the value as UTC), and the fractional part is read to microsecond precision.
fn iso_to_micros(s: &str) -> Result<i64, ChainError> {
    let bad = || ChainError::ParseError(format!("invalid genesis timestamp: {s:?}"));

    let (main, frac) = match s.split_once('.') {
        Some((m, f)) => (m, Some(f)),
        None => (s, None),
    };
    let (date, time) = main.split_once('T').ok_or_else(bad)?;

    let mut d = date.split('-');
    let year: i64 = d.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let month: i64 = d.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let day: i64 = d.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(bad());
    }

    let mut t = time.split(':');
    let hour: i64 = t.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let minute: i64 = t.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let second: i64 = t.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    if t.next().is_some() || hour >= 24 || minute >= 60 || second >= 61 {
        return Err(bad());
    }

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second;
    let mut micros = secs.checked_mul(1_000_000).ok_or_else(bad)?;

    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        // fc keeps microsecond precision: take the first 6 fractional digits and
        // right-pad, so ".5" is 500000us and ".000001" is 1us.
        let mut buf = [b'0'; 6];
        for (i, b) in f.bytes().take(6).enumerate() {
            buf[i] = b;
        }
        let frac_us: i64 = std::str::from_utf8(&buf)
            .unwrap()
            .parse()
            .map_err(|_| bad())?;
        micros += frac_us;
    }

    Ok(micros)
}

/// Days from 1970-01-01 to the given civil date (Howard Hinnant's algorithm),
/// valid for the full proleptic Gregorian range.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xpr_mainnet_genesis_has_canonical_chain_id() {
        let genesis = GenesisState::from_json(include_str!(
            "../../../tools/xpr-chainbase-export/xpr-mainnet-genesis.json"
        ))
        .unwrap();
        let chain_id: String = genesis
            .compute_chain_id()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            chain_id,
            "384da888112027f0321850a169f737c33e53b388aad48b5adace4bab97f437e0"
        );
    }

    #[test]
    fn parses_epoch_and_fractions() {
        assert_eq!(iso_to_micros("1970-01-01T00:00:00").unwrap(), 0);
        // 2023-01-01T00:00:00 UTC = 1672531200s.
        assert_eq!(
            iso_to_micros("2023-01-01T00:00:00").unwrap(),
            1_672_531_200_000_000
        );
        assert_eq!(
            iso_to_micros("2023-01-01T00:00:00.500").unwrap(),
            1_672_531_200_500_000
        );
        assert_eq!(
            iso_to_micros("2023-01-01T00:00:00.000001").unwrap(),
            1_672_531_200_000_001
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(iso_to_micros("not-a-date").is_err());
        assert!(iso_to_micros("2023-13-01T00:00:00").is_err());
        assert!(iso_to_micros("2023-01-01T25:00:00").is_err());
    }

    /// Known-answer for `compute_chain_id`, frozen from the C++
    /// `genesis_state::compute_chain_id` oracle (see
    /// `pulsevm_database/tests/genesis_chain_id_cross_validation.rs`). Guards the
    /// fc-pack layout after the bridge is gone.
    #[test]
    fn chain_id_matches_frozen_oracle() {
        let json = r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 3600,
                "deferred_trx_expiration_window": 600,
                "max_transaction_delay": 3888000,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        }"#;
        let id = GenesisState::from_json(json).unwrap().compute_chain_id();
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "0c880c391f7d695f3d64e57e1ee396c9b26b8e089f440d917493d83a2df9c306"
        );
    }

    #[test]
    fn migration_checkpoint_changes_chain_id() {
        let base = r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 3600,
                "deferred_trx_expiration_window": 600,
                "max_transaction_delay": 3888000,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        }"#;
        let mut migrated: serde_json::Value = serde_json::from_str(base).unwrap();
        migrated["migration_checkpoint_sha256"] = serde_json::Value::String(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        );
        let base = GenesisState::from_json(base).unwrap();
        let migrated = GenesisState::from_json(&migrated.to_string()).unwrap();
        assert_ne!(base.compute_chain_id(), migrated.compute_chain_id());
        assert_eq!(migrated.migration_checkpoint_sha256, Some([0xaa; 32]));
    }

    #[test]
    fn chain_id_override_pins_the_id_alongside_the_checkpoint() {
        // The U-1 combination: a checkpoint (binds the state) plus a pinned
        // id (names the chain early for wallets). The pin wins for the id;
        // the checkpoint is still parsed and enforced downstream.
        let mut pinned: serde_json::Value = serde_json::from_str(
            r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 3600,
                "deferred_trx_expiration_window": 600,
                "max_transaction_delay": 3888000,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        }"#,
        )
        .unwrap();
        pinned["migration_checkpoint_sha256"] = serde_json::Value::String(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        );
        pinned["chain_id"] = serde_json::Value::String(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        );
        let pinned = GenesisState::from_json(&pinned.to_string()).unwrap();
        assert_eq!(pinned.compute_chain_id(), [0xbb; 32]);
        assert_eq!(pinned.migration_checkpoint_sha256, Some([0xaa; 32]));
        assert_eq!(pinned.chain_id_override, Some([0xbb; 32]));
    }

    #[test]
    fn the_signing_id_is_the_pin_when_set_and_the_platform_id_otherwise() {
        let json = |chain_id: Option<&str>| {
            let mut genesis: serde_json::Value = serde_json::from_str(
                r#"{
                "initial_timestamp": "2023-01-01T00:00:00",
                "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
                "initial_configuration": {
                    "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
                    "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
                    "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
                    "context_free_discount_net_usage_den": 100, "max_block_cpu_usage": 3000000000,
                    "target_block_cpu_usage_pct": 2500, "max_transaction_cpu_usage": 1000000000,
                    "min_transaction_cpu_usage": 100000, "max_transaction_lifetime": 3600,
                    "deferred_trx_expiration_window": 600, "max_transaction_delay": 3888000,
                    "max_inline_action_size": 4096, "max_inline_action_depth": 6,
                    "max_authority_depth": 6, "max_action_return_value_size": 256
                }
            }"#,
            )
            .unwrap();
            if let Some(id) = chain_id {
                genesis["chain_id"] = id.into();
            }
            GenesisState::from_json(&genesis.to_string()).unwrap()
        };
        let pinned = json(Some(&"bb".repeat(32)));
        assert_eq!(
            pinned.successor_signing_id(Some([0x11; 32])),
            Some([0xbb; 32])
        );
        // The pin decides even before the platform id exists.
        assert_eq!(pinned.successor_signing_id(None), Some([0xbb; 32]));
        let plain = json(None);
        assert_eq!(
            plain.successor_signing_id(Some([0x11; 32])),
            Some([0x11; 32])
        );
        assert_eq!(plain.successor_signing_id(None), None);
    }

    #[test]
    fn chain_id_override_absent_keeps_derivation_bit_for_bit() {
        // The frozen oracle value must survive the new field: absent pin
        // means the historical derivation, byte for byte.
        let json = r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 3600,
                "deferred_trx_expiration_window": 600,
                "max_transaction_delay": 3888000,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        }"#;
        let plain = GenesisState::from_json(json).unwrap();
        assert_eq!(plain.chain_id_override, None);
        let hex: String = plain
            .compute_chain_id()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "0c880c391f7d695f3d64e57e1ee396c9b26b8e089f440d917493d83a2df9c306"
        );
    }

    #[test]
    fn rejects_malformed_chain_id_override() {
        let mut bad: serde_json::Value = serde_json::from_str(
            r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 3600,
                "deferred_trx_expiration_window": 600,
                "max_transaction_delay": 3888000,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        }"#,
        )
        .unwrap();
        bad["chain_id"] = serde_json::Value::String("not-hex".into());
        let error = GenesisState::from_json(&bad.to_string()).unwrap_err();
        assert!(format!("{error:?}").contains("chain_id"), "{error:?}");
    }

    #[test]
    fn defaults_omitted_delay_fields_to_zero() {
        let json = r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 4294967295,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        }"#;
        let g = GenesisState::from_json(json).unwrap();
        assert_eq!(g.initial_configuration.max_transaction_delay, 0);
        assert_eq!(g.initial_configuration.deferred_trx_expiration_window, 0);
        assert_eq!(g.initial_configuration.max_block_cpu_usage, 3_000_000_000);
    }

    #[test]
    fn ceremony_chain_id_commits_the_genesis_even_with_an_override() {
        let genesis = |timestamp: &str, pinned: Option<&str>| {
            let mut value: serde_json::Value = serde_json::from_str(
                r#"{
                "initial_timestamp": "2023-01-01T00:00:00",
                "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
                "initial_configuration": {
                    "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
                    "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
                    "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
                    "context_free_discount_net_usage_den": 100, "max_block_cpu_usage": 3000000000,
                    "target_block_cpu_usage_pct": 2500, "max_transaction_cpu_usage": 1000000000,
                    "min_transaction_cpu_usage": 100000, "max_transaction_lifetime": 3600,
                    "deferred_trx_expiration_window": 600, "max_transaction_delay": 3888000,
                    "max_inline_action_size": 4096, "max_inline_action_depth": 6,
                    "max_authority_depth": 6, "max_action_return_value_size": 256
                }
            }"#,
            )
            .unwrap();
            value["initial_timestamp"] = timestamp.into();
            if let Some(pinned) = pinned {
                value["chain_id"] = pinned.into();
            }
            GenesisState::from_json(&value.to_string()).unwrap()
        };
        let pinned = "bb".repeat(32);
        let plain = genesis("2023-01-01T00:00:00", None);
        let overridden = genesis("2023-01-01T00:00:00", Some(&pinned));
        let altered = genesis("2023-01-02T00:00:00", Some(&pinned));
        // The override still names the chain at runtime...
        assert_eq!(overridden.compute_chain_id(), altered.compute_chain_id());
        // ...but the ceremony id commits the genesis fields AND the override,
        // so the quorum cannot sign one genesis and restore under another,
        // and the override cannot be chosen after the signatures.
        assert_ne!(
            overridden.compute_ceremony_chain_id(),
            altered.compute_ceremony_chain_id()
        );
        assert_ne!(
            overridden.compute_ceremony_chain_id(),
            plain.compute_ceremony_chain_id()
        );
        let other_override = genesis("2023-01-01T00:00:00", Some(&"cc".repeat(32)));
        assert_ne!(
            overridden.compute_ceremony_chain_id(),
            other_override.compute_ceremony_chain_id()
        );
        // No override: unchanged from the plain derivation.
        assert_eq!(plain.compute_ceremony_chain_id(), plain.compute_chain_id());
    }

    #[test]
    fn activation_signers_validate_bounds_and_commit_to_ceremony_chain_id() {
        let mut base: serde_json::Value = serde_json::from_str(
            r#"{
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX",
            "initial_configuration": {
                "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100, "max_block_cpu_usage": 3000000000,
                "target_block_cpu_usage_pct": 2500, "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000, "max_transaction_lifetime": 3600,
                "deferred_trx_expiration_window": 600, "max_transaction_delay": 3888000,
                "max_inline_action_size": 4096, "max_inline_action_depth": 6,
                "max_authority_depth": 6, "max_action_return_value_size": 256
            },
            "migration_checkpoint_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }"#,
        )
        .unwrap();
        let without = GenesisState::from_json(&base.to_string()).unwrap();

        let k1 = pulsevm_crypto::k1::K1PrivateKey::from_seed_string("act-1")
            .unwrap()
            .public_key()
            .to_string();
        let k2 = pulsevm_crypto::k1::K1PrivateKey::from_seed_string("act-2")
            .unwrap()
            .public_key()
            .to_string();

        // Missing threshold fails.
        let mut missing_thresh = base.clone();
        missing_thresh["activation_signers"] = serde_json::json!([k1]);
        assert!(GenesisState::from_json(&missing_thresh.to_string()).is_err());

        // Duplicate signer fails.
        let mut dup = base.clone();
        dup["activation_signers"] = serde_json::json!([k1, k1]);
        dup["activation_threshold"] = serde_json::json!(1);
        assert!(GenesisState::from_json(&dup.to_string()).is_err());

        // Threshold 0 or > len fails.
        let mut zero_t = base.clone();
        zero_t["activation_signers"] = serde_json::json!([k1, k2]);
        zero_t["activation_threshold"] = serde_json::json!(0);
        assert!(GenesisState::from_json(&zero_t.to_string()).is_err());

        let mut high_t = base.clone();
        high_t["activation_signers"] = serde_json::json!([k1, k2]);
        high_t["activation_threshold"] = serde_json::json!(3);
        assert!(GenesisState::from_json(&high_t.to_string()).is_err());

        // Valid configuration parses and commits to ceremony chain id.
        base["activation_signers"] = serde_json::json!([k1, k2]);
        base["activation_threshold"] = serde_json::json!(2);
        let sealed = GenesisState::from_json(&base.to_string()).unwrap();
        assert_eq!(sealed.activation_threshold, Some(2));
        assert_eq!(sealed.activation_signers.as_ref().map(Vec::len), Some(2));
        assert_ne!(
            sealed.compute_ceremony_chain_id(),
            without.compute_ceremony_chain_id()
        );
    }
}
