use std::str::FromStr;

use pulsevm_name::Name;
use serde::Deserialize;
use spdlog::{
    Level,
    LevelFilter,
};

use crate::{
    ChainError,
    crypto::PrivateKey,
};

#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    /// Minimum severity emitted by the PulseVM plugin: `trace`, `debug`, `info`,
    /// `warn`, `error`, `critical` or `off`. Absent, the level is
    /// `PULSEVM_LOG_LEVEL` if the binary was launched with it, otherwise info.
    /// It is a setting here because a host such as MetalGo starts the plugin
    /// with a minimal environment of its own. At debug the controller also
    /// hashes all state after every block to print it. Read it through
    /// `log_level()`: a value that is not a level is kept here so it can be
    /// named in the error, not refused at parse time, because refusing to start
    /// under a running MetalGo stalls the chain over a logging typo.
    #[serde(default, rename = "log_level")]
    log_level_setting: Option<serde_json::Value>,
    // Root account used by the native system contract.  PulseVM defaults to
    // `pulse`; XPR/Antelope state imports set this to `eosio`.
    #[serde(default = "default_system_account")]
    pub system_account: Name,
    // Whether PulseVM's native system handlers should be used when the root
    // account receives an action. Imported XPR state should set this false so
    // its deployed eosio.system WASM remains authoritative.
    #[serde(default = "default_native_system_contract")]
    pub native_system_contract: bool,
    /// Validate and produce block signatures using Antelope's block-header
    /// state digest (header + blockroot merkle + pending schedule hash). This is
    /// required for canonical XPR history replay; Pulse migration chains leave
    /// it disabled because they start a new block-signing domain.
    #[serde(default)]
    pub antelope_block_signatures: bool,
    /// Emit per-block trace and chain-state SHiP logs. Nodes enable this by
    /// default; one-shot migration replays may disable it because the canonical
    /// source history already exists and only the final Arena state is needed.
    /// Keep this setting fixed for a data directory: enabling it after skipped
    /// blocks requires rebasing the state-history logs at the current revision.
    #[serde(default = "default_state_history_enabled")]
    pub state_history_enabled: bool,
    /// Preserve continuous history; initialization rejects production or state
    /// sync on this role so a provider cannot silently discard its archive.
    #[serde(default)]
    pub history_provider: bool,
    /// Allow a replay process to truncate accepted block-log entries newer
    /// than its durable Arena revision and replay those blocks from its source.
    /// This is only for explicit offline/follow replay jobs; normal nodes keep
    /// strict block-log and database revision matching.
    #[serde(default)]
    pub allow_replay_recovery: bool,
    // Name of the block producer, must be a valid EOSIO name (up to 12 characters, a-z, 1-5)
    pub producer_name: Name,
    /// Private block-signing key. Required only when `block_production_enabled`
    /// is true; API and history nodes must not need producer secrets.
    #[serde(default)]
    pub producer_key: Option<PrivateKey>,
    /// Whether this node is allowed to construct and sign blocks.
    #[serde(default = "default_block_production_enabled")]
    pub block_production_enabled: bool,
    // Size of the memory mapped database in bytes
    #[serde(default = "default_db_size")]
    pub db_size: u64,
    /// Optional Pulse Arena snapshot produced by the XPR migration tool. When
    /// supplied, it is restored before controller startup and normal Arena
    /// genesis authoring is skipped.
    #[serde(default)]
    pub migration_checkpoint: Option<String>,
    /// Manifest emitted beside `migration_checkpoint`. It binds the checkpoint
    /// bytes and revision to the source state-history export.
    #[serde(default)]
    pub migration_manifest: Option<String>,
    /// Checkpoint hash this operator derived itself, by converting its own
    /// Leap snapshot at H (`xpr_import_check --leap-snapshot`). A migration
    /// restore refuses to start unless it equals the genesis pin and the
    /// manifest hash, so a checkpoint delivered by anyone else is only
    /// trusted once it matches what this operator derived independently.
    /// Required for a migration restore.
    #[serde(default)]
    pub migration_local_checkpoint_sha256: Option<String>,
    /// Path to the sealed-start COMMIT activation certificate JSON (#113).
    /// Required before producing H+1 or admitting transactions when the
    /// migration genesis defines `activation_signers` and
    /// `activation_threshold`.
    #[serde(default)]
    pub migration_activation_certificate: Option<String>,
    // Wall-clock ceiling on how long a single transaction may spend executing
    // before it is abandoned, in milliseconds. This is a SUBJECTIVE, node-local
    // guard (it depends on this machine's speed, not the transaction's result), so
    // it protects against a native/host code path that the deterministic op
    // metering can't bound; it never affects consensus. Measured against raw
    // wall-clock, which includes module compilation. Generous by default (matching
    // the 30s deadline the C++ layer uses) so it only catches genuine runaways, not
    // a slow-but-legitimate compile of a large contract on a slow machine; a
    // producer would tune it down.
    #[serde(default = "default_max_transaction_time_ms")]
    pub max_transaction_time_ms: u32,
    /// Maximum number of `(code, scope, table, payer)` RAM usage series exposed
    /// through the VM metrics endpoint. Zero disables continuous monitoring.
    /// The database applies a hard upper bound to prevent unbounded labels.
    #[serde(default)]
    pub ram_usage_monitor_max_series: usize,
    /// Size at which the arena's write-ahead log is folded into a new
    /// checkpoint. The log is what lets a node killed between clean shutdowns
    /// restart at its last accepted block; the checkpoint rewrites all state,
    /// so this is the one place a long-running node pauses to write it. Lower
    /// it to bound crash-recovery replay, raise it to checkpoint less often.
    #[serde(default = "default_arena_wal_max_bytes")]
    pub arena_wal_max_bytes: u64,
    /// A state summary no more than this many blocks ahead of this node's last
    /// accepted block is skipped, and the node catches up by fetching those blocks
    /// instead. A snapshot install rebases the block log onto the synced tip and
    /// drops its history (a node 5 blocks behind lost 78 MB of it), and it is the
    /// path on which a restart can stall, so it is kept for a node that is far
    /// behind. Zero syncs whenever any summary is ahead.
    #[serde(default = "default_state_sync_min_blocks_behind")]
    pub state_sync_min_blocks_behind: u64,

    /// How long a chain with an empty mempool waits before the producer emits an
    /// empty block, in milliseconds. This keeps head time moving for clients on
    /// an idle chain, but it also sets how fast an idle chain grows: a validator
    /// that is down for 1024 times this interval is far enough behind to
    /// state-sync (a snapshot install that drops its block history). Rounded up
    /// to whole 500 ms slots; must be an integer between 500 and 60000. The
    /// producer's heartbeat timer runs at this interval. Read it through
    /// `empty_block_interval_ms()`: like `log_level`, a bad value is kept so it
    /// can be named in an error and replaced by the default, not refused.
    #[serde(default, rename = "empty_block_interval_ms")]
    empty_block_interval_setting: Option<serde_json::Value>,

    /// Whether this node may install remote state summaries. History providers
    /// must disable this: snapshot installation rebases the block and SHiP logs,
    /// discarding the block-by-block history they are expected to serve.
    #[serde(default = "default_state_sync_enabled")]
    pub state_sync_enabled: bool,

    /// A state summary is built for every block whose height is a multiple of this
    /// (when that block is accepted), and offered to peers that need to state-sync.
    /// The host takes a summary only if over half the validator weight returns the
    /// same one for the same height in one vote, so every validator has to offer the
    /// same heights; a summary of whatever the tip happens to be never agrees. Each
    /// build stops the node for as long as it takes to copy the state (about a second
    /// at mainnet size) on every validator at once, so this is large: 4096 blocks is
    /// about half an hour at two blocks a second. Zero turns summaries off. A node
    /// that joins when no summary is old enough catches up by fetching blocks.
    #[serde(default = "default_state_summary_interval")]
    pub state_summary_interval: u64,

    /// A summary is offered only once it is this many blocks below the tip, so a
    /// peer that picks it is not racing the head.
    #[serde(default = "default_state_summary_min_age")]
    pub state_summary_min_age: u64,
    /// Log the arena state root at info level every this many blocks. Zero (the
    /// default) logs none. The root hashes all state, so it costs time in
    /// proportion to it; it exists so the nodes of a test network can be
    /// compared with each other. It is a setting here and not an environment
    /// variable because a host such as MetalGo starts the plugin with a minimal
    /// environment of its own.
    #[serde(default)]
    pub state_root_log_every: u64,
    /// Legacy setting retained so the VM can return a targeted startup error.
    /// Nonzero values are rejected: a plugin cannot stop or unadvertise its
    /// MetalGo host, so an in-process shutdown leaves the validator lifecycle
    /// in an unsafe state.
    #[serde(default)]
    pub dead_chain_shutdown_after_secs: u64,
}

fn default_state_summary_interval() -> u64 {
    4096
}

fn default_state_summary_min_age() -> u64 {
    8
}

fn default_state_sync_min_blocks_behind() -> u64 {
    1024
}

pub const MIN_EMPTY_BLOCK_INTERVAL_MS: u64 = 500;
pub const MAX_EMPTY_BLOCK_INTERVAL_MS: u64 = 60_000;

fn default_empty_block_interval_ms() -> u64 {
    5_000
}

/// Longest setting text echoed back in the error for an invalid one. The config
/// also carries the producer key, so a value pasted into the wrong field must
/// not end up whole in the log.
const MAX_ECHOED_SETTING_CHARS: usize = 16;

fn echo_setting(value: &serde_json::Value) -> String {
    let mut shown = value.to_string();
    if shown.chars().count() > MAX_ECHOED_SETTING_CHARS {
        shown = shown.chars().take(MAX_ECHOED_SETTING_CHARS).collect();
        shown.push('…');
    }
    shown
}

impl NodeConfig {
    /// The configured empty-block interval, the default when unset, or an
    /// error naming the value when it is not an integer in range: below one
    /// slot it is meaningless, and far above a minute clients see head time
    /// stall. Callers log the error and carry on at the default, because a
    /// node refusing to start under a running MetalGo stalls the whole chain,
    /// a far worse outcome for a mistyped tuning knob than the default cadence.
    pub fn empty_block_interval_ms(&self) -> Result<u64, String> {
        let value = match &self.empty_block_interval_setting {
            None | Some(serde_json::Value::Null) => return Ok(default_empty_block_interval_ms()),
            Some(value) => value,
        };
        match value.as_u64() {
            Some(ms)
                if (MIN_EMPTY_BLOCK_INTERVAL_MS..=MAX_EMPTY_BLOCK_INTERVAL_MS).contains(&ms) =>
            {
                Ok(ms)
            }
            _ => Err(format!(
                "empty_block_interval_ms must be an integer between {MIN_EMPTY_BLOCK_INTERVAL_MS} and {MAX_EMPTY_BLOCK_INTERVAL_MS}, got {}",
                echo_setting(value)
            )),
        }
    }

    /// The empty-block interval in 500 ms slots, rounded up; the default when
    /// the setting is invalid.
    pub fn empty_block_interval_slots(&self) -> u32 {
        self.empty_block_interval_ms()
            .unwrap_or_else(|_| default_empty_block_interval_ms())
            .div_ceil(500) as u32
    }

    /// The configured log level, `Ok(None)` when unset, or an error naming the
    /// value when it is not a level.
    pub fn log_level(&self) -> Result<Option<LevelFilter>, String> {
        let value = match &self.log_level_setting {
            None | Some(serde_json::Value::Null) => return Ok(None),
            Some(value) => value,
        };
        if let Some(text) = value.as_str()
            && let Some(level) = parse_log_level(text)
        {
            return Ok(Some(level));
        }
        Err(format!(
            "invalid log_level {}: expected trace, debug, info, warn, error, critical, or off",
            echo_setting(value)
        ))
    }
}

fn default_state_sync_enabled() -> bool {
    true
}

fn default_block_production_enabled() -> bool {
    true
}

fn default_arena_wal_max_bytes() -> u64 {
    pulsevm_database::DEFAULT_ARENA_WAL_MAX_BYTES
}

impl NodeConfig {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChainError> {
        serde_json::from_slice(bytes)
            .map_err(|e| ChainError::ParseError(format!("failed to parse node config JSON: {e}")))
    }
}

fn parse_log_level(value: &str) -> Option<LevelFilter> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("off") {
        return Some(LevelFilter::Off);
    }
    value
        .parse::<Level>()
        .ok()
        .map(LevelFilter::MoreSevereEqual)
}

fn default_db_size() -> u64 {
    20 * 1024 * 1024 * 1024 // 20 GB
}

fn default_system_account() -> Name {
    Name::from_str("pulse").expect("pulse is a valid system account name")
}

fn default_native_system_contract() -> bool {
    true
}

fn default_state_history_enabled() -> bool {
    true
}

fn default_max_transaction_time_ms() -> u32 {
    30_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_account_defaults_to_pulse() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez"}"#,
        )
        .unwrap();
        assert_eq!(cfg.system_account, Name::from_str("pulse").unwrap());
        assert!(cfg.native_system_contract);
        assert!(cfg.state_history_enabled);
        assert!(!cfg.allow_replay_recovery);
        assert_eq!(cfg.ram_usage_monitor_max_series, 0);
        assert_eq!(
            cfg.arena_wal_max_bytes,
            pulsevm_database::DEFAULT_ARENA_WAL_MAX_BYTES
        );
        assert_eq!(cfg.state_root_log_every, 0);
        assert_eq!(cfg.dead_chain_shutdown_after_secs, 0);
        assert_eq!(cfg.log_level(), Ok(None));
        assert_eq!(cfg.state_sync_min_blocks_behind, 1024);
        assert_eq!(cfg.empty_block_interval_ms(), Ok(5000));
        assert_eq!(cfg.empty_block_interval_slots(), 10);
        assert!(cfg.state_sync_enabled);
        assert_eq!(cfg.state_summary_interval, 4096);
        assert_eq!(cfg.state_summary_min_age, 8);
        assert!(cfg.block_production_enabled);
        assert!(cfg.producer_key.is_some());
    }

    #[test]
    fn legacy_dead_chain_shutdown_timeout_is_still_deserialized() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","dead_chain_shutdown_after_secs":3600}"#,
        )
        .unwrap();
        assert_eq!(cfg.dead_chain_shutdown_after_secs, 3600);
    }

    #[test]
    fn the_state_sync_threshold_is_configurable() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","state_sync_min_blocks_behind":20}"#,
        )
        .unwrap();
        assert_eq!(cfg.state_sync_min_blocks_behind, 20);
    }

    #[test]
    fn state_sync_can_be_disabled_for_history_providers() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","state_sync_enabled":false}"#,
        )
        .unwrap();
        assert!(!cfg.state_sync_enabled);
    }

    #[test]
    fn observer_can_start_without_a_producer_key() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","block_production_enabled":false,"state_sync_enabled":false}"#,
        )
        .unwrap();
        assert!(!cfg.block_production_enabled);
        assert!(!cfg.state_sync_enabled);
        assert!(cfg.producer_key.is_none());
    }

    #[test]
    fn logging_is_set_in_the_chain_config() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","state_root_log_every":1,"log_level":"debug"}"#,
        )
        .unwrap();
        assert_eq!(cfg.state_root_log_every, 1);
        assert_eq!(
            cfg.log_level(),
            Ok(Some(LevelFilter::MoreSevereEqual(Level::Debug)))
        );
    }

    #[test]
    fn wal_checkpoint_threshold_is_configurable() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","arena_wal_max_bytes":1048576}"#,
        )
        .unwrap();
        assert_eq!(cfg.arena_wal_max_bytes, 1_048_576);
    }

    #[test]
    fn log_level_accepts_severities_and_off_and_names_a_typo_without_refusing_the_config() {
        let mut config = serde_json::json!({
            "producer_name": "pulse",
            "producer_key": PrivateKey::random().to_string(),
        });
        for (value, expected) in [
            ("DEBUG", LevelFilter::MoreSevereEqual(Level::Debug)),
            ("warn", LevelFilter::MoreSevereEqual(Level::Warn)),
            ("off", LevelFilter::Off),
        ] {
            config["log_level"] = value.into();
            let parsed = NodeConfig::from_bytes(&serde_json::to_vec(&config).unwrap()).unwrap();
            assert_eq!(parsed.log_level(), Ok(Some(expected)));
        }
        // A typo must not stop the config from parsing: the node falls back to
        // the default level and says why.
        config["log_level"] = "verbose".into();
        let parsed = NodeConfig::from_bytes(&serde_json::to_vec(&config).unwrap()).unwrap();
        let error = parsed.log_level().unwrap_err();
        assert!(error.contains("invalid log_level \"verbose\""), "{error}");
        config["log_level"] = 3.into();
        let parsed = NodeConfig::from_bytes(&serde_json::to_vec(&config).unwrap()).unwrap();
        assert!(parsed.log_level().unwrap_err().contains("log_level 3"));
        // A key pasted into the wrong field is cut short, not logged whole.
        let key = PrivateKey::random().to_string();
        config["log_level"] = key.clone().into();
        let parsed = NodeConfig::from_bytes(&serde_json::to_vec(&config).unwrap()).unwrap();
        let error = parsed.log_level().unwrap_err();
        assert!(!error.contains(&key), "{error}");
        assert!(!error.contains(&key[..MAX_ECHOED_SETTING_CHARS]), "{error}");
    }

    #[test]
    fn replay_recovery_is_opt_in() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","allow_replay_recovery":true}"#,
        )
        .unwrap();
        assert!(cfg.allow_replay_recovery);
    }

    #[test]
    fn ram_usage_monitor_series_limit_is_configurable() {
        let cfg: NodeConfig = serde_json::from_str(
            r#"{"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez","ram_usage_monitor_max_series":512}"#,
        )
        .unwrap();
        assert_eq!(cfg.ram_usage_monitor_max_series, 512);
    }

    #[test]
    fn empty_block_interval_is_configurable_and_range_checked() {
        let parse = |ms: serde_json::Value| -> NodeConfig {
            serde_json::from_value(serde_json::json!({
                "producer_name": "pulse",
                "block_production_enabled": false,
                "empty_block_interval_ms": ms,
            }))
            .unwrap()
        };
        assert_eq!(parse(15_000.into()).empty_block_interval_slots(), 30);
        assert_eq!(
            parse(750.into()).empty_block_interval_slots(),
            2,
            "rounds up"
        );
        for ok in [500u64, 5_000, 60_000] {
            assert_eq!(parse(ok.into()).empty_block_interval_ms(), Ok(ok));
        }
    }

    // Out of range, or not an integer at all: the config still parses (a VM
    // that refuses to start under MetalGo stalls the chain), the error names
    // the value, and the interval in use is the default.
    #[test]
    fn an_invalid_empty_block_interval_is_named_and_replaced_by_the_default() {
        for (bad, shown) in [
            (serde_json::json!(0), "got 0"),
            (serde_json::json!(499), "got 499"),
            (serde_json::json!(60_001), "got 60001"),
            (serde_json::json!(-1), "got -1"),
            (serde_json::json!(1.5), "got 1.5"),
            (serde_json::json!("fast"), "got \"fast\""),
        ] {
            let config: NodeConfig = serde_json::from_value(serde_json::json!({
                "producer_name": "pulse",
                "block_production_enabled": false,
                "empty_block_interval_ms": bad,
            }))
            .unwrap();
            let error = config.empty_block_interval_ms().unwrap_err();
            assert!(error.contains("empty_block_interval_ms"), "{error}");
            assert!(error.contains(shown), "{error}");
            assert_eq!(config.empty_block_interval_slots(), 10);
        }
    }
}
