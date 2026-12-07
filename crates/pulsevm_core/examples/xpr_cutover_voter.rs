//! Automatic cutover voter: after upgrading, a BP's node signs for them.
//!
//! The operator installs the release, drops in a small config file (node
//! URL, contract, producer name, the two key files they already hold, the
//! coordinated height and source chain id), and starts the voter. It polls
//! the ceremony tables and:
//!
//! * signs the frozen declaration digest with the block-signing key and submits the on-chain `vote`
//!   once, inside the window;
//! * signs the confirmation digest over the agreed pause head P (fixed H+k, never a LIB wait — on a
//!   large committee LIB(H) arrives long after the agreed stop) and delivers it to the coordinator
//!   (or a file when no coordinator is configured).
//!
//! Guardrails (all enforced, all logged, never silent):
//!
//! * The frozen ceremony must match the config: same H, same source chain, and a declaration digest
//!   recomputed locally from the published roster. Anything else is refused, never signed.
//! * The signing key must belong to the frozen member row, and the row must not already show a
//!   vote. Outsider keys and double votes refuse.
//! * No vote at or after H; the confirmation quorum over H_ID stands in for Leap finality instead
//!   of waiting on LIB.
//! * Keys come from files with owner-only permissions (refused otherwise) or the environment, never
//!   from the command line, and are never logged.
//! * `--dry-run` evaluates every decision and logs it without signing, submitting, or writing
//!   anything.
//!
//! The vote this tool submits is byte-identical to the manual `cvote` path
//! (same digest, same action layout), so automated and manual fleets verify
//! together.

use std::{
    process::ExitCode,
    str::FromStr,
    time::Duration,
};

use pulsevm_core::{
    authority::PermissionLevel,
    crypto::PrivateKey,
    id::Id,
    name::Name,
    transaction::{
        Action,
        PackedTransaction,
        Transaction,
        TransactionHeader,
    },
};
use pulsevm_crypto::K1PrivateKey;
use pulsevm_database::{
    HaltConfirmation,
    HaltDeclaration,
    HaltDeclarationMember,
    HaltSignature,
};
use serde::{
    Deserialize,
    Serialize,
};

macro_rules! log_line {
    ($($arg:tt)*) => {{
        let line = format!($($arg)*);
        #[cfg(test)]
        tests::LOGGED.with(|logged| logged.borrow_mut().push(line.clone()));
        println!("[cutover-voter {}] {}", now_stamp(), line);
    }};
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct Config {
    nodeos_url: String,
    /// HTTP Host header Leap validates against its listening address
    /// (e.g. "0.0.0.0:8888" for a port-mapped container, "127.0.0.1:8888"
    /// for a node on localhost). Requests without it get HTTP 400.
    #[serde(default = "default_host_header")]
    host_header: String,
    contract: String,
    producer: String,
    source_chain_id: String,
    height: u32,
    /// The agreed pause head P (a fixed H+k the ceremony sets before the
    /// freeze): every producer stops at P and every confirmation signs P,
    /// never the signer's own observed tip. Required, and must sit strictly
    /// past `height`: without an agreed head, 15 voters pausing at 15
    /// different tips can never assemble one quorum digest. Missing or
    /// non-advancing values fail fast at startup so a half-configured voter
    /// never signs a divergent head.
    pause_height: Option<u32>,
    /// Coordinated active schedule version the freeze must name: the
    /// voter refuses unless the contract init params (H, chain id,
    /// schedule version, schedule) equal the live `get_producer_schedule`
    /// exactly. Missing (not zero) fails closed at startup so an old
    /// config cannot sign under an unpinned schedule.
    schedule_version: u32,
    roster_file: String,
    vote_key_file: String,
    payer_account: String,
    payer_key_file: String,
    #[serde(default = "default_poll_secs")]
    poll_secs: u64,
    #[serde(default)]
    dry_run: bool,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    confirmation: ConfirmationConfig,
    /// Opt-in local producer stop. When `at_pause` is set with a
    /// `producer_api_url`, the voter pauses its own producer once the local
    /// head has reached P (Leap `producer/pause`), whether or not its own
    /// confirmation was delivered: a producer whose submission failed must
    /// still stop, or its tail runs past the proof window unstaged. A
    /// contract cannot halt block production — only the producer can — so
    /// this is the half of the halt that lives in the binary. Off by
    /// default: a surprise pause is worse than a loud refusal to start.
    #[serde(default)]
    stop_producer: StopConfig,
}

/// Local producer stop at the agreed pause head P. Both fields are required
/// together: `at_pause` without a URL fails fast at startup instead of
/// silently never pausing. The stop is deliberately independent of
/// confirmation delivery — a failed submission must still halt the
/// producer, or its tail runs past the proof window. `at_h` is the removed
/// predecessor that stopped at H: any config still carrying it is refused
/// below instead of silently never pausing.
#[derive(Debug, Clone, Default, Deserialize)]
struct StopConfig {
    #[serde(default)]
    at_pause: bool,
    #[serde(default)]
    at_h: bool,
    producer_api_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ConfirmationConfig {
    coordinator_url: Option<String>,
    #[serde(default = "default_confirmation_out")]
    out_file: String,
    migration_genesis: Option<String>,
    checkpoint_sha256: Option<String>,
    /// The MetalGo blockchain id wallets sign under, from the ceremony
    /// config. Bound into the confirmation digest; the restore gate fails
    /// closed without it, so an unset value warns loudly and stays a
    /// rehearsal-only mode.
    #[serde(default)]
    platform_chain_id: Option<String>,
    /// The published sha256 of the source producer schedule
    /// (`xpr_snapshot_schedule` prints it). It is known before H, so it is
    /// required at load: the live schedule is checked against it on every
    /// poll before H, and at signing the migration genesis must pin the same
    /// value. Never taken from the genesis, which does not exist yet.
    schedule_sha256: Option<String>,
    /// The checkpoint hash, the genesis and the platform id all come into
    /// being after the voter has started (conversion of the H snapshot, then
    /// chain creation), so a ceremony agent starts the voter without them and
    /// restarts it as each lands. That is allowed only when this is set: a
    /// config that omits them without it can never sign and refuses to load.
    /// The pause is never gated on these fields; signing requires all three.
    #[serde(default)]
    operator_fed: bool,
}

fn default_poll_secs() -> u64 {
    5
}

fn default_host_header() -> String {
    "0.0.0.0:8888".to_string()
}

fn default_enabled() -> bool {
    true
}

fn default_confirmation_out() -> String {
    "confirmation.json".to_string()
}

#[derive(Debug, Clone)]
struct LoadedConfig {
    inner: Config,
    vote_key: K1PrivateKey,
    payer_key: PrivateKey,
    payer_account: String,
    expected_digest: [u8; 32],
    /// The published source schedule hash pinned in the migration genesis
    /// this voter will sign. The live active schedule must hash to it.
    schedule_pin: [u8; 32],
    /// Why signing is blocked although the config loaded: an operator-fed
    /// value (checkpoint hash, genesis, platform id) was supplied after H and
    /// does not validate. The voter must keep running, because exiting here
    /// would end pause enforcement and a nodeos restart would resume
    /// production past P. Signing refuses until the operator fixes the value.
    fed_inputs_error: Option<String>,
    /// The signing id wallets will use on the successor chain equals the
    /// source chain's. The restore gate and the offline verifier refuse that
    /// after XPR has been paused, so it is checked from the first load on.
    /// Only ever set for an operator-fed config (anything else refuses to
    /// load): the pause must keep running, but nothing is voted or signed.
    signing_domain_error: Option<String>,
    /// Remembers that this voter's own ceremony finalized, so the fallback
    /// pause still works after a restart while the chain reads fail.
    finalized_marker: std::path::PathBuf,
}

/// The state file sits next to the config. It records that this voter's own
/// ceremony finalized and everything needed to keep enforcing the pause if the
/// config stops loading.
fn finalized_marker_path(config_path: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{config_path}.finalized"))
}

/// Format 2 records the ceremony contract, so a degraded voter can check the
/// round against the chain. A format-1 record cannot be checked and is not read:
/// it is how a record from an earlier round paused a live producer. Clear any
/// `<config>.finalized` file written by an earlier build before a real run.
const PAUSE_STATE_FORMAT: u32 = 2;

/// What the voter keeps on disk once its ceremony is finalized.
///
/// It is bound to every input that defines the round: the declaration digest
/// (which covers H, the member set and the contract), but also P and the
/// schedule version, which the digest does not cover. A re-init that reuses the
/// same declaration fields but agrees a different P or schedule must not start
/// out "finalized" from an earlier round's state: it has no new quorum.
///
/// It also carries the pause essentials (node, host header, producer API), so a
/// voter whose config later fails to load (malformed JSON, an unreadable key
/// file) can still hold the producer paused instead of exiting, which would
/// let a restart of nodeos resume block production past P.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PauseState {
    format: u32,
    digest: String,
    source_chain_id: String,
    producer: String,
    height: u32,
    pause_height: u32,
    schedule_version: u32,
    nodeos_url: String,
    host_header: String,
    producer_api_url: String,
    /// The ceremony contract, so a degraded voter can ask the chain whether this
    /// round is still the finalized one.
    contract: String,
}

/// How a recorded state relates to the round a config describes.
#[derive(Debug, PartialEq, Eq)]
enum RecordedRound {
    /// No usable record.
    None,
    /// The same round. `identical` is false when only the endpoints moved, in
    /// which case the record is rewritten with the new ones.
    ThisRound { identical: bool },
    /// The same declaration, but P or the schedule version differ. Neither is
    /// covered by the declaration's quorum, so no vote agreed to the change.
    Changed(PauseState),
    /// A different declaration: an earlier round, now replaced.
    Other(PauseState),
}

impl PauseState {
    /// The state this config would record, or `None` when it has no producer
    /// API to pause (there is then nothing to enforce or to restore).
    fn from_config(config: &LoadedConfig) -> Option<Self> {
        let stop = &config.inner.stop_producer;
        if !stop.at_pause {
            return None;
        }
        Some(Self {
            format: PAUSE_STATE_FORMAT,
            digest: hex::encode(config.expected_digest),
            source_chain_id: config.inner.source_chain_id.clone(),
            producer: config.inner.producer.clone(),
            height: config.inner.height,
            pause_height: config.inner.pause_height?,
            schedule_version: config.inner.schedule_version,
            nodeos_url: config.inner.nodeos_url.clone(),
            host_header: config.inner.host_header.clone(),
            producer_api_url: stop.producer_api_url.clone()?,
            contract: config.inner.contract.clone(),
        })
    }

    /// Same ceremony: the declaration digest (which covers H and the member
    /// set), the chain and this producer.
    fn same_declaration(&self, config: &LoadedConfig) -> bool {
        Self::from_config(config).is_some_and(|expected| {
            self.digest == expected.digest
                && self.source_chain_id == expected.source_chain_id
                && self.producer == expected.producer
                && self.height == expected.height
        })
    }

    /// Same ceremony and the same parameters the fleet acts on. P and the
    /// schedule version are outside the digest, so the declaration's quorum does
    /// not cover them; only matching confirmations do.
    fn same_round(&self, config: &LoadedConfig) -> bool {
        self.same_declaration(config)
            && Self::from_config(config).is_some_and(|expected| {
                self.pause_height == expected.pause_height
                    && self.schedule_version == expected.schedule_version
            })
    }

    /// Whether this recorded state belongs to the round `config` describes.
    fn describes(&self, config: &LoadedConfig) -> bool {
        Self::from_config(config).is_some_and(|expected| *self == expected)
    }
}

fn classify_recorded_round(path: &std::path::Path, config: &LoadedConfig) -> RecordedRound {
    let Some(state) = read_pause_state(path) else {
        return RecordedRound::None;
    };
    if state.describes(config) {
        RecordedRound::ThisRound { identical: true }
    } else if state.same_round(config) {
        RecordedRound::ThisRound { identical: false }
    } else if state.same_declaration(config) {
        RecordedRound::Changed(state)
    } else {
        RecordedRound::Other(state)
    }
}

/// Move a record of an earlier round aside, keeping it for the audit trail: it
/// is evidence that a pause was once armed, and must not be silently deleted.
fn supersede_pause_state(path: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let base = path.with_extension("finalized.superseded");
    let mut aside = base.clone();
    let mut suffix = 1u32;
    while aside.exists() {
        aside = std::path::PathBuf::from(format!("{}.{}", base.display(), suffix));
        suffix = suffix
            .checked_add(1)
            .ok_or_else(|| "too many superseded pause records".to_string())?;
    }
    std::fs::rename(path, &aside)
        .map_err(|error| format!("move {} aside: {error}", path.display()))?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| {
                format!("sync pause-record directory {}: {error}", parent.display())
            })?;
    }
    Ok(aside)
}

/// The recorded state, or `None` if the file is absent, unreadable, not this
/// format (an older bare-digest marker included) or not valid JSON.
fn read_pause_state(path: &std::path::Path) -> Option<PauseState> {
    let text = std::fs::read_to_string(path).ok()?;
    let Ok(state) = serde_json::from_str::<PauseState>(&text) else {
        log_line!(
            "WARN event=cutover.voter_state_ignored outcome=ignored: {} is not a pause state this build can read, so it is not used",
            path.display()
        );
        return None;
    };
    if state.format != PAUSE_STATE_FORMAT {
        log_line!(
            "WARN event=cutover.voter_state_ignored outcome=ignored: {} was written by an earlier build (format {}, this build reads format {}) and cannot be checked against the chain, so it is not used",
            path.display(),
            state.format,
            PAUSE_STATE_FORMAT
        );
        return None;
    }
    Some(state)
}

fn write_pause_state(path: &std::path::Path, state: &PauseState) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| format!("serialize pause state: {error}"))?;
    // The record is what holds a producer paused after a crash or a power cut.
    write_durably(path, &path.with_extension("finalized.tmp"), bytes)
}

/// Write `bytes` so they are on disk when this returns: written and synced
/// under a temporary name, renamed, and the directory synced. A rename alone
/// can leave a zero-length file after a power loss, which reads as "no
/// record", and every record written this way is one a restart must find.
fn write_durably(
    path: &std::path::Path,
    tmp: &std::path::Path,
    mut bytes: Vec<u8>,
) -> Result<(), String> {
    bytes.push(b'\n');
    {
        use std::io::Write;
        let mut file = std::fs::File::create(tmp)
            .map_err(|error| format!("create {}: {error}", tmp.display()))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("write {}: {error}", tmp.display()))?;
    }
    std::fs::rename(tmp, path)
        .map_err(|error| format!("rename {} to {}: {error}", tmp.display(), path.display()))?;
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::File::open(dir)
            .and_then(|handle| handle.sync_all())
            .map_err(|error| format!("sync {}: {error}", dir.display()))?;
    }
    Ok(())
}

/// Persist that this exact declaration was abandoned after its live schedule
/// pin changed. The filename binds the record to the declaration digest, so a
/// new ceremony can proceed while a restart of this ceremony cannot re-arm it.
fn pin_abort_marker_path(config: &LoadedConfig) -> std::path::PathBuf {
    let mut name = config
        .finalized_marker
        .file_name()
        .unwrap_or_default()
        .to_os_string();
    name.push(format!(
        ".pin-abort-{}",
        hex::encode(config.expected_digest)
    ));
    config.finalized_marker.with_file_name(name)
}

/// Where this voter records that it refused to sign this declaration's
/// confirmation because the successor would sign under the source chain id.
fn signing_refused_marker_path(config: &LoadedConfig) -> std::path::PathBuf {
    let mut name = config
        .finalized_marker
        .file_name()
        .unwrap_or_default()
        .to_os_string();
    name.push(format!(
        ".signing-refused-{}",
        hex::encode(config.expected_digest)
    ));
    config.finalized_marker.with_file_name(name)
}

/// Why this voter must not sign a confirmation for its declaration, if it
/// must not. The load-time check is not enough on its own: the genesis is
/// read again here, so a file that changed under a running voter is caught at
/// the moment of signing, and a refusal recorded earlier keeps holding after
/// the inputs were swapped and the voter restarted.
fn signing_refusal(config: &LoadedConfig) -> Option<String> {
    let marker = signing_refused_marker_path(config);
    if marker.exists() {
        return Some(format!(
            "this voter already refused to sign this declaration because its successor would sign under the source chain id; {} keeps that refusal across restarts. Move it aside only once the coordinator has agreed a corrected genesis for the whole fleet",
            marker.display()
        ));
    }
    config.signing_domain_error.clone().or_else(|| {
        check_signing_domain(&config.inner.source_chain_id, &config.inner.confirmation).err()
    })
}

/// Make the refusal durable and take any confirmation this voter wrote for the
/// declaration out of the place agents read it from. In the rehearsal an agent
/// counted the out file as a vote while the log said nothing was signed; after
/// this the log, the marker and the out file all say the same thing.
fn record_signing_refusal(
    config: &LoadedConfig,
    reason: &str,
) -> Result<(std::path::PathBuf, Option<std::path::PathBuf>), String> {
    let path = signing_refused_marker_path(config);
    if !path.exists() {
        let record = serde_json::json!({
            "format": 1,
            "producer": config.inner.producer,
            "height": config.inner.height,
            "source_chain_id": config.inner.source_chain_id,
            "digest": hex::encode(config.expected_digest),
            "reason": reason,
        });
        let bytes = serde_json::to_vec_pretty(&record)
            .map_err(|error| format!("serialize signing refusal: {error}"))?;
        write_durably(&path, &path.with_extension("signing-refused.tmp"), bytes)?;
    }
    let out = std::path::PathBuf::from(&config.inner.confirmation.out_file);
    let ours = std::fs::read(&out)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value["declaration_digest"].as_str().map(str::to_owned))
        .is_some_and(|digest| digest.eq_ignore_ascii_case(&hex::encode(config.expected_digest)));
    if !ours {
        return Ok((path, None));
    }
    // Kept, not deleted: it is evidence of what an earlier build signed.
    let base = std::path::PathBuf::from(format!("{}.refused", out.display()));
    let mut aside = base.clone();
    let mut suffix = 1u32;
    while aside.exists() {
        aside = std::path::PathBuf::from(format!("{}.{suffix}", base.display()));
        suffix += 1;
    }
    std::fs::rename(&out, &aside)
        .map_err(|error| format!("move {} aside: {error}", out.display()))?;
    Ok((path, Some(aside)))
}

fn reject_pin_aborted_round(config: &LoadedConfig) -> Result<(), String> {
    let marker = pin_abort_marker_path(config);
    if marker.exists() {
        return Err(format!(
            "{PIN_ABORT_PREFIX}this declaration was durably aborted after its schedule pin changed; marker {} prevents a restart from re-arming it. Publish and configure a new ceremony digest before restarting",
            marker.display()
        ));
    }
    Ok(())
}

fn write_pin_abort_marker(config: &LoadedConfig) -> Result<std::path::PathBuf, String> {
    let path = pin_abort_marker_path(config);
    let tmp = path.with_extension("pin-abort.tmp");
    let record = serde_json::json!({
        "format": 1,
        "producer": config.inner.producer,
        "height": config.inner.height,
        "digest": hex::encode(config.expected_digest),
        "schedule_pin": hex::encode(config.schedule_pin),
    });
    let bytes = serde_json::to_vec_pretty(&record)
        .map_err(|error| format!("serialize pin abort marker: {error}"))?;
    write_durably(&path, &tmp, bytes)?;
    Ok(path)
}

fn load_config(path: &str) -> Result<Config, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read config {path}: {error}"))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("parse config {path}: {error}"))
}

/// Read a WIF from a file that must be owner-only (mode 0600 or stricter).
/// Group/world-readable key files are refused: a key that every local user
/// can read is already compromised.
#[cfg(unix)]
fn read_key_file(path: &str) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("read key file {path}: {error}"))?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "key file {path} has permissions {mode:04o}: make it owner-only (chmod 600) or the voter refuses to start"
        ));
    }
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("read key file {path}: {error}"))?;
    let wif = text.trim().to_string();
    if wif.is_empty() {
        return Err(format!("key file {path} is empty"));
    }
    Ok(wif)
}

#[cfg(not(unix))]
fn read_key_file(path: &str) -> Result<String, String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("read key file {path}: {error}"))?;
    let wif = text.trim().to_string();
    if wif.is_empty() {
        return Err(format!("key file {path} is empty"));
    }
    Ok(wif)
}

fn read_roster(path: &str) -> Result<Vec<HaltDeclarationMember>, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("read roster {path}: {error}"))?;
    let roster: Vec<pulsevm_database::MigrationHaltRosterEntry> =
        serde_json::from_slice(&bytes).map_err(|error| format!("parse roster {path}: {error}"))?;
    if roster.is_empty() {
        return Err(format!("roster {path} carries no entries"));
    }
    // The ceremony roster is the frozen active schedule: one member, one
    // vote. A vote-weight entry is not the schedule and must never be
    // signed, so it fails here instead of minting a foreign digest.
    for entry in &roster {
        if entry.weight != pulsevm_database::HaltWeight::MEMBER {
            return Err(format!(
                "roster {path} entry {} weight {} is not the schedule weight 1: refusing a non-schedule roster",
                entry.producer, entry.weight.0
            ));
        }
    }
    let mut members: Vec<HaltDeclarationMember> = roster
        .into_iter()
        .map(|entry| HaltDeclarationMember {
            producer: entry.producer,
            key: entry.key,
            weight: entry.weight,
        })
        .collect();
    HaltDeclaration::sort_members(&mut members);
    Ok(members)
}

fn expected_declaration_digest(
    source_chain_id: &str,
    height: u32,
    members: &[HaltDeclarationMember],
    contract: &str,
) -> Result<[u8; 32], String> {
    // The digest the BPs sign binds the ceremony contract's account: a vote
    // is a vote for that contract only.
    let unsigned = HaltDeclaration {
        version: HaltDeclaration::VERSION,
        source_chain_id: source_chain_id.to_string(),
        last_height: height,
        validator_set: members.to_vec(),
        ceremony_contract: Some(contract.to_string()),
        signatures: Vec::new(),
    };
    unsigned
        .digest()
        .map_err(|error| format!("declaration digest: {error}"))
}

fn parse_hash32(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text).map_err(|_| "is not hex".to_string())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "must be 32 bytes of hex".to_string())
}

/// The confirmation inputs that only exist after H. Signing needs all of
/// them; the pause and the declaration vote need none.
fn missing_confirmation_inputs(confirmation: &ConfirmationConfig) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if confirmation.checkpoint_sha256.is_none() {
        missing.push("confirmation.checkpoint_sha256");
    }
    if confirmation.migration_genesis.is_none() {
        missing.push("confirmation.migration_genesis");
    }
    if confirmation.platform_chain_id.is_none() {
        missing.push("confirmation.platform_chain_id");
    }
    missing
}

/// The same rule the restore gate and the offline verifier apply (one
/// function in `pulsevm_chain_types`), run on what the voter knows so far:
/// the pinned genesis id decides when the genesis has one, else the platform
/// chain id. An unreadable genesis or an unparsable id is reported by the
/// input validation, not here.
fn check_signing_domain(
    source_chain_id: &str,
    confirmation: &ConfirmationConfig,
) -> Result<(), String> {
    let platform = confirmation
        .platform_chain_id
        .as_deref()
        .and_then(|text| pulsevm_crypto::parse_chain_id(text).ok());
    let genesis = confirmation
        .migration_genesis
        .as_deref()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| pulsevm_database::GenesisState::from_bytes(&bytes).ok());
    HaltDeclaration::check_successor_signing_domain(source_chain_id, genesis.as_ref(), platform)
        .map_err(|error| error.to_string())
}

fn preflight_signing_domain(config: &LoadedConfig) -> Result<String, String> {
    let marker = signing_refused_marker_path(config);
    if marker.exists() {
        return Err(format!(
            "{} records that this voter refused to sign this declaration (its successor signed under the source chain id); it will sign nothing for it until the coordinator agrees a corrected genesis and the record is moved aside",
            marker.display()
        ));
    }
    match &config.signing_domain_error {
        Some(error) => Err(format!(
            "{error}: wallets would sign transactions that replay on the source chain; fix confirmation.platform_chain_id or the genesis chain_id now, not after XPR is paused"
        )),
        // Before H an operator-fed config usually has neither value, so there
        // is nothing to compare and "ok" here is not a clearance.
        None if config.inner.confirmation.migration_genesis.is_none()
            && config.inner.confirmation.platform_chain_id.is_none() =>
        {
            Ok("not checked yet: no migration genesis or platform id configured. This cannot pass or fail before they exist; the voter checks again when it loads them and at the moment it would sign, and refuses to sign then".to_string())
        }
        None => Ok(
            "the successor signing id differs from the source chain id (checked again at the moment of signing)"
                .to_string(),
        ),
    }
}

fn load_loaded_config(path: &str) -> Result<LoadedConfig, String> {
    let inner = load_config(path)?;
    if !inner.enabled {
        return Err("voter is disabled by config (enabled = false): refusing to run".to_string());
    }
    if inner.poll_secs == 0 {
        return Err("poll_secs must be at least 1".to_string());
    }
    hex::decode(&inner.source_chain_id)
        .map_err(|_| "source_chain_id is not hex".to_string())
        .and_then(|bytes| {
            if bytes.len() == 32 {
                Ok(())
            } else {
                Err("source_chain_id must be 32 bytes of hex".to_string())
            }
        })?;
    Name::from_str(&inner.producer).map_err(|_| "producer is not a valid name".to_string())?;
    Name::from_str(&inner.contract).map_err(|_| "contract is not a valid name".to_string())?;
    Name::from_str(&inner.payer_account)
        .map_err(|_| "payer_account is not a valid name".to_string())?;
    // The agreed pause head is mandatory and must sit strictly past H: a
    // voter that cannot name P would sign its own observed tip, and 15
    // such voters can never assemble one quorum digest.
    match inner.pause_height {
        Some(pause) if pause > inner.height => {}
        Some(pause) => {
            return Err(format!(
                "pause_height {pause} does not sit past height {}: agree a P strictly past H before the freeze",
                inner.height
            ));
        }
        None => {
            return Err(
                "pause_height (the agreed pause head P) is required and must sit past height: refusing to run without an agreed head"
                    .to_string(),
            );
        }
    }
    validate_stop_config(&inner.stop_producer)?;
    let vote_wif = read_key_file(&inner.vote_key_file)?;
    let vote_key = K1PrivateKey::from_string(&vote_wif)
        .map_err(|error| format!("vote key invalid: {error:?}"))?;
    let payer_wif = read_key_file(&inner.payer_key_file)?;
    let payer_key =
        PrivateKey::from_str(&payer_wif).map_err(|_| "payer key invalid".to_string())?;
    let payer_account = inner.payer_account.clone();
    let members = read_roster(&inner.roster_file)?;
    let expected_digest = expected_declaration_digest(
        &inner.source_chain_id,
        inner.height,
        &members,
        &inner.contract,
    )?;
    // The published schedule hash is the one pin known before H, so it is
    // always required. The checkpoint hash, the genesis and the platform id
    // exist only after H (conversion, then chain creation): each is validated
    // when present, and all three may be absent only for an operator-fed
    // config, which refuses to sign until they have landed. The pause never
    // depends on them.
    let schedule_hex = inner.confirmation.schedule_sha256.as_deref().ok_or_else(|| {
        "confirmation.schedule_sha256 is required: the published hash of the source producer schedule (xpr_snapshot_schedule prints it)"
            .to_string()
    })?;
    let schedule_pin = parse_hash32(schedule_hex)
        .map_err(|error| format!("confirmation.schedule_sha256: {error}"))?;
    let checkpoint = inner.confirmation.checkpoint_sha256.as_deref();
    let validate_present_inputs = || -> Result<(), String> {
        if let Some(checkpoint) = checkpoint {
            parse_hash32(checkpoint)
                .map_err(|error| format!("confirmation.checkpoint_sha256: {error}"))?;
        }
        if let Some(platform) = inner.confirmation.platform_chain_id.as_deref() {
            pulsevm_crypto::parse_chain_id(platform)
                .map_err(|error| format!("confirmation.platform_chain_id: {error}"))?;
        }
        if let Some(genesis_path) = inner.confirmation.migration_genesis.as_deref() {
            genesis_binding(genesis_path, checkpoint, &schedule_pin)?;
        }
        Ok(())
    };
    // An operator-fed value arrives after H, when the voter is already
    // enforcing the pause: a bad one must block signing, not stop the voter.
    // A config that is not operator-fed has nothing to protect and refuses.
    let fed_inputs_error = match validate_present_inputs() {
        Ok(()) => None,
        Err(error) if inner.confirmation.operator_fed => Some(error),
        Err(error) => return Err(error),
    };
    let signing_domain_error =
        check_signing_domain(&inner.source_chain_id, &inner.confirmation).err();
    if let Some(error) = &signing_domain_error
        && !inner.confirmation.operator_fed
    {
        return Err(error.clone());
    }
    let missing = missing_confirmation_inputs(&inner.confirmation);
    if !missing.is_empty() && !inner.confirmation.operator_fed {
        return Err(format!(
            "{} not set: a config without them can never sign. A ceremony agent that supplies them after H must set confirmation.operator_fed = true; the voter then pauses on schedule and refuses to sign until all three are present",
            missing.join(", ")
        ));
    }
    Ok(LoadedConfig {
        inner,
        vote_key,
        payer_key,
        payer_account,
        expected_digest,
        schedule_pin,
        fed_inputs_error,
        signing_domain_error,
        finalized_marker: finalized_marker_path(path),
    })
}

// ---------------------------------------------------------------------------
// Chain view and the pure decision function
// ---------------------------------------------------------------------------

/// Everything the voter needs from the node, fetched once per poll.
#[derive(Debug, Clone)]
struct CeremonyView {
    head_num: u32,
    lib_num: u32,
    /// Head block timestamp in microseconds: the expiry check runs on
    /// chain time (the same clock the contract's `publication_time()`
    /// window uses), never on the operator's wall clock.
    head_time_us: u64,
    /// Live active schedule version from `get_producer_schedule`: the
    /// vote refuses unless this equals both the frozen ceremony version
    /// and the coordinated config version.
    live_version: u32,
    singleton: Option<CeremonyRow>,
    member: Option<MemberRow>,
    /// A schedule change is staged (pending or proposed): the frozen set
    /// may no longer name the active set, so the vote refuses until the
    /// freeze is re-taken on the new set.
    schedule_blocked: bool,
    /// The frozen ceremony set no longer matches the live active schedule
    /// (member or schedule-key drift since the freeze): the freeze is stale
    /// and the vote refuses until it is re-taken.
    schedule_mismatch: bool,
    /// Hash of the live active schedule in the form the genesis pins
    /// (`pack_schedule_hash`). A schedule version bump changes it.
    live_schedule_hash: [u8; 32],
}

#[derive(Debug, Clone)]
struct CeremonyRow {
    h: u32,
    source_chain_id: String,
    /// Frozen schedule version from the contract `init`: the vote refuses
    /// unless this equals the coordinated config version and the live
    /// active version, so a freeze taken under a rotated schedule signs
    /// nothing even when the member set still matches.
    schedule_version: u32,
    finalized: bool,
    digest: String,
    /// Freeze instant (`publication_time()` microseconds at init). Votes
    /// are accepted by the contract only inside the vote window past it.
    init_time_us: u64,
}

#[derive(Debug, Clone)]
struct MemberRow {
    key: String,
    voted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    /// Sign the digest and submit the on-chain vote.
    Vote,
    /// The vote is already on-chain; keep watching for confirmation time.
    AlreadyVoted,
    /// Nothing to do yet; keep polling.
    Wait(String),
    /// Never sign under this view; log the reason and keep polling (the
    /// view may change, e.g. the coordinator publishes the freeze).
    Refuse(String),
}

/// Pure policy: exactly when the key may sign. Every refusal names its
/// reason so the operator log, not a silent skip, explains each poll.
fn decide(config: &LoadedConfig, view: &CeremonyView) -> Decision {
    let Some(singleton) = view.singleton.as_ref() else {
        return Decision::Wait("no frozen ceremony on-chain yet".to_string());
    };
    if singleton.h != config.inner.height {
        return Decision::Refuse(format!(
            "ceremony height {} does not match coordinated H {}",
            singleton.h, config.inner.height
        ));
    }
    if singleton.source_chain_id != config.inner.source_chain_id {
        return Decision::Refuse("ceremony source chain does not match config".to_string());
    }
    if singleton.digest != hex::encode(config.expected_digest) {
        return Decision::Refuse(
            "ceremony digest does not match the locally recomputed declaration: refusing to sign a foreign freeze"
                .to_string(),
        );
    }
    // A declaration vote commits the whole quorum to a ceremony whose restore
    // gate refuses a successor that signs under the source chain's id. Say so
    // before anyone votes, not after XPR is paused.
    if let Some(error) = &config.signing_domain_error {
        return Decision::Refuse(format!(
            "signing domain: {error}: refusing to vote on a declaration the restore gate would refuse"
        ));
    }
    // The contract init params (H, chain id, schedule version, schedule)
    // must equal the live schedule exactly: names and keys are pinned by
    // the digest plus the freeze-vs-schedule comparison below, and the
    // version is pinned here on all three sides (frozen, coordinated,
    // live). A rotation anywhere in the triangle refuses.
    if singleton.schedule_version != config.inner.schedule_version {
        return Decision::Refuse(format!(
            "ceremony schedule version {} does not match coordinated version {}: refusing to sign a freeze taken under the wrong schedule",
            singleton.schedule_version, config.inner.schedule_version
        ));
    }
    if view.live_version != config.inner.schedule_version {
        return Decision::Refuse(format!(
            "live schedule version {} does not match coordinated version {}: the schedule rotated, refusing to sign until the freeze is re-taken",
            view.live_version, config.inner.schedule_version
        ));
    }
    // The contract stops accepting votes past the freeze window; submitting
    // into an expired freeze burns payer CPU/NET on a doomed transaction,
    // so refuse here and wait for a fresh freeze instead. Same clock as the
    // contract (head timestamp vs init_time), same bound.
    if view.head_time_us > singleton.init_time_us + pulsevm_chain_types::CEREMONY_VOTE_WINDOW_US {
        return Decision::Refuse(format!(
            "ceremony freeze expired (vote window is {} seconds)",
            pulsevm_chain_types::CEREMONY_VOTE_WINDOW_US / 1_000_000
        ));
    }
    if view.schedule_blocked {
        return Decision::Refuse(
            "a producer schedule change is staged (pending or proposed): refusing to sign until the freeze names the active set"
                .to_string(),
        );
    }
    if view.schedule_mismatch {
        return Decision::Refuse(
            "the frozen ceremony set does not match the live active schedule (member or schedule-key drift): refusing to sign a stale freeze"
                .to_string(),
        );
    }
    if singleton.finalized {
        return Decision::Refuse("ceremony already finalized".to_string());
    }
    let Some(member) = view.member.as_ref() else {
        return Decision::Refuse(format!(
            "producer {} is not in the frozen set",
            config.inner.producer
        ));
    };
    // Member keys come back in whatever form the node renders (legacy EOS
    // or PUB_K1_); compare parsed keys, never strings.
    let ours = config.vote_key.public_key();
    match pulsevm_crypto::k1::K1PublicKey::from_string(&member.key) {
        Ok(frozen) if frozen == ours => {}
        _ => {
            return Decision::Refuse(format!(
                "frozen member key does not match this voter (member {})",
                config.inner.producer
            ));
        }
    }
    if member.voted {
        return Decision::AlreadyVoted;
    }
    if view.head_num >= config.inner.height {
        return Decision::Refuse(format!(
            "head {} reached H {}: vote window closed, refusing to spam a vote the contract must reject",
            view.head_num, config.inner.height
        ));
    }
    Decision::Vote
}

// ---------------------------------------------------------------------------
// Chain client (Leap nodeos HTTP API)
// ---------------------------------------------------------------------------

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let response = client
        .post(url)
        .json(body)
        .send()
        .await
        .map_err(|error| format!("POST {url}: {error}"))?;
    let status = response.status();
    let value: serde_json::Value = response
        .json()
        .await
        .map_err(|error| format!("POST {url}: bad JSON: {error}"))?;
    if !status.is_success() {
        return Err(format!(
            "POST {url}: HTTP {status}: {}",
            value
                .get("error")
                .and_then(|error| error.get("what"))
                .and_then(|what| what.as_str())
                .unwrap_or("unknown node error")
        ));
    }
    if let Some(error) = value.get("error") {
        return Err(format!("node error: {error}"));
    }
    Ok(value)
}

async fn get_info(client: &reqwest::Client, base: &str) -> Result<(u32, u32, String), String> {
    let info = post_json(
        client,
        &format!("{base}/v1/chain/get_info"),
        &serde_json::json!({}),
    )
    .await?;
    let head = info
        .get("head_block_num")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "get_info missing head_block_num".to_string())? as u32;
    let lib = info
        .get("last_irreversible_block_num")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "get_info missing last_irreversible_block_num".to_string())?
        as u32;
    let chain_id = info
        .get("chain_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "get_info missing chain_id".to_string())?
        .to_string();
    Ok((head, lib, chain_id))
}

async fn get_table_rows(
    client: &reqwest::Client,
    base: &str,
    code: &str,
    table: &str,
) -> Result<Vec<serde_json::Value>, String> {
    let rows = post_json(
        client,
        &format!("{base}/v1/chain/get_table_rows"),
        &serde_json::json!({
            "json": true, "code": code, "scope": code, "table": table,
            "limit": 100,
        }),
    )
    .await?;
    rows.get("rows")
        .and_then(|rows| rows.as_array())
        .cloned()
        .ok_or_else(|| format!("get_table_rows {table} missing rows"))
}

/// Whether a producer schedule change is staged. Leap reports the staged
/// slots as null when empty; any present slot with producers means the
/// active set is about to change and the freeze may name a stale set.
/// Unknown shapes fail closed (blocked): signing on a schedule we cannot
/// read is exactly what the gate would reject downstream.
fn schedule_staged(value: &serde_json::Value) -> bool {
    for slot in ["pending", "proposed"] {
        let Some(staged) = value.get(slot) else {
            continue;
        };
        if staged.is_null() {
            continue;
        }
        let empty = staged
            .get("producers")
            .and_then(|producers| producers.as_array())
            .map(|producers| producers.is_empty())
            .unwrap_or(false);
        if !empty {
            return true;
        }
    }
    false
}

/// The live producer schedule as the voter needs it: whether a change is
/// staged, the active version, plus the active set to compare the frozen
/// set against. A freeze taken under a rotating set signs nothing, and a
/// freeze whose members no longer match the live active schedule is stale
/// — both refuse.
struct LiveSchedule {
    blocked: bool,
    version: u32,
    active: Vec<(String, pulsevm_crypto::k1::K1PublicKey)>,
}

/// Parse one `get_producer_schedule` active producer: name plus its schedule
/// (block-signing) key. Leap 4+ carries the key inside the producer
/// authority (`authority: [1, {threshold, keys}]`), not a flat
/// `block_signing_key`: only a single-key, threshold-1 authority maps to
/// one signing key, anything else fails closed. A schedule the voter
/// cannot read is one it must not sign under.
fn parse_active_producer(
    value: &serde_json::Value,
) -> Result<(String, pulsevm_crypto::k1::K1PublicKey), String> {
    let name = value
        .get("producer_name")
        .and_then(|name| name.as_str())
        .ok_or_else(|| "active schedule producer missing producer_name".to_string())?
        .to_string();
    let authority = value
        .get("authority")
        .and_then(|authority| authority.as_array())
        .ok_or_else(|| format!("active schedule producer {name} has no authority"))?;
    let [tag, versioned] = authority.as_slice() else {
        return Err(format!(
            "active schedule producer {name} authority is not a versioned pair"
        ));
    };
    // Leap 4 serves the v0 authority at tag 0, Leap 5 at tag 1; both carry
    // the threshold-and-keys object. Anything else is a shape the voter
    // must not guess at.
    if !tag.as_u64().is_some_and(|tag| tag <= 1) {
        return Err(format!(
            "active schedule producer {name} authority has unknown variant tag {tag}"
        ));
    }
    let threshold = versioned
        .get("threshold")
        .and_then(|threshold| threshold.as_u64())
        .ok_or_else(|| format!("active schedule producer {name} authority has no threshold"))?;
    if threshold != 1 {
        return Err(format!(
            "active schedule producer {name} authority threshold is {threshold}, not 1"
        ));
    }
    let keys = versioned
        .get("keys")
        .and_then(|keys| keys.as_array())
        .ok_or_else(|| format!("active schedule producer {name} authority has no keys"))?;
    let [entry] = keys.as_slice() else {
        return Err(format!(
            "active schedule producer {name} authority does not name exactly one block-signing key"
        ));
    };
    let key = entry
        .get("key")
        .and_then(|key| key.as_str())
        .ok_or_else(|| format!("active schedule producer {name} authority key has no key"))?;
    let parsed = pulsevm_crypto::k1::K1PublicKey::from_string(key)
        .map_err(|error| format!("active schedule producer {name} key invalid: {error:?}"))?;
    Ok((name, parsed))
}

async fn read_live_schedule(client: &reqwest::Client, base: &str) -> Result<LiveSchedule, String> {
    let schedule = post_json(
        client,
        &format!("{base}/v1/chain/get_producer_schedule"),
        &serde_json::json!({}),
    )
    .await
    .map_err(|error| format!("producer schedule unreadable: {error}"))?;
    let blocked = schedule_staged(&schedule);
    let mut active = Vec::new();
    let version: Option<u32>;
    match schedule.get("active") {
        None => {
            return Err(
                "producer schedule carries no active slot: cannot prove the freeze names the live set"
                    .to_string(),
            );
        }
        Some(slot) if slot.is_null() => {
            return Err(
                "producer schedule active slot is null: cannot prove the freeze names the live set"
                    .to_string(),
            );
        }
        Some(slot) => {
            version = slot
                .get("version")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok());
            let producers = slot
                .get("producers")
                .and_then(|p| p.as_array())
                .ok_or_else(|| "producer schedule active slot carries no producers".to_string())?;
            for producer in producers {
                active.push(parse_active_producer(producer)?);
            }
        }
    }
    if active.is_empty() {
        return Err("producer schedule active set is empty: refusing to sign".to_string());
    }
    let version = version.ok_or_else(|| {
        "producer schedule active slot carries no version: cannot prove the freeze names the coordinated schedule"
            .to_string()
    })?;
    Ok(LiveSchedule {
        blocked,
        version,
        active,
    })
}

/// Confirmation-time schedule gate: the voter refuses to sign a
/// confirmation unless the coordinated init params still equal the live
/// `get_producer_schedule` exactly — same version, same member names, same
/// schedule keys — and no change is staged. The declaration-time `decide`
/// covers the vote; this covers the confirmation, so a schedule that
/// rotates (or stages a proposed replacement) between the vote and H+1
/// refuses at confirmation time instead of attesting a superseded freeze.
/// Pending *and* proposed slots both block: a proposed schedule is a
/// staged change the freeze never named.
fn verify_confirmation_schedule(
    expected_version: u32,
    expected_members: &[HaltDeclarationMember],
    live: &LiveSchedule,
) -> Result<(), String> {
    if live.blocked {
        return Err(
            "a producer schedule change is staged (pending or proposed): refusing to confirm until the freeze is re-taken on the active set"
                .to_string(),
        );
    }
    if live.version != expected_version {
        return Err(format!(
            "live schedule version {} does not match coordinated version {expected_version}: refusing to confirm a superseded freeze",
            live.version
        ));
    }
    let mut expected: Vec<(String, pulsevm_crypto::k1::K1PublicKey)> =
        Vec::with_capacity(expected_members.len());
    for member in expected_members {
        let key = pulsevm_crypto::k1::K1PublicKey::from_string(&member.key).map_err(|error| {
            format!(
                "coordinated roster key for {} invalid: {error:?}",
                member.producer
            )
        })?;
        expected.push((member.producer.clone(), key));
    }
    if !schedule_matches_freeze(&expected, &live.active) {
        return Err(
            "coordinated roster does not match the live active schedule (member or schedule-key drift): refusing to confirm a superseded freeze"
                .to_string(),
        );
    }
    Ok(())
}

/// Whether the frozen ceremony set still names the live active schedule:
/// same members both ways, same schedule keys. This closes the gap where
/// `producers.producer_key` can differ from the schedule key — the voter
/// compares the frozen ceremony keys against the schedule keys directly,
/// never against the producers table. Key forms may differ (legacy EOS vs
/// PUB_K1_); the comparison runs on parsed keys, never strings.
fn schedule_matches_freeze(
    frozen: &[(String, pulsevm_crypto::k1::K1PublicKey)],
    active: &[(String, pulsevm_crypto::k1::K1PublicKey)],
) -> bool {
    if frozen.len() != active.len() {
        return false;
    }
    let mut frozen_sorted: Vec<&(String, pulsevm_crypto::k1::K1PublicKey)> =
        frozen.iter().collect();
    let mut active_sorted: Vec<&(String, pulsevm_crypto::k1::K1PublicKey)> =
        active.iter().collect();
    frozen_sorted.sort_by(|left, right| left.0.cmp(&right.0));
    active_sorted.sort_by(|left, right| left.0.cmp(&right.0));
    frozen_sorted
        .iter()
        .zip(active_sorted.iter())
        .all(|(left, right)| left.0 == right.0 && left.1 == right.1)
}

/// Leap renders contract bools inconsistently across versions (JSON bool
/// vs 0/1); accept both rather than failing a healthy freeze.
fn parse_abi_bool(value: &serde_json::Value, field: &str) -> Result<bool, String> {
    if let Some(flag) = value.get(field).and_then(|v| v.as_bool()) {
        return Ok(flag);
    }
    if let Some(number) = value.get(field).and_then(|v| v.as_u64()) {
        return Ok(number != 0);
    }
    if let Some(text) = value.get(field).and_then(|v| v.as_str()) {
        if text == "true" || text == "1" {
            return Ok(true);
        }
        if text == "false" || text == "0" {
            return Ok(false);
        }
    }
    Err(format!("row missing bool field {field}"))
}

/// Leap renders uint64 ABI fields as decimal strings; accept a JSON number
/// too. Missing fails closed: without the freeze instant the vote window
/// cannot be proven, so an old row must not be signed.
fn parse_leap_uint64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    if let Some(number) = value.get(field).and_then(|v| v.as_u64()) {
        return Ok(number);
    }
    value
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("row missing {field}"))?
        .parse::<u64>()
        .map_err(|_| format!("row field {field} is not a uint64"))
}

fn parse_ceremony_row(value: &serde_json::Value) -> Result<CeremonyRow, String> {
    Ok(CeremonyRow {
        h: value
            .get("h")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "ceremony row missing h".to_string())? as u32,
        source_chain_id: value
            .get("source_chain_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "ceremony row missing source_chain_id".to_string())?
            .to_string(),
        schedule_version: value
            .get("schedule_version")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                "ceremony row missing schedule_version: cannot prove the freeze names the coordinated schedule"
                    .to_string()
            })?,
        finalized: parse_abi_bool(value, "finalized")?,
        digest: value
            .get("declaration_digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "ceremony row missing declaration_digest".to_string())?
            .to_string(),
        init_time_us: parse_leap_uint64(value, "init_time").map_err(|error| {
            format!(
                "ceremony row missing freeze instant ({error}): refusing to sign an undated freeze"
            )
        })?,
    })
}

fn parse_member_row(value: &serde_json::Value) -> Result<(String, MemberRow), String> {
    Ok((
        value
            .get("producer")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "member row missing producer".to_string())?
            .to_string(),
        MemberRow {
            key: value
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "member row missing key".to_string())?
                .to_string(),
            voted: parse_abi_bool(value, "voted")?,
        },
    ))
}

async fn read_view(
    client: &reqwest::Client,
    config: &LoadedConfig,
) -> Result<CeremonyView, String> {
    let base = &config.inner.nodeos_url;
    let (head_num, lib_num, chain_id) = get_info(client, base).await?;
    if chain_id != config.inner.source_chain_id {
        return Err(format!(
            "node chain id does not match coordinated source chain: refusing to act"
        ));
    }
    let ceremony = get_table_rows(client, base, &config.inner.contract, "ceremony").await?;
    let singleton = ceremony.first().map(parse_ceremony_row).transpose()?;
    let members = get_table_rows(client, base, &config.inner.contract, "members").await?;
    let mut member = None;
    let mut frozen: Vec<(String, pulsevm_crypto::k1::K1PublicKey)> = Vec::new();
    let mut frozen_unreadable = false;
    for row in &members {
        let (producer, parsed) = parse_member_row(row)?;
        match pulsevm_crypto::k1::K1PublicKey::from_string(&parsed.key) {
            Ok(key) => frozen.push((producer.clone(), key)),
            Err(_) => frozen_unreadable = true,
        }
        // No early break: the freeze-vs-schedule comparison below needs the
        // full frozen set, not just this operator's row.
        if producer == config.inner.producer {
            member = Some(parsed);
        }
    }
    let live = read_live_schedule(client, base).await?;
    // The frozen ceremony must still name the live active schedule: same
    // members both ways, same schedule keys. An unreadable frozen key or a
    // set that drifted since the freeze refuses (stale freeze), while an
    // absent freeze has nothing to compare yet.
    let schedule_mismatch = singleton.is_some()
        && (frozen_unreadable || !schedule_matches_freeze(&frozen, &live.active));
    // Head timestamp only matters once a freeze exists (it bounds the vote
    // window); skip the extra block fetch while there is nothing to expire.
    let head_time_us = if singleton.is_some() {
        fetch_head_timestamp_us(client, base, head_num).await?
    } else {
        0
    };
    Ok(CeremonyView {
        head_num,
        lib_num,
        head_time_us,
        live_version: live.version,
        singleton,
        member,
        schedule_blocked: live.blocked,
        schedule_mismatch,
        live_schedule_hash: live_schedule_hash(&live)?,
    })
}

// ---------------------------------------------------------------------------
// Vote construction (byte-identical to the manual `cvote` path)
// ---------------------------------------------------------------------------

fn varuint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Action data for `vote(name producer, signature sig)`: the producer name
/// followed by the K1 signature over the declaration digest (varuint34 type
/// tag 0 + 65 compact bytes). Layout mirrors `make_probe_tx cvote`.
fn vote_action_data(
    producer: &str,
    digest: &[u8; 32],
    key: &K1PrivateKey,
) -> Result<Vec<u8>, String> {
    let mut data = Name::from_str(producer)
        .map_err(|_| "producer is not a valid name".to_string())?
        .as_u64()
        .to_le_bytes()
        .to_vec();
    varuint(0, &mut data);
    data.extend_from_slice(&key.sign(digest).compact65());
    Ok(data)
}

fn tapos_from_head(head_num: u32, head_id_hex: &str) -> Result<(u16, u32), String> {
    let raw = hex::decode(head_id_hex).map_err(|_| "head block id is not hex".to_string())?;
    if raw.len() != 32 {
        return Err("head block id must be 32 bytes".to_string());
    }
    let prefix = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    Ok(((head_num & 0xffff) as u16, prefix))
}

fn build_vote_transaction(
    config: &LoadedConfig,
    chain_id: &Id,
    ref_num: u16,
    ref_prefix: u32,
    expiration: u32,
    digest: &[u8; 32],
) -> Result<pulsevm_core::transaction::SignedTransaction, String> {
    let data = vote_action_data(&config.inner.producer, digest, &config.vote_key)?;
    let active = Name::from_str("active").expect("active is a valid name");
    let header = TransactionHeader::new(
        pulsevm_database::TimePointSec::new(expiration),
        ref_num,
        ref_prefix,
        0u32.into(),
        0,
        0u32.into(),
    );
    let trx = Transaction::new(
        header,
        vec![],
        vec![Action::new(
            Name::from_str(&config.inner.contract).expect("contract is a valid name"),
            Name::from_str("vote").expect("vote is a valid action"),
            data,
            vec![PermissionLevel::new(
                Name::from_str(&config.payer_account)
                    .expect("payer is a valid name")
                    .as_u64(),
                active.as_u64(),
            )],
        )],
    );
    trx.sign(&config.payer_key, chain_id)
        .map_err(|error| format!("sign vote transaction: {error}"))
}

async fn submit_vote(
    client: &reqwest::Client,
    config: &LoadedConfig,
    digest: &[u8; 32],
) -> Result<String, String> {
    let info = post_json(
        client,
        &format!("{}/v1/chain/get_info", config.inner.nodeos_url),
        &serde_json::json!({}),
    )
    .await?;
    let head_num = info
        .get("head_block_num")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "get_info missing head_block_num".to_string())? as u32;
    let head_id = info
        .get("head_block_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "get_info missing head_block_id".to_string())?;
    let chain_id = Id::from_str(
        info.get("chain_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "get_info missing chain_id".to_string())?,
    )
    .map_err(|_| "chain id invalid".to_string())?;
    let (ref_num, ref_prefix) = tapos_from_head(head_num, head_id)?;
    let expiration = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("wall clock: {error}"))?
        .as_secs() as u32)
        .saturating_add(120);
    let signed =
        build_vote_transaction(config, &chain_id, ref_num, ref_prefix, expiration, digest)?;
    let signatures: Vec<String> = signed.signatures().iter().map(|s| s.to_string()).collect();
    let packed = PackedTransaction::from_signed_transaction(signed)
        .map_err(|error| format!("pack vote transaction: {error}"))?;
    let receipt = post_json(
        client,
        &format!("{}/v1/chain/push_transaction", config.inner.nodeos_url),
        &serde_json::json!({
            "signatures": signatures,
            "compression": 0,
            "packed_context_free_data": "",
            "packed_trx": hex::encode(packed.packed_trx_bytes()),
        }),
    )
    .await?;
    receipt
        .get("transaction_id")
        .and_then(|v| v.as_str())
        .map(|v| v.to_string())
        .ok_or_else(|| format!("push accepted without transaction id: {receipt}"))
}

// ---------------------------------------------------------------------------
// Confirmation
// ---------------------------------------------------------------------------

fn write_json(path: &str, value: &serde_json::Value) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| format!("serialize: {error}"))?;
    let temporary = format!("{path}.tmp-{}", std::process::id());
    std::fs::write(&temporary, bytes).map_err(|error| format!("write temporary file: {error}"))?;
    std::fs::rename(&temporary, path).map_err(|error| format!("publish {path}: {error}"))?;
    Ok(())
}

async fn fetch_block_id(
    client: &reqwest::Client,
    base: &str,
    height: u32,
) -> Result<String, String> {
    let block = post_json(
        client,
        &format!("{base}/v1/chain/get_block"),
        &serde_json::json!({ "block_num_or_id": height.to_string() }),
    )
    .await?;
    block
        .get("id")
        .and_then(|v| v.as_str())
        .map(|v| v.to_string())
        .ok_or_else(|| format!("get_block {height} missing id"))
}

/// One block of the H+1..P window must carry nothing: a zero transaction
/// merkle root and no transactions. The gate refuses any other window, so a
/// voter that signed over one would attest a round that cannot restore.
fn window_block_is_empty(block: &serde_json::Value, number: u32) -> Result<(), String> {
    let mroot = block
        .get("transaction_mroot")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("get_block {number} missing transaction_mroot"))?;
    if mroot.len() != 64 || mroot.bytes().any(|byte| byte != b'0') {
        return Err(format!(
            "block {number} in the H..P window carries transactions (transaction_mroot {mroot})"
        ));
    }
    if block
        .get("transactions")
        .and_then(|v| v.as_array())
        .is_some_and(|transactions| !transactions.is_empty())
    {
        return Err(format!(
            "block {number} in the H..P window lists transactions"
        ));
    }
    Ok(())
}

/// Each block must name the previous one as its parent. The scan fetches by
/// number, so without this a reorg between two fetches could leave one block
/// uninspected while the final id still matched.
fn window_block_links(
    block: &serde_json::Value,
    number: u32,
    expected_previous: &str,
) -> Result<(), String> {
    let previous = block
        .get("previous")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("get_block {number} missing previous"))?;
    if !previous.eq_ignore_ascii_case(expected_previous) {
        return Err(format!(
            "block {number} does not link to the block scanned before it (previous {previous}, expected {expected_previous}): the chain reorganized during the scan"
        ));
    }
    Ok(())
}

/// Walk the blocks after `after` through `through` on the local node and
/// require every one to be empty and to link to the one before it.
///
/// `anchor` is the id block `after` is already known to have. A caller that
/// extends earlier coverage passes the tip id it cached, so the first block
/// scanned must link to *that* block. Fetching the anchor here instead would
/// let a fork switch between the caller's cache check and this call leave
/// the earlier coverage unverified while the extension still looks linked.
async fn verify_window_empty(
    client: &reqwest::Client,
    base: &str,
    after: u32,
    through: u32,
    anchor: Option<&str>,
) -> Result<String, String> {
    let mut last_id = None;
    let mut expected_previous = match anchor {
        Some(id) => Some(id.to_owned()),
        None if through > after => Some(fetch_block_id(client, base, after).await?),
        None => None,
    };
    for number in after.saturating_add(1)..=through {
        let block = post_json(
            client,
            &format!("{base}/v1/chain/get_block"),
            &serde_json::json!({ "block_num_or_id": number.to_string() }),
        )
        .await?;
        window_block_is_empty(&block, number)?;
        if let Some(previous) = &expected_previous {
            window_block_links(&block, number, previous)?;
        }
        let id = block
            .get("id")
            .and_then(|value| value.as_str())
            .ok_or_else(|| format!("get_block {number} missing id"))?
            .to_owned();
        expected_previous = Some(id.clone());
        last_id = Some(id);
    }
    // The id of the block coverage ends at: a fork that replaces blocks above
    // P changes it, so cached coverage keyed to it cannot go stale.
    match last_id {
        Some(id) => Ok(id),
        None => fetch_block_id(client, base, through).await,
    }
}

/// Leap block timestamp (`2026-10-23T13:50:31.500`, always UTC) to
/// microseconds since the Unix epoch. No chrono/time dependency: the
/// days-from-civil count is exact for the Gregorian calendar, and the
/// fractional part keeps millisecond precision (microsecond digits, if a
/// node ever renders them, are truncated, never rounded up).
fn parse_leap_timestamp_us(text: &str) -> Result<u64, String> {
    let (date, time) = text
        .split_once('T')
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    let month: i64 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    let day: i64 = date_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    let mut time_parts = time.split([':', '.']);
    let hour: i64 = time_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    let minute: i64 = time_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    let second: i64 = time_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad Leap timestamp: {text}"))?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!("bad Leap timestamp: {text}"));
    }
    // Days from civil (Howard Hinnant's algorithm); valid for all
    // non-negative years, which covers every chain timestamp.
    let year_adj = if month <= 2 { year - 1 } else { year };
    let era = year_adj.div_euclid(400);
    let year_of_era = year_adj.rem_euclid(400);
    // March-based month index in [0, 11] (Hinnant days-from-civil).
    let month_adj = (month + 9).rem_euclid(12);
    let day_of_year = (153 * month_adj + 2).div_euclid(5) + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era.div_euclid(4) - year_of_era.div_euclid(100) + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    let fraction_us: u64 = time_parts
        .next()
        .map(|fraction| {
            let digits = format!("{:0<6}", fraction.chars().take(6).collect::<String>());
            digits.parse::<u64>().unwrap_or(0)
        })
        .unwrap_or(0);
    let micros = days as u64 * 86_400_000_000
        + (hour as u64 * 3600 + minute as u64 * 60 + second as u64) * 1_000_000
        + fraction_us;
    Ok(micros)
}

/// Head block timestamp in microseconds: the expiry check's clock. Fetched
/// per poll only while a freeze exists (no freeze, no deadline to check).
async fn fetch_head_timestamp_us(
    client: &reqwest::Client,
    base: &str,
    head_num: u32,
) -> Result<u64, String> {
    let block = post_json(
        client,
        &format!("{base}/v1/chain/get_block"),
        &serde_json::json!({ "block_num_or_id": head_num.to_string() }),
    )
    .await?;
    let timestamp = block
        .get("timestamp")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("get_block {head_num} missing timestamp"))?;
    parse_leap_timestamp_us(timestamp)
}

#[derive(Debug, Deserialize)]
struct CoordinatorParams {
    halt_height: u32,
    halt_block_id: String,
    checkpoint_sha256: String,
    new_chain_id: String,
    source_chain_id: String,
    #[serde(default)]
    platform_chain_id: Option<String>,
    /// The ceremony's agreed pause head P, when the coordinator publishes
    /// it: the voter requires it to equal the configured P rather than
    /// signing a coordinator-typed number.
    #[serde(default)]
    pause_height: Option<u32>,
    /// Id of block P, when the coordinator publishes it: it must equal this
    /// node's own block P, so the voter attests the branch it actually saw.
    #[serde(default)]
    pause_block_id: Option<String>,
}

async fn fetch_coordinator_params(
    client: &reqwest::Client,
    url: &str,
) -> Result<CoordinatorParams, String> {
    let response = client
        .get(format!("{url}/cutover/params"))
        .send()
        .await
        .map_err(|error| format!("GET coordinator params: {error}"))?;
    response
        .json()
        .await
        .map_err(|error| format!("coordinator params bad JSON: {error}"))
}

/// Read the migration genesis this voter is about to sign and return the
/// successor (ceremony) chain id it commits to plus the published schedule
/// hash it pins. The voter signs only a genesis it has read itself: the
/// checkpoint pin must equal the voter's own checkpoint hash (from its own
/// conversion) and the schedule pin must be present.
fn genesis_binding(
    genesis_path: &str,
    own_checkpoint: Option<&str>,
    expected_schedule_pin: &[u8; 32],
) -> Result<(String, [u8; 32]), String> {
    let bytes = std::fs::read(genesis_path)
        .map_err(|error| format!("read migration genesis {genesis_path}: {error}"))?;
    let genesis = pulsevm_database::GenesisState::from_bytes(&bytes)
        .map_err(|error| format!("parse migration genesis: {error}"))?;
    let pinned_checkpoint = genesis
        .migration_checkpoint_sha256
        .ok_or_else(|| "migration genesis carries no checkpoint binding".to_string())?;
    if let Some(own_checkpoint) = own_checkpoint
        && !hex::encode(pinned_checkpoint).eq_ignore_ascii_case(own_checkpoint)
    {
        return Err(format!(
            "migration genesis pins checkpoint {} but this voter derived {own_checkpoint}: refusing to sign a genesis for a checkpoint it did not derive",
            hex::encode(pinned_checkpoint)
        ));
    }
    let schedule_pin = genesis.migration_schedule_sha256.ok_or_else(|| {
        "migration genesis carries no migration_schedule_sha256: the published source schedule hash must be pinned"
            .to_string()
    })?;
    if &schedule_pin != expected_schedule_pin {
        return Err(format!(
            "migration genesis pins schedule {} but confirmation.schedule_sha256 is {}: refusing a genesis for a schedule this voter was not told to expect",
            hex::encode(schedule_pin),
            hex::encode(expected_schedule_pin)
        ));
    }
    Ok((
        hex::encode(genesis.compute_ceremony_chain_id()),
        schedule_pin,
    ))
}

/// The hash of the live active schedule in the form operators publish and the
/// genesis pins (`pack_schedule_hash`).
fn live_schedule_hash(live: &LiveSchedule) -> Result<[u8; 32], String> {
    let mut members = Vec::with_capacity(live.active.len());
    for (name, key) in &live.active {
        let producer = pulsevm_name::Name::from_str(name)
            .map_err(|_| format!("live schedule producer {name} is not a name"))?;
        members.push((producer.as_u64(), key.compressed()));
    }
    Ok(pulsevm_database::pack_schedule_hash(live.version, &members))
}

/// The unsigned confirmation template plus its signing digest, without
/// signing or delivering anything. Shared by the submit path and
/// `--print-digest`: an external agent signs exactly these bytes with its
/// own key management, so the digest below and a locally signed vote are
/// the same commitment.
async fn unsigned_confirmation(
    client: &reqwest::Client,
    config: &LoadedConfig,
    expected: Option<(&str, u32, &str)>,
) -> Result<(HaltConfirmation, [u8; 32]), String> {
    let height = config.inner.height;
    // The agreed pause head P: the ceremony fixes P (a strict H+k) before
    // the freeze, every producer stops at P, and every signer confirms P —
    // never its own observed tip, so 15 voters pausing at 15 different
    // tips can never split the quorum digest. Startup validation already
    // pins P strictly past H; belt-and-suspenders here because this digest
    // is the quorum's binding commitment.
    let pause_height = config.inner.pause_height.ok_or_else(|| {
        "no agreed pause_height configured: refusing to sign a divergent head".to_string()
    })?;
    if pause_height <= height {
        return Err(format!(
            "agreed pause head {pause_height} does not sit past H={height}: nothing to confirm yet"
        ));
    }
    let local_block_id = fetch_block_id(client, &config.inner.nodeos_url, height).await?;
    // No voter attests a freeze it has not seen land: signing requires the
    // local head at or past the agreed pause head P. H_ID (fetched above)
    // is then observed in ancestry, not assumed. P itself comes from config
    // (cross-checked against the coordinator above), never from the local
    // tip: it is the stop the quorum agreed, and the quorum over H_ID
    // stands in for Leap finality, so no voter waits for LIB — on a large
    // committee LIB(H) arrives after the agreed stop, and waiting for it
    // would deadlock the halt.
    let (head_num, _, _) = get_info(client, &config.inner.nodeos_url).await?;
    if head_num < pause_height {
        return Err(format!(
            "local head {head_num} has not reached the agreed stop P={pause_height}: nothing to confirm yet"
        ));
    }
    // The confirmation commits to the id of block P, read from this node:
    // the quorum attests one specific branch, so a fabricated empty fork
    // under the real height cannot match what the producers signed.
    let local_pause_block_id =
        fetch_block_id(client, &config.inner.nodeos_url, pause_height).await?;
    // The id that was settled and scanned is the id that gets signed: a
    // reorg of P since then refuses instead of signing a branch nobody
    // verified.
    if let Some((expected_id, covered_through, covered_tip)) = expected {
        if expected_id != local_pause_block_id {
            return Err(format!(
                "block P={pause_height} changed from {expected_id} to {local_pause_block_id} since it was verified: refusing to sign"
            ));
        }
        // The emptiness scan must reach the head the node has now: a block
        // that arrived after the scan could carry a transaction nothing else
        // covers (the proof and the gate stop at P).
        let (head_now, _, _) = get_info(client, &config.inner.nodeos_url).await?;
        if head_now > covered_through {
            return Err(format!(
                "head {head_now} is past the scanned coverage {covered_through}: rescanning before signing"
            ));
        }
        // Coverage is by block id, not height: a same-height fork above P
        // between the scan and now would otherwise pass unseen.
        let tip_now = fetch_block_id(client, &config.inner.nodeos_url, covered_through).await?;
        if tip_now != covered_tip {
            return Err(format!(
                "block {covered_through} changed from {covered_tip} to {tip_now} since the scan: rescanning before signing"
            ));
        }
    }
    // Checkpoint and successor id: explicit config wins; the coordinator may
    // supply them, but anything it says must match what is configured and
    // what the local node reports for H.
    let checkpoint = config.inner.confirmation.checkpoint_sha256.clone();
    // The voter signs only a genesis it has read: the successor id is
    // derived from the configured genesis, never adopted from a coordinator.
    if let Some(error) = &config.fed_inputs_error {
        return Err(format!(
            "signing blocked (the pause is unaffected): a fed input is invalid: {error}"
        ));
    }
    // The vote path refused on this all along; the confirmation path did not,
    // so a voter that alarmed "nothing is signed" still wrote a signature.
    if let Some(reason) = signing_refusal(config) {
        return Err(format!(
            "{SIGNING_REFUSED_PREFIX}{reason} (the pause is unaffected)"
        ));
    }
    let missing = missing_confirmation_inputs(&config.inner.confirmation);
    if !missing.is_empty() {
        let signing_domain_detail = if config.inner.confirmation.migration_genesis.is_none()
            && config.inner.confirmation.platform_chain_id.is_none()
        {
            "; successor signing id not checked yet"
        } else {
            ""
        };
        return Err(format!(
            "signing blocked (the pause is unaffected): {} not set yet; the voter signs only a checkpoint it derived, a genesis it read and a platform id it was configured with{}",
            missing.join(", "),
            signing_domain_detail,
        ));
    }
    let own_checkpoint = checkpoint.as_deref().ok_or_else(|| {
        "no checkpoint: set confirmation.checkpoint_sha256 from your own conversion".to_string()
    })?;
    let genesis_path = config.inner.confirmation.migration_genesis.as_deref().ok_or_else(|| {
        "confirmation.migration_genesis is required: the voter signs only a genesis it has read, not a successor id a coordinator supplies"
            .to_string()
    })?;
    let (new_chain, schedule_pin) =
        genesis_binding(genesis_path, Some(own_checkpoint), &config.schedule_pin)?;
    let mut platform = config.inner.confirmation.platform_chain_id.clone();
    if let Some(url) = config.inner.confirmation.coordinator_url.as_deref() {
        let params = fetch_coordinator_params(client, url).await?;
        if params.halt_height != height {
            return Err("coordinator params height does not match coordinated H".to_string());
        }
        // The agreed pause head must match two ways (config, coordinator):
        // a coordinator publishing a different P is running a different
        // freeze, and this voter must not sign it.
        if let Some(coordinated_p) = params.pause_height
            && coordinated_p != pause_height
        {
            return Err(format!(
                "coordinator pause head {coordinated_p} does not match the agreed pause head {pause_height}: refusing to sign"
            ));
        }
        if let Some(coordinated_id) = params.pause_block_id.as_deref()
            && coordinated_id != local_pause_block_id
        {
            return Err(
                "coordinator block id for P does not match this node's block P: refusing to sign"
                    .to_string(),
            );
        }
        if params.source_chain_id != config.inner.source_chain_id {
            return Err("coordinator params source chain does not match config".to_string());
        }
        if params.halt_block_id != local_block_id {
            return Err(
                "coordinator block id for H does not match this node's block H: refusing to sign"
                    .to_string(),
            );
        }
        // The checkpoint hash must come from this operator's own
        // conversion of its own snapshot, never from the coordinator: a
        // signer that adopts the coordinator's hash attests a state it never
        // derived, and a bad coordinator could get the quorum to sign
        // altered balances.
        match checkpoint.as_deref() {
            Some(explicit) if explicit == params.checkpoint_sha256 => {}
            Some(_) => {
                return Err(
                    "coordinator checkpoint does not match configured checkpoint".to_string(),
                );
            }
            None => {
                return Err(
                    "confirmation.checkpoint_sha256 is not set: derive the checkpoint from your own Leap snapshot at H (xpr_import_check --leap-snapshot) and configure its sha; refusing to adopt the coordinator's"
                        .to_string(),
                );
            }
        }
        if new_chain != params.new_chain_id {
            return Err("coordinator successor chain does not match migration genesis".to_string());
        }
        // The platform id is the one value that must agree three ways
        // (config, coordinator, boot): wallets sign under it while the
        // ceremony commits to it, so any mismatch refuses loudly. It is
        // configured, never adopted from the coordinator. Either side may
        // use hex or the base58 log rendering; bytes are compared.
        if let (Some(configured), Some(coordinated)) =
            (platform.as_deref(), params.platform_chain_id.as_deref())
        {
            let configured_id = pulsevm_crypto::parse_chain_id(configured)
                .map_err(|error| format!("configured platform chain id: {error}"))?;
            let coordinated_id = pulsevm_crypto::parse_chain_id(coordinated)
                .map_err(|error| format!("coordinator platform chain id: {error}"))?;
            if configured_id != coordinated_id {
                return Err(
                    "coordinator platform chain id does not match configured platform chain id"
                        .to_string(),
                );
            }
            platform = Some(pulsevm_crypto::chain_id_hex(&configured_id));
        }
    }
    let checkpoint = checkpoint.ok_or_else(|| {
        "no checkpoint: set confirmation.checkpoint_sha256 from your own conversion".to_string()
    })?;
    // The platform id is mandatory: a confirmation that does not bind the
    // id wallets sign under is refused by the restore gate, so shipping one
    // is never useful. Fail here, loudly, instead of signing evidence the
    // gate must reject.
    let platform = platform.ok_or_else(|| {
        "no platform chain id configured: set confirmation.platform_chain_id (it is never adopted from a coordinator)"
            .to_string()
    })?;
    let parsed = pulsevm_crypto::parse_chain_id(&platform)
        .map_err(|error| format!("configured platform chain id: {error}"))?;
    let platform = pulsevm_crypto::chain_id_hex(&parsed);
    // Confirmation-time schedule gate: the coordinated init params must
    // still equal the live schedule exactly (version, names, keys), and no
    // pending or proposed change may be staged. A rotation between the
    // vote and the confirmation refuses here — same policy as the
    // declaration-time vote refusal, re-checked because the chain moved.
    let live = read_live_schedule(client, &config.inner.nodeos_url).await?;
    let expected_members = read_roster(&config.inner.roster_file)?;
    verify_confirmation_schedule(config.inner.schedule_version, &expected_members, &live)?;
    // The committee this voter attests must be the published schedule the
    // genesis pins: a fact from outside the bundle that a forged committee,
    // however consistent, cannot match.
    if live_schedule_hash(&live)? != schedule_pin {
        return Err(
            "the live active schedule does not hash to the migration genesis's migration_schedule_sha256: refusing to sign"
                .to_string(),
        );
    }
    // One shared library constructor builds every agent's template, so an
    // external signer over --print-digest bytes and a locally signed vote
    // are the same commitment by construction.
    HaltConfirmation::unsigned(
        &hex::encode(config.expected_digest),
        height,
        pause_height,
        &local_pause_block_id,
        &local_block_id,
        &checkpoint,
        &new_chain,
        &platform,
    )
    .map_err(|error| format!("confirmation template: {error}"))
}

async fn submit_confirmation(
    client: &reqwest::Client,
    config: &LoadedConfig,
    expected_pause_id: &str,
    covered_through: u32,
    covered_tip: &str,
) -> Result<String, String> {
    let height = config.inner.height;
    let (template, digest) = unsigned_confirmation(
        client,
        config,
        Some((expected_pause_id, covered_through, covered_tip)),
    )
    .await?;
    let local_block_id = template.halt_block_id.clone();
    let pause_block_id = template.pause_block_id.clone();
    let checkpoint = template.checkpoint_sha256.clone();
    let new_chain = template.new_chain_id.clone();
    let platform = template.platform_chain_id.clone();
    let member_producer = config.inner.producer.clone();
    let signature = HaltSignature {
        producer: member_producer.clone(),
        key: config.vote_key.public_key().to_string(),
        signature: config.vote_key.sign(&digest).to_string(),
    };
    let confirmation = HaltConfirmation {
        signatures: vec![signature.clone()],
        ..template
    };
    // The confirmation only counts if the key belongs to the declared set;
    // fail here rather than shipping a signature the gate must reject.
    let members = read_roster(&config.inner.roster_file)?;
    if !members.iter().any(|member| {
        pulsevm_crypto::k1::K1PublicKey::from_string(&member.key)
            .is_ok_and(|key| key == config.vote_key.public_key())
    }) {
        return Err("signing key is not in the declared set".to_string());
    }
    let line = format!(
        "confirmation {} height {} declaration {} new-chain {}",
        hex::encode(digest),
        height,
        hex::encode(config.expected_digest),
        new_chain
    );
    if let Some(url) = config.inner.confirmation.coordinator_url.as_deref() {
        post_json(
            client,
            &format!("{url}/cutover/confirmations"),
            &serde_json::json!({
                "producer": member_producer,
                "halt_height": height,
                "pause_height": template.pause_height,
                "pause_block_id": pause_block_id,
                "halt_block_id": local_block_id,
                "checkpoint_sha256": checkpoint,
                "new_chain_id": new_chain,
                "platform_chain_id": platform,
                "declaration_digest": hex::encode(config.expected_digest),
                "key": signature.key,
                "signature": signature.signature,
            }),
        )
        .await?;
        return Ok(format!("{line} delivered to coordinator"));
    }
    write_json(
        &config.inner.confirmation.out_file,
        &serde_json::to_value(&confirmation).map_err(|error| format!("serialize: {error}"))?,
    )?;
    Ok(format!(
        "{} written to {}",
        line, config.inner.confirmation.out_file
    ))
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

/// Status: one JSON line for cron and monitoring. Reuses the loop's own
/// `decide` and pause predicate, so the reported state is the state the
/// loop would act on. Never signs, never submits, never pauses.
async fn status(config: &LoadedConfig) -> ExitCode {
    let client = match build_client(config) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("xpr_cutover_voter status: {error}");
            return ExitCode::from(1);
        }
    };
    let view = match read_view(&client, config).await {
        Ok(view) => view,
        Err(error) => {
            eprintln!("xpr_cutover_voter status: {error}");
            return ExitCode::from(1);
        }
    };
    let (vote_state, vote_detail) = match decide(config, &view) {
        Decision::Vote => ("pending", String::new()),
        Decision::AlreadyVoted => ("on-chain", String::new()),
        Decision::Wait(reason) => ("waiting", reason),
        Decision::Refuse(reason) => ("refused", reason),
    };
    let freeze_match = view
        .singleton
        .as_ref()
        .map(|row| row.digest == hex::encode(config.expected_digest));
    let confirmation_ready =
        matches!(decide(config, &view), Decision::AlreadyVoted) || own_finalized(config, &view);
    let pause_height = config.inner.pause_height.unwrap_or(config.inner.height);
    // The quorum over H_ID stands in for Leap finality: confirmation is
    // actionable once the agreed stop is locally observed, without waiting
    // for LIB (which on a large committee arrives after the stop). The
    // pause is independent of delivery — see should_pause_producer.
    // An agent reads this to decide whether a vote exists; a voter that will
    // not sign must never look like one that is about to.
    let confirmation_state = if signing_refusal(config).is_some() {
        "refused"
    } else if vote_state == "on-chain" || confirmation_ready {
        if view.head_num >= pause_height {
            "actionable"
        } else if view.head_num >= config.inner.height {
            "waiting-stop"
        } else {
            "waiting-head"
        }
    } else {
        "waiting-vote"
    };
    let pause_state = if !config.inner.stop_producer.at_pause {
        "off"
    } else if should_pause_producer(&config.inner.stop_producer, view.head_num, pause_height)
        && own_finalized(config, &view)
    {
        "due"
    } else {
        "armed"
    };
    println!(
        "{}",
        serde_json::json!({
            "producer": config.inner.producer,
            "height": config.inner.height,
            "pause_height": config.inner.pause_height,
            "head": view.head_num,
            "lib": view.lib_num,
            "vote": vote_state,
            "vote_detail": vote_detail,
            "freeze_match": freeze_match,
            "schedule_blocked": view.schedule_blocked,
            "confirmation": confirmation_state,
            "pause": pause_state,
        })
    );
    ExitCode::SUCCESS
}

/// Preflight: the operator's go/no-go checklist before (and during) the
/// window. Every check reuses the exact code the loop runs on — config and
/// key loading, node reachability, the chain-id match, the frozen-table
/// read, the recomputed digest, and (when armed) the producer API — so a
/// GO means the loop would act, not that a different path was tested.
/// Prints one line per check plus a verdict; exits 0 on GO, 1 otherwise.
async fn preflight(config: &LoadedConfig) -> ExitCode {
    let mut failures = 0u32;
    macro_rules! check {
        ($name:expr, $result:expr $(,)?) => {
            match $result {
                Ok(detail) => println!("PREFLIGHT ok: {}: {detail}", $name),
                Err(error) => {
                    failures += 1;
                    println!("PREFLIGHT FAIL: {}: {error}", $name);
                }
            }
        };
    }
    // Config, names, and both key files already loaded by the caller: the
    // voter would have refused to start otherwise.
    println!(
        "PREFLIGHT ok: config and keys: producer {} contract {} height {}",
        config.inner.producer, config.inner.contract, config.inner.height
    );
    check![
        "stop config",
        validate_stop_config(&config.inner.stop_producer)
            .map(|()| "armed or off, never half".to_string()),
    ];
    check!["successor signing domain", preflight_signing_domain(config)];
    let client = match build_client(config) {
        Ok(client) => client,
        Err(error) => {
            println!("PREFLIGHT FAIL: http client: {error}");
            println!("PREFLIGHT: NO-GO (1 check failed before the node was reached)");
            return ExitCode::from(1);
        }
    };
    let base = config.inner.nodeos_url.clone();
    let info = get_info(&client, &base).await;
    if let (Some(pause_height), Ok((head, lib, _))) = (config.inner.pause_height, info.as_ref()) {
        check![
            "stop window past finality",
            stop_window_covers_finality(config.inner.height, pause_height, *head, *lib),
        ];
    }
    check![
        "node reachable, source chain matches",
        info.and_then(|(head, lib, chain_id)| {
            if chain_id != config.inner.source_chain_id {
                Err("node chain id does not match coordinated source chain".to_string())
            } else {
                Ok(format!("head {head} lib {lib}"))
            }
        }),
    ];
    match read_view(&client, config).await {
        Ok(view) => {
            match view.singleton {
                Some(row) if row.digest == hex::encode(config.expected_digest) => println!(
                    "PREFLIGHT ok: freeze on-chain: declaration {} matches the recomputed digest (finalized={})",
                    row.digest, row.finalized
                ),
                Some(row) => {
                    failures += 1;
                    println!(
                        "PREFLIGHT FAIL: freeze on-chain: frozen digest {} does not match the recomputed {}, refusing to sign",
                        row.digest,
                        hex::encode(config.expected_digest)
                    );
                }
                None => println!(
                    "PREFLIGHT WAIT: freeze on-chain: no ceremony row yet, re-run after init"
                ),
            }
            match view.member {
                Some(member) if !member.voted => println!(
                    "PREFLIGHT ok: member row: {} present, vote not yet on-chain",
                    config.inner.producer
                ),
                Some(_) => println!(
                    "PREFLIGHT ok: member row: {} present, vote already on-chain",
                    config.inner.producer
                ),
                None => println!(
                    "PREFLIGHT WAIT: member row: {} not in the frozen set, no vote possible",
                    config.inner.producer
                ),
            }
            if view.schedule_blocked {
                println!(
                    "PREFLIGHT WAIT: schedule: a change is staged, votes refuse until the freeze is re-taken"
                );
            } else if view.schedule_mismatch {
                println!(
                    "PREFLIGHT WAIT: schedule: frozen set does not match the live active schedule, votes refuse until the freeze is re-taken"
                );
            } else {
                println!("PREFLIGHT ok: schedule: frozen set matches the live active schedule");
            }
            if view.live_schedule_hash == config.schedule_pin {
                println!(
                    "PREFLIGHT ok: schedule pin: the live active schedule hashes to confirmation.schedule_sha256"
                );
            } else {
                failures += 1;
                println!(
                    "PREFLIGHT FAIL: schedule pin: the live active schedule does not hash to confirmation.schedule_sha256 (version bump?): publish the new hash and rebuild the genesis and ceremony id"
                );
            }
            let missing = missing_confirmation_inputs(&config.inner.confirmation);
            if let Some(error) = &config.fed_inputs_error {
                failures += 1;
                println!(
                    "PREFLIGHT FAIL: confirmation inputs: a fed value is invalid ({error}): the pause holds but signing is blocked until it is fixed"
                );
            } else if missing.is_empty() {
                println!(
                    "PREFLIGHT ok: confirmation inputs: checkpoint hash, migration genesis and platform id are set and bound to the pinned schedule"
                );
            } else if view.head_num < config.inner.height {
                println!(
                    "PREFLIGHT WAIT: confirmation inputs: {} not set yet; they exist only after H, the agent supplies them and restarts the voter (the pause does not need them)",
                    missing.join(", ")
                );
            } else {
                failures += 1;
                println!(
                    "PREFLIGHT FAIL: confirmation inputs: {} not set after H: the pause holds but signing is blocked until they are supplied",
                    missing.join(", ")
                );
            }
            println!(
                "PREFLIGHT ok: head vs H: head {} vs H {}",
                view.head_num, config.inner.height
            );
        }
        Err(error) => {
            failures += 1;
            println!("PREFLIGHT FAIL: ceremony tables: {error}");
        }
    }
    if let Some(api_url) = config.inner.stop_producer.producer_api_url.clone() {
        check![
            "producer api reachable",
            post_json(
                &client,
                &format!("{api_url}/v1/producer/paused"),
                &serde_json::json!({})
            )
            .await
            .and_then(|state| match paused_flag(&state) {
                Some(paused) => Ok(format!("paused={paused}")),
                None => Err(format!(
                    "the producer API's paused reply is neither a boolean nor {{\"paused\": bool}}: {state}"
                )),
            }),
        ];
    }
    if failures == 0 {
        println!("PREFLIGHT: GO");
        ExitCode::SUCCESS
    } else {
        println!(
            "PREFLIGHT: NO-GO ({failures} check{s} failed)",
            s = if failures == 1 { "" } else { "s" }
        );
        ExitCode::from(1)
    }
}

fn usage() -> ! {
    eprintln!(
        "Usage: xpr_cutover_voter --config voter.json [--dry-run] [--max-polls N] [--print-digest] [--preflight] [--release-old-pause --expected-old-digest HEX]\n\
         \n\
         The config carries the node URL, contract, producer, coordinated\n\
         height and source chain, the roster file, the vote/payer key files\n\
         (owner-only permissions), and the confirmation delivery. See\n\
         tools/xpr-cutover-voter/config.example.json. Keys never appear on\n\
         the command line and are never logged.\n\
         \n\
         --print-digest prints the currently actionable signing digest as\n\
         JSON and exits without signing: an external agent (or remote\n\
         signer) signs exactly those bytes and submits through its own\n\
         path, so key custody never moves.\n\
         --release-old-pause is a one-shot, coordinated round-reset command.\n\
         Stop the old voter on every validator first, then provide the exact\n\
         old declaration digest. The command resumes this local producer,\n\
         verifies the resume, and archives its pause record.\n\
         \n\
         --preflight runs the operator go/no-go checklist (config, keys,\
         node, freeze, schedule, producer API) and exits 0 on GO. Before\
         H it cannot check the successor signing id: the genesis does not\
         exist yet, and the voter refuses to sign it later if it is wrong.\n\
         \n\
         --status prints one JSON line for monitoring: head vs H, vote\
         state, confirmation readiness, schedule and pause state."
    );
    std::process::exit(2);
}

fn now_stamp() -> String {
    use std::time::{
        SystemTime,
        UNIX_EPOCH,
    };
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

fn build_client(config: &LoadedConfig) -> Result<reqwest::Client, String> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::HOST,
        reqwest::header::HeaderValue::from_str(&config.inner.host_header)
            .map_err(|error| format!("bad host_header: {error}"))?,
    );
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .default_headers(headers)
        .build()
        .map_err(|error| format!("http client: {error}"))
}

/// Pure JSON shapes for `--print-digest`, unit-tested below: the digest an
/// external signer signs must equal the voter's own signing digest.
fn declaration_digest_json(config: &LoadedConfig) -> serde_json::Value {
    serde_json::json!({
        "role": "declaration",
        "producer": config.inner.producer,
        "height": config.inner.height,
        "contract": config.inner.contract,
        "digest": hex::encode(config.expected_digest),
    })
}

fn confirmation_digest_json(
    producer: &str,
    template: &HaltConfirmation,
    digest: &[u8; 32],
) -> serde_json::Value {
    serde_json::json!({
        "role": "confirmation",
        "producer": producer,
        "height": template.halt_height,
        "pause_height": template.pause_height,
        "pause_block_id": template.pause_block_id,
        "halt_block_id": template.halt_block_id,
        "checkpoint_sha256": template.checkpoint_sha256,
        "new_chain_id": template.new_chain_id,
        "platform_chain_id": template.platform_chain_id,
        "declaration_digest": template.declaration_digest,
        "digest": hex::encode(digest),
    })
}

/// Print the currently actionable digest without signing anything, for an
/// agent that holds the key its own way: declaration while the vote is
/// due, confirmation once H is final and the agreed pause head P is
/// observed. Exits 0 after printing, 1 when nothing is actionable (same
/// policy as the submit path, so the agent and the voter can never
/// disagree on what to sign).
async fn print_digest(config: &LoadedConfig) -> Result<(), String> {
    reject_pin_aborted_round(config)?;
    // The operator-facing digest command is a signing path for an external
    // key holder too. Honor the persisted refusal before reading the chain or
    // printing any digest, just as the local signer does.
    if let Some(reason) = signing_refusal(config) {
        return Err(format!(
            "{SIGNING_REFUSED_PREFIX}{reason} (the pause is unaffected)"
        ));
    }
    let client = build_client(config)?;
    let view = read_view(&client, config).await?;
    let pause_height = config.inner.pause_height.unwrap_or(config.inner.height);
    // Before the ceremony finalizes there is only the declaration to sign.
    if !own_finalized(config, &view) {
        return match decide(config, &view) {
            Decision::Vote => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&declaration_digest_json(config))
                        .map_err(|error| format!("serialize: {error}"))?
                );
                Ok(())
            }
            Decision::Refuse(reason) => Err(format!("nothing to sign: refusing ({reason})")),
            Decision::Wait(_) | Decision::AlreadyVoted => Err(
                "nothing to sign: the ceremony is not finalized on-chain yet, so there is no confirmation to sign"
                    .to_string(),
            ),
        };
    }
    // Finalized: the confirmation digest, under the same policy the signing
    // loop applies, so an external signer cannot be handed a digest the loop
    // itself would refuse.
    if view.head_num < pause_height {
        return Err(format!(
            "nothing to sign: the agreed stop P={pause_height} is not observed yet (head {})",
            view.head_num
        ));
    }
    if config.inner.stop_producer.at_pause
        && let Some(api_url) = config.inner.stop_producer.producer_api_url.as_deref()
    {
        let state = post_json(
            &client,
            &format!("{api_url}/v1/producer/paused"),
            &serde_json::json!({}),
        )
        .await?;
        if paused_flag(&state) != Some(true) {
            return Err("nothing to sign: the local producer is not paused".to_string());
        }
    }
    let mut settle: (Option<String>, u32) = (None, 0);
    let settled_id = loop {
        let id = fetch_block_id(&client, &config.inner.nodeos_url, pause_height).await?;
        if settle_step(&mut settle, &id) >= SETTLE_POLLS {
            break id;
        }
        tokio::time::sleep(Duration::from_secs(config.inner.poll_secs)).await;
    };
    let (head_now, _, _) = get_info(&client, &config.inner.nodeos_url).await?;
    let covered = pause_height.max(head_now);
    let covered_tip = verify_window_empty(
        &client,
        &config.inner.nodeos_url,
        config.inner.height,
        covered,
        None,
    )
    .await
    .map_err(|error| format!("nothing to sign: {error}"))?;
    let (template, digest) =
        unsigned_confirmation(&client, config, Some((&settled_id, covered, &covered_tip))).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&confirmation_digest_json(
            &config.inner.producer,
            &template,
            &digest
        ))
        .map_err(|error| format!("serialize: {error}"))?
    );
    Ok(())
}

/// Fail fast when the stop is half-configured or stale: `at_pause` without
/// a producer API URL would silently never pause, which is exactly the
/// failure this option exists to prevent — and `at_h` is the removed
/// predecessor (it stopped at H, not at the agreed P), so any config still
/// carrying it is refused instead of silently never pausing.
fn validate_stop_config(stop: &StopConfig) -> Result<(), String> {
    if stop.at_h {
        return Err(
            "stop_producer.at_h was removed: set stop_producer.at_pause (which stops at the agreed pause head P, not at H) and remove at_h"
                .to_string(),
        );
    }
    if stop.at_pause && stop.producer_api_url.is_none() {
        return Err(
            "stop_producer.at_pause is set but stop_producer.producer_api_url is missing: refusing to run a halt that cannot fire"
                .to_string(),
        );
    }
    Ok(())
}

/// One producer turn of slack on top of the finality estimate.
const STOP_WINDOW_SAFETY_BLOCKS: u32 = 12;

/// Whether the agreed stop P sits far enough past H for H to become
/// irreversible before every producer stops. A Leap snapshot of H is only
/// finalized once H is irreversible, so a stop inside the finality lag
/// leaves a pending snapshot that never completes (found live with a
/// four-producer schedule: LIB(H) arrives tens of blocks after H, and on a
/// 21-producer committee hundreds). The live head-minus-LIB gap is the
/// finality lag; require twice that plus one producer turn.
fn stop_window_covers_finality(
    height: u32,
    pause_height: u32,
    head: u32,
    lib: u32,
) -> Result<String, String> {
    let lag = head.saturating_sub(lib);
    let needed = lag
        .saturating_mul(2)
        .saturating_add(STOP_WINDOW_SAFETY_BLOCKS);
    let window = pause_height.saturating_sub(height);
    if window >= needed {
        Ok(format!(
            "P-H = {window} blocks covers the observed finality lag {lag} (need {needed})"
        ))
    } else {
        Err(format!(
            "agreed stop leaves only {window} blocks after H but the chain's finality lag is {lag} (head {head}, LIB {lib}): \
             H would still be reversible at P and its snapshot would never finalize; agree P >= H + {needed}"
        ))
    }
}

/// Pure signing predicate, unit-tested below. The confirmation is
/// actionable once the voter is ready (voted, already voted, or singleton
/// finalized) and the agreed stop is observed locally: no voter attests a
/// freeze it has not seen land. LIB is deliberately not an input: the
/// quorum over H_ID stands in for Leap finality, and on a large committee
/// LIB(H) arrives after the agreed stop — waiting for it would deadlock
/// the halt.
///
/// When this voter manages the producer pause, signing also waits until the
/// pause is confirmed held: a failed pause must not coexist with a signed
/// confirmation, or production can continue past the P the quorum attested.
fn should_sign_confirmation(
    confirmed_ready: bool,
    head_num: u32,
    pause_height: u32,
    pause_ok: bool,
) -> bool {
    confirmed_ready && head_num >= pause_height && pause_ok
}

/// Pure pause predicate, unit-tested below. The pause fires once the local
/// head has reached the agreed pause head P: opt-in armed, head at or past
/// P. Delivery of this voter's own confirmation is deliberately NOT a
/// precondition: a producer whose submission fails must still stop, or the
/// chain keeps building past the agreed head (on a 21-producer network the
/// LIB-gated signing the old predicate waited on arrives hundreds of
/// blocks late, so gating the stop on delivery never stops at all).
/// Delivery retries continue independently after the pause. Stopping at the
/// agreed P (not at H) keeps the H+1..P window exactly the quorum
/// attested; every scheduled producer stops at the same agreed P, so no
/// producer builds an unproven tail past it.
fn should_pause_producer(stop: &StopConfig, head_num: u32, pause_height: u32) -> bool {
    stop.at_pause && stop.producer_api_url.is_some() && head_num >= pause_height
}

/// The ceremony counts as finalized for this voter only when the on-chain
/// singleton is the declaration this voter itself expects: same digest, same
/// H, same source chain. Anyone could otherwise stand up a ceremony of their
/// own (a one-member schedule, one vote) that finalizes but that every honest
/// voter refuses, and arm every voter's pause for a round that can never
/// restore.
fn own_finalized(config: &LoadedConfig, view: &CeremonyView) -> bool {
    view.singleton.as_ref().is_some_and(|singleton| {
        singleton.finalized
            && singleton.digest == hex::encode(config.expected_digest)
            && singleton.h == config.inner.height
            && singleton.source_chain_id == config.inner.source_chain_id
    })
}

/// What one readable view says about this voter's own ceremony: still the
/// finalized one it armed, replaced by something else, or nothing it can judge
/// (an empty table reads as unverifiable, the same as in the degraded voter).
fn view_round_status(config: &LoadedConfig, view: &CeremonyView) -> RoundStatus {
    match view.singleton.as_ref() {
        None => RoundStatus::Unverifiable("the ceremony table has no row".to_string()),
        Some(_) if own_finalized(config, view) => RoundStatus::Armed,
        Some(row) => RoundStatus::Replaced(format!(
            "the chain's ceremony is declaration {} at H={} (finalized={}), not this voter's {} at H={}",
            row.digest,
            row.h,
            row.finalized,
            hex::encode(config.expected_digest),
            config.inner.height
        )),
    }
}

/// Whether the running voter believes its ceremony finalized after one more
/// view, and how many views in a row have disagreed.
///
/// Once seen finalized, the belief is never given up while the process runs.
/// It used to end after three disagreeing reads, but all three come from the
/// one configured node: a node restored from an older snapshot, still
/// catching up, or on the wrong fork says exactly that, and believing it
/// stopped the pause and moved the record aside. Those three reads are one
/// witness, not three. A round that really was replaced costs a producer held
/// paused until an operator acts (`--release-old-pause` with the next round's
/// config, or moving the record aside), which is recoverable; production past
/// P is not. The count still feeds the alarm, and signing waits while the
/// current view disagrees.
fn finalized_belief_step(believed: bool, status: &RoundStatus, replaced_reads: u32) -> (bool, u32) {
    let (reads, _) = pause_only_step(status, replaced_reads);
    (believed || matches!(status, RoundStatus::Armed), reads)
}

/// Marks a refusal to sign because P or the schedule version changed for a
/// declaration this voter already armed. `main` turns it into holding the
/// recorded pause, not an exit.
const CHANGED_ROUND_PREFIX: &str = "changed round: ";

/// Run the voter, and if it refuses because the round was changed under it,
/// keep enforcing the pause it recorded instead of ending.
///
/// Exiting there would end pause enforcement while the refusal leaves the fleet
/// paused at the old P, and a nodeos restart would then resume block production
/// past it (Paul saw head 887941 go to 887975 that way). Nothing is signed.
async fn run_holding_the_recorded_pause(
    config: &LoadedConfig,
    dry_run: bool,
    max_polls: u64,
) -> Result<(), String> {
    // Gate the normal unattended process path as well as --print-digest. If a
    // stale pin was observed before H, a restart must not re-arm that round.
    reject_pin_aborted_round(config)?;
    match run(config, dry_run, max_polls).await {
        Err(error) if error.starts_with(CHANGED_ROUND_PREFIX) => {
            let Some(state) = read_pause_state(&config.finalized_marker) else {
                return Err(error);
            };
            log_line!(
                "ALARM event=cutover.voter_changed_round producer={} outcome=failure: {error}. Holding the pause recorded for P={} and signing nothing",
                state.producer,
                state.pause_height
            );
            run_pause_only(&state, dry_run, max_polls).await
        }
        other => other,
    }
}

/// Marks an exit made because the published schedule pin went stale before
/// H; `main` turns it into a distinct exit code so supervisors can alarm.
const PIN_ABORT_PREFIX: &str = "schedule pin abort: ";

/// Marks a refusal to sign a confirmation whose successor would sign under the
/// source chain id.
const SIGNING_REFUSED_PREFIX: &str = "signing refused: ";
const EXIT_PIN_ABORT: u8 = 3;

/// Consecutive identical reads of P's block id required before signing: the
/// confirmation commits to P's id, and P is still reversible (LIB sits far
/// behind it), so a microfork around P would split the signers across two
/// ids. The id has to hold still for several polls first.
const SETTLE_POLLS: u32 = 4;

/// Record one read of P's block id and return how many consecutive polls it
/// has now been the same (1 on any change).
fn settle_step(state: &mut (Option<String>, u32), id: &str) -> u32 {
    if state.0.as_deref() == Some(id) {
        state.1 += 1;
    } else {
        *state = (Some(id.to_string()), 1);
    }
    state.1
}

/// Read the producer API's paused state. Leap 5.0.3 answers
/// `/v1/producer/paused` with a bare JSON boolean (HTTP 201); some builds and
/// wrappers answer `{"paused": bool}`. Accept both, and treat anything else
/// as unknown, which never counts as paused.
fn paused_flag(state: &serde_json::Value) -> Option<bool> {
    state
        .as_bool()
        .or_else(|| state.get("paused").and_then(|value| value.as_bool()))
}

/// Pause the local producer via the Leap producer API, then prove it is
/// paused instead of trusting the first call. Both endpoints are POSTs.
async fn pause_producer(client: &reqwest::Client, api_url: &str) -> Result<(), String> {
    post_json(
        client,
        &format!("{api_url}/v1/producer/pause"),
        &serde_json::json!({}),
    )
    .await?;
    let state = post_json(
        client,
        &format!("{api_url}/v1/producer/paused"),
        &serde_json::json!({}),
    )
    .await?;
    if paused_flag(&state) == Some(true) {
        Ok(())
    } else {
        Err(format!("producer pause unverified: {state}"))
    }
}

/// Explicit break-glass reset between rounds on one producer. The operator
/// supplies the old declaration digest; this never runs from the normal voter
/// loop or from observing a new config alone.
///
/// `--dry-run` (or `dry_run` in the config) runs every check and then stops:
/// it used to be ignored here, so a rehearsal resumed the real producer.
async fn release_old_pause(
    config: &LoadedConfig,
    expected_old_digest: &str,
    dry_run: bool,
) -> Result<(), String> {
    let marker = &config.finalized_marker;
    let state = read_pause_state(marker)
        .ok_or_else(|| format!("no readable finalized pause state at {}", marker.display()))?;
    let expected_old_digest = expected_old_digest.to_ascii_lowercase();
    if expected_old_digest.len() != 64
        || !expected_old_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || state.digest.to_ascii_lowercase() != expected_old_digest
    {
        return Err(format!(
            "pause state digest does not match --expected-old-digest ({})",
            marker.display()
        ));
    }
    if state
        .digest
        .eq_ignore_ascii_case(&hex::encode(config.expected_digest))
    {
        return Err("the recorded pause is for this config's current declaration".into());
    }
    if state.producer != config.inner.producer
        || state.source_chain_id != config.inner.source_chain_id
    {
        return Err("the recorded pause belongs to another producer or source chain".into());
    }
    if dry_run {
        log_line!(
            "DRY RUN: would resume {} via {} and archive {} as the record of old digest {}; nothing was sent and the record is untouched",
            state.producer,
            state.producer_api_url,
            marker.display(),
            expected_old_digest
        );
        return Ok(());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| format!("build producer API client: {error}"))?;
    post_json(
        &client,
        &format!("{}/v1/producer/resume", state.producer_api_url),
        &serde_json::json!({}),
    )
    .await?;
    let status = post_json(
        &client,
        &format!("{}/v1/producer/paused", state.producer_api_url),
        &serde_json::json!({}),
    )
    .await?;
    if paused_flag(&status) != Some(false) {
        return Err(format!("producer resume was not verified: {status}"));
    }
    let aside = supersede_pause_state(marker)?;
    log_line!(
        "ALARM event=cutover.voter_round_reset outcome=operator_reset: resumed {} after verifying old digest {}; archived {}",
        state.producer,
        expected_old_digest,
        aside.display()
    );
    Ok(())
}

/// Seconds before the next try after a chain read failed. A config with
/// `poll_secs` = 30 is a sensible quiet cadence for a healthy node, but a read
/// that just failed near H or P is exactly when the pause cannot wait half a
/// minute for another look (and a node that was down for a while may have moved
/// a long way since the last head this voter saw), so a failed read is retried
/// at the fast cadence whatever the head was.
const FAILED_READ_RETRY_SECS: u64 = 1;

fn failed_read_retry_secs(poll_secs: u64) -> u64 {
    poll_secs.min(FAILED_READ_RETRY_SECS)
}

/// Blocks of lookahead that switch the loop to 1s polling: discovering H
/// a poll late is fine hours out, but near the halt every half-second
/// block counts and the pause must land promptly.
const FAST_POLL_LOOKAHEAD: u32 = 12;

/// Seconds between polls once the halt is near. Slow polling far out
/// keeps the loop quiet for weeks; fast polling near H catches the exact
/// block. After the pause is holding, slow polling resumes: there is
/// nothing left to discover, only the pause to re-assert.
fn poll_interval_secs(poll_secs: u64, head_num: u32, height: u32, pause_holding: bool) -> u64 {
    if pause_holding {
        poll_secs
    } else if head_num.saturating_add(FAST_POLL_LOOKAHEAD) >= height {
        1
    } else {
        poll_secs
    }
}

/// Write the pause state once this voter's ceremony is seen finalized.
///
/// A dry run never writes it: it enforces nothing, and a record it left would
/// make a later degraded start pause the real producer. A failed write is an
/// alarm, because until it lands a restart forgets the pause.
fn persist_pause_state(
    config: &LoadedConfig,
    dry_run: bool,
    persisted: &mut bool,
    note: &mut String,
    polls: &mut u64,
) {
    if dry_run {
        *persisted = true;
        return;
    }
    let Some(state) = PauseState::from_config(config) else {
        *persisted = true;
        return;
    };
    match write_pause_state(&config.finalized_marker, &state) {
        Ok(()) => {
            *persisted = true;
            log_line!("pause state saved to {}", config.finalized_marker.display());
        }
        Err(error) => note_throttled(
            note,
            polls,
            &format!(
                "ALARM event=cutover.pause_state_unsaved producer={} outcome=failure: could not save the pause state, will retry every poll; until it lands a restart or a config failure forgets the pause: {error}",
                config.inner.producer
            ),
        ),
    }
}

async fn run(config: &LoadedConfig, dry_run: bool, max_polls: u64) -> Result<(), String> {
    validate_stop_config(&config.inner.stop_producer)?;
    // The agreed pause head is validated at startup, but the loop takes it
    // from the same config it signs with: no head, no quorum, no pause.
    let pause_height = config.inner.pause_height.ok_or_else(|| {
        "no agreed pause_height configured: refusing to run without an agreed head".to_string()
    })?;
    let client = build_client(config)?;
    let mut voted = false;
    let mut pause_holding = false;
    let mut window_checked = false;
    let mut window_verified: Option<(String, u32, String)> = None;
    // Restored from the state file, but only if it describes exactly this round,
    // so a restart does not drop the fallback pause until one chain read
    // succeeds and a different round never inherits it.
    let mut finalized_seen = false;
    let mut replaced_views = 0u32;
    let mut state_persisted = false;
    let mut state_note = String::new();
    let recorded = classify_recorded_round(&config.finalized_marker, config);
    let kind = recorded.kind();
    match recorded {
        RecordedRound::None => {}
        RecordedRound::ThisRound { identical } => {
            // The record says this round was finalized. If the chain now says it
            // was not (the ceremony was re-declared, or a microfork undid the
            // finalization), restoring it would pause the producer for a round
            // that no longer stands. Believe the chain only when it answers; an
            // unreadable chain keeps the record in force.
            let chain = match PauseState::from_config(config) {
                Some(state) => recorded_round_status_confirmed(&client, &state).await,
                None => RoundStatus::Unverifiable("no producer API to pause".to_string()),
            };
            let replaced = match (recorded_action(kind, &chain), chain) {
                (RecordedAction::DropStale, RoundStatus::Replaced(why)) => Some(why),
                _ => None,
            };
            match replaced {
                None => {
                    finalized_seen = true;
                    // Rewritten with the current endpoints when they moved.
                    state_persisted = identical;
                    log_line!(
                        "ceremony finalization restored from {}",
                        config.finalized_marker.display()
                    );
                }
                Some(why) if dry_run => log_line!(
                    "DRY RUN: {} records this round as finalized but the chain does not show it ({why}); a real run would not restore it",
                    config.finalized_marker.display()
                ),
                Some(why) => match supersede_pause_state(&config.finalized_marker) {
                    Ok(aside) => log_line!(
                        "{} records this round as finalized but the chain does not show it ({why}); not restored, the record was moved to {}",
                        config.finalized_marker.display(),
                        aside.display()
                    ),
                    Err(error) => {
                        return Err(format!(
                            "the record of this round cannot be moved aside ({error}) after the chain stopped showing it: refusing to run with it in place"
                        ));
                    }
                },
            }
        }
        RecordedRound::Changed(old) => {
            // The ceremony quorum voted on a declaration that says nothing about
            // P or the schedule version. If this voter already armed a pause for
            // the old values, the rest of the fleet may be paused at them;
            // signing a confirmation for different ones would be a vote nobody
            // agreed to. Make the operator acknowledge the change.
            return Err(format!(
                "{CHANGED_ROUND_PREFIX}{} records this declaration finalized with P={} and schedule version {}, but the config now says P={} and schedule version {}. P and the schedule version are not covered by the declaration's quorum, so the change is not agreed. If every voter really is moving to the new values, move {} aside (it is kept as the record) and restart; otherwise restore the old values",
                config.finalized_marker.display(),
                old.pause_height,
                old.schedule_version,
                config.inner.pause_height.unwrap_or(0),
                config.inner.schedule_version,
                config.finalized_marker.display()
            ));
        }
        RecordedRound::Other(old) => {
            // The config describes a different declaration than the record. That
            // is a new round only if the CHAIN says the recorded one is gone. A
            // typo in the roster, the contract or the chain id gives a config
            // that matches nothing, and moving an armed, still-live pause aside on
            // that evidence disarms it: the voter then never pauses and a later
            // nodeos restart resumes production past P. Ask the chain, and hold the
            // recorded pause unless it answers that the round was replaced.
            if dry_run {
                log_line!(
                    "DRY RUN: {} records an earlier round (P={}); a real run would check the chain and move it aside only if that round was replaced",
                    config.finalized_marker.display(),
                    old.pause_height
                );
            } else {
                let chain = recorded_round_status_confirmed(&client, &old).await;
                match (recorded_action(kind, &chain), chain) {
                    (RecordedAction::SupersedeOld, RoundStatus::Replaced(why)) => {
                        match supersede_pause_state(&config.finalized_marker) {
                            Ok(aside) => log_line!(
                                "{} recorded an earlier round (P={}) that the chain no longer shows ({why}); this config describes a different declaration, so the record was moved to {}",
                                config.finalized_marker.display(),
                                old.pause_height,
                                aside.display()
                            ),
                            Err(error) => {
                                return Err(format!(
                                    "an earlier round's record cannot be moved aside ({error}): refusing to run with it in place, because a later config failure would enforce its pause"
                                ));
                            }
                        }
                    }
                    (_, status) => {
                        let why = match status {
                            RoundStatus::Unverifiable(error) => {
                                format!("the chain cannot be read to check it ({error})")
                            }
                            _ => "the chain still shows it as the finalized ceremony".to_string(),
                        };
                        return Err(format!(
                            "{CHANGED_ROUND_PREFIX}{} records a finalized round (P={}) and {why}, but this config describes a different declaration (wrong roster, contract or chain id?). The recorded pause stays in force and nothing is signed. If the round really was replaced, move {} aside and restart; otherwise fix the config",
                            config.finalized_marker.display(),
                            old.pause_height,
                            config.finalized_marker.display()
                        ));
                    }
                }
            }
        }
    }
    if let Some(error) = &config.fed_inputs_error {
        log_line!(
            "ALARM event=cutover.signing_inputs_invalid producer={} outcome=failure: {error}; the pause stays enforced and signing is blocked until the value is fixed and the voter restarted",
            config.inner.producer
        );
    }
    if let Some(error) = &config.signing_domain_error {
        log_line!(
            "ALARM event=cutover.signing_domain_invalid producer={} outcome=failure: {error}; no declaration is voted and no confirmation is signed while it stands. Fixed and restarted before P, the voter carries on; once P is reached the refusal is recorded in {} and outlives a restart. The pause is unaffected",
            config.inner.producer,
            signing_refused_marker_path(config).display()
        );
    }
    let mut refusal_recorded = signing_refused_marker_path(config).exists();
    if refusal_recorded {
        log_line!(
            "ALARM event=cutover.signing_refused producer={} outcome=failure: {} records that this voter refused to sign this declaration; it signs nothing for it. The pause is unaffected",
            config.inner.producer,
            signing_refused_marker_path(config).display()
        );
    }
    let mut settle: (Option<String>, u32) = (None, 0);
    let mut pause_note = String::new();
    let mut last_note = String::new();
    // Each refusal gets its own slot: the vote refusal and the signing
    // refusal hold together for as long as the pause does.
    let mut vote_refusal_log = RepeatLog::default();
    let mut signing_refusal_log = RepeatLog::default();
    let mut polls = 0u64;
    loop {
        polls += 1;
        if max_polls > 0 && polls > max_polls {
            log_line!("poll limit reached ({max_polls}), exiting");
            return Ok(());
        }
        let view = match read_view(&client, config).await {
            Ok(view) => view,
            Err(error) => {
                // Node hiccups must not kill the watcher: the window is
                // what matters, and a dead loop helps nobody.
                if last_note != error {
                    log_line!("node unreachable, retrying: {error}");
                    last_note = error;
                }
                // The pause must not queue behind the ceremony reads: one
                // slow table read or schedule fetch used to skip it for the
                // whole poll, and the producer kept building past P. Try the
                // pause from the head alone.
                if !dry_run
                    && let Some(api_url) = config.inner.stop_producer.producer_api_url.clone()
                    && let Ok((head, _, chain_id)) =
                        get_info(&client, &config.inner.nodeos_url).await
                    && chain_id == config.inner.source_chain_id
                    && finalized_seen
                    && should_pause_producer(&config.inner.stop_producer, head, pause_height)
                {
                    match pause_producer(&client, &api_url).await {
                        Ok(()) => pause_holding = true,
                        Err(pause_error) => {
                            pause_holding = false;
                            log_line!("producer pause failed, retrying: {pause_error}");
                        }
                    }
                }
                // The state file is what lets a restart (or a broken config) keep
                // the pause. A failed write must keep being retried while the
                // chain reads fail too, or a restart in that window loses it.
                if finalized_seen && !state_persisted {
                    persist_pause_state(
                        config,
                        dry_run,
                        &mut state_persisted,
                        &mut state_note,
                        &mut polls,
                    );
                }
                tokio::time::sleep(Duration::from_secs(failed_read_retry_secs(
                    config.inner.poll_secs,
                )))
                .await;
                continue;
            }
        };
        // The stop window must clear the finality lag, or H would still be
        // reversible when every producer stops and its snapshot would never
        // finalize. Enforced on the first successful read before H (not only
        // under --preflight, which an operator can skip). It runs on any
        // start before P, including a restart after H, so a voter that comes
        // back mid-window still checks. At or past P the window is spent and
        // refusing to run would stop the pause being re-asserted.
        if !window_checked && view.head_num < pause_height {
            window_checked = true;
            if let Err(error) = stop_window_covers_finality(
                config.inner.height,
                pause_height,
                view.head_num,
                view.lib_num,
            ) {
                if view.head_num < config.inner.height {
                    return Err(error);
                }
                // Past H the window is already running and the fleet agreed
                // P: exiting here would leave this producer unpaused at P.
                // Keep enforcing the pause; without an irreversible H there
                // is no snapshot, so no checkpoint hash and no signature.
                log_line!("WARNING after H: {error}");
            }
        }
        // The published schedule pin must still describe the live committee
        // while there is time to abort. XPR's schedule version moves, the pin
        // includes the version, and a stale pin would otherwise only show up
        // at signing, with the chain already paused. Before H this fails
        // loudly and nothing has been paused.
        if view.head_num < config.inner.height && view.live_schedule_hash != config.schedule_pin {
            // A schedule bump between finalization and H makes the voters that
            // polled in that gap exit here while the rest pause at P and then
            // cannot sign. There is no on-chain abort, so the alarm line and
            // the distinct exit code are the signal: page on either and tell
            // the coordinator out of band before P.
            log_line!(
                "ALARM event=cutover.schedule_pin_abort producer={} height={} head={} outcome=failure: the live schedule no longer hashes to the published pin; other voters may still pause at P, tell the coordinator now",
                config.inner.producer,
                config.inner.height,
                view.head_num
            );
            if !dry_run {
                match write_pin_abort_marker(config) {
                    Ok(path) => log_line!(
                        "ALARM event=cutover.schedule_pin_abort_recorded producer={} outcome=success: durable abort marker written to {}",
                        config.inner.producer,
                        path.display()
                    ),
                    Err(error) => log_line!(
                        "ALARM event=cutover.schedule_pin_abort_recorded producer={} outcome=failure: the abort marker could not be made durable ({error}); keep this voter stopped and page the coordinator before restarting",
                        config.inner.producer
                    ),
                }
            }
            return Err(format!(
                "{PIN_ABORT_PREFIX}the live active schedule no longer hashes to confirmation.schedule_sha256 (a schedule version bump?): abort this round before H, publish the new hash, rebuild the genesis and ceremony id, and re-run the declaration"
            ));
        }
        let decision = decide(config, &view);
        if !matches!(decision, Decision::Refuse(_)) {
            vote_refusal_log.clear();
        }
        match decision {
            Decision::Vote => {
                if dry_run {
                    log_line!(
                        "DRY RUN: would sign declaration {} and submit vote for {} at head {}",
                        hex::encode(config.expected_digest),
                        config.inner.producer,
                        view.head_num
                    );
                } else {
                    match submit_vote(&client, config, &config.expected_digest).await {
                        Ok(txid) => {
                            log_line!("vote submitted: {txid}");
                            voted = true;
                        }
                        Err(error) => {
                            log_line!("vote submission failed, retrying: {error}");
                        }
                    }
                }
            }
            Decision::AlreadyVoted => {
                voted = true;
                note_throttled(&mut last_note, &mut polls, "vote already on-chain");
            }
            Decision::Wait(reason) => {
                note_throttled(&mut last_note, &mut polls, &format!("waiting: {reason}"));
            }
            Decision::Refuse(reason) => {
                note_repeating(&mut vote_refusal_log, &format!("refusing: {reason}"));
            }
        }
        // The pause comes first. It is awaited before anything that talks to
        // the coordinator: a dead or slow coordinator costs 15 s per call
        // and several calls per poll, which used to push the pause tens of
        // seconds past P. Stopping the producer must never queue behind
        // network I/O to an off-chain service.
        // The halt half of the binary: once the local head has reached the
        // agreed pause head, the local producer must stay paused — whether
        // or not this voter's confirmation has been delivered yet.
        // Delivery retries continue above independently (the coordinator is
        // off-chain, so a paused producer does not block them); the stop
        // must never wait for delivery, or a failed submission keeps the
        // chain building past the agreed head. Stopping at P (not at H)
        // keeps the H+1..P window exactly the quorum attested. This never
        // exits over a pause failure — the process stays alive retrying,
        // because a node restart clears Leap's in-memory pause and only a
        // live enforcer re-pauses it. To resume production deliberately,
        // stop this voter first: a manual resume while it runs gets
        // re-paused on the next poll.
        // The pause is the fleet's pact, and the pact only exists once the
        // declaration has a quorum. Without one, pausing would halt a live
        // chain for a round that cannot restore, so it waits for the
        // contract to show the ceremony finalized (remembered, so a later
        // read failure does not lose it).
        let round_status = view_round_status(config, &view);
        (finalized_seen, replaced_views) =
            finalized_belief_step(finalized_seen, &round_status, replaced_views);
        if finalized_seen && let RoundStatus::Replaced(why) = &round_status {
            let line = format!(
                "ALARM event=cutover.voter_finalization_disputed producer={} outcome=failure: the node does not show this voter's finalized ceremony ({why}), {replaced_views} read(s) in a row. One node is not enough to forget a finalized round, so the pause and its record stay and nothing is signed while it disagrees. If the round really was replaced, stop this voter and use --release-old-pause with the new round's config",
                config.inner.producer
            );
            // The first time it reaches the bar is the page; after that it is
            // repeated at the throttled cadence so it is not lost in the log.
            if replaced_views == REPLACED_READS_BEFORE_STOP {
                log_line!("{line}");
            } else if replaced_views > REPLACED_READS_BEFORE_STOP {
                note_throttled(&mut last_note, &mut polls, &line);
            }
        }
        // Keep trying until the write lands: a read-only config directory is
        // fixed by an operator some time after the first failure.
        if finalized_seen && !state_persisted {
            persist_pause_state(
                config,
                dry_run,
                &mut state_persisted,
                &mut state_note,
                &mut polls,
            );
        }
        if !dry_run
            && finalized_seen
            && should_pause_producer(&config.inner.stop_producer, view.head_num, pause_height)
        {
            if let Some(api_url) = config.inner.stop_producer.producer_api_url.clone() {
                match pause_producer(&client, &api_url).await {
                    Ok(()) => {
                        if !pause_holding {
                            log_line!("local producer paused at P={}, enforcing", pause_height);
                        }
                        pause_holding = true;
                    }
                    Err(error) => {
                        pause_holding = false;
                        note_throttled(
                            &mut pause_note,
                            &mut polls,
                            &format!("producer pause failed, retrying: {error}"),
                        );
                    }
                }
            }
        }
        // Confirmation needs the agreed stop observed on this node: the
        // quorum over the terminal id stands in for Leap finality, so no
        // voter waits for LIB (on a 21-producer network LIB(H) arrives
        // hundreds of blocks late — after the agreed stop). Signing is
        // independent of whether our vote landed (the confirmation quorum
        // is over the declared set, so a late voter still signs), but no
        // voter attests a freeze it has not seen land. The agreed pause
        // head P comes from config, cross-checked against the coordinator,
        // never from the local tip, so every signer commits to the same
        // digest.
        let confirmed_ready = voted
            || matches!(decide(config, &view), Decision::AlreadyVoted)
            || own_finalized(config, &view);
        let pause_ok =
            !should_pause_producer(&config.inner.stop_producer, view.head_num, pause_height)
                || pause_holding
                || dry_run;
        // Signing also needs the ceremony finalized: a voter whose own vote
        // landed in a round that never reached quorum has nothing to attest.
        // Nor does it sign while the node it reads says the round is not the
        // finalized one: the belief survives that, a signature should not.
        let confirmed_ready = confirmed_ready
            && (finalized_seen || dry_run)
            && !matches!(round_status, RoundStatus::Replaced(_));
        let sign_due =
            should_sign_confirmation(confirmed_ready, view.head_num, pause_height, pause_ok);
        // This is the moment the old code signed regardless. It keeps running
        // rather than exiting: the pause is armed and only a live voter
        // re-asserts it after a nodeos restart, so the refusal is made
        // unmistakable on disk instead of through the exit code.
        let refusal = sign_due.then(|| signing_refusal(config)).flatten();
        if refusal.is_none() {
            signing_refusal_log.clear();
        }
        if let Some(reason) = &refusal {
            if dry_run {
                note_repeating(
                    &mut signing_refusal_log,
                    &format!("DRY RUN: would refuse to sign the confirmation: {reason}"),
                );
            } else if !refusal_recorded {
                match record_signing_refusal(config, reason) {
                    Ok((marker, aside)) => {
                        refusal_recorded = true;
                        // The ALARM below says it; the per-poll reminder
                        // starts counting from here instead of repeating it
                        // on the very next poll.
                        let _ = signing_refusal_log.note(
                            std::time::Instant::now(),
                            &format!("signing refused: {reason}"),
                        );
                        log_line!(
                            "ALARM event=cutover.signing_refused producer={} outcome=failure: {reason}; no confirmation is signed or delivered for this declaration, recorded in {}{}. The pause is unaffected",
                            config.inner.producer,
                            marker.display(),
                            aside
                                .map(|aside| format!(
                                    "; an earlier confirmation for it was moved to {}",
                                    aside.display()
                                ))
                                .unwrap_or_default()
                        );
                    }
                    Err(error) => note_repeating(
                        &mut signing_refusal_log,
                        &format!(
                            "ALARM event=cutover.signing_refused producer={} outcome=failure: {reason}; nothing is signed, but the refusal could not be recorded ({error}) and is retried every poll",
                            config.inner.producer
                        ),
                    ),
                }
            } else {
                note_repeating(
                    &mut signing_refusal_log,
                    &format!("signing refused: {reason}"),
                );
            }
        }
        if sign_due && refusal.is_none() {
            if dry_run {
                log_line!(
                    "DRY RUN: would sign and deliver the confirmation for H={} P={}",
                    config.inner.height,
                    pause_height
                );
                if should_pause_producer(&config.inner.stop_producer, view.head_num, pause_height) {
                    log_line!(
                        "DRY RUN: would pause the local producer at P={} via {}",
                        pause_height,
                        config
                            .inner
                            .stop_producer
                            .producer_api_url
                            .as_deref()
                            .unwrap_or("<missing>")
                    );
                }
                return Ok(());
            }
            // Delivery is not the stop precondition (the pause below fires
            // on head >= P regardless), so a failed submission retries
            // here on every poll until the coordinator has it — including
            // after the local producer has paused, since the coordinator
            // is off-chain.
            // Nothing may have landed in H+1..P: the gate refuses any other
            // window, and by now XPR is already paused, so signing over a
            // dirty window would only waste the round. Checked once; a
            // violation refuses to sign and is logged every poll so the
            // operator sees it.
            // P must hold still before it is signed: see SETTLE_POLLS.
            let settled_id = match fetch_block_id(&client, &config.inner.nodeos_url, pause_height)
                .await
            {
                Ok(id) => {
                    let steady = settle_step(&mut settle, &id);
                    if steady < SETTLE_POLLS {
                        note_throttled(
                            &mut last_note,
                            &mut polls,
                            &format!(
                                "waiting for block P={pause_height} to settle ({steady}/{SETTLE_POLLS})"
                            ),
                        );
                        tokio::time::sleep(Duration::from_secs(config.inner.poll_secs)).await;
                        continue;
                    }
                    id
                }
                Err(error) => {
                    settle = (None, 0);
                    note_throttled(
                        &mut last_note,
                        &mut polls,
                        &format!("cannot read block P to settle it: {error}"),
                    );
                    tokio::time::sleep(Duration::from_secs(config.inner.poll_secs)).await;
                    continue;
                }
            };
            // Nothing may have landed from H+1 through the point production
            // actually stopped: the gate refuses a dirty H+1..P, and blocks
            // past P (a pause that lands late) carry traffic nothing else
            // covers. The head is read now, after the pause is confirmed
            // held, not taken from the start of the poll. Coverage is cached
            // against the id of the last block scanned (not just P's), so a
            // fork that replaces blocks above P restarts the scan.
            let (head_after_pause, _, _) = match get_info(&client, &config.inner.nodeos_url).await {
                Ok(info) => info,
                Err(error) => {
                    note_throttled(
                        &mut last_note,
                        &mut polls,
                        &format!("cannot read the head after the pause: {error}"),
                    );
                    tokio::time::sleep(Duration::from_secs(config.inner.poll_secs)).await;
                    continue;
                }
            };
            let scan_to = pause_height.max(head_after_pause);
            let cached: Option<(u32, String)> = match &window_verified {
                Some((id, through, tip)) if *id == settled_id => {
                    match fetch_block_id(&client, &config.inner.nodeos_url, *through).await {
                        Ok(current) if current == *tip => Some((*through, tip.clone())),
                        _ => None,
                    }
                }
                _ => None,
            };
            let (covered_through, covered_tip) = match &cached {
                Some((through, tip)) if *through >= scan_to => {
                    // `cached` already matched the stored tip id.
                    (*through, tip.clone())
                }
                _ => {
                    let (scan_from, anchor) = match &cached {
                        Some((through, tip)) => (*through, Some(tip.as_str())),
                        None => (config.inner.height, None),
                    };
                    match verify_window_empty(
                        &client,
                        &config.inner.nodeos_url,
                        scan_from,
                        scan_to,
                        anchor,
                    )
                    .await
                    {
                        Ok(tip) => {
                            window_verified = Some((settled_id.clone(), scan_to, tip.clone()));
                            log_line!(
                                "H+1..{scan_to} (P={pause_height}) verified empty on the local node"
                            );
                            (scan_to, tip)
                        }
                        Err(error) => {
                            window_verified = None;
                            note_throttled(
                                &mut last_note,
                                &mut polls,
                                &format!("refusing to sign: {error}"),
                            );
                            tokio::time::sleep(Duration::from_secs(config.inner.poll_secs)).await;
                            continue;
                        }
                    }
                }
            };
            match submit_confirmation(&client, config, &settled_id, covered_through, &covered_tip)
                .await
            {
                Ok(line) => {
                    log_line!("{line}");
                }
                Err(error) => {
                    log_line!("confirmation failed, retrying: {error}");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(poll_interval_secs(
            config.inner.poll_secs,
            view.head_num,
            config.inner.height,
            pause_holding,
        )))
        .await;
    }
}

/// Log state changes immediately, repeats at most every dozen polls.
/// What `main` does when the config does not load.
#[derive(Debug, PartialEq, Eq)]
enum DegradedPlan {
    /// Nothing safe to do: exit with the load error.
    Refuse(String),
    /// Keep the producer paused from the recorded state; sign nothing.
    PauseOnly(PauseState),
}

/// Decide what to do after a failed config load.
///
/// Exiting is the wrong answer once the pause is armed: it ends enforcement,
/// and the next nodeos restart resumes block production past P. So if this
/// voter recorded a finalized round next to the config, keep enforcing it from
/// that record and sign nothing. Two cases still stop the voter: the operator
/// said so (`enabled = false` in a config that does parse), and there is no
/// record, because then the pause was never armed.
fn degraded_plan(config_path: &str, load_error: &str) -> DegradedPlan {
    if let Ok(raw) = load_config(config_path)
        && !raw.enabled
    {
        return DegradedPlan::Refuse(load_error.to_owned());
    }
    match read_pause_state(&finalized_marker_path(config_path)) {
        Some(state) => DegradedPlan::PauseOnly(state),
        None => DegradedPlan::Refuse(load_error.to_owned()),
    }
}

/// Hold the producer paused using only the recorded state: no keys, no
/// roster, no ceremony reads. Runs until killed (or `max_polls`, for tests).
/// Whether the chain still shows the recorded round as the finalized ceremony.
#[derive(Debug, PartialEq, Eq)]
enum RoundStatus {
    /// The chain says this is the finalized ceremony the state was armed for.
    Armed,
    /// The chain shows something else: the round was replaced or never stood.
    Replaced(String),
    /// Could not tell (the table could not be read). Enforce: pausing for a
    /// round that may be abandoned is the lesser failure next to letting a
    /// producer build past a P the fleet really agreed.
    Unverifiable(String),
}

/// The shape of the record a start finds, without its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordKind {
    None,
    ThisRound,
    Changed,
    Other,
}

impl RecordedRound {
    fn kind(&self) -> RecordKind {
        match self {
            RecordedRound::None => RecordKind::None,
            RecordedRound::ThisRound { .. } => RecordKind::ThisRound,
            RecordedRound::Changed(_) => RecordKind::Changed,
            RecordedRound::Other(_) => RecordKind::Other,
        }
    }
}

/// What a start does with the record it finds, given what the chain says about the
/// recorded round. The one rule that keeps a producer paused: a record is only
/// dropped or set aside when the chain ANSWERED that its round is gone. An
/// unreadable chain, or a chain that still shows the round, never removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordedAction {
    /// No record: start fresh.
    Fresh,
    /// Believe the record: this round was finalized and still is.
    Restore,
    /// The record is for this config but the chain no longer shows the round.
    DropStale,
    /// An earlier round the chain no longer shows; this config is a new one.
    SupersedeOld,
    /// Keep the recorded pause and sign nothing.
    HoldRecorded,
}

fn recorded_action(kind: RecordKind, chain: &RoundStatus) -> RecordedAction {
    let gone = matches!(chain, RoundStatus::Replaced(_));
    match (kind, gone) {
        (RecordKind::None, _) => RecordedAction::Fresh,
        (RecordKind::ThisRound, true) => RecordedAction::DropStale,
        (RecordKind::ThisRound, false) => RecordedAction::Restore,
        // P or the schedule version changed under an agreed declaration: never
        // dropped, whatever the chain says.
        (RecordKind::Changed, _) => RecordedAction::HoldRecorded,
        (RecordKind::Other, true) => RecordedAction::SupersedeOld,
        (RecordKind::Other, false) => RecordedAction::HoldRecorded,
    }
}

/// Whether the degraded voter keeps enforcing after one more read of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PauseOnlyVerdict {
    Enforce,
    Stop,
}

/// The degraded voter's counter of consecutive reads that say the recorded round
/// was replaced: the new count, and whether it has reached the point of being
/// believed. Armed and unreadable reads reset it.
fn pause_only_step(chain: &RoundStatus, replaced_reads: u32) -> (u32, PauseOnlyVerdict) {
    match chain {
        RoundStatus::Armed | RoundStatus::Unverifiable(_) => (0, PauseOnlyVerdict::Enforce),
        RoundStatus::Replaced(_) => {
            let reads = replaced_reads.saturating_add(1);
            if reads >= REPLACED_READS_BEFORE_STOP {
                (reads, PauseOnlyVerdict::Stop)
            } else {
                (reads, PauseOnlyVerdict::Enforce)
            }
        }
    }
}

/// How many consecutive reads must say the recorded round was replaced before the
/// degraded voter believes it and stops enforcing.
const REPLACED_READS_BEFORE_STOP: u32 = 3;

async fn recorded_round_status(client: &reqwest::Client, state: &PauseState) -> RoundStatus {
    let rows = match get_table_rows(client, &state.nodeos_url, &state.contract, "ceremony").await {
        Ok(rows) => rows,
        Err(error) => return RoundStatus::Unverifiable(error),
    };
    recorded_round_status_from_rows(&rows, state)
}

fn recorded_round_status_from_rows(rows: &[serde_json::Value], state: &PauseState) -> RoundStatus {
    let Some(row) = rows.first() else {
        return RoundStatus::Unverifiable("the ceremony table returned no rows".to_string());
    };
    match parse_ceremony_row(row) {
        Err(error) => RoundStatus::Unverifiable(error),
        Ok(ceremony)
            if ceremony.finalized
                && ceremony.digest == state.digest
                && ceremony.h == state.height
                && ceremony.source_chain_id == state.source_chain_id =>
        {
            RoundStatus::Armed
        }
        Ok(ceremony) => RoundStatus::Replaced(format!(
            "the chain's ceremony is declaration {} at H={} (finalized={}), not the recorded {} at H={}",
            ceremony.digest, ceremony.h, ceremony.finalized, state.digest, state.height
        )),
    }
}

/// Startup may set an old pause record aside only after three independent reads
/// agree that the recorded ceremony was replaced. A transient empty table read
/// is unverifiable and therefore keeps the record in force.
async fn recorded_round_status_confirmed(
    client: &reqwest::Client,
    state: &PauseState,
) -> RoundStatus {
    let mut last_replacement: Option<String> = None;
    let mut consecutive = 0;
    for attempt in 0..REPLACED_READS_BEFORE_STOP {
        match recorded_round_status(client, state).await {
            status @ (RoundStatus::Armed | RoundStatus::Unverifiable(_)) => return status,
            RoundStatus::Replaced(reason) => {
                if last_replacement.as_deref() == Some(reason.as_str()) {
                    consecutive += 1;
                } else {
                    last_replacement = Some(reason);
                    consecutive = 1;
                }
                if consecutive >= REPLACED_READS_BEFORE_STOP {
                    return RoundStatus::Replaced(last_replacement.unwrap_or_default());
                }
                if attempt + 1 < REPLACED_READS_BEFORE_STOP {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }
    RoundStatus::Unverifiable(format!(
        "the ceremony replacement was not returned consistently in {REPLACED_READS_BEFORE_STOP} reads"
    ))
}

async fn run_pause_only(state: &PauseState, dry_run: bool, max_polls: u64) -> Result<(), String> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::HOST,
        reqwest::header::HeaderValue::from_str(&state.host_header)
            .map_err(|error| format!("bad host_header in the pause state: {error}"))?,
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .default_headers(headers)
        .build()
        .map_err(|error| format!("http client: {error}"))?;
    let mut holding = false;
    let mut last_note = String::new();
    let mut polls = 0u64;
    // Consecutive reads that say the recorded round was replaced. One read is
    // not enough to stop: the node can be restarting from a snapshot, or on a
    // microfork, and a producer left unpaused cannot be paused again by anything
    // but this voter.
    let mut replaced_reads = 0u32;
    loop {
        polls += 1;
        if max_polls > 0 && polls > max_polls {
            log_line!("poll limit reached ({max_polls}), exiting");
            return Ok(());
        }
        match get_info(&client, &state.nodeos_url).await {
            Ok((head, _, chain_id)) if chain_id == state.source_chain_id => {
                // The record may belong to a round that has since been replaced
                // (an aborted round re-declared). Ask the chain before
                // enforcing a pause on a live producer, every poll, so a round
                // replaced while this voter runs stops being enforced too.
                let chain = recorded_round_status(&client, state).await;
                let (reads, verdict) = pause_only_step(&chain, replaced_reads);
                replaced_reads = reads;
                match chain {
                    RoundStatus::Armed => {}
                    RoundStatus::Replaced(why) => {
                        if verdict == PauseOnlyVerdict::Stop {
                            log_line!(
                                "ALARM event=cutover.voter_stale_state producer={} outcome=failure: the recorded round is no longer the finalized ceremony on chain ({why}), on {replaced_reads} reads in a row; not enforcing its pause. Fix the config and restart the voter for the current round",
                                state.producer
                            );
                            return Err(format!(
                                "the recorded round is no longer the finalized ceremony on chain: {why}"
                            ));
                        }
                        // Not yet believed: keep enforcing, as for an unreadable chain.
                        note_throttled(
                            &mut last_note,
                            &mut polls,
                            &format!(
                                "the chain does not show the recorded round ({why}); read {replaced_reads} of {REPLACED_READS_BEFORE_STOP} before it is believed, enforcing meanwhile"
                            ),
                        );
                    }
                    RoundStatus::Unverifiable(why) => {
                        note_throttled(
                            &mut last_note,
                            &mut polls,
                            &format!(
                                "could not confirm the recorded round on chain ({why}); enforcing it anyway"
                            ),
                        );
                    }
                }
                if head >= state.pause_height && dry_run {
                    note_throttled(
                        &mut last_note,
                        &mut polls,
                        &format!(
                            "DRY RUN: would pause the local producer at P={} (head {head}) from the recorded state; nothing was sent",
                            state.pause_height
                        ),
                    );
                } else if head >= state.pause_height {
                    match pause_producer(&client, &state.producer_api_url).await {
                        Ok(()) => {
                            if !holding {
                                log_line!(
                                    "local producer paused at P={} (head {head}) from the recorded state",
                                    state.pause_height
                                );
                            }
                            holding = true;
                        }
                        Err(error) => {
                            holding = false;
                            note_throttled(
                                &mut last_note,
                                &mut polls,
                                &format!("producer pause failed, retrying: {error}"),
                            );
                        }
                    }
                }
            }
            Ok((_, _, chain_id)) => note_throttled(
                &mut last_note,
                &mut polls,
                &format!(
                    "node reports chain {chain_id}, not the recorded source chain: not pausing"
                ),
            ),
            Err(error) => note_throttled(
                &mut last_note,
                &mut polls,
                &format!("node unreachable, retrying: {error}"),
            ),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// How long a refusal that holds every poll stays quiet before it is logged
/// again. A refusing voter can sit at the pause for hours; at a 2 s poll an
/// unthrottled line is 1800 a hour and buries everything else on the host.
const REPEAT_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Throttle for one condition that is re-evaluated every poll, such as a
/// refusal. Unlike `note_throttled` it owns its slot, so two conditions that
/// hold together cannot evict each other and both print every poll, which is
/// what the refusal lines did. A line differing from the last one (ignoring
/// digits, since heads and counters tick while the condition stays the same)
/// prints at once; the same line prints again after `REPEAT_LOG_INTERVAL`
/// with how many repeats were held back. `clear` when the condition stops, so
/// its return is logged immediately.
#[derive(Default)]
struct RepeatLog {
    last: Option<(String, std::time::Instant)>,
    suppressed: u64,
}

impl RepeatLog {
    fn key(line: &str) -> String {
        line.chars().filter(|c| !c.is_ascii_digit()).collect()
    }

    /// What to print for this occurrence, if anything.
    fn note(&mut self, now: std::time::Instant, line: &str) -> Option<String> {
        let key = Self::key(line);
        match &self.last {
            Some((last, at)) if *last == key => {
                let quiet = now.saturating_duration_since(*at);
                if quiet < REPEAT_LOG_INTERVAL {
                    self.suppressed += 1;
                    return None;
                }
                let held_back = std::mem::take(&mut self.suppressed);
                self.last = Some((key, now));
                Some(format!(
                    "{line} (repeated {held_back} more time(s) in the last {} s)",
                    quiet.as_secs()
                ))
            }
            _ => {
                self.last = Some((key, now));
                self.suppressed = 0;
                Some(line.to_owned())
            }
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

fn note_repeating(log: &mut RepeatLog, line: &str) {
    if let Some(line) = log.note(std::time::Instant::now(), line) {
        log_line!("{line}");
    }
}

fn note_throttled(last_note: &mut String, polls: &mut u64, note: &str) {
    if *last_note != note || *polls % 12 == 0 {
        log_line!("{note}");
        *last_note = note.to_string();
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    use std::process::ExitCode;
    let mut args = std::env::args().skip(1);
    let mut config_path: Option<String> = None;
    let mut dry_run = false;
    let mut max_polls = 0u64;
    let mut print_digest_only = false;
    let mut preflight_only = false;
    let mut status_only = false;
    let mut release_old_pause_only = false;
    let mut expected_old_digest: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                config_path = args.next();
            }
            "--dry-run" => dry_run = true,
            "--max-polls" => {
                let value = args.next().unwrap_or_default();
                max_polls = value
                    .parse()
                    .unwrap_or_else(|_| panic!("--max-polls needs a number, got {value}"));
            }
            "--print-digest" => print_digest_only = true,
            "--preflight" => preflight_only = true,
            "--status" => status_only = true,
            "--release-old-pause" => release_old_pause_only = true,
            "--expected-old-digest" => expected_old_digest = args.next(),
            _ => usage(),
        }
    }
    let Some(config_path) = config_path else {
        usage()
    };
    let config = match load_loaded_config(&config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("xpr_cutover_voter: {error}");
            // The one-shot operator commands report the error and stop. The
            // long-running voter must not: see `degraded_plan`.
            if print_digest_only || preflight_only || status_only || release_old_pause_only {
                return ExitCode::from(1);
            }
            return match degraded_plan(&config_path, &error) {
                DegradedPlan::Refuse(_) => ExitCode::from(1),
                DegradedPlan::PauseOnly(state) => {
                    log_line!(
                        "ALARM event=cutover.voter_degraded producer={} outcome=failure: the config did not load ({error}); enforcing the pause from {} and signing nothing until the config loads and the voter is restarted",
                        state.producer,
                        finalized_marker_path(&config_path).display()
                    );
                    // The flag works here too. A config that does not parse
                    // cannot say whether it asked for a dry run, so only the
                    // command line and a config that does parse count.
                    let dry = dry_run || load_config(&config_path).is_ok_and(|raw| raw.dry_run);
                    match run_pause_only(&state, dry, max_polls).await {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(error) => {
                            eprintln!("xpr_cutover_voter: {error}");
                            ExitCode::from(1)
                        }
                    }
                }
            };
        }
    };
    if print_digest_only {
        return match print_digest(&config).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("xpr_cutover_voter: {error}");
                ExitCode::from(1)
            }
        };
    }
    if preflight_only {
        return preflight(&config).await;
    }
    if status_only {
        return status(&config).await;
    }
    if release_old_pause_only {
        let Some(digest) = expected_old_digest else {
            eprintln!("xpr_cutover_voter: --release-old-pause requires --expected-old-digest");
            return ExitCode::from(1);
        };
        return match release_old_pause(&config, &digest, dry_run || config.inner.dry_run).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("xpr_cutover_voter: {error}");
                ExitCode::from(1)
            }
        };
    } else if expected_old_digest.is_some() {
        eprintln!("xpr_cutover_voter: --expected-old-digest requires --release-old-pause");
        return ExitCode::from(1);
    }
    if dry_run {
        log_line!("dry run: evaluating only, nothing will be signed or submitted");
    }
    match run_holding_the_recorded_pause(&config, dry_run || config.inner.dry_run, max_polls).await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xpr_cutover_voter: {error}");
            if error.starts_with(PIN_ABORT_PREFIX) {
                ExitCode::from(EXIT_PIN_ABORT)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: the decision function is the safety policy, so it is tested branch
// by branch. Chain I/O stays behind read_view/submit_* and is covered by the
// rehearsal, not here.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        // What `log_line!` printed on this thread, so a test can count lines.
        // `#[tokio::test]` runs `run` on the test's own thread.
        pub(super) static LOGGED: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    fn take_logged() -> Vec<String> {
        LOGGED.with(|logged| std::mem::take(&mut *logged.borrow_mut()))
    }

    fn test_key() -> K1PrivateKey {
        K1PrivateKey::from_seed_string("cutover-voter-test").unwrap()
    }

    /// Coordinated schedule version the test freeze names.
    const TEST_SCHEDULE_VERSION: u32 = 7;

    fn test_loaded_config(height: u32) -> LoadedConfig {
        let key = super::tests::test_key();
        let member = HaltDeclarationMember {
            producer: "prod.a".to_string(),
            key: key.public_key().to_string(),
            weight: pulsevm_chain_types::HaltWeight(1),
        };
        let digest = HaltDeclaration {
            version: HaltDeclaration::VERSION,
            source_chain_id: "41".repeat(32),
            last_height: height,
            validator_set: vec![member],
            ceremony_contract: Some("cutover".to_string()),
            signatures: Vec::new(),
        }
        .digest()
        .unwrap();
        LoadedConfig {
            inner: Config {
                nodeos_url: "http://127.0.0.1:8888".to_string(),
                host_header: default_host_header(),
                contract: "cutover".to_string(),
                producer: "prod.a".to_string(),
                source_chain_id: "41".repeat(32),
                height,
                pause_height: Some(height + 3),
                schedule_version: TEST_SCHEDULE_VERSION,
                roster_file: String::new(),
                vote_key_file: String::new(),
                payer_account: "prod.a".to_string(),
                payer_key_file: String::new(),
                poll_secs: 1,
                dry_run: true,
                enabled: true,
                confirmation: ConfirmationConfig {
                    coordinator_url: None,
                    out_file: String::new(),
                    migration_genesis: None,
                    checkpoint_sha256: None,
                    platform_chain_id: None,
                    schedule_sha256: None,
                    operator_fed: true,
                },
                stop_producer: StopConfig::default(),
            },
            vote_key: key,
            payer_key: PrivateKey::from_str(
                "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
            )
            .unwrap(),
            payer_account: "prod.a".to_string(),
            expected_digest: digest,
            schedule_pin: [0x5C; 32],
            fed_inputs_error: None,
            signing_domain_error: None,
            finalized_marker: std::path::PathBuf::from("/nonexistent/voter.finalized"),
        }
    }

    fn view_with(
        config: &LoadedConfig,
        head: u32,
        head_time_us: u64,
        singleton: Option<CeremonyRow>,
        member: Option<MemberRow>,
    ) -> CeremonyView {
        CeremonyView {
            head_num: head,
            lib_num: head.saturating_sub(10),
            head_time_us,
            live_version: config.inner.schedule_version,
            singleton,
            member,
            schedule_blocked: false,
            schedule_mismatch: false,
            live_schedule_hash: config.schedule_pin,
        }
    }

    fn live_singleton(config: &LoadedConfig) -> CeremonyRow {
        CeremonyRow {
            h: config.inner.height,
            source_chain_id: config.inner.source_chain_id.clone(),
            schedule_version: config.inner.schedule_version,
            finalized: false,
            digest: hex::encode(config.expected_digest),
            init_time_us: 0,
        }
    }

    fn live_member(config: &LoadedConfig, voted: bool) -> MemberRow {
        MemberRow {
            key: config.vote_key.public_key().to_string(),
            voted,
        }
    }

    #[test]
    fn waits_without_a_frozen_ceremony() {
        let config = test_loaded_config(100);
        let view = view_with(&config, 90, 0, None, None);
        assert!(matches!(decide(&config, &view), Decision::Wait(_)));
    }

    #[test]
    fn refuses_a_foreign_freeze() {
        let config = test_loaded_config(100);
        // Wrong height.
        let mut bad = live_singleton(&config);
        bad.h = 101;
        let view = view_with(&config, 90, 0, Some(bad), Some(live_member(&config, false)));
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
        // Wrong digest (a freeze we did not coordinate).
        let mut bad = live_singleton(&config);
        bad.digest = "00".repeat(32);
        let view = view_with(&config, 90, 0, Some(bad), Some(live_member(&config, false)));
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
        // Wrong source chain.
        let mut bad = live_singleton(&config);
        bad.source_chain_id = "42".repeat(32);
        let view = view_with(&config, 90, 0, Some(bad), Some(live_member(&config, false)));
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
    }

    // Only the voter's own declaration counts as finalized: a ceremony anyone
    // stood up (other digest, height or chain) must never arm the pause.
    #[test]
    fn only_our_own_finalized_ceremony_arms_anything() {
        let config = test_loaded_config(100);
        let finalized = |edit: &dyn Fn(&mut CeremonyRow)| {
            let mut row = live_singleton(&config);
            row.finalized = true;
            edit(&mut row);
            view_with(&config, 90, 0, Some(row), Some(live_member(&config, false)))
        };
        assert!(own_finalized(&config, &finalized(&|_| {})));
        assert!(!own_finalized(
            &config,
            &finalized(&|row| row.digest = "00".repeat(32))
        ));
        assert!(!own_finalized(&config, &finalized(&|row| row.h = 101)));
        assert!(!own_finalized(
            &config,
            &finalized(&|row| row.source_chain_id = "42".repeat(32))
        ));
        // Not finalized at all.
        let mut open = live_singleton(&config);
        open.finalized = false;
        let view = view_with(
            &config,
            90,
            0,
            Some(open),
            Some(live_member(&config, false)),
        );
        assert!(!own_finalized(&config, &view));
        // No singleton.
        assert!(!own_finalized(
            &config,
            &view_with(&config, 90, 0, None, None)
        ));
    }

    #[test]
    fn the_voter_signs_only_a_genesis_it_read_for_its_own_checkpoint() {
        let dir = std::env::temp_dir().join(format!("voter-genesis-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, checkpoint: Option<&str>, schedule: Option<&str>| {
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
            if let Some(checkpoint) = checkpoint {
                genesis["migration_checkpoint_sha256"] = checkpoint.into();
            }
            if let Some(schedule) = schedule {
                genesis["migration_schedule_sha256"] = schedule.into();
            }
            let path = dir.join(name);
            std::fs::write(&path, genesis.to_string()).unwrap();
            path.to_string_lossy().into_owned()
        };
        let own = "ab".repeat(32);
        let pin = "cd".repeat(32);
        let good = write("good.json", Some(&own), Some(&pin));
        let pin_bytes = [0xcd; 32];
        let (chain_id, schedule) = genesis_binding(&good, Some(&own), &pin_bytes).unwrap();
        assert_eq!(chain_id.len(), 64);
        assert_eq!(hex::encode(schedule), pin);
        // A genesis pinning a checkpoint this voter did not derive.
        let foreign = write("foreign.json", Some(&"ee".repeat(32)), Some(&pin));
        let error = genesis_binding(&foreign, Some(&own), &pin_bytes).unwrap_err();
        assert!(error.contains("did not derive"), "{error}");
        // No schedule pin, and no checkpoint pin at all.
        let unpinned = write("unpinned.json", Some(&own), None);
        assert!(
            genesis_binding(&unpinned, Some(&own), &pin_bytes)
                .unwrap_err()
                .contains("migration_schedule_sha256")
        );
        let bare = write("bare.json", None, None);
        assert!(
            genesis_binding(&bare, Some(&own), &pin_bytes)
                .unwrap_err()
                .contains("no checkpoint binding")
        );
        // A genesis pinning a different schedule than the one this voter was
        // configured to expect is refused, whatever its checkpoint says.
        let other_pin = write("other-pin.json", Some(&own), Some(&"ee".repeat(32)));
        assert!(
            genesis_binding(&other_pin, Some(&own), &pin_bytes)
                .unwrap_err()
                .contains("not told to expect")
        );
        // Without an own checkpoint yet (operator-fed, pre-conversion) the
        // genesis is still read and its schedule pin still checked.
        assert!(genesis_binding(&good, None, &pin_bytes).is_ok());
        assert!(genesis_binding(&other_pin, None, &pin_bytes).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_outsider_keys_and_finalized_sets() {
        let config = test_loaded_config(100);
        // Finalized without us.
        let mut done = live_singleton(&config);
        done.finalized = true;
        let view = view_with(
            &config,
            90,
            0,
            Some(done),
            Some(live_member(&config, false)),
        );
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
        // Producer not frozen.
        let view = view_with(&config, 90, 0, Some(live_singleton(&config)), None);
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
        // Frozen under a different key.
        let other = K1PrivateKey::from_seed_string("someone-else").unwrap();
        let view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(MemberRow {
                key: other.public_key().to_string(),
                voted: false,
            }),
        );
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
    }

    #[test]
    fn abi_bools_accept_both_renderings() {
        for (input, want) in [
            (serde_json::json!(true), true),
            (serde_json::json!(false), false),
            (serde_json::json!(1), true),
            (serde_json::json!(0), false),
            (serde_json::json!("true"), true),
            (serde_json::json!("0"), false),
        ] {
            let row = serde_json::json!({"finalized": input});
            assert_eq!(parse_abi_bool(&row, "finalized"), Ok(want));
        }
        let row = serde_json::json!({});
        assert!(parse_abi_bool(&row, "finalized").is_err());
    }

    #[test]
    fn member_keys_match_across_string_forms() {
        // Nodes render frozen keys in legacy EOS form while the signer
        // formats as PUB_K1_: the voter must parse-compare, never compare
        // strings, or it would refuse forever on real chain data.
        let config = test_loaded_config(100);
        let eos_form = "EOS5XoBbqs61hJNY4XtCa7aTDn2ZhXoAmKkrLvBWW2tdrpDGYTonz";
        assert_eq!(
            pulsevm_crypto::k1::K1PublicKey::from_string(eos_form).unwrap(),
            config.vote_key.public_key()
        );
        let view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(MemberRow {
                key: eos_form.to_string(),
                voted: false,
            }),
        );
        assert_eq!(decide(&config, &view), Decision::Vote);
    }

    #[test]
    fn refuses_while_a_schedule_change_is_staged() {
        let config = test_loaded_config(100);
        let mut view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, false)),
        );
        assert_eq!(decide(&config, &view), Decision::Vote);
        view.schedule_blocked = true;
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
    }

    #[test]
    fn refuses_a_freeze_that_drifted_from_the_active_schedule() {
        let config = test_loaded_config(100);
        let mut view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, false)),
        );
        assert_eq!(decide(&config, &view), Decision::Vote);
        view.schedule_mismatch = true;
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
    }

    #[test]
    fn refuses_a_freeze_under_the_wrong_schedule_version() {
        let config = test_loaded_config(100);
        // The frozen ceremony names another version than coordinated: even
        // with matching members, the freeze is not the coordinated one.
        let mut wrong_frozen = live_singleton(&config);
        wrong_frozen.schedule_version = TEST_SCHEDULE_VERSION + 1;
        let view = view_with(
            &config,
            90,
            0,
            Some(wrong_frozen),
            Some(live_member(&config, false)),
        );
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
        // The live schedule rotated past the coordinated version after the
        // freeze: the vote must wait for a re-taken freeze.
        let mut rotated = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, false)),
        );
        rotated.live_version = TEST_SCHEDULE_VERSION + 1;
        assert!(matches!(decide(&config, &rotated), Decision::Refuse(_)));
        // All three sides agree (frozen, coordinated, live): votes.
        let view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, false)),
        );
        assert_eq!(decide(&config, &view), Decision::Vote);
    }

    #[test]
    fn confirmation_refuses_any_schedule_drift_or_staging() {
        let config = test_loaded_config(100);
        let key = config.vote_key.public_key();
        let members = vec![HaltDeclarationMember {
            producer: "prod.a".to_string(),
            key: key.to_string(),
            weight: pulsevm_chain_types::HaltWeight(1),
        }];
        let live = |blocked: bool, version: u32, active: Vec<(String, _)>| LiveSchedule {
            blocked,
            version,
            active,
        };
        let matching = vec![("prod.a".to_string(), key.clone())];
        // Exact match on version, names, and keys: confirms.
        verify_confirmation_schedule(
            TEST_SCHEDULE_VERSION,
            &members,
            &live(false, TEST_SCHEDULE_VERSION, matching.clone()),
        )
        .expect("exact init params must confirm");
        // A staged schedule — pending or proposed — blocks the
        // confirmation exactly like it blocks the vote.
        for staged in [
            serde_json::json!({"pending": {"producers": [{"producer_name": "prod.a"}]}}),
            serde_json::json!({"proposed": {"producers": [{"producer_name": "prod.a"}]}}),
        ] {
            let blocked = LiveSchedule {
                blocked: schedule_staged(&staged),
                version: TEST_SCHEDULE_VERSION,
                active: matching.clone(),
            };
            assert!(
                verify_confirmation_schedule(TEST_SCHEDULE_VERSION, &members, &blocked).is_err(),
                "a staged schedule must refuse the confirmation"
            );
        }
        // A live version past the coordinated one: the freeze is
        // superseded, even with matching members.
        assert!(
            verify_confirmation_schedule(
                TEST_SCHEDULE_VERSION,
                &members,
                &live(false, TEST_SCHEDULE_VERSION + 1, matching.clone()),
            )
            .is_err(),
            "a rotated live version must refuse the confirmation"
        );
        // A schedule-key rotation under the same version: stale freeze.
        let other = K1PrivateKey::from_seed_string("someone-else")
            .unwrap()
            .public_key();
        assert!(
            verify_confirmation_schedule(
                TEST_SCHEDULE_VERSION,
                &members,
                &live(
                    false,
                    TEST_SCHEDULE_VERSION,
                    vec![("prod.a".to_string(), other)]
                ),
            )
            .is_err(),
            "a rotated schedule key must refuse the confirmation"
        );
        // A standby joining changes the set: stale freeze.
        let mut grown = matching.clone();
        grown.push(("prod.b".to_string(), key));
        assert!(
            verify_confirmation_schedule(
                TEST_SCHEDULE_VERSION,
                &members,
                &live(false, TEST_SCHEDULE_VERSION, grown),
            )
            .is_err(),
            "a grown schedule must refuse the confirmation"
        );
    }

    #[test]
    fn freeze_matches_live_schedule_on_names_and_keys() {
        use pulsevm_crypto::k1::K1PrivateKey;
        let first = K1PrivateKey::from_seed_string("schedule-a")
            .unwrap()
            .public_key();
        let second = K1PrivateKey::from_seed_string("schedule-b")
            .unwrap()
            .public_key();
        let frozen = vec![
            ("prod.a".to_string(), first.clone()),
            ("prod.b".to_string(), second.clone()),
        ];
        // Same set, any order: matches.
        let active = vec![
            ("prod.b".to_string(), second.clone()),
            ("prod.a".to_string(), first.clone()),
        ];
        assert!(schedule_matches_freeze(&frozen, &active));
        // A schedule-key rotation on one member: stale freeze.
        let other = K1PrivateKey::from_seed_string("schedule-c")
            .unwrap()
            .public_key();
        let rotated = vec![
            ("prod.a".to_string(), first.clone()),
            ("prod.b".to_string(), other),
        ];
        assert!(!schedule_matches_freeze(&frozen, &rotated));
        // A standby joining (or a member leaving) changes the count: stale.
        let grown = vec![
            ("prod.a".to_string(), first.clone()),
            ("prod.b".to_string(), second.clone()),
            ("prod.c".to_string(), second.clone()),
        ];
        assert!(!schedule_matches_freeze(&frozen, &grown));
        assert!(!schedule_matches_freeze(&grown, &frozen));
    }

    #[test]
    fn active_producer_parses_leap_authority_shapes() {
        use pulsevm_crypto::k1::K1PrivateKey;
        let key = K1PrivateKey::from_seed_string("schedule-a")
            .unwrap()
            .public_key()
            .to_string();
        let authority = |tag: u64, threshold: u64, keys: Vec<serde_json::Value>| {
            serde_json::json!({
                "producer_name": "prod.a",
                "authority": [tag, {"threshold": threshold, "keys": keys}],
            })
        };
        let one = || vec![serde_json::json!({"key": key.clone(), "weight": 1})];
        // Leap 4 (tag 0) and Leap 5 (tag 1) authority forms with a single
        // threshold-1 key: both parse — the rehearsal serves tag 0.
        for tag in [0, 1] {
            let (name, parsed) =
                parse_active_producer(&authority(tag, 1, one())).expect("authority parses");
            assert_eq!(name, "prod.a");
            assert_eq!(parsed.to_string(), key);
        }
        // The legacy flat key form is gone: refuse, do not sign under a
        // schedule we misread.
        assert!(
            parse_active_producer(&serde_json::json!({
                "producer_name": "prod.a",
                "block_signing_key": key,
            }))
            .is_err(),
            "flat block_signing_key must refuse"
        );
        // Threshold 2 and multi-key authorities name no single key: refuse.
        // An unknown variant tag is a shape the voter must not guess at.
        assert!(
            parse_active_producer(&authority(
                1,
                2,
                vec![
                    serde_json::json!({"key": key, "weight": 1}),
                    serde_json::json!({"key": key, "weight": 1}),
                ]
            ))
            .is_err(),
            "threshold-2 authority must refuse"
        );
        assert!(
            parse_active_producer(&authority(
                1,
                1,
                vec![
                    serde_json::json!({"key": key, "weight": 1}),
                    serde_json::json!({"key": key, "weight": 1}),
                ]
            ))
            .is_err(),
            "multi-key authority must refuse"
        );
        assert!(
            parse_active_producer(&authority(7, 1, one())).is_err(),
            "unknown variant tag must refuse"
        );
    }

    #[test]
    fn schedule_staging_reads_leap_shapes() {
        // Empty slots (null or missing) are not a change.
        assert!(!schedule_staged(&serde_json::json!({})));
        assert!(!schedule_staged(
            &serde_json::json!({"pending": null, "proposed": null})
        ));
        assert!(!schedule_staged(
            &serde_json::json!({"pending": {"producers": []}, "proposed": null})
        ));
        // Any staged producers block the vote.
        assert!(schedule_staged(
            &serde_json::json!({"pending": {"producers": [{"producer_name": "eosio"}]}})
        ));
        assert!(schedule_staged(
            &serde_json::json!({"proposed": {"producers": [{"producer_name": "eosio"}]}})
        ));
        // Unknown shapes fail closed: a schedule we cannot read may be mid-rotation.
        assert!(schedule_staged(&serde_json::json!({"pending": {}})));
        assert!(schedule_staged(
            &serde_json::json!({"pending": {"version": 3}})
        ));
    }

    #[test]
    fn print_digest_shapes_carry_the_signing_digests() {
        let config = test_loaded_config(100);
        // The declaration shape carries exactly the digest the voter would
        // sign: an external agent signing these bytes makes the same
        // commitment as the voter.
        let shape = declaration_digest_json(&config);
        assert_eq!(shape["role"], "declaration");
        assert_eq!(shape["producer"], "prod.a");
        assert_eq!(shape["digest"], hex::encode(config.expected_digest));
        // The confirmation shape carries the template digest, including
        // the platform binding when configured.
        let template = HaltConfirmation {
            version: HaltConfirmation::VERSION,
            declaration_digest: hex::encode(config.expected_digest),
            halt_height: 100,
            pause_height: 103,
            pause_block_id: "08".repeat(32),
            halt_block_id: "09".repeat(32),
            checkpoint_sha256: "10".repeat(32),
            new_chain_id: "11".repeat(32),
            platform_chain_id: "12".repeat(32),
            signatures: Vec::new(),
        };
        let digest = template.digest().unwrap();
        let shape = confirmation_digest_json("prod.a", &template, &digest);
        assert_eq!(shape["role"], "confirmation");
        assert_eq!(shape["pause_height"], 103);
        assert_eq!(shape["digest"], hex::encode(digest));
        assert_eq!(shape["platform_chain_id"], "12".repeat(32));
        assert_eq!(
            shape["declaration_digest"],
            hex::encode(config.expected_digest)
        );
    }

    #[test]
    fn votes_once_inside_the_window_then_stops() {
        let config = test_loaded_config(100);
        let view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, false)),
        );
        assert_eq!(decide(&config, &view), Decision::Vote);
        // Already on-chain: never sign twice.
        let view = view_with(
            &config,
            90,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, true)),
        );
        assert_eq!(decide(&config, &view), Decision::AlreadyVoted);
        // At or past H the contract must reject: refuse instead of spamming.
        let view = view_with(
            &config,
            100,
            0,
            Some(live_singleton(&config)),
            Some(live_member(&config, false)),
        );
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
    }

    #[test]
    fn refuses_an_expired_freeze() {
        use pulsevm_chain_types::CEREMONY_VOTE_WINDOW_US;
        // The window constant is seven days in microseconds, matching the
        // contract's vote_window_us (the contract is authoritative).
        assert_eq!(CEREMONY_VOTE_WINDOW_US, 7 * 24 * 3600 * 1_000_000);
        let config = test_loaded_config(100);
        let mut frozen = live_singleton(&config);
        frozen.init_time_us = 1_000_000_000_000_000;
        // Inside the window (boundary inclusive): vote.
        let view = view_with(
            &config,
            90,
            frozen.init_time_us + CEREMONY_VOTE_WINDOW_US,
            Some(frozen.clone()),
            Some(live_member(&config, false)),
        );
        assert_eq!(decide(&config, &view), Decision::Vote);
        // One microsecond past the window: refuse, do not spam a vote the
        // contract must reject.
        let view = view_with(
            &config,
            90,
            frozen.init_time_us + CEREMONY_VOTE_WINDOW_US + 1,
            Some(frozen),
            Some(live_member(&config, false)),
        );
        assert!(matches!(decide(&config, &view), Decision::Refuse(_)));
    }

    #[test]
    fn leap_timestamps_parse_to_microseconds() {
        // 2026-01-01T00:00:00Z is 1767225600 (2025 is not a leap year).
        assert_eq!(
            parse_leap_timestamp_us("2026-01-01T00:00:00.000").unwrap(),
            1_767_225_600_000_000
        );
        assert_eq!(
            parse_leap_timestamp_us("2026-10-23T13:50:31.500").unwrap()
                - parse_leap_timestamp_us("2026-10-23T13:50:31.000").unwrap(),
            500_000
        );
        // A second absolute vector in the March-based half of the year, so
        // the month remap is pinned on both sides of February.
        // 2026-03-01T00:00:00Z is 1772323200 (Jan 31 + Feb 28 past New Year).
        assert_eq!(
            parse_leap_timestamp_us("2026-03-01T00:00:00.000").unwrap(),
            1_772_323_200_000_000
        );
        assert!(parse_leap_timestamp_us("not-a-timestamp").is_err());
        assert!(parse_leap_timestamp_us("2026-13-01T00:00:00.000").is_err());
    }

    #[test]
    fn ceremony_row_requires_the_freeze_instant() {
        let row = serde_json::json!({
            "h": 100,
            "source_chain_id": "41".repeat(32),
            "schedule_version": 7,
            "finalized": false,
            "declaration_digest": "00".repeat(32),
            "init_time": "1700000000000000",
        });
        let parsed = parse_ceremony_row(&row).unwrap();
        assert_eq!(parsed.init_time_us, 1_700_000_000_000_000);
        assert_eq!(parsed.schedule_version, 7);
        // A row without the frozen version cannot pin the init params to
        // the live schedule: it must not parse.
        let mut unversioned = row.clone();
        unversioned
            .as_object_mut()
            .unwrap()
            .remove("schedule_version");
        assert!(parse_ceremony_row(&unversioned).is_err());
        // Undated freezes (rows frozen before the window existed) must not
        // be signed: the vote window cannot be proven without init_time.
        let mut undated = row.clone();
        undated.as_object_mut().unwrap().remove("init_time");
        assert!(parse_ceremony_row(&undated).is_err());
    }

    #[test]
    fn vote_action_data_matches_the_manual_path() {
        // Layout parity with `make_probe_tx cvote`: producer u64 LE, then
        // varuint type tag 0, then the 65-byte compact K1 signature over the
        // declaration digest. One signature serves both tallies.
        let key = super::tests::test_key();
        let digest = [0xABu8; 32];
        let data = vote_action_data("prod.a", &digest, &key).unwrap();
        let mut expected = pulsevm_core::name::Name::from_str("prod.a")
            .unwrap()
            .as_u64()
            .to_le_bytes()
            .to_vec();
        expected.push(0x00);
        expected.extend_from_slice(&key.sign(&digest).compact65());
        assert_eq!(data, expected);
        // And the embedded signature recovers to the member key.
        let mut compact = [0u8; 65];
        compact.copy_from_slice(&data[9..74]);
        let recovered = pulsevm_crypto::k1::K1Signature::from_compact65(&compact)
            .recover(&digest)
            .unwrap();
        assert_eq!(recovered, key.public_key());
    }

    #[test]
    fn tapos_derivation_matches_the_relay_math() {
        // ref prefix is bytes 8..12 of the head id, little-endian; ref num
        // is the low 16 bits of the head number (mirrors leap_tapos_push).
        let mut raw = [0xAAu8; 32];
        raw[8..12].copy_from_slice(&hex::decode("cb9ed679").unwrap());
        let head_id = hex::encode(raw);
        let (num, prefix) = tapos_from_head(0x0001_00b2, &head_id).unwrap();
        assert_eq!(num, 0xb2);
        assert_eq!(
            prefix,
            u32::from_le_bytes(hex::decode("cb9ed679").unwrap().try_into().unwrap())
        );
        assert!(tapos_from_head(1, "00").is_err());
    }

    #[test]
    fn config_validation_fails_closed() {
        assert!(load_loaded_config("/nonexistent/voter.json").is_err());
        // Disabled configs refuse to run even when everything else parses.
        let dir = std::env::temp_dir().join(format!("voter-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, content: &str| {
            let path = dir.join(name);
            std::fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_string()
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_path = write(
                "key.wif",
                "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
            );
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_key_file(&key_path).is_err());
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_key_file(&key_path).is_ok());
        }
        let roster = write(
            "roster.json",
            r#"[{"producer":"prod.a","key":"PUB_K1_6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV","weight":"1"}]"#,
        );
        let key = write(
            "vote.wif",
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let bad_height = write(
            "bad.json",
            &format!(
                r#"{{"nodeos_url":"http://x","contract":"cutover","producer":"prod.a","source_chain_id":"{}","height":"nope","roster_file":"{roster}","vote_key_file":"{key}","payer_account":"prod.a","payer_key_file":"{key}"}}"#,
                "41".repeat(32),
            ),
        );
        assert!(load_loaded_config(&bad_height).is_err());
        // No agreed pause head: a voter that cannot name P would sign its
        // own observed tip, so startup refuses without one.
        let no_pause = write(
            "no-pause.json",
            &format!(
                r#"{{"nodeos_url":"http://x","contract":"cutover","producer":"prod.a","source_chain_id":"{}","height":100,"roster_file":"{roster}","vote_key_file":"{key}","payer_account":"prod.a","payer_key_file":"{key}"}}"#,
                "41".repeat(32),
            ),
        );
        assert!(load_loaded_config(&no_pause).is_err());
        // A pause head at or below H stages no proof: startup refuses it
        // instead of signing a divergent head.
        for bad_pause in [100u32, 99] {
            let bad_p = write(
                &format!("bad-p-{bad_pause}.json"),
                &format!(
                    r#"{{"nodeos_url":"http://x","contract":"cutover","producer":"prod.a","source_chain_id":"{}","height":100,"pause_height":{bad_pause},"roster_file":"{roster}","vote_key_file":"{key}","payer_account":"prod.a","payer_key_file":"{key}"}}"#,
                    "41".repeat(32),
                ),
            );
            assert!(load_loaded_config(&bad_p).is_err());
        }
        // A config that can never sign must not start: the confirmation's
        // outside facts are checked at load, not at signing time.
        let own = "ab".repeat(32);
        let genesis = write(
            "genesis.json",
            &format!(
                r#"{{"initial_timestamp":"2023-01-01T00:00:00","initial_key":"PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX","initial_configuration":{{"max_block_net_usage":1048576,"target_block_net_usage_pct":1000,"max_transaction_net_usage":524288,"base_per_transaction_net_usage":12,"net_usage_leeway":500,"context_free_discount_net_usage_num":20,"context_free_discount_net_usage_den":100,"max_block_cpu_usage":3000000000,"target_block_cpu_usage_pct":2500,"max_transaction_cpu_usage":1000000000,"min_transaction_cpu_usage":100000,"max_transaction_lifetime":3600,"deferred_trx_expiration_window":600,"max_transaction_delay":3888000,"max_inline_action_size":4096,"max_inline_action_depth":6,"max_authority_depth":6,"max_action_return_value_size":256}},"migration_checkpoint_sha256":"{own}","migration_schedule_sha256":"{}"}}"#,
                "cd".repeat(32)
            ),
        );
        let platform = "51".repeat(32);
        // A roster whose key is real (the earlier cases never got that far).
        let real_key =
            K1PrivateKey::from_string("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
                .unwrap()
                .public_key()
                .to_string();
        let roster = write(
            "roster-real.json",
            &format!(r#"[{{"producer":"prod.a","key":"{real_key}","weight":"1"}}]"#),
        );
        let with = |confirmation: String| {
            write(
                "full.json",
                &format!(
                    r#"{{"nodeos_url":"http://x","contract":"cutover","producer":"prod.a","source_chain_id":"{}","height":100,"pause_height":120,"schedule_version":7,"roster_file":"{roster}","vote_key_file":"{key}","payer_account":"prod.a","payer_key_file":"{key}","confirmation":{{{confirmation}}}}}"#,
                    "41".repeat(32),
                ),
            )
        };
        let pin = "cd".repeat(32);
        let complete = format!(
            r#""schedule_sha256":"{pin}","migration_genesis":"{genesis}","checkpoint_sha256":"{own}","platform_chain_id":"{platform}""#
        );
        let good = load_loaded_config(&with(complete.clone())).expect("a complete config loads");
        assert_eq!(hex::encode(good.schedule_pin), pin);
        // The published schedule hash is the one pin known before H: it is
        // required, and it is what the pre-H check compares against.
        let error = load_loaded_config(&with(String::new()))
            .err()
            .expect("no schedule pin refuses");
        assert!(error.contains("schedule_sha256 is required"), "{error}");
        let error = load_loaded_config(&with(r#""schedule_sha256":"zz""#.to_string()))
            .err()
            .expect("a malformed pin refuses");
        assert!(error.contains("schedule_sha256"), "{error}");
        // An operator-fed config starts before H with none of the post-H
        // inputs: this is how the ceremony agent actually runs the voter.
        let fed = load_loaded_config(&with(format!(
            r#""schedule_sha256":"{pin}","operator_fed":true"#
        )))
        .expect(
            "an operator-fed config loads before the checkpoint, genesis and platform id exist",
        );
        assert_eq!(hex::encode(fed.schedule_pin), pin);
        assert_eq!(
            missing_confirmation_inputs(&fed.inner.confirmation).len(),
            3
        );
        // Without the opt-in the same config is a config that can never sign.
        let error = load_loaded_config(&with(format!(r#""schedule_sha256":"{pin}""#)))
            .err()
            .expect("an unsignable config must refuse to load");
        assert!(
            error.contains("checkpoint_sha256")
                && error.contains("migration_genesis")
                && error.contains("platform_chain_id")
                && error.contains("operator_fed"),
            "{error}"
        );
        // Whatever is present is validated, even when operator-fed: a
        // genesis for a checkpoint this operator did not derive, one pinning
        // another schedule, and malformed values all refuse.
        let refusals = [
            (
                format!(
                    r#""schedule_sha256":"{pin}","operator_fed":true,"migration_genesis":"{genesis}","checkpoint_sha256":"{}","platform_chain_id":"{platform}""#,
                    "ee".repeat(32)
                ),
                "did not derive",
            ),
            (
                format!(
                    r#""schedule_sha256":"{}","operator_fed":true,"migration_genesis":"{genesis}","checkpoint_sha256":"{own}""#,
                    "ee".repeat(32)
                ),
                "not told to expect",
            ),
            (
                format!(
                    r#""schedule_sha256":"{pin}","operator_fed":true,"checkpoint_sha256":"12""#
                ),
                "checkpoint_sha256",
            ),
            (
                format!(
                    r#""schedule_sha256":"{pin}","operator_fed":true,"platform_chain_id":"nope""#
                ),
                "platform_chain_id",
            ),
        ];
        for (confirmation, expected) in refusals {
            // Not operator-fed: nothing is running yet, so a bad value refuses.
            let strict = confirmation.replace(r#""operator_fed":true,"#, "");
            let error = load_loaded_config(&with(strict))
                .err()
                .expect("a bad confirmation input must refuse to load");
            assert!(error.contains(expected), "{error} (wanted {expected})");
            // Operator-fed: the value arrives after H, with the pause already
            // enforced. Refusing to start would end that enforcement, so the
            // voter loads, remembers why, and refuses only to sign.
            let loaded = load_loaded_config(&with(confirmation))
                .expect("an operator-fed bad value must not stop the voter");
            let reason = loaded.fed_inputs_error.expect("the reason is recorded");
            assert!(reason.contains(expected), "{reason} (wanted {expected})");
        }
        assert!(good.fed_inputs_error.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The offline verifier refuses a successor signing id equal to the
    /// source chain's, but only after XPR was paused. The voter has to say
    /// the same thing at load, in --preflight and before it votes on the
    /// declaration.
    #[test]
    fn a_signing_id_equal_to_the_source_chain_is_refused_days_ahead() {
        let dir = std::env::temp_dir().join(format!("voter-signing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, content: &str| {
            let path = dir.join(name);
            std::fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_string()
        };
        let key = write(
            "vote.wif",
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let real_key =
            K1PrivateKey::from_string("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
                .unwrap()
                .public_key()
                .to_string();
        let roster = write(
            "roster.json",
            &format!(r#"[{{"producer":"prod.a","key":"{real_key}","weight":"1"}}]"#),
        );
        let source = "41".repeat(32);
        let own = "ab".repeat(32);
        let pin = "cd".repeat(32);
        let genesis_with = |name: &str, chain_id: Option<&str>| {
            let id = chain_id
                .map(|id| format!(r#","chain_id":"{id}""#))
                .unwrap_or_default();
            write(
                name,
                &format!(
                    r#"{{"initial_timestamp":"2023-01-01T00:00:00","initial_key":"PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX","initial_configuration":{{"max_block_net_usage":1048576,"target_block_net_usage_pct":1000,"max_transaction_net_usage":524288,"base_per_transaction_net_usage":12,"net_usage_leeway":500,"context_free_discount_net_usage_num":20,"context_free_discount_net_usage_den":100,"max_block_cpu_usage":3000000000,"target_block_cpu_usage_pct":2500,"max_transaction_cpu_usage":1000000000,"min_transaction_cpu_usage":100000,"max_transaction_lifetime":3600,"deferred_trx_expiration_window":600,"max_transaction_delay":3888000,"max_inline_action_size":4096,"max_inline_action_depth":6,"max_authority_depth":6,"max_action_return_value_size":256}},"migration_checkpoint_sha256":"{own}","migration_schedule_sha256":"{pin}"{id}}}"#
                ),
            )
        };
        let plain = genesis_with("plain.json", None);
        let pinned_to_source = genesis_with("pinned-source.json", Some(&source));
        let pinned_elsewhere = genesis_with("pinned-elsewhere.json", Some(&"bb".repeat(32)));
        let config_with = |confirmation: String| {
            write(
                "voter.json",
                &format!(
                    r#"{{"nodeos_url":"http://x","contract":"cutover","producer":"prod.a","source_chain_id":"{source}","height":100,"pause_height":120,"schedule_version":7,"roster_file":"{roster}","vote_key_file":"{key}","payer_account":"prod.a","payer_key_file":"{key}","confirmation":{{"schedule_sha256":"{pin}",{confirmation}}}}}"#
                ),
            )
        };
        let complete = |genesis: &str, platform: &str| {
            format!(
                r#""migration_genesis":"{genesis}","checkpoint_sha256":"{own}","platform_chain_id":"{platform}""#
            )
        };
        let different = "51".repeat(32);

        // The platform id wallets sign under equals the source chain.
        let error = load_loaded_config(&config_with(complete(&plain, &source)))
            .err()
            .expect("a platform id equal to the source chain must refuse to load");
        assert!(
            error.contains("must differ from the source chain id"),
            "{error}"
        );
        // A pinned genesis id equal to the source chain, whatever the platform id says.
        let error = load_loaded_config(&config_with(complete(&pinned_to_source, &different)))
            .err()
            .expect("a pin equal to the source chain must refuse to load");
        assert!(
            error.contains("must differ from the source chain id"),
            "{error}"
        );
        // The pin is what wallets sign under, so it decides over the platform id:
        // a platform id equal to the source is harmless when the pin differs.
        assert!(load_loaded_config(&config_with(complete(&pinned_elsewhere, &source))).is_ok());
        assert!(load_loaded_config(&config_with(complete(&plain, &different))).is_ok());

        // An operator-fed voter is already enforcing the pause, so it keeps
        // running; but it must say so in --preflight and must not vote.
        let fed = load_loaded_config(&config_with(format!(
            r#""operator_fed":true,"platform_chain_id":"{source}""#
        )))
        .expect("an operator-fed config keeps the pause even with a bad value");
        let reason = fed
            .signing_domain_error
            .clone()
            .expect("the reason is recorded");
        assert!(
            reason.contains("must differ from the source chain id"),
            "{reason}"
        );
        let error = preflight_signing_domain(&fed).expect_err("preflight must fail");
        assert!(
            error.contains("must differ from the source chain id"),
            "{error}"
        );
        let mut good = fed.clone();
        good.signing_domain_error = None;
        assert!(preflight_signing_domain(&good).is_ok());

        // The declaration vote: same view, same key, only the domain differs.
        let view = view_with(
            &good,
            90,
            0,
            Some(live_singleton(&good)),
            Some(live_member(&good, false)),
        );
        assert!(matches!(decide(&good, &view), Decision::Vote));
        let mut bad = good.clone();
        bad.signing_domain_error = Some(reason);
        match decide(&bad, &view) {
            Decision::Refuse(why) => assert!(why.contains("signing"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A node at P with this voter's ceremony finalized, the window empty and
    /// the producer API reporting paused: everything a run needs to reach the
    /// point of signing. Block ids are the height in hex, so every block links.
    fn serve_signable_round(
        source: String,
        digest: String,
        key: String,
        height: u32,
        pause_height: u32,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let block_id = |n: u32| format!("{n:064x}");
        spawn_http_server(move |path: &str, body: &serde_json::Value| match path {
            "/v1/chain/get_info" => serde_json::json!({
                "head_block_num": pause_height,
                "last_irreversible_block_num": height,
                "chain_id": source,
            }),
            "/v1/chain/get_table_rows" if body["table"] == "ceremony" => {
                serde_json::json!({"rows": [{
                    "h": height,
                    "source_chain_id": source,
                    "schedule_version": TEST_SCHEDULE_VERSION,
                    "finalized": true,
                    "declaration_digest": digest,
                    "init_time": "1700000000000000",
                }]})
            }
            "/v1/chain/get_table_rows" => {
                serde_json::json!({"rows": [{"producer": "prod.a", "key": key, "voted": true}]})
            }
            "/v1/chain/get_producer_schedule" => serde_json::json!({
                "active": {"version": TEST_SCHEDULE_VERSION, "producers": [{
                    "producer_name": "prod.a",
                    "authority": [0, {"threshold": 1, "keys": [{"key": key, "weight": 1}]}],
                }]},
                "pending": null,
                "proposed": null,
            }),
            "/v1/chain/get_block" => {
                let number: u32 = body["block_num_or_id"]
                    .as_str()
                    .and_then(|text| text.parse().ok())
                    .unwrap_or(0);
                serde_json::json!({
                    "id": block_id(number),
                    "previous": block_id(number.saturating_sub(1)),
                    "block_num": number,
                    "timestamp": "2023-11-14T22:13:20.000",
                    "transaction_mroot": "0".repeat(64),
                    "transactions": [],
                })
            }
            "/v1/producer/paused" => serde_json::json!(true),
            _ => serde_json::json!({}),
        })
    }

    /// The documented operator-fed start: the voter loaded from a config file
    /// that names a migration genesis whose pinned `chain_id` is `genesis_id`,
    /// pointed at a node where its round is finalized and P has been reached.
    fn signable_voter(dir: &std::path::Path, genesis_id: &str) -> LoadedConfig {
        let write = |name: &str, content: &str| {
            let path = dir.join(name);
            std::fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_string()
        };
        let wif = "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez";
        let key_file = write("vote.wif", wif);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let key = K1PrivateKey::from_string(wif).unwrap().public_key();
        let roster = write(
            "roster.json",
            &format!(r#"[{{"producer":"prod.a","key":"{key}","weight":"1"}}]"#),
        );
        let pin = hex::encode(pulsevm_database::pack_schedule_hash(
            TEST_SCHEDULE_VERSION,
            &[(Name::from_str("prod.a").unwrap().as_u64(), key.compressed())],
        ));
        let source = "41".repeat(32);
        let own = "ab".repeat(32);
        let genesis = write(
            "genesis.json",
            &format!(
                r#"{{"initial_timestamp":"2023-01-01T00:00:00","initial_key":"PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX","initial_configuration":{{"max_block_net_usage":1048576,"target_block_net_usage_pct":1000,"max_transaction_net_usage":524288,"base_per_transaction_net_usage":12,"net_usage_leeway":500,"context_free_discount_net_usage_num":20,"context_free_discount_net_usage_den":100,"max_block_cpu_usage":3000000000,"target_block_cpu_usage_pct":2500,"max_transaction_cpu_usage":1000000000,"min_transaction_cpu_usage":100000,"max_transaction_lifetime":3600,"deferred_trx_expiration_window":600,"max_transaction_delay":3888000,"max_inline_action_size":4096,"max_inline_action_depth":6,"max_authority_depth":6,"max_action_return_value_size":256}},"migration_checkpoint_sha256":"{own}","migration_schedule_sha256":"{pin}","chain_id":"{genesis_id}"}}"#
            ),
        );
        let (height, pause_height) = (100u32, 120u32);
        let members = read_roster(&roster).unwrap();
        let digest =
            hex::encode(expected_declaration_digest(&source, height, &members, "cutover").unwrap());
        let (url, _) = serve_signable_round(
            source.clone(),
            digest,
            key.to_string(),
            height,
            pause_height,
        );
        let out = dir.join("confirmation.json");
        let config_path = write(
            "voter.json",
            &format!(
                r#"{{"nodeos_url":"{url}","contract":"cutover","producer":"prod.a","source_chain_id":"{source}","height":{height},"pause_height":{pause_height},"schedule_version":{TEST_SCHEDULE_VERSION},"roster_file":"{roster}","vote_key_file":"{key_file}","payer_account":"prod.a","payer_key_file":"{key_file}","stop_producer":{{"at_pause":true,"producer_api_url":"{url}"}},"confirmation":{{"operator_fed":true,"schedule_sha256":"{pin}","migration_genesis":"{genesis}","checkpoint_sha256":"{own}","platform_chain_id":"{}","out_file":"{}"}}}}"#,
                "51".repeat(32),
                out.display()
            ),
        );
        let mut config = load_loaded_config(&config_path).expect("an operator-fed config loads");
        config.inner.poll_secs = 0;
        config
    }

    // Paul's rehearsal: preflight passed before H (there was no genesis to
    // compare), the genesis then arrived pinned to the source chain id, the
    // voter raised the alarm saying nothing would be signed, and wrote a
    // signed confirmation anyway, which his agent counted as a vote.
    #[tokio::test]
    async fn a_genesis_pinned_to_the_source_id_is_never_signed_once_the_round_is_due() {
        // Control: the same round with a distinct successor id does sign, so
        // the refusal below is the signing domain and nothing else.
        let dir = scratch_dir("domain-control");
        let config = signable_voter(&dir, &"bb".repeat(32));
        assert!(config.signing_domain_error.is_none());
        run(&config, false, 12).await.unwrap();
        assert!(
            std::path::Path::new(&config.inner.confirmation.out_file).exists(),
            "a good round must produce a confirmation, or this test proves nothing"
        );
        std::fs::remove_dir_all(&dir).unwrap();

        let dir = scratch_dir("domain-pinned-source");
        let config = signable_voter(&dir, &"41".repeat(32));
        assert!(config.signing_domain_error.is_some());
        let out = std::path::PathBuf::from(&config.inner.confirmation.out_file);
        run(&config, false, 12).await.unwrap();
        assert!(
            !out.exists(),
            "a confirmation for a successor that signs under the source id was written"
        );
        let refused = signing_refused_marker_path(&config);
        assert!(
            refused.exists(),
            "the refusal must be on disk, not only in the log"
        );
        assert!(
            config.finalized_marker.exists(),
            "the pause record stays: refusing to sign does not disarm the pause"
        );

        // A restart refuses again, even with the genesis since replaced by a
        // good one: the refusal stands until an operator moves it aside.
        let restarted = signable_voter(&dir, &"bb".repeat(32));
        assert!(restarted.signing_domain_error.is_none());
        run(&restarted, false, 12).await.unwrap();
        assert!(!out.exists(), "a restart signed a round this voter refused");
        assert!(
            unsigned_confirmation(&build_client(&restarted).unwrap(), &restarted, None)
                .await
                .is_err(),
            "--print-digest goes through the same refusal"
        );
        let error = preflight_signing_domain(&restarted).expect_err("preflight must say NO-GO");
        assert!(error.contains("refused to sign"), "{error}");
        std::fs::rename(&refused, dir.join("refusal.acknowledged")).unwrap();
        run(&restarted, false, 12).await.unwrap();
        assert!(out.exists(), "acknowledged, the corrected round signs");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Paul's rehearsal: a voter refusing a source-pinned genesis wrote two lines
    // every poll (2 s) for as long as it held the pause. The two repeating
    // lines shared one throttle slot and kept evicting each other. The ALARM
    // that records the refusal is a state change and must still be printed.
    #[tokio::test]
    async fn a_refusing_voter_logs_each_refusal_once_not_every_poll() {
        let dir = scratch_dir("refusal-throttle");
        let config = signable_voter(&dir, &"41".repeat(32));
        take_logged();
        run(&config, false, 24).await.unwrap();
        let logged = take_logged();
        let count = |needle: &str| logged.iter().filter(|line| line.contains(needle)).count();
        let dump = logged.join("\n");
        assert!(
            count("ALARM event=cutover.signing_refused") >= 1,
            "the recorded refusal must be logged:\n{dump}"
        );
        assert_eq!(
            count("event=cutover.signing_domain_invalid"),
            1,
            "the startup alarm:\n{dump}"
        );
        assert_eq!(
            count("refusing: signing domain"),
            1,
            "the vote refusal repeats every poll:\n{dump}"
        );
        assert!(
            count("signing refused: ") <= 1,
            "the signing refusal repeats every poll:\n{dump}"
        );
        assert!(
            logged.len() <= 10,
            "{} lines over 24 polls:\n{dump}",
            logged.len()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_repeating_line_prints_first_then_once_a_minute_with_the_held_back_count() {
        let start = std::time::Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut log = RepeatLog::default();
        let refusing = "refusing: signing domain: must differ";
        assert_eq!(log.note(at(0), refusing).as_deref(), Some(refusing));
        for secs in (2..60).step_by(2) {
            assert_eq!(log.note(at(secs), refusing), None, "at {secs} s");
        }
        assert_eq!(
            log.note(at(60), refusing).as_deref(),
            Some(
                "refusing: signing domain: must differ (repeated 29 more time(s) in the last 60 s)"
            )
        );
        assert_eq!(log.note(at(62), refusing), None);
        // A head or counter ticking inside the line is the same condition.
        assert_eq!(
            log.note(at(64), "head 121 reached H 100"),
            Some("head 121 reached H 100".into())
        );
        assert_eq!(log.note(at(66), "head 122 reached H 100"), None);
        // A different line is a change of state: printed at once, and it
        // restarts the count rather than inheriting the old one.
        assert_eq!(log.note(at(67), refusing).as_deref(), Some(refusing));
        assert_eq!(log.note(at(68), refusing), None);
        // The condition went away and came back: its return is news.
        log.clear();
        assert_eq!(log.note(at(69), refusing).as_deref(), Some(refusing));
        assert_eq!(
            log.note(at(129), refusing).as_deref(),
            Some(
                "refusing: signing domain: must differ (repeated 0 more time(s) in the last 60 s)"
            )
        );
    }

    // Before H there is no genesis and usually no platform id, so preflight has
    // nothing to compare. It must not read as a clearance.
    #[test]
    fn preflight_before_the_genesis_exists_does_not_claim_the_signing_id_is_fine() {
        let config = test_loaded_config(100);
        let detail = preflight_signing_domain(&config).unwrap();
        assert!(detail.starts_with("not checked yet"), "{detail}");
        assert!(!detail.contains("differs"), "{detail}");
    }

    // A confirmation an earlier build wrote before refusing is moved aside, so
    // nothing reading the out file counts it as this voter's signature.
    #[tokio::test]
    async fn a_refusal_moves_an_earlier_confirmation_for_the_round_aside() {
        let dir = scratch_dir("domain-earlier-file");
        let config = signable_voter(&dir, &"41".repeat(32));
        let out = std::path::PathBuf::from(&config.inner.confirmation.out_file);
        let earlier = serde_json::json!({
            "declaration_digest": hex::encode(config.expected_digest),
            "new_chain_id": "41".repeat(32),
        });
        std::fs::write(&out, earlier.to_string()).unwrap();
        run(&config, false, 12).await.unwrap();
        assert!(
            !out.exists(),
            "the earlier confirmation is still where agents read it"
        );
        let aside = std::path::PathBuf::from(format!("{}.refused", out.display()));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&aside).unwrap()).unwrap(),
            earlier,
            "kept whole for the audit trail"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_window_block_must_link_to_the_one_scanned_before_it() {
        let block = serde_json::json!({ "previous": "AB12" });
        assert!(window_block_links(&block, 5, "ab12").is_ok());
        let error = window_block_links(&block, 5, "cd34").unwrap_err();
        assert!(error.contains("reorganized"), "{error}");
        let error = window_block_links(&serde_json::json!({}), 5, "ab12").unwrap_err();
        assert!(error.contains("missing previous"), "{error}");
    }

    fn armed_config() -> LoadedConfig {
        let mut config = test_loaded_config(100);
        config.inner.stop_producer = armed_stop();
        config
    }

    #[test]
    fn an_empty_ceremony_read_is_unverifiable_and_keeps_the_pause_record() {
        let config = armed_config();
        let state = PauseState::from_config(&config).unwrap();
        assert!(matches!(
            recorded_round_status_from_rows(&[], &state),
            RoundStatus::Unverifiable(_)
        ));
        assert_eq!(
            recorded_action(
                RecordKind::Other,
                &recorded_round_status_from_rows(&[], &state)
            ),
            RecordedAction::HoldRecorded
        );
    }

    #[tokio::test]
    async fn startup_requires_three_replacement_reads_and_keeps_an_empty_read() {
        let state = PauseState::from_config(&armed_config()).unwrap();
        let state_for_response = state.clone();
        let (url, seen) = spawn_http_server(move |path: &str, _: &serde_json::Value| {
            if path == "/v1/chain/get_table_rows" {
                serde_json::json!({ "rows": [ceremony_row(&state_for_response, true, &"ab".repeat(32))] })
            } else {
                serde_json::json!({})
            }
        });
        let mut live = state.clone();
        live.nodeos_url = url;
        assert!(matches!(
            recorded_round_status_confirmed(&reqwest::Client::new(), &live).await,
            RoundStatus::Replaced(_)
        ));
        assert_eq!(
            seen.lock()
                .unwrap()
                .iter()
                .filter(|path| path.as_str() == "/v1/chain/get_table_rows")
                .count(),
            REPLACED_READS_BEFORE_STOP as usize
        );

        let (url, seen) = spawn_http_server(|path: &str, _: &serde_json::Value| {
            if path == "/v1/chain/get_table_rows" {
                serde_json::json!({ "rows": [] })
            } else {
                serde_json::json!({})
            }
        });
        let mut empty = state;
        empty.nodeos_url = url;
        assert!(matches!(
            recorded_round_status_confirmed(&reqwest::Client::new(), &empty).await,
            RoundStatus::Unverifiable(_)
        ));
        assert_eq!(
            seen.lock()
                .unwrap()
                .iter()
                .filter(|path| path.as_str() == "/v1/chain/get_table_rows")
                .count(),
            1
        );
    }

    #[test]
    fn a_schedule_pin_abort_marker_survives_restart_and_is_round_scoped() {
        let dir = std::env::temp_dir().join(format!(
            "pulsevm-voter-abort-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = armed_config();
        config.finalized_marker = dir.join("voter.finalized");
        let path = write_pin_abort_marker(&config).unwrap();
        assert!(path.exists());
        assert_eq!(path, pin_abort_marker_path(&config));
        assert!(
            reject_pin_aborted_round(&config)
                .unwrap_err()
                .starts_with(PIN_ABORT_PREFIX)
        );
        config.expected_digest[0] ^= 1;
        assert_ne!(path, pin_abort_marker_path(&config));
        assert!(reject_pin_aborted_round(&config).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_pause_state_describes_only_the_round_it_was_written_for() {
        let config = armed_config();
        let state = PauseState::from_config(&config).expect("an armed config has a state");
        assert!(state.describes(&config));

        // Everything that defines the round must bind it. The declaration
        // digest covers H, the member set and the contract, but not P or the
        // schedule version: a re-init that agrees a different P, or the next
        // schedule, has no quorum yet and must not start out finalized.
        let mut other = armed_config();
        other.inner.pause_height = Some(other.inner.pause_height.unwrap() + 1);
        assert!(
            !state.describes(&other),
            "a different P is a different round"
        );

        let mut other = armed_config();
        other.inner.schedule_version += 1;
        assert!(!state.describes(&other), "a different schedule version");

        let mut other = armed_config();
        other.expected_digest[0] ^= 1;
        assert!(!state.describes(&other), "a different declaration digest");

        let mut other = armed_config();
        other.inner.height += 1;
        assert!(!state.describes(&other), "a different H");

        let mut other = armed_config();
        other.inner.source_chain_id = "42".repeat(32);
        assert!(!state.describes(&other), "a different source chain");

        let mut other = armed_config();
        other.inner.producer = "prod.b".to_string();
        assert!(!state.describes(&other), "a different producer");

        let mut other = armed_config();
        other.inner.stop_producer.producer_api_url = Some("http://127.0.0.1:9999".to_string());
        assert!(!state.describes(&other), "a different producer API");

        // No producer API to pause means nothing to record.
        let mut unarmed = armed_config();
        unarmed.inner.stop_producer.at_pause = false;
        assert!(PauseState::from_config(&unarmed).is_none());
        let mut no_url = armed_config();
        no_url.inner.stop_producer.producer_api_url = None;
        assert!(PauseState::from_config(&no_url).is_none());
    }

    #[test]
    fn the_pause_state_survives_a_restart_and_foreign_files_are_ignored() {
        let dir = std::env::temp_dir().join(format!("voter-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("voter.json.finalized");
        let state = PauseState::from_config(&armed_config()).unwrap();

        assert!(
            read_pause_state(&path).is_none(),
            "absent means not finalized"
        );
        write_pause_state(&path, &state).unwrap();
        assert_eq!(read_pause_state(&path), Some(state.clone()));

        // The old bare-digest marker, noise and another format all read as
        // "no state": never as finalized.
        std::fs::write(&path, format!("{}\n", "ab".repeat(32))).unwrap();
        assert!(read_pause_state(&path).is_none());
        std::fs::write(&path, "not json").unwrap();
        assert!(read_pause_state(&path).is_none());
        let mut future = state.clone();
        future.format = PAUSE_STATE_FORMAT + 1;
        std::fs::write(&path, serde_json::to_vec(&future).unwrap()).unwrap();
        assert!(read_pause_state(&path).is_none());

        assert!(write_pause_state(&dir.join("missing/dir/state"), &state).is_err());
        assert_eq!(
            finalized_marker_path("/etc/voter.json"),
            std::path::PathBuf::from("/etc/voter.json.finalized")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_state_write_that_failed_succeeds_once_the_directory_is_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("voter-ro-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("voter.json.finalized");
        let state = PauseState::from_config(&armed_config()).unwrap();

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Running as root ignores directory modes; only assert the failure
        // where the mode is honoured.
        let blocked = write_pause_state(&path, &state);
        if std::fs::write(dir.join("probe"), b"x").is_err() {
            assert!(
                blocked.is_err(),
                "a read-only directory cannot take the state"
            );
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_pause_state(&path, &state).expect("the retry lands once the directory is writable");
        assert_eq!(read_pause_state(&path), Some(state));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn write_config_file(dir: &std::path::Path, extra: &str) -> String {
        let path = dir.join("voter.json");
        std::fs::write(
            &path,
            format!(
                r#"{{"nodeos_url":"http://x","contract":"cutover","producer":"prod.a","source_chain_id":"{}","height":100,"pause_height":120,"schedule_version":7,"roster_file":"/nonexistent/roster.json","vote_key_file":"/nonexistent/vote.key","payer_account":"prod.a","payer_key_file":"/nonexistent/payer.key"{extra}}}"#,
                "41".repeat(32)
            ),
        )
        .unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_config_that_stops_loading_keeps_the_pause_if_a_round_was_recorded() {
        let dir = std::env::temp_dir().join(format!("voter-degraded-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = PauseState::from_config(&armed_config()).unwrap();

        // No record: the pause was never armed, so there is nothing to keep.
        let config = write_config_file(&dir, "");
        assert!(matches!(
            degraded_plan(&config, "key file unreadable"),
            DegradedPlan::Refuse(_)
        ));

        // A record plus a config that parses but fails validation (here the key
        // files are missing): keep enforcing from the record.
        write_pause_state(&finalized_marker_path(&config), &state).unwrap();
        assert_eq!(
            degraded_plan(&config, "key file unreadable"),
            DegradedPlan::PauseOnly(state.clone())
        );

        // Malformed JSON cannot say whether the operator disabled the voter;
        // with a record, fail safe toward holding the pause.
        std::fs::write(&config, "{ this is not json").unwrap();
        assert_eq!(
            degraded_plan(&config, "parse error"),
            DegradedPlan::PauseOnly(state.clone())
        );

        // An explicit `enabled = false` in a config that does parse is the
        // operator stopping the voter. Honour it even with a record.
        let disabled = write_config_file(&dir, r#","enabled":false"#);
        assert!(matches!(
            degraded_plan(&disabled, "voter is disabled"),
            DegradedPlan::Refuse(_)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A tiny HTTP server for the voter's JSON-over-HTTP calls. `handler` maps
    /// (path, request body) to the JSON reply; every path is recorded.
    fn spawn_http_server(
        handler: impl Fn(&str, &serde_json::Value) -> serde_json::Value + Send + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{
            Read,
            Write,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(at + 4);
                    }
                };
                let Some(header_end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                let length = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + length {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body: serde_json::Value =
                    serde_json::from_slice(&buf[header_end..]).unwrap_or(serde_json::Value::Null);
                log.lock().unwrap().push(path.clone());
                let reply = handler(&path, &body).to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn empty_block(number: u32, previous: &str) -> serde_json::Value {
        serde_json::json!({
            "id": format!("id{number}"),
            "previous": previous,
            "block_num": number,
            "transaction_mroot": "0".repeat(64),
            "transactions": [],
        })
    }

    #[tokio::test]
    async fn a_scan_extension_links_to_the_cached_tip_without_refetching_the_anchor() {
        let blocks = |_: &str, body: &serde_json::Value| {
            let number: u32 = body["block_num_or_id"].as_str().unwrap().parse().unwrap();
            empty_block(number, &format!("id{}", number - 1))
        };
        let client = reqwest::Client::new();

        // With the cached tip as the anchor, only the three new blocks are
        // fetched. Re-fetching block 10 here is the race: a fork switch between
        // the cache check and that fetch would leave blocks <= 10 unverified.
        let (url, seen) = spawn_http_server(blocks);
        let tip = verify_window_empty(&client, &url, 10, 13, Some("id10"))
            .await
            .expect("blocks 11..13 link to the cached tip");
        assert_eq!(tip, "id13");
        assert_eq!(
            seen.lock().unwrap().len(),
            3,
            "no extra fetch for the anchor"
        );

        // A fork above the cached tip: block 11 names a different parent.
        let (url, _) = spawn_http_server(blocks);
        let error = verify_window_empty(&client, &url, 10, 13, Some("forked-id10"))
            .await
            .unwrap_err();
        assert!(error.contains("does not link"), "{error}");

        // Without a cached anchor the scan still fetches and checks one.
        let (url, seen) = spawn_http_server(blocks);
        verify_window_empty(&client, &url, 10, 13, None)
            .await
            .unwrap();
        assert_eq!(
            seen.lock().unwrap().len(),
            4,
            "the anchor plus three blocks"
        );
    }

    #[tokio::test]
    async fn the_degraded_voter_pauses_from_the_record_and_only_when_it_should() {
        let state = PauseState::from_config(&armed_config()).unwrap();
        let reply_for = |head: u32, chain: String| {
            move |path: &str, _: &serde_json::Value| match path {
                "/v1/chain/get_info" => serde_json::json!({
                    "head_block_num": head,
                    "last_irreversible_block_num": head.saturating_sub(5),
                    "chain_id": chain,
                }),
                "/v1/producer/paused" => serde_json::json!(true),
                _ => serde_json::json!({}),
            }
        };
        let pause_calls = |seen: &std::sync::Mutex<Vec<String>>| {
            seen.lock()
                .unwrap()
                .iter()
                .filter(|path| path.as_str() == "/v1/producer/pause")
                .count()
        };

        // Head at or past P on the recorded chain: it pauses, and keeps asserting.
        let (url, seen) =
            spawn_http_server(reply_for(state.pause_height, state.source_chain_id.clone()));
        let mut live = state.clone();
        live.nodeos_url = url.clone();
        live.producer_api_url = url;
        run_pause_only(&live, false, 2).await.unwrap();
        assert_eq!(pause_calls(&seen), 2, "the pause is re-asserted every poll");

        // Head before P: nothing to pause yet.
        let (url, seen) = spawn_http_server(reply_for(
            state.pause_height - 1,
            state.source_chain_id.clone(),
        ));
        let mut early = state.clone();
        early.nodeos_url = url.clone();
        early.producer_api_url = url;
        run_pause_only(&early, false, 2).await.unwrap();
        assert_eq!(pause_calls(&seen), 0, "never pauses before P");

        // A node on another chain is not paused on the record's say-so.
        let (url, seen) = spawn_http_server(reply_for(state.pause_height + 5, "99".repeat(32)));
        let mut foreign = state.clone();
        foreign.nodeos_url = url.clone();
        foreign.producer_api_url = url;
        run_pause_only(&foreign, false, 2).await.unwrap();
        assert_eq!(pause_calls(&seen), 0, "never pauses a different chain");
    }

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("voter-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// An armed config whose state file lives in `dir` and whose node refuses
    /// connections, so every chain read fails fast.
    fn offline_config(dir: &std::path::Path) -> LoadedConfig {
        let mut config = armed_config();
        config.finalized_marker = dir.join("voter.json.finalized");
        config.inner.nodeos_url = "http://127.0.0.1:1".to_string();
        config.inner.poll_secs = 0;
        config
    }

    #[test]
    fn a_recorded_round_is_classified_against_the_config() {
        let dir = scratch_dir("classify");
        let config = offline_config(&dir);
        let path = &config.finalized_marker;
        let state = PauseState::from_config(&config).unwrap();

        assert_eq!(
            classify_recorded_round(path, &config),
            RecordedRound::None,
            "no file"
        );
        write_pause_state(path, &state).unwrap();
        assert_eq!(
            classify_recorded_round(path, &config),
            RecordedRound::ThisRound { identical: true }
        );

        // Only the endpoints moved: still this round, rewritten with the new ones.
        let mut moved = offline_config(&dir);
        moved.inner.nodeos_url = "http://127.0.0.1:2".to_string();
        assert_eq!(
            classify_recorded_round(path, &moved),
            RecordedRound::ThisRound { identical: false }
        );

        // The same declaration with a different P or schedule version: the
        // quorum on the declaration does not cover either.
        let mut other_p = offline_config(&dir);
        other_p.inner.pause_height = Some(other_p.inner.pause_height.unwrap() + 1);
        assert_eq!(
            classify_recorded_round(path, &other_p),
            RecordedRound::Changed(state.clone())
        );
        let mut other_schedule = offline_config(&dir);
        other_schedule.inner.schedule_version += 1;
        assert!(matches!(
            classify_recorded_round(path, &other_schedule),
            RecordedRound::Changed(_)
        ));

        // A different declaration is a new round.
        let mut other_round = offline_config(&dir);
        other_round.expected_digest[0] ^= 1;
        assert_eq!(
            classify_recorded_round(path, &other_round),
            RecordedRound::Other(state)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Paul changed P by one with the same declaration and the voter signed a
    // different confirmation: the declaration's quorum says nothing about P.
    #[tokio::test]
    async fn a_changed_pause_height_for_a_finalized_declaration_is_refused() {
        let dir = scratch_dir("changed-p");
        let config = offline_config(&dir);
        write_pause_state(
            &config.finalized_marker,
            &PauseState::from_config(&config).unwrap(),
        )
        .unwrap();

        let mut changed = offline_config(&dir);
        changed.inner.pause_height = Some(changed.inner.pause_height.unwrap() + 1);
        let error = run(&changed, false, 1).await.unwrap_err();
        assert!(
            error.contains("not covered by the declaration's quorum"),
            "{error}"
        );
        assert!(
            config.finalized_marker.exists(),
            "the record is left in place for the operator to move"
        );
        // A dry run refuses too: it is read-only and the message is the point.
        assert!(run(&changed, true, 1).await.is_err());
        // Acknowledged by moving it aside, the new value runs.
        std::fs::rename(
            &config.finalized_marker,
            dir.join("voter.json.finalized.acknowledged"),
        )
        .unwrap();
        run(&changed, false, 1).await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // The mock chain for the supersede tests: it answers the recorded round's
    // ceremony table with `row`, or with no rows.
    fn chain_showing(
        state: &PauseState,
        row: Option<serde_json::Value>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let chain = state.source_chain_id.clone();
        spawn_http_server(move |path: &str, _: &serde_json::Value| match path {
            "/v1/chain/get_info" => serde_json::json!({
                "head_block_num": 10, "last_irreversible_block_num": 5, "chain_id": chain,
            }),
            "/v1/chain/get_table_rows" => match &row {
                Some(row) => serde_json::json!({"rows": [row]}),
                None => serde_json::json!({"rows": []}),
            },
            _ => serde_json::json!({}),
        })
    }

    // A record of an earlier round must not survive a new declaration once the
    // chain says that round is gone, or a later config failure would enforce an
    // abandoned round's pause.
    #[tokio::test]
    async fn a_new_declaration_moves_the_earlier_record_aside_when_the_chain_replaced_it() {
        let dir = scratch_dir("superseded");
        let mut old = offline_config(&dir);
        let probe = PauseState::from_config(&old).unwrap();
        // The chain's ceremony is now a different declaration: the record is stale.
        let (url, _) = chain_showing(&probe, Some(ceremony_row(&probe, true, &"ab".repeat(32))));
        old.inner.nodeos_url = url;
        let old_state = PauseState::from_config(&old).unwrap();
        write_pause_state(&old.finalized_marker, &old_state).unwrap();

        let mut next = offline_config(&dir);
        next.expected_digest[0] ^= 1;
        // A dry run leaves it alone.
        run(&next, true, 1).await.unwrap();
        assert!(old.finalized_marker.exists());

        run(&next, false, 1).await.unwrap();
        assert!(
            !old.finalized_marker.exists(),
            "the next config failure must find no record of the old round"
        );
        let aside = dir.join("voter.json.finalized.superseded");
        assert_eq!(
            read_pause_state(&aside),
            Some(old_state),
            "kept as the audit record"
        );
        // And so a degraded start for the new round has nothing to enforce.
        assert!(matches!(
            degraded_plan(
                &old.finalized_marker
                    .to_string_lossy()
                    .replace(".finalized", ""),
                "x"
            ),
            DegradedPlan::Refuse(_)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // The failure the review found: a typo in the config (roster, contract, chain
    // id) gives a digest that matches nothing. The record of the armed, still
    // finalized round was moved aside on that evidence alone, so the voter never
    // paused and a nodeos restart resumed production past P.
    #[tokio::test]
    async fn a_config_that_matches_nothing_does_not_disarm_a_round_the_chain_still_shows() {
        let dir = scratch_dir("typo-config");
        let mut old = offline_config(&dir);
        let probe = PauseState::from_config(&old).unwrap();
        let (url, _) = chain_showing(&probe, Some(ceremony_row(&probe, true, &probe.digest)));
        old.inner.nodeos_url = url;
        let old_state = PauseState::from_config(&old).unwrap();
        write_pause_state(&old.finalized_marker, &old_state).unwrap();

        let mut typo = offline_config(&dir);
        typo.expected_digest[0] ^= 1;
        let error = run(&typo, false, 1).await.unwrap_err();
        assert!(error.starts_with(CHANGED_ROUND_PREFIX), "{error}");
        assert!(error.contains("still shows it"), "{error}");
        assert_eq!(
            read_pause_state(&old.finalized_marker),
            Some(old_state),
            "the armed record stays where the degraded start will find it"
        );
        assert!(!dir.join("voter.json.finalized.superseded").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Nothing is dropped on the strength of a chain that cannot be read either.
    #[tokio::test]
    async fn an_unreadable_chain_keeps_the_earlier_record_too() {
        let dir = scratch_dir("typo-unreadable");
        let old = offline_config(&dir); // its nodeos url is unreachable
        let old_state = PauseState::from_config(&old).unwrap();
        write_pause_state(&old.finalized_marker, &old_state).unwrap();

        let mut typo = offline_config(&dir);
        typo.expected_digest[0] ^= 1;
        let error = run(&typo, false, 1).await.unwrap_err();
        assert!(error.starts_with(CHANGED_ROUND_PREFIX), "{error}");
        assert!(error.contains("cannot be read"), "{error}");
        assert_eq!(read_pause_state(&old.finalized_marker), Some(old_state));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // One read that does not show the recorded round (a node restarting from a
    // snapshot, a microfork) must not make the degraded voter give the round up.
    #[tokio::test]
    async fn one_odd_read_does_not_end_the_degraded_voter() {
        let state = PauseState::from_config(&armed_config()).unwrap();
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = reads.clone();
        let chain = state.source_chain_id.clone();
        let good = ceremony_row(&state, true, &state.digest);
        let other = ceremony_row(&state, true, &"cd".repeat(32));
        let (url, seen) = spawn_http_server(move |path: &str, _: &serde_json::Value| match path {
            "/v1/chain/get_info" => serde_json::json!({
                "head_block_num": 200, "last_irreversible_block_num": 195, "chain_id": chain,
            }),
            // Every other read shows a different ceremony: never three in a row.
            "/v1/chain/get_table_rows" => {
                let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                serde_json::json!({"rows": [if n % 2 == 0 { good.clone() } else { other.clone() }]})
            }
            "/v1/producer/paused" => serde_json::json!(true),
            _ => serde_json::json!({}),
        });
        let mut live = state.clone();
        live.nodeos_url = url.clone();
        live.producer_api_url = url;
        run_pause_only(&live, false, 8)
            .await
            .expect("odd reads that never come three in a row must not stop it");
        let pauses = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.as_str() == "/v1/producer/pause")
            .count();
        assert_eq!(pauses, 8, "the producer is held on every poll");
    }

    // A restart with the same config as the record, after the chain's ceremony
    // was replaced: the record is not restored, so the producer is not paused for
    // a round that no longer stands.
    #[tokio::test]
    async fn a_restart_does_not_restore_a_round_the_chain_no_longer_shows() {
        let dir = scratch_dir("restart-replaced");
        let mut config = offline_config(&dir);
        let probe = PauseState::from_config(&config).unwrap();
        let (url, seen) = chain_showing(&probe, Some(ceremony_row(&probe, true, &"ab".repeat(32))));
        config.inner.nodeos_url = url.clone();
        config.inner.stop_producer.producer_api_url = Some(url);
        let state = PauseState::from_config(&config).unwrap();
        write_pause_state(&config.finalized_marker, &state).unwrap();

        run(&config, false, 2).await.unwrap();
        assert!(
            !config.finalized_marker.exists(),
            "the stale record is moved aside"
        );
        assert!(dir.join("voter.json.finalized.superseded").exists());
        let pauses = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.as_str() == "/v1/producer/pause")
            .count();
        assert_eq!(pauses, 0, "no pause for a round that no longer stands");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // The record is what holds a producer paused after a crash; it is written
    // through a synced temporary file and leaves nothing else behind.
    #[test]
    fn the_pause_state_is_written_whole_and_leaves_no_temporary_file() {
        let dir = scratch_dir("durable-write");
        let config = offline_config(&dir);
        let state = PauseState::from_config(&config).unwrap();
        write_pause_state(&config.finalized_marker, &state).unwrap();
        assert_eq!(read_pause_state(&config.finalized_marker), Some(state));
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---- Exhaustive checks of the voter's two decisions -------------------------

    fn every_chain_answer() -> Vec<RoundStatus> {
        vec![
            RoundStatus::Armed,
            RoundStatus::Replaced("gone".into()),
            RoundStatus::Unverifiable("unreadable".into()),
        ]
    }

    // Every (record, chain answer) pair, against the rule that keeps a producer
    // paused: a record is only dropped or set aside when the chain ANSWERED that its
    // round is gone.
    #[test]
    fn a_record_is_only_removed_when_the_chain_answered_that_its_round_is_gone() {
        let kinds = [
            RecordKind::None,
            RecordKind::ThisRound,
            RecordKind::Changed,
            RecordKind::Other,
        ];
        for kind in kinds {
            for chain in every_chain_answer() {
                let action = recorded_action(kind, &chain);
                let removes = matches!(
                    action,
                    RecordedAction::DropStale | RecordedAction::SupersedeOld
                );
                if removes {
                    assert!(
                        matches!(chain, RoundStatus::Replaced(_)),
                        "{kind:?} with {chain:?} removed a record the chain did not say was gone"
                    );
                }
                // And it is removed when it IS gone, for the two kinds that can be.
                if matches!(chain, RoundStatus::Replaced(_))
                    && matches!(kind, RecordKind::ThisRound | RecordKind::Other)
                {
                    assert!(removes, "{kind:?} kept a record the chain says is gone");
                }
                // A changed P or schedule version is never removed.
                if kind == RecordKind::Changed {
                    assert_eq!(action, RecordedAction::HoldRecorded);
                }
                // A start with no record has nothing to hold or remove.
                if kind == RecordKind::None {
                    assert_eq!(action, RecordedAction::Fresh);
                }
            }
        }
    }

    // Every sequence of chain answers up to length 9 (3^9 = 19,683): the degraded
    // voter stops exactly when REPLACED_READS_BEFORE_STOP "replaced" answers arrive
    // in a row, and enforces on every read before that. An armed or unreadable
    // answer resets the count.
    #[test]
    fn the_degraded_voter_stops_exactly_on_three_replaced_reads_in_a_row() {
        let answers = [
            RoundStatus::Armed,
            RoundStatus::Replaced("gone".into()),
            RoundStatus::Unverifiable("unreadable".into()),
        ];
        let mut sequences_checked = 0u32;
        for length in 1..=9u32 {
            for code in 0..3u32.pow(length) {
                let sequence: Vec<&RoundStatus> = (0..length)
                    .map(|position| &answers[(code / 3u32.pow(position) % 3) as usize])
                    .collect();
                // The model: count consecutive Replaced answers by hand.
                let mut run = 0u32;
                let mut count = 0u32;
                let mut verdicts = Vec::new();
                for chain in &sequence {
                    let (next, verdict) = pause_only_step(chain, count);
                    count = next;
                    verdicts.push(verdict);
                    run = if matches!(chain, RoundStatus::Replaced(_)) {
                        run + 1
                    } else {
                        0
                    };
                    let should_stop = run >= REPLACED_READS_BEFORE_STOP;
                    assert_eq!(
                        verdict == PauseOnlyVerdict::Stop,
                        should_stop,
                        "sequence {sequence:?}: run of {run} replaced reads gave {verdict:?}"
                    );
                    if verdict == PauseOnlyVerdict::Stop {
                        break; // the voter exits here
                    }
                }
                sequences_checked += 1;
            }
        }
        assert_eq!(
            sequences_checked,
            (1..=9u32).map(|n| 3u32.pow(n)).sum::<u32>()
        );
    }

    // The dry-run voter enforces nothing, so it must not leave the record that
    // would make a later degraded start pause the real producer.
    #[test]
    fn a_dry_run_never_writes_the_pause_state() {
        let dir = scratch_dir("dry-persist");
        let config = offline_config(&dir);
        let (mut persisted, mut note, mut polls) = (false, String::new(), 1u64);
        persist_pause_state(&config, true, &mut persisted, &mut note, &mut polls);
        assert!(persisted, "nothing is owed");
        assert!(!config.finalized_marker.exists());

        let mut persisted = false;
        persist_pause_state(&config, false, &mut persisted, &mut note, &mut polls);
        assert!(persisted);
        assert!(read_pause_state(&config.finalized_marker).is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // The write is retried on every poll, including polls where the chain reads
    // fail. It used to be retried only after a successful read, so a write that
    // failed once and reads that then failed left nothing on disk.
    #[tokio::test]
    async fn the_pause_state_write_is_retried_while_chain_reads_fail() {
        let dir = scratch_dir("retry-offline");
        let recorded = offline_config(&dir);
        let mut earlier = PauseState::from_config(&recorded).unwrap();
        // The record on disk predates an endpoint change, so this round must
        // rewrite it, which it can only do from the failing-reads branch.
        earlier.nodeos_url = "http://old-node:8888".to_string();
        write_pause_state(&recorded.finalized_marker, &earlier).unwrap();
        assert_ne!(
            read_pause_state(&recorded.finalized_marker),
            PauseState::from_config(&recorded)
        );

        run(&recorded, false, 2).await.unwrap();
        assert_eq!(
            read_pause_state(&recorded.finalized_marker),
            PauseState::from_config(&recorded),
            "rewritten although no chain read ever succeeded"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn ceremony_row(state: &PauseState, finalized: bool, digest: &str) -> serde_json::Value {
        serde_json::json!({
            "h": state.height,
            "source_chain_id": state.source_chain_id,
            "schedule_version": state.schedule_version,
            "finalized": finalized,
            "declaration_digest": digest,
            "init_time": "1700000000000000",
        })
    }

    // Paul's finding: with the previous round's file and a broken config the
    // voter enforced the previous round's P. It now asks the chain whether the
    // recorded round is still the finalized one.
    #[tokio::test]
    async fn the_degraded_voter_stops_enforcing_a_round_the_chain_no_longer_shows() {
        let state = PauseState::from_config(&armed_config()).unwrap();
        let serve = |ceremony: Option<serde_json::Value>, head: u32| {
            let chain = state.source_chain_id.clone();
            move |path: &str, _: &serde_json::Value| match path {
                "/v1/chain/get_info" => serde_json::json!({
                    "head_block_num": head,
                    "last_irreversible_block_num": head.saturating_sub(5),
                    "chain_id": chain,
                }),
                "/v1/chain/get_table_rows" => match &ceremony {
                    Some(row) => serde_json::json!({"rows": [row]}),
                    None => serde_json::json!({"rows": []}),
                },
                "/v1/producer/paused" => serde_json::json!(true),
                _ => serde_json::json!({}),
            }
        };
        let pauses = |seen: &std::sync::Mutex<Vec<String>>| {
            seen.lock()
                .unwrap()
                .iter()
                .filter(|path| path.as_str() == "/v1/producer/pause")
                .count()
        };
        let at = |url: &str| {
            let mut live = state.clone();
            live.nodeos_url = url.to_string();
            live.producer_api_url = url.to_string();
            live
        };
        let past_p = state.pause_height + 3;

        // The chain still shows exactly this round finalized: enforce.
        let (url, seen) = spawn_http_server(serve(
            Some(ceremony_row(&state, true, &state.digest)),
            past_p,
        ));
        run_pause_only(&at(&url), false, 2).await.unwrap();
        assert_eq!(pauses(&seen), 2);

        // A different declaration is now the ceremony: the recorded round was
        // replaced. Stop, and never touch the producer.
        let (url, seen) = spawn_http_server(serve(
            Some(ceremony_row(&state, true, &"ab".repeat(32))),
            past_p,
        ));
        let error = run_pause_only(&at(&url), false, 5).await.unwrap_err();
        assert!(
            error.contains("no longer the finalized ceremony"),
            "{error}"
        );
        // Three reads in a row are needed before it is believed; until then the
        // pause is enforced, as for a chain that cannot be read. One bad read must
        // not leave a producer unpaused, because nothing but this voter pauses it
        // again.
        assert_eq!(
            pauses(&seen),
            (REPLACED_READS_BEFORE_STOP - 1) as usize,
            "enforced while unconfirmed, and not once it is believed"
        );

        // The same declaration but not finalized is confirmed replacement.
        let (url, seen) = spawn_http_server(serve(
            Some(ceremony_row(&state, false, &state.digest)),
            past_p,
        ));
        assert!(run_pause_only(&at(&url), false, 5).await.is_err());
        assert_eq!(pauses(&seen), (REPLACED_READS_BEFORE_STOP - 1) as usize);

        // An empty table read can be a transient startup response, so it is
        // unverifiable and must keep enforcing instead of clearing the record.
        let (url, seen) = spawn_http_server(serve(None, past_p));
        run_pause_only(&at(&url), false, 5).await.unwrap();
        assert_eq!(pauses(&seen), 5);

        // A record that cannot be checked (the table cannot be read) is enforced
        // rather than dropped: here the node answers with no `rows` at all.
        let chain = state.source_chain_id.clone();
        let (url, seen) = spawn_http_server(move |path: &str, _: &serde_json::Value| match path {
            "/v1/chain/get_info" => serde_json::json!({
                "head_block_num": past_p,
                "last_irreversible_block_num": past_p - 5,
                "chain_id": chain,
            }),
            "/v1/producer/paused" => serde_json::json!(true),
            // No `rows` at all: the table cannot be read.
            _ => serde_json::json!({}),
        });
        run_pause_only(&at(&url), false, 2).await.unwrap();
        assert_eq!(pauses(&seen), 2);
    }

    // The degraded voter used to call the real pause API even under --dry-run.
    #[tokio::test]
    async fn the_degraded_voter_honours_dry_run() {
        let state = PauseState::from_config(&armed_config()).unwrap();
        let chain = state.source_chain_id.clone();
        let (url, seen) = spawn_http_server(move |path: &str, _: &serde_json::Value| match path {
            "/v1/chain/get_info" => serde_json::json!({
                "head_block_num": 500,
                "last_irreversible_block_num": 495,
                "chain_id": chain,
            }),
            _ => serde_json::json!({}),
        });
        let mut live = state.clone();
        live.nodeos_url = url.clone();
        live.producer_api_url = url;
        run_pause_only(&live, true, 3).await.unwrap();
        assert!(
            !seen
                .lock()
                .unwrap()
                .iter()
                .any(|path| path.starts_with("/v1/producer/")),
            "a dry run never touches the producer API"
        );
    }

    // F7: --dry-run was ignored by --release-old-pause, so a rehearsal resumed
    // the real producer and archived the real record.
    #[tokio::test]
    async fn a_dry_run_release_sends_nothing_and_keeps_the_record() {
        let dir = scratch_dir("release-dry");
        let config = offline_config(&dir);
        let (url, seen) =
            spawn_http_server(|_: &str, _: &serde_json::Value| serde_json::json!(false));
        let mut state = PauseState::from_config(&config).unwrap();
        state.digest = "ab".repeat(32);
        state.producer_api_url = url;
        write_pause_state(&config.finalized_marker, &state).unwrap();

        release_old_pause(&config, &state.digest, true)
            .await
            .unwrap();
        assert!(
            seen.lock().unwrap().is_empty(),
            "a dry run never touches the producer API"
        );
        assert_eq!(
            read_pause_state(&config.finalized_marker),
            Some(state.clone())
        );
        assert!(!dir.join("voter.json.finalized.superseded").exists());
        // The checks still run: a dry run that skipped them would say "would
        // resume" for a release the real run refuses.
        let error = release_old_pause(&config, &"cd".repeat(32), true)
            .await
            .unwrap_err();
        assert!(error.contains("does not match"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // F5: a failed chain read was retried after a whole `poll_secs`. With the
    // quiet cadence an operator would pick for a healthy node (30 s) that is
    // half a minute blind near P. Three polls against a dead node need two
    // waits: 60 s at the configured cadence, 2 s at the retry cadence.
    #[tokio::test]
    async fn a_failed_chain_read_is_retried_at_the_fast_cadence() {
        let dir = scratch_dir("retry-cadence");
        let mut config = offline_config(&dir);
        config.inner.poll_secs = 30;
        let outcome = tokio::time::timeout(Duration::from_secs(15), run(&config, false, 3)).await;
        let finished = outcome.expect("a failed read waited out poll_secs before retrying");
        finished.unwrap();
        assert_eq!(failed_read_retry_secs(30), 1);
        assert_eq!(failed_read_retry_secs(1), 1);
        assert_eq!(failed_read_retry_secs(0), 0, "never slower than poll_secs");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // The running voter reads one node, so any number of disagreeing reads is
    // still one witness. Every sequence of up to nine views, from a voter that
    // believes and from one that does not: a belief is never given up, it is
    // gained only from an armed view, and the count of disagreeing views in a
    // row (which drives the alarm) is exact.
    #[test]
    fn the_running_voter_never_forgets_a_finalization_it_has_seen() {
        let answers = [
            RoundStatus::Armed,
            RoundStatus::Replaced("gone".into()),
            RoundStatus::Unverifiable("unreadable".into()),
        ];
        let mut checked = 0u32;
        for starts_believing in [true, false] {
            for length in 1..=9u32 {
                for code in 0..3u32.pow(length) {
                    let sequence: Vec<&RoundStatus> = (0..length)
                        .map(|position| &answers[(code / 3u32.pow(position) % 3) as usize])
                        .collect();
                    let (mut believed, mut count) = (starts_believing, 0u32);
                    let mut ever_armed = false;
                    let mut streak = 0u32;
                    for status in &sequence {
                        let before = believed;
                        (believed, count) = finalized_belief_step(believed, status, count);
                        ever_armed |= matches!(status, RoundStatus::Armed);
                        streak = if matches!(status, RoundStatus::Replaced(_)) {
                            streak + 1
                        } else {
                            0
                        };
                        assert!(!before || believed, "let go: {sequence:?}");
                        assert_eq!(believed, starts_believing || ever_armed, "{sequence:?}");
                        assert_eq!(count, streak, "{sequence:?}");
                    }
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 2 * (1..=9u32).map(|n| 3u32.pow(n)).sum::<u32>());
    }

    // The rehearsal finding, end to end through `run`: the node shows the round
    // finalized once, then falls behind and keeps showing it unfinalized (a
    // restore from an older snapshot does exactly this). Three such reads used
    // to end the pause and move its record aside. The pause must be asserted on
    // every poll, the record must stay, and nothing may be signed meanwhile.
    #[tokio::test]
    async fn a_lagging_endpoint_cannot_make_the_running_voter_forget_a_finalized_round() {
        let dir = scratch_dir("lagging-endpoint");
        let mut config = offline_config(&dir);
        let member = (
            Name::from_str("prod.a").unwrap().as_u64(),
            config.vote_key.public_key().compressed(),
        );
        config.schedule_pin =
            pulsevm_database::pack_schedule_hash(config.inner.schedule_version, &[member]);
        let (height, pause_height) = (config.inner.height, config.inner.pause_height.unwrap());
        let key = config.vote_key.public_key().to_string();
        let chain = config.inner.source_chain_id.clone();
        let digest = hex::encode(config.expected_digest);
        let version = config.inner.schedule_version;
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (url, seen) =
            spawn_http_server(move |path: &str, body: &serde_json::Value| match path {
                "/v1/chain/get_info" => serde_json::json!({
                    "head_block_num": pause_height,
                    "last_irreversible_block_num": height,
                    "chain_id": chain,
                }),
                // Finalized on the first read; from then on the node is behind the
                // block that finalized it. Same declaration, not yet finalized.
                "/v1/chain/get_table_rows" if body["table"] == "ceremony" => {
                    let read = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    serde_json::json!({"rows": [{
                        "h": height,
                        "source_chain_id": chain,
                        "schedule_version": version,
                        "finalized": read == 0,
                        "declaration_digest": digest,
                        "init_time": "1700000000000000",
                    }]})
                }
                "/v1/chain/get_table_rows" => {
                    serde_json::json!({"rows": [{"producer": "prod.a", "key": key, "voted": true}]})
                }
                "/v1/chain/get_producer_schedule" => serde_json::json!({
                    "active": {"version": version, "producers": [{
                        "producer_name": "prod.a",
                        "authority": [0, {"threshold": 1, "keys": [{"key": key, "weight": 1}]}],
                    }]},
                    "pending": null,
                    "proposed": null,
                }),
                "/v1/chain/get_block" => serde_json::json!({
                    "id": "11".repeat(32),
                    "timestamp": "2023-11-14T22:13:20.000",
                }),
                "/v1/producer/paused" => serde_json::json!(true),
                _ => serde_json::json!({}),
            });
        config.inner.nodeos_url = url.clone();
        config.inner.stop_producer.producer_api_url = Some(url);

        let polls = 8;
        run(&config, false, polls).await.unwrap();
        let calls = seen.lock().unwrap().clone();
        assert_eq!(
            calls
                .iter()
                .filter(|path| path.as_str() == "/v1/producer/pause")
                .count(),
            polls as usize,
            "the pause must be held on every poll, the lagging ones included"
        );
        assert!(
            config.finalized_marker.exists(),
            "a lagging node must not move the record of a finalized round aside"
        );
        assert!(!dir.join("voter.json.finalized.superseded").exists());
        // One head timestamp per poll, plus the single settle read of P on the
        // first (finalized) poll. Any signing attempt during the lag would add
        // more settle reads and then a window scan.
        assert_eq!(
            calls
                .iter()
                .filter(|path| path.as_str() == "/v1/chain/get_block")
                .count(),
            polls as usize + 1,
            "nothing was settled or signed while the node disagreed"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Paul: with the same declaration and P+1 the voter refused and exited, the
    // unit did not restart it, and a nodeos restart then resumed production past
    // P. It now keeps enforcing the recorded P and still signs nothing.
    #[tokio::test]
    async fn a_changed_pause_height_keeps_the_recorded_pause_instead_of_exiting() {
        let dir = scratch_dir("changed-p-holds");
        let mut recorded = offline_config(&dir);
        let chain = recorded.inner.source_chain_id.clone();
        let (url, seen) = spawn_http_server(move |path: &str, _: &serde_json::Value| match path {
            "/v1/chain/get_info" => serde_json::json!({
                "head_block_num": 500,
                "last_irreversible_block_num": 495,
                "chain_id": chain,
            }),
            "/v1/producer/paused" => serde_json::json!(true),
            _ => serde_json::json!({}),
        });
        recorded.inner.nodeos_url = url.clone();
        recorded.inner.stop_producer.producer_api_url = Some(url);
        write_pause_state(
            &recorded.finalized_marker,
            &PauseState::from_config(&recorded).unwrap(),
        )
        .unwrap();

        let mut changed = offline_config(&dir);
        changed.inner.nodeos_url = recorded.inner.nodeos_url.clone();
        changed.inner.stop_producer.producer_api_url =
            recorded.inner.stop_producer.producer_api_url.clone();
        changed.inner.pause_height = Some(changed.inner.pause_height.unwrap() + 1);

        run_holding_the_recorded_pause(&changed, false, 3)
            .await
            .expect("it holds the recorded pause rather than failing");
        let calls = seen.lock().unwrap().clone();
        assert_eq!(
            calls
                .iter()
                .filter(|path| path.as_str() == "/v1/producer/pause")
                .count(),
            3,
            "the recorded pause is asserted every poll"
        );
        assert!(
            !calls.iter().any(|path| path.contains("push_transaction")),
            "and nothing is signed or submitted"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // A record from before the contract was recorded cannot be checked against
    // the chain, and one such record paused a live producer for the previous
    // round's P. It is not read.
    #[test]
    fn a_record_from_an_earlier_build_is_not_enforced() {
        let dir = scratch_dir("old-record");
        let config = offline_config(&dir);
        let mut old = serde_json::to_value(PauseState::from_config(&config).unwrap()).unwrap();
        old["format"] = serde_json::json!(1);
        old.as_object_mut().unwrap().remove("contract");
        std::fs::write(&config.finalized_marker, serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(read_pause_state(&config.finalized_marker).is_none());
        assert_eq!(
            classify_recorded_round(&config.finalized_marker, &config),
            RecordedRound::None
        );
        let marker = config
            .finalized_marker
            .to_string_lossy()
            .replace(".finalized", "");
        assert!(matches!(
            degraded_plan(&marker, "x"),
            DegradedPlan::Refuse(_)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn armed_stop() -> StopConfig {
        StopConfig {
            at_pause: true,
            at_h: false,
            producer_api_url: Some("http://127.0.0.1:8888".to_string()),
        }
    }

    #[test]
    fn signs_once_agreed_stop_is_observed_without_waiting_for_lib() {
        // Not ready (no vote yet): never sign, even past P.
        assert!(!should_sign_confirmation(false, 210, 105, true));
        // Ready but the agreed stop not yet observed (only H seen): never
        // attest a freeze that has not landed.
        assert!(!should_sign_confirmation(true, 100, 105, true));
        assert!(!should_sign_confirmation(true, 104, 105, true));
        // Ready and the stop observed: sign. LIB is not an input — on a
        // 21-producer network LIB(H) arrives hundreds of blocks after H,
        // and waiting for it would deadlock the halt past the agreed stop.
        assert!(should_sign_confirmation(true, 105, 105, true));
        assert!(should_sign_confirmation(true, 150, 105, true));
    }

    #[test]
    fn p_must_hold_still_before_it_is_signed() {
        let mut state = (None, 0);
        assert_eq!(settle_step(&mut state, "aa"), 1);
        assert_eq!(settle_step(&mut state, "aa"), 2);
        // A microfork flips P's id: the count starts over.
        assert_eq!(settle_step(&mut state, "bb"), 1);
        assert_eq!(settle_step(&mut state, "bb"), 2);
        assert_eq!(settle_step(&mut state, "bb"), 3);
        assert_eq!(settle_step(&mut state, "bb"), SETTLE_POLLS);
    }

    #[test]
    fn window_blocks_must_be_empty() {
        let empty = serde_json::json!({
            "transaction_mroot": "0".repeat(64),
            "transactions": []
        });
        assert!(window_block_is_empty(&empty, 101).is_ok());
        let busy = serde_json::json!({
            "transaction_mroot": "ab".repeat(32),
            "transactions": [{"trx": {}}]
        });
        let error = window_block_is_empty(&busy, 102).unwrap_err();
        assert!(error.contains("102"), "{error}");
        // A zero root with a listed transaction is still refused.
        let listed = serde_json::json!({
            "transaction_mroot": "0".repeat(64),
            "transactions": [{"trx": {}}]
        });
        assert!(window_block_is_empty(&listed, 103).is_err());
        // A node that omits the root cannot be trusted to have checked it.
        assert!(window_block_is_empty(&serde_json::json!({}), 104).is_err());
    }

    #[test]
    fn never_signs_while_the_pause_is_not_held() {
        // A pause error must not coexist with a signed confirmation.
        assert!(!should_sign_confirmation(true, 150, 105, false));
        assert!(should_sign_confirmation(true, 150, 105, true));
    }

    #[test]
    fn pause_fires_at_p_without_waiting_for_delivery() {
        // Off by default: an unconfigured voter never pauses, no matter
        // what the chain does.
        let off = StopConfig::default();
        assert!(!should_pause_producer(&off, 100, 103));
        assert!(!should_pause_producer(&off, 200, 103));
        // Armed but head short of P: the producer still has blocks to
        // build, pausing now would stop it early.
        let armed = armed_stop();
        assert!(!should_pause_producer(&armed, 102, 103));
        // Armed at P: stop even when this voter's own confirmation has
        // not been delivered — a failed submission must never keep the
        // chain building past the agreed head. Delivery retries continue
        // independently.
        assert!(should_pause_producer(&armed, 103, 103));
        // Past P (late pause): still stop.
        assert!(should_pause_producer(&armed, 105, 103));
        // No producer API configured: never pause — there is nothing to
        // pause through, and a silent no-op halt is worse than none.
        let no_api = StopConfig {
            at_pause: true,
            at_h: false,
            producer_api_url: None,
        };
        assert!(!should_pause_producer(&no_api, 200, 103));
    }

    #[test]
    fn stop_window_must_cover_the_finality_lag() {
        // Single producer: LIB trails head by one, a short window is fine.
        assert!(stop_window_covers_finality(100, 120, 90, 89).is_ok());
        // Exactly the requirement (2 * lag + one producer turn) passes.
        assert!(stop_window_covers_finality(100, 100 + 2 * 40 + 12, 90, 50).is_ok());
        // One block short fails and names the needed P.
        let error = stop_window_covers_finality(100, 100 + 2 * 40 + 11, 90, 50).unwrap_err();
        assert!(error.contains("agree P >= H + 92"), "{error}");
        // A 21-producer-sized lag (about 170 blocks) rejects the old H+5.
        assert!(stop_window_covers_finality(1000, 1005, 5000, 4830).is_err());
        // Garbage heights never panic: LIB ahead of head and P before H.
        assert!(stop_window_covers_finality(100, 90, 10, 20).is_err());
    }

    /// Minimal Leap producer-API stub: answers pause/paused with canned
    /// bodies over sequential connections. std-only; the test drives the
    /// real `pause_producer` HTTP path against it.
    fn stub_producer_api(paused_reports: bool) -> String {
        stub_producer_api_shaped(paused_reports, false)
    }

    /// `bare` answers like Leap 5.0.3 (`true`/`false`), otherwise the object
    /// form `{"paused": ...}`.
    fn stub_producer_api_shaped(paused_reports: bool, bare: bool) -> String {
        use std::io::{
            Read,
            Write,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head_text = String::from_utf8_lossy(&head);
                let path = head_text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                let content_len = head_text
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Content-Length:")
                            .or_else(|| line.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; content_len];
                stream.read_exact(&mut body).ok();
                let response_body = if path.ends_with("/v1/producer/paused") {
                    if bare {
                        paused_reports.to_string()
                    } else {
                        format!("{{\"paused\":{paused_reports}}}")
                    }
                } else {
                    "{}".to_string()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                stream.write_all(response.as_bytes()).ok();
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn pause_producer_roundtrip_against_stub_api() {
        let client = reqwest::Client::builder().build().unwrap();
        let api = stub_producer_api(true);
        assert!(pause_producer(&client, &api).await.is_ok());
    }

    #[tokio::test]
    async fn pause_producer_accepts_leaps_bare_boolean_paused_reply() {
        // Real nodeos 5.0.3 answers /v1/producer/paused with a bare boolean.
        let client = reqwest::Client::builder().build().unwrap();
        assert!(
            pause_producer(&client, &stub_producer_api_shaped(true, true))
                .await
                .is_ok()
        );
        // A bare `false` is an unverified pause, never a verified one.
        assert!(
            pause_producer(&client, &stub_producer_api_shaped(false, true))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn explicit_old_round_release_verifies_resume_and_preserves_the_record() {
        let dir = scratch_dir("release-old-pause");
        let config = offline_config(&dir);
        let mut state = PauseState::from_config(&config).unwrap();
        state.digest = "ab".repeat(32);
        state.producer_api_url = stub_producer_api_shaped(false, true);
        write_pause_state(&config.finalized_marker, &state).unwrap();

        release_old_pause(&config, &state.digest, false)
            .await
            .unwrap();
        assert!(!config.finalized_marker.exists());
        let archived = dir.join("voter.json.finalized.superseded");
        let archived_state = read_pause_state(&archived).unwrap();
        assert_eq!(archived_state, state);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paused_flag_reads_both_shapes_and_nothing_else() {
        assert_eq!(paused_flag(&serde_json::json!(true)), Some(true));
        assert_eq!(paused_flag(&serde_json::json!(false)), Some(false));
        assert_eq!(
            paused_flag(&serde_json::json!({"paused": true})),
            Some(true)
        );
        assert_eq!(
            paused_flag(&serde_json::json!({"paused": false})),
            Some(false)
        );
        assert_eq!(paused_flag(&serde_json::json!({})), None);
        assert_eq!(paused_flag(&serde_json::json!("true")), None);
        assert_eq!(paused_flag(&serde_json::json!(null)), None);
    }

    #[tokio::test]
    async fn pause_producer_rejects_an_unverified_pause() {
        // The pause call succeeds but the node reports still running:
        // trust the verification, not the call.
        let client = reqwest::Client::builder().build().unwrap();
        let api = stub_producer_api(false);
        assert!(pause_producer(&client, &api).await.is_err());
    }

    #[test]
    fn half_configured_stop_fails_fast() {
        // at_pause without a URL would silently never pause: refuse to run.
        let half = StopConfig {
            at_pause: true,
            at_h: false,
            producer_api_url: None,
        };
        assert!(validate_stop_config(&half).is_err());
        // The removed at_h predecessor is refused even when fully armed:
        // it stopped at H, and silently never pausing is worse than noise.
        let stale = StopConfig {
            at_pause: true,
            at_h: true,
            producer_api_url: Some("http://127.0.0.1:8888".to_string()),
        };
        assert!(validate_stop_config(&stale).is_err());
        // Either fully armed or fully off validates.
        assert!(validate_stop_config(&StopConfig::default()).is_ok());
        assert!(validate_stop_config(&armed_stop()).is_ok());
    }

    #[test]
    fn poll_interval_is_slow_far_out_fast_near_h_slow_while_holding() {
        // Hours out: the configured cadence, quiet for weeks.
        assert_eq!(poll_interval_secs(30, 100, 10_000, false), 30);
        // Inside the lookahead: 1s polling so the pause lands promptly.
        assert_eq!(poll_interval_secs(30, 9_989, 10_000, false), 1);
        assert_eq!(poll_interval_secs(30, 10_000, 10_000, false), 1);
        // Past H (stragglers): still fast until the pause is confirmed.
        assert_eq!(poll_interval_secs(30, 10_005, 10_000, false), 1);
        // Pause holding: nothing left to discover, slow cadence resumes.
        assert_eq!(poll_interval_secs(30, 10_005, 10_000, true), 30);
    }
}
