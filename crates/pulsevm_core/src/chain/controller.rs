use core::fmt;
use std::{
    borrow::Cow,
    collections::{
        BTreeMap,
        BTreeSet,
        HashMap,
        HashSet,
        VecDeque,
    },
    fs,
    io::{
        ErrorKind,
        Write as IoWrite,
    },
    path::Path,
    str::FromStr,
    sync::LazyLock,
    time::{
        Duration,
        Instant,
    },
};

use crate::{
    ACTIVE_NAME,
    MAJORITY_PRODUCERS_PERMISSION_NAME,
    MINORITY_PRODUCERS_PERMISSION_NAME,
    PULSE_NAME,
    block::{
        BlockStatus,
        SignedBlock,
    },
    chain::{
        apply_context::{
            ApplyContext,
            generated_transaction_billable_size,
        },
        authority::PermissionLevel,
        authorization_manager::AuthorizationManager,
        block::BlockHeader,
        config::{
            DELETEAUTH_NAME,
            LINKAUTH_NAME,
            NEWACCOUNT_NAME,
            ONBLOCK_NAME,
            ONERROR_NAME,
            SETABI_NAME,
            SETCODE_NAME,
            UNLINKAUTH_NAME,
            UPDATEAUTH_NAME,
            eos_percent,
        },
        crypto::PublicKey,
        id::Id,
        mempool::Mempool,
        name::Name,
        producer_schedule::{
            ProducerKey,
            ProducerSchedule,
        },
        protocol_features::{
            ProtocolExecutionContext,
            ProtocolUpgrade,
            ProtocolUpgradeSchedule,
            ProtocolVersion,
        },
        pulse_contract::{
            deleteauth,
            linkauth,
            newaccount,
            setabi,
            setcode,
            unlinkauth,
            updateauth,
        },
        resource_limits::ResourceLimitsManager,
        state_history::{
            ChecksumSidecar,
            ChecksumSidecarRepair,
            ShLogError,
            StateHistoryLog,
            StateHistoryLogCheckpoint,
        },
        state_sync,
        subjective_billing::{
            SharedSubjectiveBilling,
            SubjectiveBill,
        },
        transaction::{
            ACTION_RETURN_VALUE_FEATURE_DIGEST,
            ActionReceipt,
            PackedTransaction,
            SignedTransaction,
            Transaction,
            TransactionHeader,
            TransactionReceipt,
            TransactionTrace,
            generate_action_digest,
        },
        transaction_context::{
            TransactionContext,
            TransactionResult,
            header_cpu_limit_points,
        },
        utils::make_ratio,
        wasm_runtime::WasmRuntime,
    },
    config::NodeConfig,
    transaction::Action,
};
use pulsevm_chain_types::MigrationActivationCertificate;
use pulsevm_crypto::k1::K1PublicKey;

use pulsevm_constants::{
    BLOCK_CPU_USAGE_AVERAGE_WINDOW_MS,
    BLOCK_INTERVAL_MS,
    BLOCK_SIZE_AVERAGE_WINDOW_MS,
    MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER,
};

/// Written into the database directory once a migration restore has passed
/// every restore-only check; names the checkpoint hash it covers.
const RESTORE_VERIFIED_MARKER: &str = "migration-restore-verified";
/// How many of the most recently admitted pooled transactions push preflight
/// replays ahead of a transaction that failed against committed state. Bounds
/// the work one push can cause under the controller lock; a dependent pair is
/// almost always adjacent in the queue.
/// Maximum number of dependency-matched pooled transactions replayed ahead of
/// a failing direct preflight. Keeps push latency bounded while allowing
/// dependent pairs across deep pools.
pub const MAX_PREFLIGHT_POOL_REPLAY: usize = 64;
/// Maximum number of pooled transactions scanned newest-first when searching
/// for dependencies of a failing direct preflight.
pub const MAX_PREFLIGHT_POOL_SCAN: usize = 2_048;

const DISABLE_DEFERRED_TRXS_STAGE_1_FEATURE_DIGEST: [u8; 32] = [
    0xfc, 0xe5, 0x7d, 0x23, 0x31, 0x66, 0x73, 0x53, 0xa0, 0xea, 0xc6, 0xb4, 0x20, 0x9b, 0x67, 0xb8,
    0x43, 0xa7, 0x26, 0x2a, 0x84, 0x8a, 0xf0, 0xa4, 0x9a, 0x6e, 0x2f, 0xa9, 0xf6, 0x58, 0x4e, 0xb4,
];
const DISABLE_DEFERRED_TRXS_STAGE_2_FEATURE_DIGEST: [u8; 32] = [
    0x09, 0xe8, 0x6c, 0xb0, 0xac, 0xcf, 0x8d, 0x81, 0xc9, 0xe8, 0x5d, 0x34, 0xbe, 0xa4, 0xb9, 0x25,
    0xae, 0x93, 0x66, 0x26, 0xd0, 0x0c, 0x98, 0x4e, 0x46, 0x91, 0x18, 0x68, 0x91, 0xf5, 0xbc, 0x16,
];

/// Observation-only rollout gate for transaction dependency telemetry. The
/// value is read once so the default path has no environment lookup per
/// transaction. Presence enables it; unset is the production default.
static DEPENDENCY_TELEMETRY_ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("PULSEVM_DEPENDENCY_TELEMETRY").is_some());
static PARALLEL_WAVE_TELEMETRY_ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("PULSEVM_PARALLEL_WAVE_TELEMETRY").is_some());
static XPR_BATCHED_REPLAY_ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("PULSEVM_XPR_BATCHED_REPLAY").as_deref() == Ok("1"));
use pulsevm_crypto::{
    Bytes,
    Digest,
    make_canonical_pair,
    merkle,
};
use pulsevm_database::{
    Authority,
    BlockTimestamp,
    Database,
    ElasticLimitParameters,
    Microseconds,
    MigrationManifest,
    PermissionLevelWeight,
    TimePoint,
    TransactionDependencies,
    estimate_parallel_waves,
    seconds,
};
use pulsevm_error::ChainError;
use pulsevm_grpc::vm;
use pulsevm_serialization::{
    CanonicalMap,
    Read,
    Write,
};
use spdlog::{
    debug,
    error,
    info,
    warn,
};

pub type ApplyHandlerFn = fn(&mut ApplyContext, &mut Database, &Action) -> Result<(), ChainError>;

/// What start-up says about the chain-state checksums. A missing record is
/// not a reason to refuse (a crash between the log append and the sidecar
/// write leaves one), but an operator who lost the sidecar must be able to see
/// that the newest entries went unchecked, which used to happen without a line.
fn checksum_startup_lines(
    sums_path: &Path,
    repair: Option<&ChecksumSidecarRepair>,
    checked: u32,
    unrecorded: u32,
    window: u32,
) -> Vec<(spdlog::Level, String)> {
    let mut lines = Vec::new();
    match repair {
        Some(ChecksumSidecarRepair::MovedOldFormat { from, to }) => lines.push((
            spdlog::Level::Warn,
            format!(
                "chain state checksum file {} is in the header-less format of earlier builds; moved it to {} and started without it. The newest chain-state entries are not checksum-protected until {window} new blocks have been accepted",
                from.display(),
                to.display()
            ),
        )),
        Some(ChecksumSidecarRepair::TruncatedTornTail { from, to }) => lines.push((
            spdlog::Level::Warn,
            format!(
                "chain state checksum file {} ended in {} bytes that are not a whole record (a power cut or failed write leaves this; so do stray bytes added at the end). The records before them passed their checks, so the file was cut back from {from} to {to} bytes to keep new records on the record grid",
                sums_path.display(),
                from - to
            ),
        )),
        None => {}
    }
    if unrecorded > 0 {
        lines.push((
            spdlog::Level::Warn,
            format!(
                "{unrecorded} of the {checked} newest chain-state entries checked at start-up have no checksum record in {}: they were checked for structure and block id only, so damage inside a row would not have been seen",
                sums_path.display()
            ),
        ));
    } else if checked > 0 {
        lines.push((
            spdlog::Level::Info,
            format!(
                "all {checked} newest chain-state entries checked at start-up matched their checksums"
            ),
        ));
    }
    lines
}
pub type ApplyHandlerMap = HashMap<
    (Name, Name, Name), // (receiver, contract, action)
    ApplyHandlerFn,
>;

/// Append Antelope's canonical `varuint32` representation. This is used for
/// the `bytes sent_trx` member of the native `onerror` action payload.
fn append_varuint32(bytes: &mut Vec<u8>, value: usize) -> Result<(), ChainError> {
    let mut value = u32::try_from(value).map_err(|_| {
        ChainError::TransactionError("deferred transaction is too large for onerror".into())
    })?;
    while value >= 0x80 {
        bytes.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
    Ok(())
}

fn deferred_onerror_payload(sender_id: u128, packed_trx: &[u8]) -> Result<Vec<u8>, ChainError> {
    let mut data = sender_id.to_le_bytes().to_vec();
    append_varuint32(&mut data, packed_trx.len())?;
    data.extend_from_slice(packed_trx);
    Ok(data)
}

fn retire_deferred_transaction(
    db: &mut Database,
    trx_id: [u8; 32],
    payer: u64,
    packed_trx_len: usize,
) -> Result<(), ChainError> {
    ResourceLimitsManager::add_pending_ram_usage(
        db,
        &Name::new(payer),
        -generated_transaction_billable_size(packed_trx_len)?,
    )?;
    if !db.arena_remove_deferred_transaction(trx_id)? {
        return Err(ChainError::InternalError(format!(
            "cannot retire missing deferred transaction {}",
            hex::encode(trx_id)
        )));
    }
    Ok(())
}

pub static APPLY_HANDLERS: LazyLock<ApplyHandlerMap> = LazyLock::new(|| {
    let mut m: ApplyHandlerMap = HashMap::new();
    m.insert((PULSE_NAME, PULSE_NAME, NEWACCOUNT_NAME), newaccount);
    m.insert((PULSE_NAME, PULSE_NAME, SETCODE_NAME), setcode);
    m.insert((PULSE_NAME, PULSE_NAME, SETABI_NAME), setabi);
    m.insert((PULSE_NAME, PULSE_NAME, UPDATEAUTH_NAME), updateauth);
    m.insert((PULSE_NAME, PULSE_NAME, DELETEAUTH_NAME), deleteauth);
    m.insert((PULSE_NAME, PULSE_NAME, LINKAUTH_NAME), linkauth);
    m.insert((PULSE_NAME, PULSE_NAME, UNLINKAUTH_NAME), unlinkauth);
    m
});

/// Native system actions are selected by action name once the receiver and
/// scope have been validated by `find_apply_handler`. Keeping this separate
/// from the legacy `(receiver, scope, action)` table avoids scanning a map on
/// every custom-root system action.
pub static NATIVE_SYSTEM_HANDLERS: LazyLock<HashMap<Name, ApplyHandlerFn>> = LazyLock::new(|| {
    HashMap::from([
        (NEWACCOUNT_NAME, newaccount as ApplyHandlerFn),
        (SETCODE_NAME, setcode as ApplyHandlerFn),
        (SETABI_NAME, setabi as ApplyHandlerFn),
        (UPDATEAUTH_NAME, updateauth as ApplyHandlerFn),
        (DELETEAUTH_NAME, deleteauth as ApplyHandlerFn),
        (LINKAUTH_NAME, linkauth as ApplyHandlerFn),
        (UNLINKAUTH_NAME, unlinkauth as ApplyHandlerFn),
    ])
});

/// Antelope's append-only blockroot merkle. Only the active frontier is kept,
/// so adding one block is logarithmic and the complete history is unnecessary.
#[derive(Clone, Debug, Default)]
struct IncrementalBlockMerkle {
    active_nodes: Vec<Digest>,
    node_count: u64,
}

impl IncrementalBlockMerkle {
    fn root(&self) -> Digest {
        self.active_nodes.last().copied().unwrap_or_default()
    }

    fn append(&mut self, digest: Digest) -> Result<(), ChainError> {
        let next_count = self
            .node_count
            .checked_add(1)
            .ok_or_else(|| ChainError::BlockError("blockroot merkle overflow".into()))?;
        let implied_count = next_count.next_power_of_two();
        let max_depth = (u64::BITS - implied_count.leading_zeros()) as usize;
        let mut current_depth = max_depth - 1;
        let mut index = self.node_count;
        let mut top = digest;
        let mut active_index = 0usize;
        let mut updated = Vec::with_capacity(max_depth);
        let mut partial = false;

        while current_depth > 0 {
            if index & 1 == 0 {
                if !partial {
                    updated.push(top);
                }
                top = make_canonical_pair(top, top);
                partial = true;
            } else {
                let left = self
                    .active_nodes
                    .get(active_index)
                    .copied()
                    .ok_or_else(|| {
                        ChainError::BlockError("invalid blockroot merkle frontier".into())
                    })?;
                active_index += 1;
                if partial {
                    updated.push(left);
                }
                top = make_canonical_pair(left, top);
            }
            current_depth -= 1;
            index >>= 1;
        }
        updated.push(top);
        self.active_nodes = updated;
        self.node_count = next_count;
        Ok(())
    }
}

fn hash_digest_pair(left: Digest, right: Digest) -> Digest {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&left.0);
    bytes.extend_from_slice(&right.0);
    Digest::hash(&bytes)
}

/// The two pieces of Antelope header state committed by every producer
/// signature but not present in the block header itself.
#[derive(Clone, Debug, Default)]
struct HeaderSigningState {
    blockroot_merkle: IncrementalBlockMerkle,
    pending_schedule_hash: Digest,
}

#[derive(Clone, Debug)]
struct ProducerScheduleState {
    active: ProducerSchedule,
    pending: Option<ProducerSchedule>,
}

/// Header-only XPR migration verifier that can run ahead of sequential state
/// execution. It authenticates the exact signature digest and advances only
/// header-derived schedule/signing state; the controller still repeats every
/// cheap schedule, timestamp, syntax, execution, and merkle-root check.
#[doc(hidden)]
pub struct MigrationBlockAuthenticator {
    antelope_block_signatures: bool,
    schedule_state: ProducerScheduleState,
    signing_state: HeaderSigningState,
    previous_id: Id,
}

/// A block whose expensive public-key recovery was completed by a
/// `MigrationBlockAuthenticator`. Fields stay private so callers cannot forge
/// the proof or pair it with a different block.
#[doc(hidden)]
pub struct AuthenticatedMigrationBlock {
    block: SignedBlock,
    signer: PublicKey,
    packed: Option<Vec<u8>>,
}

/// Header proof prepared in canonical order but not yet subjected to expensive
/// public-key recovery. Its private fields bind the digest and expected key to
/// the exact block while allowing recovery to run on a worker pool.
#[doc(hidden)]
pub struct PreparedMigrationBlock {
    block: SignedBlock,
    packed: Option<Vec<u8>>,
    digest: Digest,
    expected: PublicKey,
    schedule_version: u32,
}

impl AuthenticatedMigrationBlock {
    pub fn block(&self) -> &SignedBlock {
        &self.block
    }

    pub fn packed(&self) -> Option<&[u8]> {
        self.packed.as_deref()
    }
}

impl PreparedMigrationBlock {
    pub fn block_num(&self) -> u32 {
        self.block.block_num()
    }
}

impl ProducerScheduleState {
    fn apply_header(&mut self, header: &BlockHeader) -> Result<bool, ChainError> {
        let mut promoted = false;
        if header.schedule_version != self.active.version {
            let pending = self.pending.take().ok_or_else(|| {
                ChainError::BlockError(format!(
                    "block declares active schedule version {}, but current version is {} and no schedule is pending",
                    header.schedule_version, self.active.version
                ))
            })?;
            if pending.version != header.schedule_version {
                return Err(ChainError::BlockError(format!(
                    "block declares active schedule version {}, but pending version is {}",
                    header.schedule_version, pending.version
                )));
            }
            self.active = pending;
            promoted = true;
        }

        if let Some(schedule) = header.new_schedule()? {
            if self.pending.is_some() {
                return Err(ChainError::BlockError(
                    "block sets new pending producers before the prior schedule became active"
                        .into(),
                ));
            }
            if schedule.version != self.active.version + 1 {
                return Err(ChainError::BlockError(format!(
                    "new pending schedule version {} does not follow active version {}",
                    schedule.version, self.active.version
                )));
            }
            self.pending = Some(schedule);
        }
        Ok(promoted)
    }
}

impl HeaderSigningState {
    fn from_genesis(genesis_id: &Id, schedule: &ProducerSchedule) -> Result<Self, ChainError> {
        let mut state = Self {
            blockroot_merkle: IncrementalBlockMerkle::default(),
            pending_schedule_hash: Digest::hash(&schedule.pack().map_err(|error| {
                ChainError::SerializationError(format!("pack genesis producer schedule: {error}"))
            })?),
        };
        state.blockroot_merkle.append(Digest(genesis_id.0.0))?;
        Ok(state)
    }

    fn signing_digest(&self, header: &BlockHeader) -> Result<Digest, ChainError> {
        let header_digest = Digest::hash(&header.pack().map_err(|error| {
            ChainError::SerializationError(format!("pack block header for signature: {error}"))
        })?);
        let header_root = hash_digest_pair(header_digest, self.blockroot_merkle.root());
        let pending_schedule_hash = header
            .new_schedule_hash()?
            .unwrap_or(self.pending_schedule_hash);
        Ok(hash_digest_pair(header_root, pending_schedule_hash))
    }

    fn accept(&mut self, block: &SignedBlock) -> Result<(), ChainError> {
        self.blockroot_merkle.append(Digest(block.id()?.0.0))?;
        if let Some(schedule_hash) = block.signed_block_header.header.new_schedule_hash()? {
            self.pending_schedule_hash = schedule_hash;
        }
        Ok(())
    }
}

impl MigrationBlockAuthenticator {
    pub fn prepare(&mut self, block: SignedBlock) -> Result<PreparedMigrationBlock, ChainError> {
        self.prepare_inner(block, None)
    }

    /// Decode and bind the canonical source bytes to the authenticated block so
    /// accepted migration replay can append them directly instead of repacking
    /// every transaction receipt on the serial execution thread.
    pub fn prepare_packed(
        &mut self,
        packed: Vec<u8>,
    ) -> Result<PreparedMigrationBlock, ChainError> {
        let mut pos = 0;
        let block = SignedBlock::read(&packed, &mut pos)?;
        if pos != packed.len() {
            return Err(ChainError::SerializationError(format!(
                "packed migration block has {} trailing bytes",
                packed.len() - pos
            )));
        }
        self.prepare_inner(block, Some(packed))
    }

    fn prepare_inner(
        &mut self,
        block: SignedBlock,
        packed: Option<Vec<u8>>,
    ) -> Result<PreparedMigrationBlock, ChainError> {
        if *block.previous_id() != self.previous_id {
            return Err(ChainError::BlockError(format!(
                "migration signature stream expected parent {}, found {} for block {}",
                self.previous_id,
                block.previous_id(),
                block.block_num()
            )));
        }

        let header = &block.signed_block_header.header;
        self.schedule_state.apply_header(header)?;
        let expected = self
            .schedule_state
            .active
            .block_signing_key(&header.producer)
            .ok_or_else(|| {
                ChainError::BlockError(format!(
                    "block producer {} is not in the active schedule",
                    header.producer
                ))
            })?;
        let expected = *expected;
        let digest = if self.antelope_block_signatures {
            self.signing_state.signing_digest(header)?
        } else {
            header.sig_digest()?
        };
        let block_id = block.id()?;
        self.signing_state.accept(&block)?;
        self.previous_id = block_id;
        Ok(PreparedMigrationBlock {
            block,
            packed,
            digest,
            expected,
            schedule_version: self.schedule_state.active.version,
        })
    }

    pub fn authenticate_prepared(
        prepared: PreparedMigrationBlock,
    ) -> Result<AuthenticatedMigrationBlock, ChainError> {
        let signer = prepared
            .block
            .signed_block_header
            .signature
            .recover_public_key(&prepared.digest)?;
        if signer != prepared.expected {
            return Err(ChainError::BlockError(format!(
                "block signature recovered {signer}, expected {} for producer {} in schedule version {}",
                prepared.expected,
                prepared.block.signed_block_header.header.producer,
                prepared.schedule_version
            )));
        }
        Ok(AuthenticatedMigrationBlock {
            block: prepared.block,
            signer,
            packed: prepared.packed,
        })
    }

    pub fn authenticate(
        &mut self,
        block: SignedBlock,
    ) -> Result<AuthenticatedMigrationBlock, ChainError> {
        Self::authenticate_prepared(self.prepare(block)?)
    }
}

/// Whether the transactions in a block still need their signatures and
/// authorities checked.
///
/// This is deliberately a separate decision from explicit CPU/NET billing.
/// Conflating the two is how the authority check came to be skipped for
/// first-time verification of a peer's block: `execute_block` always bills
/// explicitly, so keying the check off `explicit_billed.is_none()` disabled it
/// everywhere. Nothing downstream re-checks signatures — `require_authorization`
/// only scans the *declared* authorization list — so any producer could have
/// forged a transaction from any account and every validator would have accepted
/// it after re-deriving matching merkle roots.
///
/// Antelope permits skipping this (`light_validation_allowed`) only for a block
/// already known validated or irreversible on *this* node, never for a block
/// arriving from a peer for the first time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationCheck {
    /// Recover the signatures and check them against the referenced authorities.
    /// Required for any block whose transactions this node has not already
    /// authenticated itself.
    Required,
    /// Skip the check because this exact block already passed `verify_block`
    /// here. Only sound for blocks drawn from `verified_blocks`.
    AlreadyValidated,
}

/// How transaction resource receipts are handled while executing a block.
///
/// This is deliberately independent of [`AuthorizationCheck`]. A peer's block
/// needs both full authorization checks and deterministic CPU/NET remeasurement;
/// a block already validated by this node may use its committed receipts while
/// rebuilding speculative state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockResourceMode {
    /// Remeasure CPU/NET, enforce the objective quotas, and require every result
    /// to match the producer's receipt exactly. Used for first-time validation.
    ValidateReceipts,
    /// Bill the committed receipt values for a block already fully validated on
    /// this node. This is the trusted replay/light-validation path only.
    ReplayValidatedReceipts,
    /// Replay the legacy Leap fixture format, whose historical execution billed
    /// only the first transaction authorizer regardless of protocol features.
    ReplayHistoricalReceipts,
}

/// A transaction rejected during local block construction. This is local
/// execution feedback and is not part of the block or consensus state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionExecutionFailure {
    pub id: Id,
    pub error: String,
}

/// The block candidate and any transactions the local producer dropped while
/// executing its detached mempool batch.
#[derive(Debug, Clone)]
pub struct BlockBuildOutcome {
    pub block: SignedBlock,
    pub failed_transactions: Vec<TransactionExecutionFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionResourceMode {
    /// Locally produced/admitted transaction: measure resources and retain the
    /// node-local wall-clock watchdog.
    Measure,
    /// Speculative execution at push: measure exactly as block production
    /// would, but do not retain a subjective bill or any state when it fails.
    Preflight,
    /// First-time block validation: deterministically measure resources without
    /// a subjective wall-clock rejection, then compare with the block receipt.
    ValidateReceipt { cpu_us: u32, net_words: u32 },
    /// Trusted replay: use the receipt that this node validated previously.
    ReplayReceipt {
        cpu_us: u32,
        net_words: u32,
        bill_first_authorizer: bool,
    },
}

pub struct Controller {
    /// The node's own id as the host reports it at initialization, kept only to
    /// tell this node's checkpoint schedule from the others'.
    node_identity: Vec<u8>,
    wasm_runtime: WasmRuntime,
    last_accepted_block: SignedBlock,
    last_accepted_block_id: Id,
    preferred_id: Id,
    db: Database,
    verified_blocks: HashMap<Id, SignedBlock>,
    /// Transaction-signing and Antelope chain id. For ordinary chains this
    /// remains the host-provided id; a migration genesis may pin an override.
    chain_id: Id,
    /// Host-assigned MetalGo subnet id, kept separately because the migration
    /// confirmation binds it even when wallets sign against a pinned chain id.
    platform_chain_id: Id,
    // The genesis-derived chain id (`sha256(pack(genesis))`), used by the
    // `global_property` state-history record.
    genesis_chain_id: Id,
    state: vm::State,

    block_log: Option<StateHistoryLog>,
    trace_log: Option<StateHistoryLog>,
    chain_state_log: Option<StateHistoryLog>,
    /// The checksum lines the last start-up logged, so tests can see them
    /// without capturing the process-wide logger.
    #[cfg(test)]
    checksum_startup_lines: Vec<(spdlog::Level, String)>,
    /// An accepted block whose block-log append reached disk but whose Arena WAL
    /// frame did not. After rebuilding the controller at the durable revision,
    /// live initialization independently verifies and executes this block.
    pending_accepted_recovery: Option<SignedBlock>,
    node_config: Option<NodeConfig>,
    // Set when a refused migration boot discarded the arena it was about to
    // run on. `shutdown` must then not close (and so re-persist) the database,
    // or the discarded state would be written straight back to disk.
    state_discarded: bool,

    // Consensus-critical upgrade schedule supplied in `upgrade_bytes` at VM
    // initialization. MetalGo sources it from each node's chain configuration,
    // so operators must keep the schedule identical across validators and
    // restarts. See `docs/protocol-features.md` section 5.
    protocol_upgrade_schedule: ProtocolUpgradeSchedule,

    // The data directory the database and logs live in. Retained so state-sync
    // accept can persist the synced producer schedule beside them.
    db_path: Option<String>,

    // Active block producers and their signing keys. A block validates only if
    // signed by the key its producer holds here on non-migration chains, or by
    // `validator_schedule` when `validator_signing_decoupled` is true (imported
    // chains running on Avalanche consensus where DPoS elections no longer
    // control block signing). Seeded from genesis, changed by a block whose
    // header carries `new_producers`, and reconstructed from the block log on
    // restart — it is never read from an out-of-band source.
    active_schedule: ProducerSchedule,

    // A schedule carried by `new_producers` is pending until a later header's
    // `schedule_version` promotes it. Keeping it separate prevents the proposal
    // and pending phases from changing block authorization prematurely.
    pending_schedule: Option<ProducerSchedule>,

    /// Fixed Avalanche/MetalGo validator block-signing schedule for imported
    /// migration chains (#122). When `validator_signing_decoupled` is true,
    /// block production and verification authenticate signatures against this
    /// schedule while `active_schedule` / `pending_schedule` continue tracking
    /// in-VM DPoS elections (`eosio.prods`, rewards, `get_producer_schedule`).
    validator_schedule: ProducerSchedule,

    /// Whether block signing/verification is decoupled from in-VM DPoS
    /// elections (`set_proposed_producers`). Enabled on imported migration
    /// chains that run on Avalanche consensus (not Antelope historical replay).
    validator_signing_decoupled: bool,

    /// Sealed-start activation gate (#113) when the migration genesis commits
    /// `activation_signers` and `activation_threshold`.
    migration_activation_gate: Option<MigrationActivationGate>,

    // Antelope header-signing state at `last_accepted_block_id`. Canonical XPR
    // signatures commit to this state in addition to the packed header.
    header_signing_state: HeaderSigningState,

    // Schedule in force for the block currently executing. Contracts read this
    // through get_active_producers/set_proposed_producers.
    block_active_schedule: ProducerSchedule,

    // Pending schedule visible while the current block executes. It is not
    // returned by get_active_producers, but Leap bases the next proposed version
    // and equality check on it when present.
    block_pending_schedule: Option<ProducerSchedule>,

    // The chain of blocks that have been executed (during build or verify) but
    // not yet accepted, ordered oldest first. Their state is materialized on the
    // live database as a stack of arena undo sessions on top of
    // `last_accepted_block_id`: `pending_chain[0].parent == last_accepted_block_id`
    // and `pending_chain[i].parent == pending_chain[i-1].id`. Retaining these lets
    // `replay_accepted_state_to` reuse an already-executed prefix instead of
    // re-running every unaccepted ancestor, and lets `accept_block` commit the
    // front block without re-executing it.
    pending_chain: Vec<PendingBlock>,

    // Count of `execute_block` invocations, for measuring how much re-execution
    // the pending-chain reuse actually avoids. Not consensus state.
    blocks_executed: u64,

    // Local-only CPU/NET retained for transactions whose consensus state was
    // rolled back after an execution failure.
    subjective_billing: SharedSubjectiveBilling,

    // `(producer, signer)` pairs already reported as a duplicate producer name,
    // so a misconfigured fleet logs the error once per offending pair instead of
    // on every peer block it verifies. Not consensus state.
    logged_duplicate_producers: HashSet<(Name, PublicKey)>,
}

/// Sealed-start activation gate state derived from the migration genesis and
/// checkpoint at H (#113).
#[derive(Clone, Debug)]
struct MigrationActivationGate {
    ceremony_chain_id: [u8; 32],
    halt_height: u32,
    halt_block_id: [u8; 32],
    checkpoint_sha256: [u8; 32],
    checkpoint_state_root: [u8; 32],
    signers: Vec<K1PublicKey>,
    threshold: u32,
    certificate_path: Option<String>,
}

impl MigrationActivationGate {
    fn verify_certificate(&self, cert: &MigrationActivationCertificate) -> Result<(), ChainError> {
        cert.verify(
            &self.ceremony_chain_id,
            self.halt_height,
            &self.halt_block_id,
            &self.checkpoint_state_root,
            &self.checkpoint_sha256,
            &self.signers,
            self.threshold,
        )
    }

    fn load_configured_certificate(&self) -> Result<MigrationActivationCertificate, ChainError> {
        let path = self.certificate_path.as_deref().ok_or_else(|| {
            ChainError::BlockError(
                "migration chain is sealed awaiting activation COMMIT certificate (migration_activation_certificate is not configured)"
                    .into(),
            )
        })?;
        let meta = fs::metadata(path).map_err(|error| {
            ChainError::BlockError(format!(
                "migration chain is sealed awaiting activation COMMIT certificate at {path}: {error}"
            ))
        })?;
        if meta.len() > pulsevm_chain_types::MAX_ACTIVATION_CERT_BYTES as u64 {
            return Err(ChainError::BlockError(format!(
                "migration activation certificate {path} is {} bytes, over {} byte limit",
                meta.len(),
                pulsevm_chain_types::MAX_ACTIVATION_CERT_BYTES
            )));
        }
        let bytes = fs::read(path).map_err(|error| {
            ChainError::BlockError(format!(
                "cannot read migration activation certificate {path}: {error}"
            ))
        })?;
        let cert: MigrationActivationCertificate =
            serde_json::from_slice(&bytes).map_err(|error| {
                ChainError::BlockError(format!(
                    "invalid migration activation certificate JSON at {path}: {error}"
                ))
            })?;
        self.verify_certificate(&cert)?;
        Ok(cert)
    }
}

/// Shared handle allowing `MempoolAdmissionState` and `BlockTimer` to check
/// whether the chain is still sealed at H awaiting an activation COMMIT
/// certificate (#113) without taking the controller write lock.
#[derive(Clone, Default)]
pub struct SealedStartGateHandle {
    gate: Option<MigrationActivationGate>,
    db: Database,
}

impl SealedStartGateHandle {
    /// Returns `Ok(())` when transaction admission and block building may
    /// proceed, or `Err(ChainError::TransactionError(...))` while sealed at H.
    pub fn ensure_unsealed_for_admission(&self) -> Result<(), ChainError> {
        let Some(gate) = &self.gate else {
            return Ok(());
        };
        if self.db.revision() > i64::from(gate.halt_height) {
            return Ok(());
        }
        if gate.load_configured_certificate().is_ok() {
            return Ok(());
        }
        Err(ChainError::TransactionError(format!(
            "migration chain is sealed at height {} awaiting activation COMMIT certificate",
            gate.halt_height
        )))
    }

    pub fn is_sealed(&self) -> bool {
        self.ensure_unsealed_for_admission().is_err()
    }
}

/// Read-only state required for mempool admission. See
/// `docs/mempool-admission.md` §2–4 for its shared-live-state semantics.
/// The database handle is
/// internally synchronized, so this can validate advisory admission checks
/// without taking the controller lock while a producer is executing a block.
/// It intentionally observes the live state rather than a consensus snapshot:
/// admission has no state effect and transactions are still executed and
/// validated against the selected block state before inclusion.
#[derive(Clone)]
pub struct MempoolAdmissionState {
    db: Database,
    chain_id: Id,
    protocol_upgrade_schedule: ProtocolUpgradeSchedule,
    /// The controller's own ledger, so admission applies the same node-local
    /// bill execution subtracts from the payer.
    subjective_billing: SharedSubjectiveBilling,
    /// Sealed-start activation gate (#113): refuses transaction admission while
    /// the chain sits at H without a valid COMMIT certificate.
    sealed_gate: SealedStartGateHandle,
}

/// Bound native verification work before recovering any transaction key.
fn check_ml_dsa_signature_budget(
    transaction: &SignedTransaction,
    max_cpu: u32,
    protocol: ProtocolExecutionContext,
) -> Result<u64, ChainError> {
    let cpu = transaction.ml_dsa_cpu_usage()?;
    let header_limit = transaction.transaction().header.max_cpu_usage();
    let limit = if header_limit == 0 {
        u64::from(max_cpu)
    } else {
        let header_limit = header_cpu_limit_points(protocol, header_limit)?;
        u64::from(max_cpu).min(u64::try_from(header_limit).map_err(|_| {
            ChainError::TransactionError("transaction CPU header limit is negative".into())
        })?)
    };
    if cpu > limit {
        return Err(ChainError::TransactionError(
            "ML-DSA signature verification exceeds transaction CPU limit".into(),
        ));
    }
    Ok(cpu)
}

impl MempoolAdmissionState {
    pub fn validate_transaction(
        &self,
        packed_transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
    ) -> Result<(), ChainError> {
        self.validate_transaction_with_pending(packed_transaction, pending_block_timestamp, None)
    }

    pub fn validate_transaction_with_pending(
        &self,
        packed_transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        pending_payer_usages: Option<&BTreeMap<u64, crate::chain::mempool::PendingPayerUsage>>,
    ) -> Result<(), ChainError> {
        self.sealed_gate.ensure_unsealed_for_admission()?;
        let signed_transaction = packed_transaction.get_signed_transaction();
        let transaction = signed_transaction.transaction();

        let accepted_height = u32::try_from(self.db.revision()).map_err(|_| {
            ChainError::InternalError(format!(
                "database revision {} cannot be used as an accepted block height",
                self.db.revision()
            ))
        })?;
        let next_block_height = accepted_height
            .checked_add(1)
            .ok_or_else(|| ChainError::InternalError("accepted block height overflow".into()))?;
        let protocol_context = self
            .protocol_upgrade_schedule
            .execution_context(next_block_height)
            .map_err(|e| ChainError::BlockError(e.to_string()))?;

        transaction.validate(pending_block_timestamp)?;
        signed_transaction.check_signature_protocol(protocol_context)?;
        check_ml_dsa_signature_budget(
            &signed_transaction,
            self.db.chain_config()?.max_transaction_cpu_usage,
            protocol_context,
        )?;

        let expiration: TimePoint = transaction.header.expiration().into();
        let pending: TimePoint = (*pending_block_timestamp).into();
        let max_lifetime = self.db.chain_config()?.max_transaction_lifetime;
        if expiration < pending {
            return Err(ChainError::ExpiredTransaction("transaction expired".into()));
        }
        if expiration > pending + seconds(max_lifetime as i64) {
            return Err(ChainError::TxExpTooFar(
                "transaction has too long lifetime".into(),
            ));
        }

        let mut has_authorization = false;
        for action in &transaction.context_free_actions {
            if !self.db.is_account(action.account.as_u64())? {
                return Err(ChainError::TransactionError(format!(
                    "context free action {} references non-existent account {}",
                    action.name(),
                    action.account()
                )));
            }
            if !action.authorization.is_empty() {
                return Err(ChainError::TransactionError(
                    "context-free actions cannot have authorizations".into(),
                ));
            }
        }
        for action in &transaction.actions {
            if !self.db.is_account(action.account.as_u64())? {
                return Err(ChainError::TransactionError(format!(
                    "action {} references non-existent account {}",
                    action.name(),
                    action.account()
                )));
            }
            for authorization in action.authorization() {
                has_authorization = true;
                if !self.db.is_account(authorization.actor())? {
                    return Err(ChainError::TransactionError(format!(
                        "action's authorizing actor '{}' does not exist",
                        Name::new(authorization.actor)
                    )));
                }
                if AuthorizationManager::find_permission(&self.db.read()?, authorization)?.is_none()
                {
                    return Err(ChainError::TransactionError(format!(
                        "action's authorizations include a non-existent permission: {}",
                        authorization,
                    )));
                }
            }
        }
        if !has_authorization {
            return Err(ChainError::TransactionError(
                "transaction must have at least one authorization".into(),
            ));
        }

        // Cheap DB reads before the expensive signature recovery: a payer that
        // cannot afford the transaction is refused here instead of occupying a
        // mempool slot and a block builder's time before failing the same
        // objective checks at execution.
        Self::check_payer_resource_window(
            &self.db,
            &self.subjective_billing,
            pending_block_timestamp,
            packed_transaction,
            transaction,
            pending_payer_usages,
        )?;

        if self
            .db
            .is_known_unexpired_transaction(&packed_transaction.id().0.0)?
        {
            return Err(ChainError::DuplicateTransaction("duplicate tx".into()));
        }

        AuthorizationManager::check_authorization(
            &self.db,
            &transaction.actions,
            &signed_transaction
                .recovered_authority_keys_with_protocol(&self.chain_id, protocol_context)?,
            &BTreeSet::new(),
            seconds(transaction.header.delay_sec.into()),
            &BTreeSet::new(),
        )
    }

    /// Node-local, non-consensus pre-check of the objective resource limits the
    /// transaction will face at execution: billed authorizers must be able to
    /// pay at least `min_transaction_cpu_usage` of CPU and the transaction's own
    /// NET, taking into account both node-local subjective bills and any
    /// already-queued mempool transactions for every billed authorizer. Unlimited
    /// accounts (limit `-1`) and greylisting are handled as at execution.
    fn check_payer_resource_window(
        db: &Database,
        subjective_billing: &SharedSubjectiveBilling,
        pending_block_timestamp: &BlockTimestamp,
        packed_transaction: &PackedTransaction,
        transaction: &Transaction,
        pending_payer_usages: Option<&BTreeMap<u64, crate::chain::mempool::PendingPayerUsage>>,
    ) -> Result<(), ChainError> {
        let Some(first_authorizer) = transaction.first_authorizer() else {
            return Ok(());
        };
        let chain_config = db.chain_config()?;
        let only_bill_first = db.protocol_feature_activated(
            crate::chain::transaction_context::ONLY_BILL_FIRST_AUTHORIZER_FEATURE_DIGEST,
        );
        let mut billed_accounts: BTreeSet<Name> = BTreeSet::new();
        if only_bill_first {
            billed_accounts.insert(Name::new(first_authorizer));
        } else {
            for action in &transaction.actions {
                for auth in action.authorization() {
                    billed_accounts.insert(Name::new(auth.actor()));
                }
            }
        }

        let min_cpu = chain_config.min_transaction_cpu_usage as u64;
        let discount_prunable = |mut prunable: u64| -> u64 {
            if chain_config.context_free_discount_net_usage_den > 0
                && chain_config.context_free_discount_net_usage_num
                    < chain_config.context_free_discount_net_usage_den
            {
                let num = chain_config.context_free_discount_net_usage_num as u64;
                let den = chain_config.context_free_discount_net_usage_den as u64;
                prunable = (prunable * num + den - 1) / den;
            }
            prunable
        };

        // The same initial NET estimate `init_for_input_trx` bills.
        let unprunable = packed_transaction.get_unprunable_size()?;
        let prunable = discount_prunable(packed_transaction.get_prunable_size()?);
        let net_usage = chain_config.base_per_transaction_net_usage as u64 + unprunable + prunable;
        let net_usage = ((net_usage + 7) / 8) * 8;

        let cpu_window = db.get_account_cpu_usage_average_window()?;
        let net_window = db.get_account_net_usage_average_window()?;

        for payer in billed_accounts {
            // Execution subtracts the node-local bill that this payer's earlier
            // failed transactions left behind (`TransactionContext::
            // set_subjective_bill`), so the budget it enforces is the available
            // CPU minus that bill. Check the same figure here.
            let bill = subjective_billing.get_bill(
                payer.as_u64(),
                pending_block_timestamp.slot(),
                cpu_window,
                net_window,
            );
            let billed_note = |bill: u64| {
                if bill > 0 {
                    format!(" (after a node-local bill of {bill} from earlier failed transactions)")
                } else {
                    String::new()
                }
            };

            let (pending_cpu, pending_net) = if let Some(pending) =
                pending_payer_usages.and_then(|usages| usages.get(&payer.as_u64()))
                && pending.tx_count > 0
            {
                let p_cpu = pending.queued_cpu_points(min_cpu);
                let p_net = (pending.tx_count as u64)
                    .saturating_mul(chain_config.base_per_transaction_net_usage as u64)
                    .saturating_add(pending.unprunable_bytes)
                    .saturating_add(discount_prunable(pending.prunable_bytes));
                (p_cpu, p_net)
            } else {
                (0, 0)
            };

            let (cpu_limit, _) = ResourceLimitsManager::get_account_cpu_limit(
                db,
                &payer,
                Some(MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
            )?;
            let cpu_available = (cpu_limit as u64)
                .saturating_sub(bill.cpu)
                .saturating_sub(pending_cpu);
            if cpu_limit >= 0 && cpu_available < min_cpu {
                return Err(ChainError::TxCpuUsageExceeded(format!(
                    "payer {} cannot afford the transaction: available CPU {}{} is below the {} minimum",
                    payer,
                    cpu_available,
                    billed_note(bill.cpu),
                    min_cpu
                )));
            }

            let (net_limit, _) = ResourceLimitsManager::get_account_net_limit(
                db,
                &payer,
                Some(MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
            )?;
            let net_available = (net_limit as u64)
                .saturating_sub(bill.net)
                .saturating_sub(pending_net);
            if net_limit >= 0 && net_available < net_usage {
                return Err(ChainError::TxNetUsageExceeded(format!(
                    "payer {} cannot afford the transaction: available NET {}{} is below its {} bytes",
                    payer,
                    net_available,
                    billed_note(bill.net),
                    net_usage
                )));
            }
        }
        Ok(())
    }
}

struct PendingBlock {
    id: Id,
    // Parent block id. For the front of the chain this equals the last accepted
    // block; for later entries it is the previous entry's id.
    #[allow(dead_code)] // Asserted by pending-chain invariant tests.
    parent: Id,
    // The block's mutations live on the arena's undo stack (an
    // `arena_start_undo_session` was opened when this entry was pushed). Accepting
    // the block commits that level; unwinding past it undoes it.
    // Transaction traces produced during execution, needed by `store_traces` at
    // accept time. Retaining them avoids recomputing via a second execution.
    traces: Vec<TransactionTrace>,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // The pending blocks form the arena's undo stack and must be released in
        // reverse (LIFO) order, undoing each speculative level from the tip down.
        while self.pending_chain.pop().is_some() {
            self.db.arena_undo();
        }
    }
}

#[derive(Debug)]
pub enum ControllerError {
    GenesisError(String),
}

impl fmt::Display for ControllerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControllerError::GenesisError(msg) => write!(f, "Genesis error: {}", msg),
        }
    }
}

/// An Avalanche state summary: a commitment the engine agrees on (`id`, a hash
/// of the accepted block, canonical state root, active schedule, and protocol
/// schedule) plus small `bytes` describing what to fetch. The physical snapshot
/// payload itself is downloaded separately over AppRequest (see
/// `crate::chain::state_sync`).
pub struct StateSummary {
    pub id: Id,
    pub height: u64,
    pub bytes: Vec<u8>,
}

/// The producer schedule in force at a synced snapshot, persisted beside the
/// logs so a restart-after-sync can recover it (see `apply_state_snapshot`).
const SYNCED_SCHEDULE_FILE: &str = "synced_schedule.bin";
const SYNCED_SCHEDULE_MAGIC: &[u8; 8] = b"PVMSCH01";

/// Authenticated header state at the durable Arena revision. Bulk migration
/// checkpoints write this tiny sidecar after the Arena itself is durable. A
/// matching sidecar avoids decoding the complete accepted block log merely to
/// reconstruct the producer schedule and incremental block-merkle frontier.
const MIGRATION_HEADER_STATE_FILE: &str = "migration_header_state.bin";
const MIGRATION_HEADER_STATE_MAGIC: &[u8; 8] = b"PVMHDR01";
const MAX_MIGRATION_HEADER_NODES: usize = u64::BITS as usize;

struct MigrationHeaderState {
    revision: u32,
    block_id: Id,
    schedule_state: ProducerScheduleState,
    signing_state: HeaderSigningState,
}

/// Durable poison marker for the multi-file state-sync publication window.
/// Its presence makes startup fail closed; successful application removes it
/// only after the arena, logs, producer schedule, and in-memory head agree.
const STATE_SYNC_INSTALL_MARKER_FILE: &str = "state_sync_installing";
const STATE_SYNC_INSTALL_MARKER_MAGIC: &[u8; 8] = b"PVMSYN01";
const MISSING_CHECKPOINT_MARKER_FILE: &str = "checkpoint_missing_recovery";

fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn encode_migration_header_state(state: &MigrationHeaderState) -> Result<Vec<u8>, ChainError> {
    let active = state.schedule_state.active.pack().map_err(|error| {
        ChainError::SerializationError(format!("pack migration active schedule: {error}"))
    })?;
    let pending = state
        .schedule_state
        .pending
        .as_ref()
        .map(|schedule| {
            schedule.pack().map_err(|error| {
                ChainError::SerializationError(format!("pack migration pending schedule: {error}"))
            })
        })
        .transpose()?;
    let active_len = u32::try_from(active.len())
        .map_err(|_| ChainError::InternalError("migration active schedule is too large".into()))?;
    let pending_len = pending
        .as_ref()
        .map(|packed| {
            u32::try_from(packed.len()).map_err(|_| {
                ChainError::InternalError("migration pending schedule is too large".into())
            })
        })
        .transpose()?;
    let node_len = u8::try_from(state.signing_state.blockroot_merkle.active_nodes.len())
        .map_err(|_| ChainError::InternalError("migration merkle frontier is too deep".into()))?;

    let mut bytes = Vec::with_capacity(
        8 + 4
            + 32
            + 4
            + active.len()
            + 4
            + pending.as_ref().map_or(0, Vec::len)
            + 8
            + 1
            + usize::from(node_len) * 32
            + 32
            + 32,
    );
    bytes.extend_from_slice(MIGRATION_HEADER_STATE_MAGIC);
    bytes.extend_from_slice(&state.revision.to_le_bytes());
    bytes.extend_from_slice(state.block_id.as_bytes());
    bytes.extend_from_slice(&active_len.to_le_bytes());
    bytes.extend_from_slice(&active);
    bytes.extend_from_slice(&pending_len.unwrap_or(u32::MAX).to_le_bytes());
    if let Some(pending) = pending {
        bytes.extend_from_slice(&pending);
    }
    bytes.extend_from_slice(
        &state
            .signing_state
            .blockroot_merkle
            .node_count
            .to_le_bytes(),
    );
    bytes.push(node_len);
    for node in &state.signing_state.blockroot_merkle.active_nodes {
        bytes.extend_from_slice(node.as_bytes());
    }
    bytes.extend_from_slice(state.signing_state.pending_schedule_hash.as_bytes());
    let checksum = Digest::hash(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    Ok(bytes)
}

fn decode_migration_header_state(bytes: &[u8]) -> Result<MigrationHeaderState, ChainError> {
    fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], ChainError> {
        let end = pos.checked_add(len).ok_or_else(|| {
            ChainError::DatabaseError("migration header state length overflow".into())
        })?;
        let value = bytes.get(*pos..end).ok_or_else(|| {
            ChainError::DatabaseError("migration header state is truncated".into())
        })?;
        *pos = end;
        Ok(value)
    }

    if bytes.len() < 8 + 4 + 32 + 4 + 4 + 8 + 1 + 32 + 32
        || &bytes[..8] != MIGRATION_HEADER_STATE_MAGIC
    {
        return Err(ChainError::DatabaseError(
            "migration header state has an invalid header".into(),
        ));
    }
    let payload_len = bytes.len() - 32;
    if Digest::hash(&bytes[..payload_len]).as_bytes() != &bytes[payload_len..] {
        return Err(ChainError::DatabaseError(
            "migration header state failed its checksum".into(),
        ));
    }

    let mut pos = 8;
    let revision = u32::from_le_bytes(take(bytes, &mut pos, 4)?.try_into().unwrap());
    let block_id = Id::new(take(bytes, &mut pos, 32)?.try_into().unwrap());
    let active_len = u32::from_le_bytes(take(bytes, &mut pos, 4)?.try_into().unwrap()) as usize;
    let active =
        ProducerSchedule::read_bounded(take(bytes, &mut pos, active_len)?).map_err(|error| {
            ChainError::DatabaseError(format!(
                "decode migration active producer schedule: {error}"
            ))
        })?;
    let pending_len = u32::from_le_bytes(take(bytes, &mut pos, 4)?.try_into().unwrap());
    let pending = if pending_len == u32::MAX {
        None
    } else {
        Some(
            ProducerSchedule::read_bounded(take(bytes, &mut pos, pending_len as usize)?).map_err(
                |error| {
                    ChainError::DatabaseError(format!(
                        "decode migration pending producer schedule: {error}"
                    ))
                },
            )?,
        )
    };
    let node_count = u64::from_le_bytes(take(bytes, &mut pos, 8)?.try_into().unwrap());
    let frontier_len = usize::from(take(bytes, &mut pos, 1)?[0]);
    if frontier_len > MAX_MIGRATION_HEADER_NODES {
        return Err(ChainError::DatabaseError(format!(
            "migration merkle frontier has {frontier_len} nodes"
        )));
    }
    let mut active_nodes = Vec::with_capacity(frontier_len);
    for _ in 0..frontier_len {
        active_nodes.push(Digest(take(bytes, &mut pos, 32)?.try_into().unwrap()));
    }
    let pending_schedule_hash = Digest(take(bytes, &mut pos, 32)?.try_into().unwrap());
    if pos != payload_len {
        return Err(ChainError::DatabaseError(format!(
            "migration header state has {} trailing payload bytes",
            payload_len - pos
        )));
    }
    if node_count != u64::from(revision) {
        return Err(ChainError::DatabaseError(format!(
            "migration merkle contains {node_count} blocks at revision {revision}"
        )));
    }

    Ok(MigrationHeaderState {
        revision,
        block_id,
        schedule_state: ProducerScheduleState { active, pending },
        signing_state: HeaderSigningState {
            blockroot_merkle: IncrementalBlockMerkle {
                active_nodes,
                node_count,
            },
            pending_schedule_hash,
        },
    })
}

/// Every deferred row in the restored checkpoint must decode and must hash to its
/// own id. The node runs this at restore; the offline verifier runs the same
/// function, so a bundle it passes is not one the node refuses for this.
pub fn verify_restored_deferred_rows(db: &Database) -> Result<(), String> {
    for deferred in db.arena_deferred_transactions() {
        let transaction =
            PackedTransaction::from_deferred_transaction_bytes(Bytes::from(deferred.packed_trx))
                .map_err(|error| {
                    format!(
                        "migration deferred transaction {} cannot be decoded: {error}",
                        hex::encode(deferred.trx_id)
                    )
                })?;
        if transaction.id().as_bytes() != deferred.trx_id {
            return Err(format!(
                "migration deferred transaction {} does not match its packed bytes",
                hex::encode(deferred.trx_id)
            ));
        }
    }
    Ok(())
}

/// The input-transaction dedupe rows the restored checkpoint holds must be the
/// number the manifest commits to.
pub fn verify_restored_input_transactions(
    db: &Database,
    manifest: &MigrationManifest,
) -> Result<(), String> {
    let imported = db.arena_transaction_count() as u64;
    if imported != manifest.import_summary.input_transactions {
        return Err(format!(
            "migration checkpoint contains {imported} input-transaction dedupe rows but manifest commits to {}",
            manifest.import_summary.input_transactions
        ));
    }
    Ok(())
}

/// The attached source block must decode with nothing left over, hash to the
/// manifest's source block id, sit at the checkpoint's height, carry no block
/// extensions, and have the transaction root its header claims. The node and the
/// offline verifier both call this.
pub fn verify_migration_source_block(manifest: &MigrationManifest) -> Result<(), String> {
    Controller::migration_source_block(manifest)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Whether the checks that read the migration checkpoint's own rows out of the
/// arena (the source schedule binding, the memo accounts) apply on this start. They
/// do while the arena is exactly the checkpoint; once the chain has advanced it is
/// live state, and refusing to start because contract-owned rows changed would tie
/// every restart to mutable data.
fn checkpoint_state_checks_apply(arena_revision: i64, checkpoint_revision: i64) -> bool {
    arena_revision == checkpoint_revision
}

/// Why a block log entry is not the block the log says it is, or the block.
fn decode_logged_block(bytes: &[u8], height: u32, recorded_id: &Id) -> Result<SignedBlock, String> {
    let mut position = 0;
    let block = SignedBlock::read(bytes, &mut position)
        .map_err(|error| format!("it does not decode ({error})"))?;
    if position != bytes.len() {
        return Err(format!("{} bytes follow the block", bytes.len() - position));
    }
    if block.block_num() != height {
        return Err(format!("it holds block {}", block.block_num()));
    }
    if !block.block_extensions.is_empty() {
        return Err("it contains unsupported block extensions".to_string());
    }
    let id = block
        .id()
        .map_err(|error| format!("it has no id ({error})"))?;
    if &id != recorded_id {
        return Err("its id differs from the id the log recorded for it".to_string());
    }
    let mut digests = VecDeque::with_capacity(block.transactions.len());
    for receipt in &block.transactions {
        digests.push_back(
            receipt
                .digest()
                .map_err(|error| format!("a transaction receipt cannot be hashed ({error})"))?,
        );
    }
    if merkle(&mut digests) != block.signed_block_header.header.transaction_mroot {
        return Err("its transactions do not match the root in its header".to_string());
    }
    Ok(block)
}

/// A state summary staged for building: the state of one accepted block, copied
/// out of the database, and what the summary says about that block. Making it needs
/// the controller (it copies the state); [`StagedSummary::build`] does not, so the
/// caller releases the controller and builds it on a worker thread.
pub struct StagedSummary {
    job: pulsevm_database::SnapshotJob,
    pending: PendingSummary,
}

/// What the summary for a snapshot says, captured when the state was copied: the
/// block it was taken at, not whatever the tip is by the time it is built.
struct PendingSummary {
    height: u32,
    block: SignedBlock,
    schedule: ProducerSchedule,
    protocol_commitment: crate::chain::protocol_features::ProtocolScheduleCommitment,
}

/// A built summary, ready to be kept on disk and offered (see
/// [`crate::chain::summary_store::SummaryStore`]).
pub struct BuiltSummary {
    pub height: u64,
    pub id: Id,
    /// The summary as sent to a peer.
    pub bytes: Vec<u8>,
    /// The hash of `envelope`, which the summary commits to.
    pub hash: [u8; 32],
    /// Merkle root over `chunk_merkle_leaves`, which the summary also commits
    /// to: lets a downloader authenticate each chunk as it arrives instead of
    /// only the whole envelope at the end.
    pub chunk_merkle_root: [u8; 32],
    /// One leaf hash per chunk of `envelope`, kept so the store can answer a
    /// chunk request with its Merkle proof without re-hashing the envelope.
    pub chunk_merkle_leaves: Vec<[u8; 32]>,
    pub state_root: [u8; 32],
    /// The snapshot envelope a peer downloads in chunks.
    pub envelope: Vec<u8>,
}

impl StagedSummary {
    pub fn height(&self) -> u64 {
        u64::from(self.pending.height)
    }

    /// Repack, hash and encode the copied state and describe it. Slow (seconds at
    /// mainnet size) and independent of the controller.
    pub fn build(self) -> Result<BuiltSummary, ChainError> {
        let StagedSummary { job, pending } = self;
        let built = job.build()?;
        BuiltSummary::new(
            &pending.block,
            &pending.schedule,
            pending.protocol_commitment,
            built.state_root,
            built.hash,
            built.envelope,
        )
    }
}

impl BuiltSummary {
    /// Describe `envelope` (whose hash is `hash`) as the snapshot of the state
    /// at `block`: its chunk commitment, the summary bytes peers vote on, and
    /// their id.
    pub fn new(
        block: &SignedBlock,
        schedule: &ProducerSchedule,
        protocol_commitment: crate::chain::protocol_features::ProtocolScheduleCommitment,
        state_root: [u8; 32],
        hash: [u8; 32],
        envelope: Vec<u8>,
    ) -> Result<Self, ChainError> {
        let chunk_merkle_leaves = state_sync::chunk_leaves(&envelope);
        let chunk_merkle_root = state_sync::chunk_merkle_root(&chunk_merkle_leaves);
        let summary = Controller::summary_from(
            block,
            schedule,
            protocol_commitment,
            state_root,
            envelope.len() as u64,
            &hash,
            &chunk_merkle_root,
        )?;
        Ok(BuiltSummary {
            height: summary.height,
            id: summary.id,
            bytes: summary.bytes,
            hash,
            chunk_merkle_root,
            chunk_merkle_leaves,
            state_root,
            envelope,
        })
    }
}

/// The log size at which this node writes a checkpoint instead: the configured
/// size plus up to as much again, chosen from the node's identity.
///
/// Every node's log starts empty at the same height after a cut and grows at the
/// same rate, so with one threshold they all fold on the same block. A fold
/// rewrites all of state (about 4 seconds at mainnet size), and a whole network
/// pausing for it at once is a stall. A fixed offset per node, rather than
/// randomness at fold time, keeps a node's own schedule predictable and the
/// spread permanent.
pub(crate) fn jittered_wal_threshold(
    base: u64,
    producer: &[u8],
    data_dir: &[u8],
    node_identity: &[u8],
) -> u64 {
    use sha2::{
        Digest,
        Sha256,
    };
    let mut hasher = Sha256::new();
    hasher.update(producer);
    hasher.update([0]);
    hasher.update(data_dir);
    hasher.update([0]);
    hasher.update(node_identity);
    let digest = hasher.finalize();
    let spread = u64::from(u16::from_le_bytes([digest[0], digest[1]]));
    base.saturating_add(((u128::from(base) * u128::from(spread)) / 65_536) as u64)
}

/// What a block producer should do about the clock before building.
#[derive(Debug, PartialEq, Eq)]
pub enum SlotPacing {
    /// The next slot has begun: build now.
    Ready,
    /// The next slot begins shortly: wait this long, then build.
    Wait(std::time::Duration),
    /// The next slot is further ahead than a build should wait. The chain's time
    /// has already run ahead of this node's clock.
    TooFarAhead { slots_ahead: u32 },
}

/// Decide whether a block for `next_slot` can be built at `now_micros`.
///
/// A block's timestamp is the later of the clock and one slot past its parent.
/// A builder asked for blocks faster than one per slot therefore stamps each one
/// a slot further ahead of the clock than the last, and verifiers refuse a block
/// more than `MAX_FUTURE_BLOCK_TIME_SLOTS` ahead of theirs: at about three blocks
/// a second the chain ran ten seconds ahead in a few minutes and split. Waiting
/// for the slot to arrive keeps timestamps at the clock, and a chain that has
/// already drifted catches up instead of running further ahead.
pub fn pace_block_build(next_slot: u32, now_micros: i64, max_wait_slots: u32) -> SlotPacing {
    const SLOT_MICROS: i64 = 500_000;
    let starts = BlockTimestamp::new(next_slot)
        .to_time_point()
        .time_since_epoch()
        .count();
    let early = starts.saturating_sub(now_micros);
    if early <= 0 {
        return SlotPacing::Ready;
    }
    let slots_ahead = u32::try_from((early + SLOT_MICROS - 1) / SLOT_MICROS).unwrap_or(u32::MAX);
    if slots_ahead > max_wait_slots {
        return SlotPacing::TooFarAhead { slots_ahead };
    }
    SlotPacing::Wait(std::time::Duration::from_micros(early as u64))
}

impl Controller {
    /// Record the id the host gave this node. It is the one input to the
    /// checkpoint stagger that is unique per node even when two hosts share a
    /// producer name and a data path, as the nodes of a migrated network do.
    pub fn set_node_identity(&mut self, node_id: &[u8]) {
        self.node_identity = node_id.to_vec();
    }

    pub fn new() -> Self {
        // Create a temporary database
        let wasm_runtime = WasmRuntime::new().unwrap();

        Controller {
            node_identity: Vec::new(),
            wasm_runtime,
            last_accepted_block: SignedBlock::default(),
            last_accepted_block_id: Id::default(),
            preferred_id: Id::default(),
            db: Database::default(),
            verified_blocks: HashMap::new(),
            chain_id: Id::default(),
            platform_chain_id: Id::default(),
            genesis_chain_id: Id::default(),
            state: vm::State::Unspecified,

            block_log: None,
            trace_log: None,
            chain_state_log: None,
            #[cfg(test)]
            checksum_startup_lines: Vec::new(),
            pending_accepted_recovery: None,
            node_config: None,
            state_discarded: false,
            protocol_upgrade_schedule: ProtocolUpgradeSchedule::default(),
            db_path: None,
            active_schedule: ProducerSchedule::default(),
            pending_schedule: None,
            validator_schedule: ProducerSchedule::default(),
            validator_signing_decoupled: false,
            migration_activation_gate: None,
            header_signing_state: HeaderSigningState::default(),
            block_active_schedule: ProducerSchedule::default(),
            block_pending_schedule: None,

            pending_chain: Vec::new(),
            blocks_executed: 0,
            subjective_billing: SharedSubjectiveBilling::default(),
            logged_duplicate_producers: HashSet::new(),
        }
    }

    // The id of the block whose state is currently live on the database: the tip
    // of the pending chain, or the last accepted block when the chain is empty.
    fn pending_tip_id(&self) -> Id {
        debug_assert!(
            self.pending_chain
                .first()
                .map(|pending| pending.parent == self.last_accepted_block_id)
                .unwrap_or(true),
            "pending chain must start at the last accepted block"
        );
        debug_assert!(
            self.pending_chain
                .windows(2)
                .all(|pair| pair[1].parent == pair[0].id),
            "pending chain must be parent-linked in order"
        );
        self.pending_chain
            .last()
            .map(|p| p.id)
            .unwrap_or(self.last_accepted_block_id)
    }

    // Undo and drop pending-chain entries from the tip down until only `len`
    // remain, restoring the live database to that prefix. Entries are undone in
    // reverse order to respect chainbase's LIFO undo stack.
    fn unwind_pending_to(&mut self, len: usize) -> Result<(), ChainError> {
        while self.pending_chain.len() > len {
            let _entry = self.pending_chain.pop().unwrap();
            self.db.arena_undo(); // pop the matching arena session
        }
        Ok(())
    }

    // Discard the whole pending chain, restoring the database to the last
    // accepted state. Paths that must execute against the plain accepted base
    // call this first.
    fn clear_pending(&mut self) -> Result<(), ChainError> {
        self.unwind_pending_to(0)
    }

    fn rollback_accept_logs(
        &self,
        block_checkpoint: &StateHistoryLogCheckpoint,
        trace_checkpoint: &StateHistoryLogCheckpoint,
        chain_state_checkpoint: &StateHistoryLogCheckpoint,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        let logs = [
            (
                "chain-state",
                self.chain_state_log.as_ref(),
                chain_state_checkpoint,
            ),
            ("trace", self.trace_log.as_ref(), trace_checkpoint),
            ("block", self.block_log.as_ref(), block_checkpoint),
        ];
        for (name, log, checkpoint) in logs {
            match log {
                Some(log) => {
                    if let Err(error) = log.rollback_to(checkpoint) {
                        errors.push(format!("{name} log rollback failed: {error}"));
                    }
                }
                None => errors.push(format!("{name} log disappeared during accept rollback")),
            }
        }
        errors
    }

    fn migration_source_block(
        manifest: &MigrationManifest,
    ) -> Result<Option<SignedBlock>, ChainError> {
        let Some(packed_hex) = manifest.source_block.as_deref() else {
            return Ok(None);
        };
        let packed = hex::decode(packed_hex).map_err(|error| {
            ChainError::GenesisError(format!(
                "migration manifest source_block is not hexadecimal: {error}"
            ))
        })?;
        let mut position = 0;
        let block = SignedBlock::read(&packed, &mut position).map_err(|error| {
            ChainError::GenesisError(format!(
                "migration manifest source_block cannot be decoded: {error}"
            ))
        })?;
        if position != packed.len() {
            return Err(ChainError::GenesisError(format!(
                "migration manifest source_block has {} trailing bytes",
                packed.len() - position
            )));
        }
        let block_id = block.id()?;
        if hex::encode(block_id.as_bytes()) != manifest.source_block_id {
            return Err(ChainError::GenesisError(format!(
                "migration source block id {block_id} does not match manifest {}",
                manifest.source_block_id
            )));
        }
        if i64::from(block.block_num()) != manifest.checkpoint_revision {
            return Err(ChainError::GenesisError(format!(
                "migration source block height {} does not match checkpoint revision {}",
                block.block_num(),
                manifest.checkpoint_revision
            )));
        }
        if !block.block_extensions.is_empty() {
            return Err(ChainError::GenesisError(
                "migration source block contains unsupported block extensions".into(),
            ));
        }
        let mut receipt_digests = VecDeque::with_capacity(block.transactions.len());
        for receipt in &block.transactions {
            receipt_digests.push_back(receipt.digest().map_err(|error| {
                ChainError::GenesisError(format!(
                    "migration source block transaction cannot be hashed: {error}"
                ))
            })?);
        }
        let transaction_mroot = merkle(&mut receipt_digests);
        if transaction_mroot != block.signed_block_header.header.transaction_mroot {
            return Err(ChainError::GenesisError(format!(
                "migration source block transaction root {} does not match header {}",
                transaction_mroot, block.signed_block_header.header.transaction_mroot
            )));
        }
        Ok(Some(block))
    }

    pub fn initialize(
        &mut self,
        chain_id: &Id,
        config_bytes: &Vec<u8>,
        genesis_bytes: &Vec<u8>,
        db_path: &str,
    ) -> Result<(), ChainError> {
        self.initialize_with_protocol_upgrades(chain_id, config_bytes, genesis_bytes, &[], db_path)
    }

    pub fn initialize_with_protocol_upgrades(
        &mut self,
        chain_id: &Id,
        config_bytes: &[u8],
        genesis_bytes: &[u8],
        upgrade_bytes: &[u8],
        db_path: &str,
    ) -> Result<(), ChainError> {
        // A migration restore installs the checkpoint on disk before the
        // checks that follow it (deferred inventory, pause window, schedule
        // binding) have run. If one of them refuses the boot, the restored
        // state must not survive: the next start would see a database past
        // the checkpoint revision, take the "reuse" branch, and skip the
        // checks that just failed. State this call created is discarded on
        // error; state that was already there is never touched.
        let state_file = Database::arena_state_file(std::path::Path::new(db_path));
        let existed = state_file.exists();
        self.state_discarded = false;
        let result = self.initialize_with_protocol_upgrades_inner(
            chain_id,
            config_bytes,
            genesis_bytes,
            upgrade_bytes,
            db_path,
        );
        if result.is_err() && !existed && state_file.exists() && self.restoring_migration() {
            self.discard_restored_state(&state_file);
        }
        result
    }

    /// Remove an arena a refused migration boot must not leave behind, and keep
    /// `shutdown` from writing it back. A failed removal is logged at error
    /// level: the next start would see that state, and the marker check (not
    /// this call) is what still refuses to reuse it unverified.
    fn discard_restored_state(&mut self, state_file: &std::path::Path) {
        self.state_discarded = true;
        match fs::remove_file(state_file) {
            Ok(()) => info!(
                "migration boot refused: discarded the restored state {}",
                state_file.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => error!(
                "migration boot refused and the restored state {} could not be discarded: {error}",
                state_file.display()
            ),
        }
    }

    /// How far behind a summary must put this node before it is state-synced
    /// rather than caught up block by block (see the setting).
    pub fn state_sync_min_blocks_behind(&self) -> u64 {
        self.node_config
            .as_ref()
            .map(|config| config.state_sync_min_blocks_behind)
            .unwrap_or(1024)
    }

    pub fn state_sync_enabled(&self) -> bool {
        self.node_config
            .as_ref()
            .is_none_or(|config| config.state_sync_enabled)
    }

    /// How often the producer's heartbeat asks for an empty block: the
    /// configured `empty_block_interval_ms` rounded up to whole slots, so a
    /// heartbeat never lands a slot short of what the builder requires.
    pub fn empty_block_interval(&self) -> std::time::Duration {
        let slots = self
            .node_config
            .as_ref()
            .map_or(10, |config| config.empty_block_interval_slots());
        std::time::Duration::from_millis(u64::from(slots) * 500)
    }

    /// How old the block the next build would sit on is, in whole slots the
    /// way `build_block` counts them, so the heartbeat can ask for an empty
    /// block exactly when the builder would take it. A couple of field reads
    /// and one map lookup: cheap enough to call every slot. `None` when the
    /// preferred block is unknown, where a build would fail anyway.
    pub fn preferred_head_age(&self) -> Option<std::time::Duration> {
        let parent = self.timestamp_for_parent(&self.preferred_id).ok()?;
        let now: BlockTimestamp = TimePoint::now().into();
        let slots = now.slot().saturating_sub(parent.slot());
        Some(std::time::Duration::from_millis(u64::from(slots) * 500))
    }

    /// Height of the block the next build would produce, for the block timer's
    /// retry-backoff check.
    pub fn next_block_height(&self) -> u32 {
        BlockHeader::num_from_id(&self.preferred_id).saturating_add(1)
    }

    pub fn block_production_enabled(&self) -> bool {
        self.node_config
            .as_ref()
            .is_none_or(|config| config.block_production_enabled)
    }

    fn restoring_migration(&self) -> bool {
        self.node_config
            .as_ref()
            .is_some_and(|config| config.migration_checkpoint.is_some())
    }

    fn validate_migration_artifact_paths(config: &NodeConfig) -> Result<(), ChainError> {
        for (label, path) in [
            ("checkpoint", config.migration_checkpoint.as_deref()),
            ("manifest", config.migration_manifest.as_deref()),
        ] {
            if let Some(path) = path {
                let metadata = fs::metadata(path).map_err(|error| {
                    ChainError::GenesisError(format!(
                        "migration {label} {path} is unavailable: {error}; refusing before moving existing node data"
                    ))
                })?;
                if !metadata.is_file() {
                    return Err(ChainError::GenesisError(format!(
                        "migration {label} {path} is not a regular file; refusing before moving existing node data"
                    )));
                }
            }
        }
        Ok(())
    }

    fn initialize_with_protocol_upgrades_inner(
        &mut self,
        chain_id: &Id,
        config_bytes: &[u8],
        genesis_bytes: &[u8],
        upgrade_bytes: &[u8],
        db_path: &str,
    ) -> Result<(), ChainError> {
        self.subjective_billing.clear();
        self.pending_accepted_recovery = None;
        info!("initializing controller with DB path: {}", db_path);
        self.protocol_upgrade_schedule = ProtocolUpgradeSchedule::from_upgrade_bytes(upgrade_bytes)
            .map_err(|e| {
                ChainError::ParseError(format!("failed to parse protocol upgrade schedule: {e}"))
            })?;
        // Parse config bytes
        let config_json = std::str::from_utf8(config_bytes).map_err(|e| {
            ChainError::ParseError(format!("failed to parse config bytes as UTF-8: {}", e))
        })?;
        self.node_config = Some(serde_json::from_str(config_json).map_err(|e| {
            // The config carries the producer's private key: never echo it.
            // serde's message already names the line and column.
            ChainError::ParseError(format!("failed to parse node config JSON: {e}"))
        })?);
        let node_config = self.node_config.as_ref().unwrap();
        if let Err(reason) = node_config.empty_block_interval_ms() {
            // Deliberately not a startup failure: under MetalGo a VM that
            // refuses to initialize stalls the chain, and this is only a cadence.
            error!(
                "INVALID CHAIN CONFIG: {reason}; ignoring it and using the default of {} ms. Fix the setting.",
                u64::from(node_config.empty_block_interval_slots()) * 500
            );
        }
        if node_config.history_provider
            && (node_config.state_sync_enabled
                || node_config.block_production_enabled
                || !node_config.state_history_enabled)
        {
            return Err(ChainError::ParseError(
                "history_provider requires state_sync_enabled=false, block_production_enabled=false and state_history_enabled=true".into(),
            ));
        }
        if node_config.block_production_enabled && node_config.producer_key.is_none() {
            return Err(ChainError::ParseError(
                "block_production_enabled requires producer_key".into(),
            ));
        }
        info!(
            "state sync enabled: {}, state summary interval: {}",
            node_config.state_sync_enabled, node_config.state_summary_interval
        );

        Self::validate_migration_artifact_paths(node_config)?;

        Self::quarantine_abandoned_state_sync(db_path)?;
        Self::ensure_no_incomplete_state_sync(db_path)?;
        self.db_path = Some(db_path.to_string());
        self.wasm_runtime
            .configure_default_artifact_cache(std::path::Path::new(db_path))?;
        // Parse this before restoring a migration checkpoint: a migration
        // genesis commits its checkpoint hash, so the node can reject a
        // manifest that belongs to a different target chain.
        let rust_genesis = pulsevm_database::GenesisState::from_bytes(genesis_bytes)?;

        // Initialize database
        self.db = Database::new(&db_path, self.node_config.as_ref().unwrap().db_size)
            .map_err(|e| ChainError::InternalError(format!("failed to open database: {}", e)))?;
        let system_account = self.node_config.as_ref().unwrap().system_account;
        let native_system_contract = self.node_config.as_ref().unwrap().native_system_contract;
        self.db
            .set_system_account(system_account)
            .map_err(ChainError::GenesisError)?;
        self.db
            .set_native_system_contract(native_system_contract)
            .map_err(ChainError::GenesisError)?;
        self.db.add_indices()?;
        let migration_checkpoint = self
            .node_config
            .as_ref()
            .and_then(|config| config.migration_checkpoint.as_ref());
        let migration_manifest = self
            .node_config
            .as_ref()
            .and_then(|config| config.migration_manifest.as_ref());
        self.validator_signing_decoupled = rust_genesis.migration_checkpoint_sha256.is_some()
            && !self
                .node_config
                .as_ref()
                .is_some_and(|config| config.antelope_block_signatures);
        self.migration_activation_gate = None;
        let mut migration_source_block = None;
        let migration_roster: Option<Vec<pulsevm_database::HaltRosterEntry>>;
        if let (Some(checkpoint), Some(manifest_path)) = (migration_checkpoint, migration_manifest)
        {
            // The manifest is untrusted JSON: bound it before reading it.
            const MAX_MIGRATION_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;
            let manifest_len = fs::metadata(manifest_path)
                .map_err(|e| {
                    ChainError::GenesisError(format!(
                        "failed to stat migration manifest {manifest_path}: {e}"
                    ))
                })?
                .len();
            if manifest_len > MAX_MIGRATION_MANIFEST_BYTES {
                return Err(ChainError::GenesisError(format!(
                    "migration manifest {manifest_path} is {manifest_len} bytes, over the {MAX_MIGRATION_MANIFEST_BYTES} byte limit"
                )));
            }
            let manifest_bytes = fs::read(manifest_path).map_err(|e| {
                ChainError::GenesisError(format!(
                    "failed to read migration manifest {manifest_path}: {e}"
                ))
            })?;
            let manifest: MigrationManifest =
                serde_json::from_slice(&manifest_bytes).map_err(|e| {
                    ChainError::GenesisError(format!(
                        "failed to parse migration manifest {manifest_path}: {e}"
                    ))
                })?;
            let expected_checkpoint_sha256 =
                rust_genesis.migration_checkpoint_sha256.ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration genesis is missing migration_checkpoint_sha256".into(),
                    )
                })?;
            // The migration's successor identity is committed by the
            // migration genesis itself (deterministic and known to the
            // ceremony), not by the platform-assigned chain id, which the
            // launcher may allocate. The two-step confirmation binds this
            // derived id; platform divergence stays on the warning path.
            let migration_derived_chain_id = Id::new(rust_genesis.compute_ceremony_chain_id());
            if manifest.checkpoint_sha256 != hex::encode(expected_checkpoint_sha256) {
                return Err(ChainError::GenesisError(format!(
                    "migration manifest checkpoint hash {} does not match migration genesis {}",
                    manifest.checkpoint_sha256,
                    hex::encode(expected_checkpoint_sha256)
                )));
            }
            // Self-derivation: the checkpoint this node restores must be the
            // one this operator derived from its own snapshot. The genesis
            // pin and the manifest only say what the delivered bundle
            // claims; the locally derived hash is the independent fact.
            let local_checkpoint_sha256 = self
                .node_config
                .as_ref()
                .and_then(|config| config.migration_local_checkpoint_sha256.as_deref())
                .ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration restore requires migration_local_checkpoint_sha256: derive the checkpoint from your own Leap snapshot at H and configure its hash"
                            .into(),
                    )
                })?;
            if !local_checkpoint_sha256
                .eq_ignore_ascii_case(&hex::encode(expected_checkpoint_sha256))
            {
                return Err(ChainError::GenesisError(format!(
                    "locally derived checkpoint hash {local_checkpoint_sha256} does not match the migration genesis {}: refusing a checkpoint this operator did not derive",
                    hex::encode(expected_checkpoint_sha256)
                )));
            }
            // The recorded committee must be the published source schedule:
            // a fact pinned in the genesis from outside the bundle. Free to
            // check, so it runs before the whole-file hash.
            // A manifest with no declaration at all is refused for that
            // reason just below; the pin is checked once a pair is present.
            if manifest.halt_declaration.is_some() {
                let recorded_committee = manifest.halt_schedule.as_deref().ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration manifest records no source committee to compare with the published schedule"
                            .into(),
                    )
                })?;
                let recorded_version = manifest.halt_schedule_version.ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration manifest records no schedule version".into(),
                    )
                })?;
                pulsevm_database::verify_schedule_pin(
                    recorded_version,
                    recorded_committee,
                    rust_genesis.migration_schedule_sha256.as_ref(),
                )
                .map_err(ChainError::GenesisError)?;
            }
            // The free comparisons above run first; this hashes the whole
            // (multi-gigabyte) checkpoint, so it only runs once they pass.
            manifest.verify_checkpoint_path(checkpoint).map_err(|e| {
                ChainError::GenesisError(format!(
                    "migration manifest {manifest_path} rejected checkpoint {checkpoint}: {e}"
                ))
            })?;
            migration_source_block = Self::migration_source_block(&manifest)?;
            // The new network only promotes state the old network agreed to
            // freeze: when the manifest carries the producers' signed halt
            // commitment, verify it against the terminal block before the
            // checkpoint is trusted. The two-step pair is mandatory: a
            // manifest without the declaration and its confirmation restores
            // nothing, and a legacy commitment without a roster proves no
            // schedule quorum. Both versions verify against the attached
            // weighted roster under the strict two-thirds quorum.
            {
                if manifest.halt_declaration.is_none() {
                    return Err(ChainError::GenesisError(
                        "migration restore requires the two-step cutover pair: manifest carries no halt declaration"
                            .into(),
                    ));
                }
                let source_block = migration_source_block.as_ref().ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration halt proof requires an attached source block".into(),
                    )
                })?;
                let source_id = source_block.id()?;
                let checkpoint_bytes = hex::decode(&manifest.checkpoint_sha256).map_err(|e| {
                    ChainError::GenesisError(format!(
                        "migration manifest checkpoint hash invalid: {e}"
                    ))
                })?;
                let checkpoint_arr: [u8; 32] = checkpoint_bytes.try_into().map_err(|_| {
                    ChainError::GenesisError(
                        "migration manifest checkpoint hash has the wrong length".into(),
                    )
                })?;
                // The two-step cutover pair is mandatory: the declaration
                // commits the source schedule to H before H exists, the
                // confirmation chains H, the checkpoint, this chain's id,
                // and the platform id wallets sign under to that
                // declaration, and pre-commitment timing must be provable
                // (on-chain ceremony or recorded declaration inclusion).
                // Every ceremony vote must sit under H's schedule version.
                // The declared set feeds the checkpoint-state cross-check
                // below.
                let roster = pulsevm_database::verify_migration_halt_pair(
                    &manifest,
                    source_block.block_num(),
                    &source_id.0.0,
                    &checkpoint_arr,
                    &migration_derived_chain_id.0.0,
                    source_block.signed_block_header.header.schedule_version,
                    Some(&chain_id.0.0),
                )
                .map_err(ChainError::GenesisError)?;
                // A valid quorum can still sign an unsafe replay domain. Wallet
                // signatures must never be reusable on the source chain.
                let signing_id = rust_genesis
                    .successor_signing_id(Some(chain_id.0.0))
                    .unwrap_or(chain_id.0.0);
                if let Some(declaration) = &manifest.halt_declaration {
                    declaration.validate_successor_signing_id(&signing_id)?;
                }
                migration_roster = Some(roster);
                // Audit trail: what the old schedule committed to, in
                // whose favor, over which terminal block — re-derivable
                // by anyone holding the manifest.
                if let Some(declaration) = manifest.halt_declaration.as_ref() {
                    let digest = declaration.digest().map(hex::encode).unwrap_or_default();
                    let successor = manifest
                        .halt_confirmation
                        .as_ref()
                        .map(|confirmation| confirmation.new_chain_id.clone())
                        .unwrap_or_default();
                    info!(
                        "migration cutover pair verified: declaration {digest} over height {} ({} members) confirms to {successor}",
                        declaration.last_height,
                        declaration.validator_set.len(),
                    );
                }
                if manifest.halt_commitment.is_some() {
                    pulsevm_database::verify_migration_halt_commitment(
                        &manifest,
                        source_block.block_num(),
                        &source_id.0.0,
                        &checkpoint_arr,
                    )
                    .map_err(ChainError::GenesisError)?;
                }
            }
            if self.db.revision() <= 0 {
                // Hash the bytes while restoring them: the manifest hash was
                // checked on the path earlier, and a file swapped since would
                // otherwise be installed on the strength of its own envelope.
                let manifest_checkpoint_sha256: [u8; 32] = hex::decode(&manifest.checkpoint_sha256)
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| {
                        ChainError::GenesisError(
                            "migration manifest checkpoint hash is not 32 bytes of hex".into(),
                        )
                    })?;
                // A marker left by an earlier restore describes state that is
                // about to be replaced: clear it before the new restore starts,
                // so a crash part-way cannot pair an old marker with new state.
                let stale_marker = std::path::Path::new(db_path).join(RESTORE_VERIFIED_MARKER);
                match fs::remove_file(&stale_marker) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(ChainError::GenesisError(format!(
                            "cannot clear the previous restore marker {}: {error}",
                            stale_marker.display()
                        )));
                    }
                }
                let header = self
                    .db
                    .restore_from_path_checked(
                        std::path::Path::new(checkpoint),
                        Some(&manifest_checkpoint_sha256),
                    )
                    .map_err(|e| {
                        ChainError::GenesisError(format!(
                            "failed to restore migration checkpoint {checkpoint}: {e}"
                        ))
                    })?;
                if header.revision <= 0 {
                    return Err(ChainError::GenesisError(
                        "migration checkpoint must carry a positive revision".into(),
                    ));
                }
                verify_restored_deferred_rows(&self.db).map_err(ChainError::GenesisError)?;
                // The manifest must record how this checkpoint treats its
                // pending deferred transactions, and the rows must show it: a
                // validator reads the mode from the manifest.
                let observed_mode = pulsevm_database::observed_deferred_policy(&self.db)
                    .map_err(ChainError::GenesisError)?;
                pulsevm_database::check_deferred_policy(
                    manifest.deferred_policy.as_deref(),
                    observed_mode,
                )
                .map_err(ChainError::GenesisError)?;
                // Pause-window deferred inventory at restore, not just at
                // export: the export-side check runs only when a sidecar is
                // staged, but these are the rows actually promoted — a row
                // due between H and P would have executed on a post-H block
                // and set its transaction root, so the boot fails closed
                // here with the row named instead of at the emptiness gate.
                // Only the two-step pair stages a window (H..P); legacy
                // manifests carry no post-H proof to check against.
                if migration_roster.is_some() {
                    let (window_start, window_end) =
                        pulsevm_database::manifest_pause_window_us(&manifest).map_err(|error| {
                            ChainError::GenesisError(format!(
                                "migration pause window unreadable: {error}"
                            ))
                        })?;
                    let restored = self.db.arena_deferred_transactions();
                    pulsevm_database::check_no_arena_deferred_due_in_window(
                        &restored,
                        window_start,
                        window_end,
                    )
                    .map_err(ChainError::GenesisError)?;
                }
                // Leap's second deferred-transaction retirement feature removes all
                // pending generated transactions when activated. A checkpoint made
                // before that activation can still carry rows, so normalize them
                // before the target chain starts producing blocks.
                if self
                    .db
                    .protocol_feature_activated(DISABLE_DEFERRED_TRXS_STAGE_2_FEATURE_DIGEST)
                {
                    let pending = self.db.arena_deferred_transactions();
                    for deferred in &pending {
                        retire_deferred_transaction(
                            &mut self.db,
                            deferred.trx_id,
                            deferred.payer,
                            deferred.packed_trx.len(),
                        )?;
                    }
                    if !pending.is_empty() {
                        info!(
                            "removed {} pending deferred transactions because DISABLE_DEFERRED_TRXS_STAGE_2 is active",
                            pending.len()
                        );
                    }
                }
                // Every restore-only check above has passed: record that, so a
                // crash or restart before the node builds its first block cannot
                // fall into the "reuse" branch below and skip them. The marker
                // names the checkpoint it covers.
                let marker = std::path::Path::new(db_path).join(RESTORE_VERIFIED_MARKER);
                fs::write(&marker, hex::encode(expected_checkpoint_sha256)).map_err(|error| {
                    ChainError::GenesisError(format!(
                        "cannot record the verified restore at {}: {error}",
                        marker.display()
                    ))
                })?;
                info!(
                    "restored migration Arena checkpoint {} at revision {} from manifest {}",
                    checkpoint, header.revision, manifest_path
                );
            } else if self.db.revision() < manifest.checkpoint_revision {
                return Err(ChainError::GenesisError(format!(
                    "existing database revision {} predates migration checkpoint {}",
                    self.db.revision(),
                    manifest.checkpoint_revision
                )));
            } else {
                // An arena already on disk at exactly the checkpoint's
                // revision has built nothing since the restore, so it must
                // still serialize to the checkpoint the pin names: re-derive
                // its hash instead of trusting a file that was there before
                // this boot. Past that revision the chain has advanced and the
                // local state is the node's own.
                if self.db.revision() == manifest.checkpoint_revision {
                    // The restore-only checks (deferred ids, the pause-window
                    // inventory, stage-2 retirement) run only on a fresh
                    // restore. An arena at the checkpoint revision without the
                    // marker that a completed restore writes came from a boot
                    // that did not finish them: discard it so the next start
                    // restores and verifies from the checkpoint again.
                    let marker = std::path::Path::new(db_path).join(RESTORE_VERIFIED_MARKER);
                    let verified = fs::read_to_string(&marker)
                        .map(|recorded| {
                            recorded
                                .trim()
                                .eq_ignore_ascii_case(&hex::encode(expected_checkpoint_sha256))
                        })
                        .unwrap_or(false);
                    if !verified {
                        let arena = Database::arena_state_file(std::path::Path::new(db_path));
                        self.discard_restored_state(&arena);
                        return Err(ChainError::GenesisError(
                            "the existing arena is at the checkpoint revision but no completed restore verified it (a previous boot did not finish): it was discarded, restart to restore the checkpoint again"
                                .into(),
                        ));
                    }
                    // Hashed as a stream: the in-memory snapshot is many
                    // gigabytes on mainnet-size state.
                    let existing_sha256 = self.db.snapshot_sha256()?;
                    if existing_sha256 != expected_checkpoint_sha256 {
                        return Err(ChainError::GenesisError(format!(
                            "the existing arena at revision {} hashes to {} but the migration genesis pins {}: refusing to reuse a database that is not the checkpoint",
                            self.db.revision(),
                            hex::encode(existing_sha256),
                            hex::encode(expected_checkpoint_sha256)
                        )));
                    }
                }
                info!(
                    "reusing migration Arena at revision {} without restoring checkpoint {}",
                    self.db.revision(),
                    checkpoint
                );
            }
            if self.db.revision() == manifest.checkpoint_revision {
                verify_restored_input_transactions(&self.db, &manifest)
                    .map_err(ChainError::GenesisError)?;
            }
            // The producers table is NOT the schedule: on mainnet it carries
            // every active row (standbys included) while the schedule names
            // only the committee, so no membership check touches it.
            // The committee is the one the Leap snapshot states for H: the
            // converter wrote its `block_state` schedule into the checkpoint
            // rows, so the checkpoint hash the ceremony confirmed covers it
            // and each BP derives it from its own snapshot. The schedule the
            // manifest records (which the pair verification above walked H
            // and the post-H window against, and matched to the declaration)
            // must equal it entry for entry and in order, and it must be for
            // exactly H with H's schedule version and no pending change.
            // An exporter-supplied schedule that the checkpoint does not
            // contain fails here.
            // These two checks read the CHECKPOINT's rows out of the arena, so they
            // apply while the arena is still the checkpoint. After the chain has
            // moved on they would be reading live contract state, and a later edit
            // of those rows by the migrated system account would refuse every
            // restart. The binding was proven when the checkpoint was restored; a
            // later restart is covered by the hash and block-log checks.
            let at_checkpoint =
                checkpoint_state_checks_apply(self.db.revision(), manifest.checkpoint_revision);
            if let Some(roster) = migration_roster.as_ref().filter(|_| at_checkpoint) {
                let source_block = migration_source_block.as_ref().ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration schedule binding requires an attached source block".into(),
                    )
                })?;
                let source_id = source_block.id()?;
                let schedule = pulsevm_database::verify_source_schedule_binding(
                    &self.db,
                    manifest.halt_schedule.as_deref(),
                    &source_id.0.0,
                    source_block.signed_block_header.header.schedule_version,
                )
                .map_err(|error| {
                    ChainError::GenesisError(format!(
                        "migration schedule is not bound by the checkpoint: {error}"
                    ))
                })?;
                info!(
                    "migration halt roster verified against the checkpoint-bound schedule: {} declared, {} scheduled (version {})",
                    roster.len(),
                    schedule.producers.len(),
                    schedule.schedule_version
                );
            }
            // Memo-vehicle inclusion closes the other half of the timing
            // proof: the pair verifier re-decoded the recorded memo names
            // to the declaration digest with creation required before H,
            // and here every recorded name must exist in the restored
            // checkpoint state — names that decode but name no account fail
            // here, so a bare asserted inclusion height can never boot.
            if at_checkpoint {
                match pulsevm_database::verify_memo_names_exist(&self.db, &manifest).map_err(
                    |error| {
                        ChainError::GenesisError(format!(
                            "migration memo inclusion proof rejected: {error}"
                        ))
                    },
                )? {
                    0 => {}
                    proven => info!(
                        "migration memo inclusion proven: {proven} declaration accounts in checkpoint state"
                    ),
                }
            }
        } else if migration_checkpoint.is_some() || migration_manifest.is_some() {
            return Err(ChainError::GenesisError(
                "migration_checkpoint and migration_manifest must be configured together".into(),
            ));
        } else if rust_genesis.migration_checkpoint_sha256.is_some() {
            return Err(ChainError::GenesisError(
                "migration genesis requires migration_checkpoint and migration_manifest".into(),
            ));
        }

        // Pure-Rust view of the genesis: the arena is authored directly from this,
        // and the schedule/timestamp below are read from it, so the initial state
        // never routes through C++.
        // The chain id is sha256(fc::raw::pack(genesis)); derive it from the
        // parsed genesis and check it against the id AvalancheGo handed us. They
        // must agree, or the genesis blob and the chain it is meant to bring up
        // have diverged — surface that rather than run under a silent mismatch.
        let derived_chain_id = Id::new(rust_genesis.compute_chain_id());
        self.platform_chain_id = chain_id.clone();
        self.chain_id = if rust_genesis.chain_id_override.is_some() {
            derived_chain_id.clone()
        } else {
            chain_id.clone()
        };
        self.genesis_chain_id = derived_chain_id.clone();
        if &derived_chain_id != chain_id {
            info!(
                "MetalGo platform chain id {} differs from Antelope genesis-derived chain id {}; retaining the platform id for transaction signing",
                chain_id, derived_chain_id
            );
        }

        // Seed the active producer schedule from genesis: the sole producer is
        // the configured producer_name, and it signs blocks with the genesis
        // initial key. On restart this is the base the block log is replayed onto
        // during the single-pass accepted-log reconstruction below.
        let initial_key = PublicKey::new(rust_genesis.initial_key);
        self.validator_schedule = ProducerSchedule {
            version: 0,
            producers: vec![ProducerKey {
                producer_name: self.node_config.as_ref().unwrap().producer_name,
                block_signing_key: initial_key,
            }],
        };
        self.active_schedule = self.validator_schedule.clone();
        self.block_log = Some(
            StateHistoryLog::open_with_magic(&db_path, "block_log", 0).map_err(|e| {
                ChainError::InternalError(format!("failed to open block log: {}", e))
            })?,
        );
        self.trace_log = Some(
            StateHistoryLog::open_with_magic(&db_path, "trace_log", 0).map_err(|e| {
                ChainError::InternalError(format!("failed to open trace log: {}", e))
            })?,
        );
        self.chain_state_log = Some(
            StateHistoryLog::open_with_magic(&db_path, "chain_state_log", 0).map_err(|e| {
                ChainError::InternalError(format!("failed to open chain state log: {}", e))
            })?,
        );

        // Set our last accepted block to the genesis block
        let antelope_genesis = !native_system_contract;
        self.last_accepted_block = SignedBlock::new(
            Id::default(),
            // Rebuild the genesis block timestamp from the parsed micro count
            // through the pure-Rust conversion.
            BlockTimestamp::from(TimePoint::new(Microseconds::new(
                rust_genesis.initial_timestamp_micros,
            ))),
            if antelope_genesis {
                // EOSIO/Antelope authors the exceptional genesis block with an
                // empty producer name. The initial schedule still assigns the
                // configured producer starting with block 2.
                Name::default()
            } else {
                self.node_config.as_ref().unwrap().producer_name
            },
            VecDeque::new(),
            Digest::default(),
            if antelope_genesis {
                Digest(derived_chain_id.0.0)
            } else {
                Digest::default()
            },
        );
        if antelope_genesis {
            // Leap's genesis header is the one exceptional block with
            // `confirmed = 1`; its action root commits the genesis chain id.
            self.last_accepted_block
                .signed_block_header
                .header
                .confirmed = 1;
        }
        self.last_accepted_block_id = self.last_accepted_block.id()?;
        self.preferred_id = self.last_accepted_block.id()?;
        if let Some(source_block) = migration_source_block.as_ref() {
            self.last_accepted_block = source_block.clone();
            self.last_accepted_block_id = self.last_accepted_block.id()?;
            self.preferred_id = self.last_accepted_block_id;
        }
        self.header_signing_state =
            HeaderSigningState::from_genesis(&self.last_accepted_block_id, &self.active_schedule)?;

        let revision = self.db.revision();
        info!("database revision: {}", revision);
        self.db.validate_system_account_state()?;

        if revision <= 0 {
            // Initialize the database with the genesis state
            info!("initializing database with genesis state");
            self.db
                .initialize_database_with_system_account(&rust_genesis, system_account)
                .map_err(|e| {
                    ChainError::GenesisError(format!("failed to initialize database: {}", e))
                })?;
            // initialize_database seeds the resource-limits config from the C++
            // struct defaults (default_max_block_cpu_usage), not from genesis, so
            // the very first block would run under those tiny defaults until the
            // end-of-block set_block_parameters first fires. Push the genesis-derived
            // block parameters in now so block 1 already has the real CPU/NET
            // ceilings — otherwise a genesis-configured budget silently doesn't
            // apply to the block that bootstraps the chain.
            let (cpu_elastic_parameters, net_elastic_parameters) =
                self.block_elastic_parameters()?;
            ResourceLimitsManager::set_block_parameters(
                &mut self.db,
                &cpu_elastic_parameters,
                &net_elastic_parameters,
            )?;
            self.db
                .set_revision(self.last_accepted_block.block_num() as i64)?;
            // A durable base for the write-ahead log to replay onto. Without
            // it a node killed before its first clean shutdown would have a
            // block log and nothing to rebuild the state from.
            self.db.checkpoint_to_disk().map_err(|e| {
                ChainError::GenesisError(format!("failed to persist the genesis state: {e}"))
            })?;
            info!("database initialized successfully");
        }

        let revision = self.db.revision();
        let wal_recovery = self.db.wal_recovery();
        if wal_recovery.blocks_recovered > 0 || wal_recovery.torn_tail_discarded {
            warn!(
                "the previous run did not shut down cleanly: recovered {} accepted block(s) from the arena write-ahead log{}; state is at revision {revision}",
                wal_recovery.blocks_recovered,
                if wal_recovery.torn_tail_discarded {
                    " and discarded a partial record at its end"
                } else {
                    ""
                }
            );
        }

        let block_log_range = self.block_log.as_ref().unwrap().range();
        let genesis_height = self.last_accepted_block.block_num();

        match block_log_range {
            None => {
                if revision != genesis_height as i64 {
                    return Err(ChainError::DatabaseError(format!(
                        "database revision {revision} does not match empty block log (expected fresh genesis revision {genesis_height})"
                    )));
                }
                self.block_log
                    .as_ref()
                    .unwrap()
                    .append(
                        self.last_accepted_block.id()?,
                        &self.last_accepted_block.pack().map_err(|e| {
                            ChainError::GenesisError(format!(
                                "failed to pack genesis block for block log: {}",
                                e
                            ))
                        })?,
                    )
                    .map_err(|e| {
                        ChainError::GenesisError(format!(
                            "failed to append genesis block to block log: {}",
                            e
                        ))
                    })?;
            }
            Some((start, mut end)) => {
                // The block log is the accepted-head journal while chainbase is
                // the corresponding state. Either side being ahead means a
                // prior publication was interrupted; choosing either tip would
                // silently pair a block with the wrong state.
                // Only the explicit opt-in. State history off is an ordinary
                // block-producer setting: it used to count as consent here, and
                // a node that was more than one block behind its own log was
                // silently rewound (nine blocks, in one run) and told to refetch
                // them, which loses accepted blocks if its peers do not have them.
                let replay_recovery = self
                    .node_config
                    .as_ref()
                    .is_some_and(|config| config.allow_replay_recovery);
                // The block log is appended before the arena commit is made
                // durable. Preserve that accepted block and replay it through
                // first-time validation after restoring the durable state.
                let one_block_ahead =
                    revision >= i64::from(start) && revision + 1 == i64::from(end);
                if (replay_recovery || one_block_ahead)
                    && revision >= i64::from(start)
                    && revision <= i64::from(end)
                {
                    // MetalGo may have durably accepted a block before this
                    // process made its matching Arena WAL frame durable. Keep
                    // the block bytes, rewind the logs to the durable state, and
                    // replay it through ordinary first-time validation below.
                    // Offline replay remains explicitly allowed to rewind; only
                    // the ordinary one-block crash window takes this path.
                    if one_block_ahead && !replay_recovery {
                        match self.read_logged_block(end) {
                            Ok(Some(block)) => {
                                self.pending_accepted_recovery = Some(block);
                                warn!(
                                    "Arena revision {revision} is one accepted block behind the block log; will revalidate and replay block {end}"
                                );
                            }
                            Ok(None) => warn!(
                                "the one-ahead block-log entry at {end} is missing; dropping the damaged tail so MetalGo can refetch it"
                            ),
                            Err(error) => warn!(
                                "the one-ahead block-log entry at {end} is damaged ({error}); dropping the tail so MetalGo can refetch it"
                            ),
                        }
                    }
                    if revision != end as i64 {
                        warn!(
                            "recovery is rewinding accepted logs from {} to durable Arena revision {}",
                            end, revision
                        );
                    } else {
                        info!(
                            "checking accepted history logs against durable Arena revision {revision}"
                        );
                    }
                    for (name, log) in [
                        (
                            "block",
                            self.block_log.as_ref().ok_or_else(|| {
                                ChainError::InternalError(
                                    "block log is not initialized during replay recovery".into(),
                                )
                            })?,
                        ),
                        (
                            "trace",
                            self.trace_log.as_ref().ok_or_else(|| {
                                ChainError::InternalError(
                                    "trace log is not initialized during replay recovery".into(),
                                )
                            })?,
                        ),
                        (
                            "chain state",
                            self.chain_state_log.as_ref().ok_or_else(|| {
                                ChainError::InternalError(
                                    "chain state log is not initialized during replay recovery"
                                        .into(),
                                )
                            })?,
                        ),
                    ] {
                        if let Some((_, last)) = log.range()
                            && last > revision as u32
                        {
                            warn!(
                                "replay recovery is rewinding {name} log from {last} to durable Arena revision {revision}"
                            );
                            log.truncate_after(revision as u32).map_err(|error| {
                                ChainError::DatabaseError(format!(
                                    "failed to rewind {name} log to durable Arena revision {revision}: {error}"
                                ))
                            })?;
                        }
                    }
                    end = revision as u32;
                } else if revision != end as i64 {
                    error!(
                        "database revision {} does not match block log end {}",
                        revision, end
                    );

                    return Err(ChainError::DatabaseError(format!(
                        "database revision {} does not match block log end {}",
                        revision, end
                    )));
                }

                // The trace and chain-state logs are written before the block log,
                // which is the marker that a block was accepted. A kill after
                // them and before it leaves their tails past the block log's end:
                // an accept record that was never completed. Drop those tails on
                // every start, not only on an opted-in replay, or the node's next
                // block would be refused as appended twice.
                for (name, log) in [
                    ("trace", self.trace_log.as_ref()),
                    ("chain state", self.chain_state_log.as_ref()),
                ] {
                    let Some(log) = log else { continue };
                    if let Some((_, last)) = log.range()
                        && last > end
                    {
                        warn!(
                            "the {name} log holds block {last} but the block log ends at {end}: dropping the incomplete accept record"
                        );
                        log.truncate_after(end).map_err(|error| {
                            ChainError::DatabaseError(format!(
                                "failed to drop the {name} log tail past block {end}: {error}"
                            ))
                        })?;
                    }
                }

                // State history that was off while blocks were accepted cannot
                // simply be turned back on: its logs must be contiguous, and the
                // next block would be refused as skipping the ones in between
                // ("missed a block in trace_log.log"), with a node that looks
                // broken. Say what happened and what to do, before touching
                // anything. It is a setting to keep fixed for a data directory.
                if end > start
                    && self
                        .node_config
                        .as_ref()
                        .is_some_and(|config| config.state_history_enabled)
                {
                    for (name, log) in [
                        ("trace", self.trace_log.as_ref()),
                        ("chain state", self.chain_state_log.as_ref()),
                    ] {
                        let Some(log) = log else { continue };
                        let last = log.range().map(|(_, last)| last);
                        // An empty log is not a gap: it is a log that starts at
                        // the next block, as one does on a state-synced node or
                        // after the files were moved aside. Only a log that holds
                        // history and stops short of the block log is a gap.
                        if let Some(last) = last.filter(|last| *last < end) {
                            return Err(ChainError::DatabaseError(format!(
                                "state history is enabled but the {name} log ends at block {last} while the block log ends at {end}. Either state history was off while those blocks were accepted, or the end of this log was lost (a power cut, a damaged file; the start-up check does not say which). Its logs must be contiguous, so it cannot carry on over the gap. Either leave state_history_enabled=false for this data directory, or stop the node and move the trace and chain-state log files out of the data directory (the history logs then start again at the next block, without the missing history), or resync"
                            )));
                        }
                    }
                }

                // The last entries are read back and checked, not only counted: an
                // entry whose last bytes were zeroed in place still has an intact
                // header, and used to be kept and served without a word.
                self.verify_block_log_tail(start, end, 16)?;
                self.verify_trace_log_tail(start, end, 16)?;
                self.verify_chain_state_log_tail(start, end, 16)?;

                info!("block log contains blocks from {} to {}", start, end);

                self.last_accepted_block = self.get_block_by_height(end)?.ok_or_else(|| {
                    ChainError::DatabaseError(format!(
                        "failed to retrieve last block from block log at height {}",
                        end
                    ))
                })?;
                self.last_accepted_block_id = self.last_accepted_block.id()?;
                self.preferred_id = self.last_accepted_block.id()?;

                let antelope_signatures = self
                    .node_config
                    .as_ref()
                    .is_some_and(|config| config.antelope_block_signatures);
                let can_use_replay_header_state = self.node_config.as_ref().is_some_and(|config| {
                    !config.state_history_enabled || config.allow_replay_recovery
                });
                let cached_header_state = if can_use_replay_header_state {
                    match Self::load_migration_header_state(
                        db_path,
                        end,
                        self.last_accepted_block_id,
                    ) {
                        Ok(state) => state,
                        Err(error) => {
                            warn!(
                                "ignoring invalid migration header state and rebuilding from the accepted log: {error}"
                            );
                            None
                        }
                    }
                } else {
                    None
                };
                if let Some(cached) = cached_header_state {
                    self.active_schedule = cached.schedule_state.active;
                    self.pending_schedule = cached.schedule_state.pending;
                    if antelope_signatures {
                        self.header_signing_state = cached.signing_state;
                    }
                    info!(
                        "restored migration header state at block {end} without scanning accepted history"
                    );
                } else {
                    // A state-synced node's schedule base isn't in its (re-based)
                    // log. Load the schedule persisted beside its snapshot before
                    // reconstructing any newer in-log changes.
                    let synced = Self::load_synced_schedule(db_path)?;
                    if start > genesis_height && synced.is_none() {
                        return Err(ChainError::DatabaseError(format!(
                            "state-synced block log starts at height {start}, but {} is missing",
                            SYNCED_SCHEDULE_FILE
                        )));
                    }
                    if let Some(synced) = synced {
                        self.active_schedule = synced;
                    }

                    // Rebuild schedule and Antelope signing state in one
                    // sequential pass when no revision-bound migration sidecar
                    // is available.
                    let mut schedule_state = ProducerScheduleState {
                        active: self.active_schedule.clone(),
                        pending: None,
                    };
                    let mut signing_state = self.header_signing_state.clone();
                    let schedule_scan_start = start.saturating_add(1);
                    let signing_scan_start = start.max(genesis_height + 1);
                    let scan_start = if antelope_signatures {
                        schedule_scan_start.min(signing_scan_start)
                    } else {
                        schedule_scan_start
                    };
                    if scan_start <= end {
                        let blocks = self
                            .block_log
                            .as_ref()
                            .expect("block log initialized")
                            .block_range(scan_start, end)
                            .map_err(|error| {
                                ChainError::DatabaseError(format!(
                                    "failed to stream accepted block log: {error}"
                                ))
                            })?;
                        for packed in blocks {
                            let (height, packed) = packed.map_err(|error| {
                                ChainError::DatabaseError(format!(
                                    "failed to stream accepted block log: {error}"
                                ))
                            })?;
                            let block = SignedBlock::read(&packed, &mut 0).map_err(|error| {
                                ChainError::DatabaseError(format!(
                                    "failed to decode accepted block {height}: {error}"
                                ))
                            })?;
                            if height >= schedule_scan_start {
                                schedule_state.apply_header(&block.signed_block_header.header)?;
                            }
                            if antelope_signatures && height >= signing_scan_start {
                                signing_state.accept(&block)?;
                            }
                        }
                    }
                    self.active_schedule = schedule_state.active;
                    self.pending_schedule = schedule_state.pending;
                    if antelope_signatures {
                        self.header_signing_state = signing_state;
                    }
                }
            }
        }

        self.record_activation_lost_to_a_kill()?;
        self.validate_persisted_protocol_state(self.last_accepted_block.block_num(), false)?;
        self.ensure_protocol_version_supported(self.last_accepted_block.block_num())?;
        if let (Some(signers), Some(threshold)) = (
            rust_genesis.activation_signers.clone(),
            rust_genesis.activation_threshold,
        ) {
            let checkpoint_sha256 = rust_genesis.migration_checkpoint_sha256.ok_or_else(|| {
                ChainError::GenesisError(
                    "activation_signers requires migration_checkpoint_sha256".into(),
                )
            })?;
            let halt_block = self
                .get_block_by_height(
                    u32::try_from(self.db.revision())
                        .unwrap_or_else(|_| self.last_accepted_block.block_num()),
                )?
                .unwrap_or_else(|| self.last_accepted_block.clone());
            // Derive H and H_ID from the manifest's `source_block` when
            // present so a node that state-synced past H (whose rebased
            // `block_log` starts at `S > H`) still anchors the gate at H
            // across restarts instead of re-sealing at S.
            let anchor_block = if let Some(source_block) = migration_source_block.as_ref() {
                source_block.clone()
            } else {
                match self.block_log.as_ref().and_then(|log| log.range()) {
                    Some((start, _)) if start < self.last_accepted_block.block_num() => self
                        .get_block_by_height(start)?
                        .unwrap_or_else(|| self.last_accepted_block.clone()),
                    _ => halt_block,
                }
            };
            let halt_height = anchor_block.block_num();
            let halt_block_id = anchor_block.id()?.0.0;
            let checkpoint_state_root = if self.db.revision() == i64::from(halt_height) {
                self.db.arena_state_root().ok_or_else(|| {
                    ChainError::GenesisError(
                        "migration sealed start requires checkpoint arena state root".into(),
                    )
                })?
            } else {
                [0u8; 32]
            };
            let certificate_path = self
                .node_config
                .as_ref()
                .and_then(|c| c.migration_activation_certificate.clone());
            let gate = MigrationActivationGate {
                ceremony_chain_id: rust_genesis.compute_ceremony_chain_id(),
                halt_height,
                halt_block_id,
                checkpoint_sha256,
                checkpoint_state_root,
                signers,
                threshold,
                certificate_path,
            };
            if self.db.revision() == i64::from(halt_height) {
                match gate.load_configured_certificate() {
                    Ok(_) => info!(
                        "migration activation COMMIT certificate verified for cutover height {halt_height}"
                    ),
                    Err(error) => warn!(
                        "migration node starting sealed at height {halt_height} awaiting activation COMMIT certificate: {error}"
                    ),
                }
            }
            self.migration_activation_gate = Some(gate);
        }
        self.check_configured_producer_key_at_startup();
        self.prewarm_startup_contracts(system_account);
        let ram_usage_monitor_max_series = self
            .node_config
            .as_ref()
            .map_or(0, |config| config.ram_usage_monitor_max_series);
        if ram_usage_monitor_max_series > 0 {
            self.db
                .enable_ram_usage_monitor(ram_usage_monitor_max_series)?;
            info!(
                "continuous contract RAM monitoring enabled with {} labelled series",
                ram_usage_monitor_max_series
            );
        }
        Ok(())
    }

    /// Surface a wrong `producer_key` at startup instead of silently failing
    /// only when a block build is later attempted (#107). Logging an ERROR
    /// naming the producer keeps `B04`/`wrong-key` boot tests able to inspect
    /// the running node while ensuring operators see the mismatch immediately.
    fn check_configured_producer_key_at_startup(&self) {
        if let Some(warning) = self.configured_producer_key_mismatch() {
            error!("{warning}");
        }
    }

    fn configured_producer_key_mismatch(&self) -> Option<String> {
        let node_config = self.node_config.as_ref()?;
        if !node_config.block_production_enabled {
            return None;
        }
        let producer = node_config.producer_name;
        let producer_key = node_config.producer_key.as_ref()?;
        let configured_pub = producer_key.get_public_key();
        let signing_schedule = if self.validator_signing_decoupled {
            &self.validator_schedule
        } else {
            &self.active_schedule
        };
        match signing_schedule.block_signing_key(&producer) {
            Some(scheduled) if *scheduled == configured_pub => {}
            Some(scheduled) => {
                return Some(format!(
                    "configured producer_key ({configured_pub}) for producer {producer} does not match active schedule key ({scheduled}) in schedule version {}; this node will refuse to produce blocks",
                    signing_schedule.version
                ));
            }
            None => {
                return Some(format!(
                    "configured producer {producer} is not present in active schedule version {}; this node will refuse to produce blocks",
                    signing_schedule.version
                ));
            }
        }
        if self.restoring_migration()
            && let Ok(table_keys) = pulsevm_database::migration_state_producer_keys(&self.db)
            && let Some(entry) = table_keys.get(&producer.as_u64())
            && let Ok(k1) = pulsevm_crypto::k1::K1PublicKey::from_compressed(&entry.key)
            && PublicKey::new(k1) != configured_pub
        {
            return Some(format!(
                "configured producer_key ({configured_pub}) for producer {producer} does not match imported eosio/producers table key ({}); check producer_key before cutover",
                k1
            ));
        }
        None
    }

    /// Prewarm core deployed contracts into `WasmRuntime` (and the disk
    /// artifact cache) during initialization so the first block after a cold
    /// start or restart does not pay LLVM compilation latency (#128§3).
    fn prewarm_startup_contracts(&self, system_account: Name) {
        let mut candidates = vec![system_account];
        for name in ["eosio", "eosio.token", "eosio.msig"] {
            if let Ok(parsed) = Name::from_str(name)
                && !candidates.contains(&parsed)
            {
                candidates.push(parsed);
            }
        }
        let mut warmed = 0usize;
        for account in candidates {
            let Ok((code_hash, vm_type, vm_version)) =
                self.db.account_code_hash_vm(account.as_u64())
            else {
                continue;
            };
            if code_hash == [0u8; 32] {
                continue;
            }
            match self
                .wasm_runtime
                .prewarm_database_code(&self.db, &code_hash, vm_type, vm_version)
            {
                Ok(_) => warmed += 1,
                Err(error) => {
                    warn!("could not prewarm contract {account} at startup: {error}");
                }
            }
        }
        if warmed > 0 {
            info!("prewarmed {warmed} deployed WASM contract(s) at startup");
        }
    }

    /// Consensus protocol version active for a block height.
    pub fn protocol_version(&self, block_height: u32) -> ProtocolVersion {
        self.protocol_upgrade_schedule
            .protocol_version(block_height)
    }

    /// Canonical digest of the complete schedule loaded by this node, including
    /// future transitions. Operators compare this before an activation.
    pub fn protocol_upgrade_schedule_hash(&self) -> [u8; 32] {
        self.protocol_upgrade_schedule.schedule_hash()
    }

    pub fn next_protocol_upgrade(&self, block_height: u32) -> Option<ProtocolUpgrade> {
        self.protocol_upgrade_schedule.next_upgrade(block_height)
    }

    fn ensure_protocol_version_supported(
        &self,
        block_height: u32,
    ) -> Result<ProtocolExecutionContext, ChainError> {
        self.protocol_upgrade_schedule
            .execution_context(block_height)
            .map_err(|e| ChainError::BlockError(e.to_string()))
    }

    fn configured_protocol_records(&self, block_height: u32) -> Vec<([u8; 32], u32)> {
        self.protocol_upgrade_schedule
            .activated_upgrades(block_height)
            .iter()
            .copied()
            .map(ProtocolUpgrade::activation_record)
            .collect()
    }

    /// An offline replay job: state history off and the replay opt-in on. Such a
    /// job defers its block-log fsync and writes no per-block log, because it
    /// checkpoints for itself when it finishes and re-runs from its source if it
    /// dies. State history off alone is not this. It is an ordinary block
    /// producer setting, and that node must be as durable as any other; it used to
    /// be treated as a replay, which left it with no state between clean stops.
    fn bulk_replay_mode(&self) -> bool {
        self.node_config
            .as_ref()
            .is_some_and(|config| !config.state_history_enabled && config.allow_replay_recovery)
    }

    /// Write back the activation record for the last accepted block, if a kill
    /// landed after that block's state was made durable and before its record
    /// was written.
    ///
    /// This is deliberately the one case and nothing wider. The record is derived
    /// state: this block activated an upgrade and this node executed it, so the
    /// record is certain. An upgrade scheduled at or before the height a chain
    /// started from (a restored checkpoint, or a state-synced height) was never
    /// executed here, no record can be derived for it, and the boot check must
    /// keep refusing it. `end > start` is what tells the two apart: the last
    /// block is this node's own only when the log holds more than its first.
    fn record_activation_lost_to_a_kill(&self) -> Result<(), ChainError> {
        let Some((start, end)) = self.block_log.as_ref().and_then(|log| log.range()) else {
            return Ok(());
        };
        if end <= start || end != self.last_accepted_block.block_num() {
            return Ok(());
        }
        let stored = self.db.activated_protocol_features()?;
        let before_last = self.configured_protocol_records(end - 1);
        let through_last = self.configured_protocol_records(end);
        if stored != before_last || through_last.len() == before_last.len() {
            return Ok(());
        }
        for (digest, activation_height) in &through_last[before_last.len()..] {
            self.db
                .append_activated_protocol_feature(*digest, *activation_height)?;
        }
        warn!(
            "block {end} activated a protocol upgrade whose record was lost to an unclean stop; recorded it again"
        );
        Ok(())
    }

    /// Bind the locally supplied schedule to the activation history committed
    /// in chainbase. `allow_pending_descendants` is used only at Accept while
    /// later verified blocks may still have live child undo sessions.
    fn validate_persisted_protocol_state(
        &self,
        block_height: u32,
        allow_pending_descendants: bool,
    ) -> Result<(), ChainError> {
        let stored = self.db.activated_protocol_features()?;
        let expected = self.configured_protocol_records(block_height);
        let configured = self
            .protocol_upgrade_schedule
            .protocol_upgrades
            .iter()
            .copied()
            .map(ProtocolUpgrade::activation_record)
            .collect::<Vec<_>>();
        let matches = if allow_pending_descendants {
            stored.starts_with(&expected) && configured.starts_with(&stored)
        } else {
            stored == expected
        };
        if !matches {
            // The common cause on a restored chain: an upgrade scheduled at or
            // before the height the chain restarted from. Blocks up to that
            // height were produced by the source chain under its own rules, so
            // the upgrade can never have activated here and no record of it
            // exists. Say what to change, because "does not match" alone sent
            // an operator to look for a corrupted record.
            let never_activated_here = expected
                .iter()
                .filter(|record| !stored.contains(record))
                .count();
            let hint = if never_activated_here > 0 {
                format!(
                    "; {never_activated_here} scheduled upgrade(s) activate at or before height {block_height} but were never recorded on this chain. A chain restored from a checkpoint (or state sync) can only activate an upgrade strictly after the height it started from: schedule it at that height + 1 or later (for a cutover chain restored at H, activation_height H+1)"
                )
            } else {
                String::new()
            };
            return Err(ChainError::BlockError(format!(
                "configured protocol upgrade schedule does not match the {} activation record(s) persisted at chain height {block_height}{hint}",
                stored.len()
            )));
        }
        Ok(())
    }

    /// Validate durable history through the accepted tip. Candidate execution
    /// separately selects its support-checked protocol context by height.
    fn prepare_protocol_execution(&self) -> Result<(), ChainError> {
        // Activation records become durable only at acceptance; verified
        // ancestors can already cross the upgrade boundary.
        self.validate_persisted_protocol_state(self.last_accepted_block.block_num(), false)
    }

    /// Finish the single accepted-block recovery staged by [`Self::initialize`].
    /// The logs were rewound to match the durable Arena revision; this replays
    /// the saved block through normal signature, authorization, receipt, and root
    /// validation, then appends it again in the usual durability order.
    pub async fn recover_pending_accepted_block(
        &mut self,
        mempool: &mut Mempool,
    ) -> Result<bool, ChainError> {
        let Some(block) = self.pending_accepted_recovery.clone() else {
            return Ok(false);
        };
        let block_id = block.id()?;
        self.verify_block(&block, mempool).await.map_err(|error| {
            ChainError::DatabaseError(format!(
                "could not revalidate block {} from the block log against durable Arena revision {}: {error}",
                block.block_num(),
                self.db.revision()
            ))
        })?;
        self.accept_block(&block_id, mempool)?;
        self.pending_accepted_recovery = None;
        info!(
            "revalidated and recovered accepted block {} from the block log",
            block.block_num()
        );
        Ok(true)
    }

    pub fn shutdown(&mut self) -> Result<(), ChainError> {
        // Release the pending chain's live undo sessions before closing the
        // database so shutdown leaves no speculative state behind.
        self.clear_pending()?;

        // A refused migration boot discarded its arena: closing would
        // checkpoint the in-memory copy straight back to disk.
        if self.state_discarded {
            info!("shutting down controller without persisting the discarded migration state");
            return Ok(());
        }
        // Explicitly close the database
        info!("shutting down controller and closing database");
        self.db.close()?;
        info!("database closed successfully");
        Ok(())
    }

    pub async fn build_block(&mut self, mempool: &mut Mempool) -> Result<SignedBlock, ChainError> {
        self.build_block_with_outcomes_sync(mempool)
            .map(|outcome| outcome.block)
    }

    /// Build a block and return local execution failures for transactions
    /// removed from the producer's mempool batch. Callers may expose these
    /// failures through node-local diagnostics; they are not consensus data.
    pub async fn build_block_with_outcomes(
        &mut self,
        mempool: &mut Mempool,
    ) -> Result<BlockBuildOutcome, ChainError> {
        self.build_block_with_outcomes_sync(mempool)
    }

    /// Synchronous block-building entry point for blocking worker threads so
    /// slow contract execution cannot starve Tokio async workers (#128§2).
    pub fn build_block_with_outcomes_sync(
        &mut self,
        mempool: &mut Mempool,
    ) -> Result<BlockBuildOutcome, ChainError> {
        if !self.block_production_enabled() {
            return Err(ChainError::BlockError(
                "block production is disabled for this node".into(),
            ));
        }
        let mut transaction_receipts: VecDeque<TransactionReceipt> = VecDeque::new();
        let mut transaction_traces: Vec<TransactionTrace> = Vec::new();
        let mut action_receipt_digests: VecDeque<Digest> = VecDeque::new();
        let mut failed_transactions = Vec::new();
        let block_height = BlockHeader::num_from_id(&self.preferred_id) + 1;
        let protocol_context = self.ensure_protocol_version_supported(block_height)?;
        let block_status = BlockStatus::Building;

        // The schedule active for this block is normally its parent's active
        // schedule. Once a pending schedule has reached accepted state, the next
        // block promotes it by naming its version in the header. Do not promote a
        // schedule that exists only on the speculative pending chain: it has not
        // become irreversible yet.
        let parent_schedule_state = self.schedule_state_for_parent(&self.preferred_id)?;
        let block_schedule = match &self.pending_schedule {
            Some(accepted_pending)
                if parent_schedule_state.active.version < accepted_pending.version =>
            {
                accepted_pending.clone()
            }
            _ => parent_schedule_state.active.clone(),
        };
        // On imported migration chains running on Avalanche consensus (#122),
        // DPoS contract elections (`eosio.system`) continue updating `block_schedule`
        // (`eosio.prods`, rewards, `get_producer_schedule`), while block signing
        // uses the Avalanche validator schedule (`validator_schedule`).
        let signing_schedule = if self.validator_signing_decoupled {
            &self.validator_schedule
        } else {
            &block_schedule
        };
        let activation_certificate = if let Some(gate) = &self.migration_activation_gate
            && block_height == gate.halt_height + 1
        {
            Some(gate.load_configured_certificate()?)
        } else {
            None
        };

        // Refuse to produce a block this node isn't authorized to sign: if our
        // key isn't that schedule's key for our producer, the block would fail
        // verification everywhere (including here), so fail closed instead of
        // emitting an unverifiable block after a schedule change. This must come
        // before any execution. Every node with a gossiped transaction wakes the
        // builder, and executing the whole mempool under the controller write lock
        // just to discard it delays the block_verify / block_accept of the real
        // producer's block on this node.
        {
            let node = self.node_config.as_ref().unwrap();
            let producer = node.producer_name;
            let producer_key = node.producer_key.as_ref().ok_or_else(|| {
                ChainError::BlockError(
                    "block production is enabled but producer_key is not configured".into(),
                )
            })?;
            match signing_schedule.block_signing_key(&producer) {
                Some(scheduled) if *scheduled == producer_key.get_public_key() => {}
                _ => {
                    return Err(ChainError::BlockError(format!(
                        "node key is not the active schedule key for producer {}; refusing to produce",
                        producer
                    )));
                }
            }
            if self.validator_signing_decoupled
                && block_schedule.version != parent_schedule_state.active.version
                && block_schedule.block_signing_key(&producer)
                    != Some(&producer_key.get_public_key())
            {
                warn!(
                    "DPoS schedule version {} excluded or rotated validator producer {}; keeping Avalanche validator signing schedule active",
                    block_schedule.version, producer
                );
            }
        }

        // Transactions already present in a verified-but-not-yet-accepted block
        // must not be included again. At build time the earlier block has not
        // committed its `transaction_object` dedup record yet, so a re-gossiped
        // copy of one of its transactions passes `record_transaction` here and
        // gets packed into this block too. The duplicate is only detected later,
        // when this block is verified after the earlier one is accepted — at
        // which point `record_transaction` fails permanently and the block can
        // never validate, halting the chain (it is retried forever by consensus).
        // Defer such transactions instead of dropping them: if the pending block
        // is accepted they are removed from the mempool then; if it is rejected
        // on a fork they remain available for a later block.
        let pending_tx_ids: HashSet<Id> = self
            .verified_blocks
            .values()
            .flat_map(|b| b.transactions.iter().map(|r| *r.transaction_id()))
            .collect();
        let mut deferred: Vec<(PackedTransaction, Option<u32>, u64)> = Vec::new();

        // Build on top of preferred: reconcile the pending chain so the database
        // holds the preferred state, reusing any already-executed prefix.
        self.replay_accepted_state_to(self.preferred_id, &block_status, mempool)?;

        // Block timestamps are 500 ms slots and must strictly advance from the
        // parent. A fast local producer can build two blocks in one slot, so
        // advance to the first slot after the parent when wall-clock time has
        // not moved far enough yet.
        let wall_clock_timestamp: BlockTimestamp = TimePoint::now().into();
        let empty_block_interval_slots = self
            .node_config
            .as_ref()
            .map_or(10, |config| config.empty_block_interval_slots());
        let parent_timestamp = self.timestamp_for_parent(&self.preferred_id)?;
        let timestamp = BlockTimestamp::new(
            wall_clock_timestamp
                .slot()
                .max(parent_timestamp.slot().saturating_add(1)),
        );

        // The timer also removes expired entries, but build against the exact
        // timestamp committed to this candidate block so a direct build call
        // cannot select an expired transaction.
        mempool.prune_expired(&timestamp.to_time_point());

        let mut db = self.db.clone();
        db.arena_start_undo_session(); // the block session; retained on the pending chain
        if let Err(error) = self.prepare_protocol_execution() {
            db.arena_undo();
            return Err(error);
        }

        // Expiry clearing is part of the block's state, so it belongs inside the
        // block's session rather than before it.
        db.clear_expired_input_transactions(&timestamp.into())?;

        self.block_active_schedule = block_schedule.clone();

        // A queued protocol feature is activated by the next block header, just
        // as Leap's producer path emits its protocol_feature_activation
        // extension. Capture the parent queue before this block's transactions
        // run; a preactivation created by a transaction in this block belongs to
        // the following block.
        let protocol_feature_activations: Vec<Digest> = db
            .preactivated_protocol_features()
            .into_iter()
            .map(Digest)
            .collect();
        if !protocol_feature_activations.is_empty() {
            let digests: Vec<[u8; 32]> = protocol_feature_activations
                .iter()
                .map(|digest| digest.0)
                .collect();
            db.activate_protocol_features(
                &digests,
                BlockHeader::num_from_id(&self.preferred_id) + 1,
            )?;
        }

        // A proposal made in an earlier block may become the new pending
        // schedule in this header. Never publish a proposal authored by a
        // transaction in the block currently being assembled.
        let new_pending_schedule = if parent_schedule_state.pending.is_none() {
            match db.proposed_schedule() {
                Some((proposal_block, packed)) if proposal_block < block_height => {
                    let schedule = ProducerSchedule::read_bounded(&packed).map_err(|error| {
                        ChainError::BlockError(format!("invalid stored proposed schedule: {error}"))
                    })?;
                    db.clear_proposed_schedule()?;
                    Some(schedule)
                }
                _ => None,
            }
        } else {
            None
        };

        self.block_pending_schedule = if new_pending_schedule.is_some() {
            new_pending_schedule.clone()
        } else if block_schedule.version == parent_schedule_state.active.version {
            parent_schedule_state.pending.clone()
        } else {
            None
        };

        // onblock heads the block, before any mempool transaction, so its action
        // digests come first in the action merkle — matching what validators
        // recompute in `execute_block`.
        let previous = self.preferred_id;
        let (onblock_digests, _proposed_schedule, onblock_trace) =
            self.run_onblock(protocol_context, &timestamp, previous, &block_status, false)?;
        action_receipt_digests.extend(onblock_digests);
        if let Some(trace) = onblock_trace {
            transaction_traces.push(trace);
        }
        if block_schedule.version != parent_schedule_state.active.version {
            self.update_producers_authority(&block_schedule.producers)?;
        }

        // Scheduled transactions are selected from durable Arena state, never
        // from the mempool. Their raw transaction bytes have no signatures: the
        // source chain authorized them when they were scheduled. Nested undo
        // sessions keep retirement separate from payload and `onerror` state.
        let now = timestamp.to_time_point().time_since_epoch().count();
        let disable_deferred_stage_1 =
            db.protocol_feature_activated(DISABLE_DEFERRED_TRXS_STAGE_1_FEATURE_DIGEST);
        let scheduled_transactions = if disable_deferred_stage_1 {
            // After stage 1 every pending deferred transaction is retired as
            // expired, even when its delay and expiration have not elapsed.
            db.arena_deferred_transactions()
        } else {
            db.arena_due_deferred_transactions(now)
        };
        for scheduled in scheduled_transactions {
            if disable_deferred_stage_1 || scheduled.expiration < now {
                // Leap retires an expired generated transaction without
                // executing its payload and commits only its transaction ID.
                let receipt = crate::chain::transaction::TransactionReceiptHeader::new(
                    crate::chain::transaction::TransactionStatus::Expired,
                    0,
                    0u32.into(),
                );
                let mut trace = TransactionTrace::default();
                trace.id = Id::new(scheduled.trx_id);
                trace.block_num = self.last_accepted_block().block_num() + 1;
                trace.block_time = timestamp.clone();
                trace.scheduled = true;
                trace.receipt = receipt.clone();
                retire_deferred_transaction(
                    &mut self.db,
                    scheduled.trx_id,
                    scheduled.payer,
                    scheduled.packed_trx.len(),
                )?;
                transaction_traces.push(trace);
                transaction_receipts.push_back(TransactionReceipt::for_id(
                    receipt,
                    Id::new(scheduled.trx_id),
                ));
                continue;
            }
            let transaction = PackedTransaction::from_deferred_transaction_bytes(Bytes::from(
                scheduled.packed_trx.clone(),
            ))
            .map_err(|error| {
                ChainError::TransactionError(format!(
                    "cannot decode deferred transaction {}: {error}",
                    hex::encode(scheduled.trx_id)
                ))
            })?;
            if transaction.id().as_bytes() != scheduled.trx_id {
                db.arena_undo();
                return Err(ChainError::TransactionError(format!(
                    "deferred transaction {} has an id that does not match its packed bytes",
                    hex::encode(scheduled.trx_id)
                )));
            }
            // Leap refunds and removes the generated-transaction object before
            // executing its payload. Keep that retirement in an outer session
            // while the payload runs in a child session: an objective payload
            // failure rolls back its mutations without restoring the retired
            // generated transaction before `onerror` runs.
            db.arena_start_undo_session();
            if let Err(error) = retire_deferred_transaction(
                &mut self.db,
                scheduled.trx_id,
                scheduled.payer,
                scheduled.packed_trx.len(),
            ) {
                db.arena_undo();
                return Err(error);
            }
            db.arena_start_undo_session();
            match self.execute_deferred_transaction_with_failure(
                &transaction,
                &timestamp,
                &block_status,
                scheduled.published,
            ) {
                Ok(result) => {
                    db.arena_squash();
                    db.arena_squash();
                    transaction_traces.push(result.trace.clone());
                    transaction_receipts.push_back(TransactionReceipt::for_id(
                        result.trace.receipt,
                        Id::new(scheduled.trx_id),
                    ));
                    action_receipt_digests.extend(result.action_receipt_digests);
                }
                Err((deferred_error, failure_cpu_us)) => {
                    db.arena_undo();
                    // XPR retires a failed generated transaction by sending its
                    // original raw bytes to `eosio::onerror`, with the original
                    // sender as receiver. The callback is its own session: none
                    // of the failed transaction's state may leak into it.
                    db.arena_start_undo_session();
                    match self.execute_deferred_onerror(&scheduled, &timestamp, &block_status) {
                        Ok(result) => {
                            db.arena_squash();
                            db.arena_squash();
                            transaction_traces.push(result.trace.clone());
                            transaction_receipts.push_back(TransactionReceipt::for_id(
                                result.trace.receipt,
                                Id::new(scheduled.trx_id),
                            ));
                            action_receipt_digests.extend(result.action_receipt_digests);
                        }
                        Err(onerror_error) => {
                            db.arena_undo();
                            // Both the deferred transaction and its callback
                            // failed objectively. Retire it with the original
                            // transaction id and billed failure CPU.
                            let account = transaction
                                .get_transaction()
                                .first_authorizer()
                                .ok_or_else(|| {
                                    ChainError::TransactionError(
                                        "deferred transaction has no authorizer".into(),
                                    )
                                })?;
                            ResourceLimitsManager::add_transaction_usage(
                                &mut self.db,
                                &Name::new(account),
                                failure_cpu_us as u64,
                                0,
                                timestamp.slot(),
                                true,
                            )?;
                            let receipt = crate::chain::transaction::TransactionReceiptHeader::new(
                                crate::chain::transaction::TransactionStatus::HardFail,
                                failure_cpu_us,
                                0u32.into(),
                            );
                            let mut trace = TransactionTrace::default();
                            trace.id = Id::new(scheduled.trx_id);
                            trace.block_num = self.last_accepted_block().block_num() + 1;
                            trace.block_time = timestamp.clone();
                            trace.scheduled = true;
                            trace.receipt = receipt.clone();
                            db.arena_squash();
                            transaction_traces.push(trace);
                            transaction_receipts.push_back(TransactionReceipt::for_id(
                                receipt,
                                Id::new(scheduled.trx_id),
                            ));
                            warn!(
                                "deferred transaction {} and onerror both failed; retired as hard_fail: {deferred_error}; {onerror_error}",
                                hex::encode(scheduled.trx_id)
                            );
                        }
                    }
                }
            }
        }

        // Get transactions from the mempool
        let mut rejected_input_transaction = false;
        while let Some((transaction, original_deadline, cpu_points)) =
            mempool.pop_transaction_with_deadline_and_cpu()
        {
            if pending_tx_ids.contains(transaction.id()) {
                deferred.push((transaction, original_deadline, cpu_points));
                continue;
            }
            // A transaction that failed against unchanged state is not retried
            // until the chain has advanced past its backoff. Re-running it on
            // every block cost 250-305 attempts per transaction and a tenfold
            // block rate for ten minutes (Paul, 2026-12-16).
            if !mempool.is_retryable(transaction.id(), block_height) {
                deferred.push((transaction, original_deadline, cpu_points));
                continue;
            }

            db.arena_start_undo_session(); // open the per-transaction session
            let transaction_result = self.execute_transaction_with_protocol(
                &transaction,
                protocol_context,
                &timestamp,
                &block_status,
                TransactionResourceMode::Measure,
                AuthorizationCheck::Required,
                None,
            );

            match transaction_result {
                Ok(result) => {
                    db.arena_squash(); // fold the tx into the block

                    // Add the transaction to the block
                    transaction_traces.push(result.trace.clone());
                    let receipt = TransactionReceipt::new(result.trace.receipt, transaction);
                    transaction_receipts.push_back(receipt);
                    action_receipt_digests.extend(result.action_receipt_digests);
                }
                // The block's CPU/NET budget is spent. The transaction is
                // valid for the next block, so return it and everything still
                // pooled instead of failing and dropping it: Leap carries such
                // transactions forward, and dropping them lost 260 of 500
                // valid transfers in Paul's 2026-12-13 run with a status that
                // never recovered. Executing the rest would only burn CPU to
                // hit the same wall, so drain the pool without running them.
                Err(e) if e.is_block_resource_exhausted() => {
                    db.arena_undo();
                    deferred.push((transaction, original_deadline, cpu_points));
                    while let Some((rest, rest_deadline, rest_cpu)) =
                        mempool.pop_transaction_with_deadline_and_cpu()
                    {
                        deferred.push((rest, rest_deadline, rest_cpu));
                    }
                    break;
                }
                Err(ChainError::DuplicateTransaction(_)) => {
                    // Already included in an accepted block since admission:
                    // drop silently from the pool rather than warning or
                    // backing off a transaction that can never run again.
                    db.arena_undo();
                }
                Err(e) => {
                    rejected_input_transaction = true;
                    failed_transactions.push(TransactionExecutionFailure {
                        id: transaction.id().clone(),
                        error: e.to_string(),
                    });
                    warn!(
                        "transaction {} failed to execute, keeping pooled: {}",
                        transaction.id(),
                        e
                    );

                    db.arena_undo(); // a failed tx leaves no trace
                    // A transaction that passed push preflight but fails later
                    // stays pooled until its expiry, so an order-dependent
                    // transaction can succeed once its predecessor lands and
                    // the reported status remains admitted with a reason. It is
                    // not retried on the very next block: the state it failed
                    // against has not changed yet, so the attempt would fail
                    // again and only cost the producer work.
                    mempool.defer_retry(transaction.id(), block_height);
                    deferred.push((transaction, original_deadline, cpu_points));
                }
            }
        }

        // Return deferred transactions to the mempool with their original local
        // expiry deadline and measured CPU cost preserved, so a deferral does
        // not shrink the payer's reservation to the `min_transaction_cpu_usage`
        // floor.
        for (tx, original_deadline, cpu_points) in deferred {
            mempool.requeue_deferred_with_cpu(tx, original_deadline, cpu_points);
        }

        let rejected_batch_without_deferred = rejected_input_transaction;

        // Rate-limit empty-pool builds to one per `empty_block_interval_ms`
        // (five seconds by default). This keeps head time current for clients after quiet periods.
        // If woken by transactions and every input transaction failed during
        // execution, return an empty block instead of an RPC build error.
        // Otherwise the VM reports a failed build after correctly deferring
        // the failed transactions; the engine may stop its current production
        // attempt even though the mempool is now clean. Empty blocks are valid
        // on the verification path.
        if transaction_receipts.is_empty()
            && !rejected_batch_without_deferred
            && timestamp.slot().saturating_sub(parent_timestamp.slot()) < empty_block_interval_slots
        {
            db.arena_undo(); // discard the empty block's session
            return Err(ChainError::EmptyBlockSkipped(format!(
                "empty-block interval of {empty_block_interval_slots} slots not reached"
            )));
        }

        // Create a new block
        let transaction_mroot = self.calculate_trx_merkle(&transaction_receipts)?;
        let action_mroot = self.calculate_action_merkle(&mut action_receipt_digests)?;
        let mut block = SignedBlock::new(
            self.preferred_id,
            timestamp,
            self.node_config.as_ref().unwrap().producer_name, // Use producer name from config
            transaction_receipts,
            transaction_mroot,
            action_mroot,
        );
        block
            .signed_block_header
            .header
            .set_protocol_feature_activations(&protocol_feature_activations)?;
        if let Some(cert) = &activation_certificate {
            block
                .signed_block_header
                .header
                .set_activation_certificate(cert)?;
        }

        let node = self.node_config.as_ref().unwrap();
        let producer = node.producer_name;
        let producer_key = node.producer_key.as_ref().ok_or_else(|| {
            ChainError::BlockError(
                "block production is enabled but producer_key is not configured".into(),
            )
        })?;
        let signing_key = producer_key.get_public_key();
        let signing_schedule = if self.validator_signing_decoupled {
            &self.validator_schedule
        } else {
            &block_schedule
        };
        match signing_schedule.block_signing_key(&producer) {
            Some(scheduled) if *scheduled == signing_key => {}
            _ => {
                db.arena_undo(); // discard this block's session
                return Err(ChainError::BlockError(format!(
                    "node key is not the active schedule key for producer {}; refusing to produce",
                    producer
                )));
            }
        }
        block.signed_block_header.header.schedule_version = block_schedule.version;
        block.signed_block_header.header.new_producers = new_pending_schedule;

        // Sign the block with the producer's key over the full header — including
        // any schedule change — so validators authenticate it against the schedule.
        let sig_digest = if node.antelope_block_signatures {
            self.header_signing_state_for_parent(&self.preferred_id)?
                .signing_digest(&block.signed_block_header.header)?
        } else {
            block.signed_block_header.header.sig_digest()?
        };
        block.signed_block_header.signature = producer_key.sign(&sig_digest)?;

        // We built this block so no need to verify it again. Delay exposing it
        // as verified until every fallible end-of-block write succeeds.
        let block_id = block.id()?;

        // The permission rewrite is block state: keep it in the block's undo
        // session so forks unwind it and SHiP observes it before accept/commit.
        // Match the end-of-block bookkeeping that `execute_block` applies at
        // verify/accept, so the retained state is identical to what a re-execution
        // would commit, then retain the block on the pending chain (it was built
        // on the current tip). The arena session opened with `block_session` stays
        // open in lockstep — committed if this block is accepted, undone if the
        // chain unwinds past it.
        self.finalize_block_resources(block.block_num())?;
        self.verified_blocks.insert(block_id, block.clone());
        self.pending_chain.push(PendingBlock {
            id: block_id,
            parent: self.preferred_id,
            traces: transaction_traces,
        });

        Ok(BlockBuildOutcome {
            block,
            failed_transactions,
        })
    }

    fn schedule_state_for_parent(
        &self,
        parent_id: &Id,
    ) -> Result<ProducerScheduleState, ChainError> {
        let mut state = ProducerScheduleState {
            active: self.active_schedule.clone(),
            pending: self.pending_schedule.clone(),
        };
        let path = self.verified_path_from_accepted(parent_id).ok_or_else(|| {
            ChainError::BlockError(format!(
                "cannot resolve producer schedule: parent {} is unknown",
                parent_id
            ))
        })?;
        for block in path {
            state.apply_header(&block.signed_block_header.header)?;
        }
        Ok(state)
    }

    // The verified, not-yet-accepted blocks from just after the last accepted
    // block up to and including `tip_id`, oldest first; empty when `tip_id` is the
    // last accepted block. `None` when `tip_id` does not descend from it through
    // verified blocks.
    //
    // This walks `verified_blocks` rather than `pending_chain` on purpose. The
    // pending chain only holds the blocks whose state is currently materialized,
    // and accepting a block unwinds every speculative descendant from it while
    // those descendants stay verified. Consensus keeps pipelining, so the next
    // block to verify can be the child of one of them; resolving its parent from
    // the pending chain alone rejects it as unknown and the chain stops.
    fn verified_path_from_accepted(&self, tip_id: &Id) -> Option<Vec<&SignedBlock>> {
        let mut path = Vec::new();
        let mut cursor = *tip_id;
        while cursor != self.last_accepted_block_id {
            // A verified chain can never be longer than the verified set; this
            // only bounds the walk if the map were ever corrupted into a cycle.
            if path.len() > self.verified_blocks.len() {
                return None;
            }
            let block = self.verified_blocks.get(&cursor)?;
            cursor = *block.previous_id();
            path.push(block);
        }
        path.reverse();
        Some(path)
    }

    fn header_signing_state_for_parent(
        &self,
        parent_id: &Id,
    ) -> Result<HeaderSigningState, ChainError> {
        let path = self.verified_path_from_accepted(parent_id).ok_or_else(|| {
            ChainError::BlockError(format!(
                "cannot resolve Antelope signing state for unknown parent {parent_id}"
            ))
        })?;
        let mut state = self.header_signing_state.clone();
        for block in path {
            state.accept(block)?;
        }
        Ok(state)
    }

    /// The first slot a block built on the preferred head may take.
    pub fn next_block_slot(&self) -> Result<u32, ChainError> {
        Ok(self
            .timestamp_for_parent(&self.preferred_id)?
            .slot()
            .saturating_add(1))
    }

    fn timestamp_for_parent(&self, parent_id: &Id) -> Result<BlockTimestamp, ChainError> {
        if *parent_id == self.last_accepted_block_id {
            return Ok(*self.last_accepted_block.timestamp());
        }

        self.verified_blocks
            .get(parent_id)
            .map(|block| *block.timestamp())
            .ok_or_else(|| {
                ChainError::BlockError(format!(
                    "cannot resolve timestamp: parent {} is unknown",
                    parent_id
                ))
            })
    }

    // Test/helper: make a schedule the active one directly, bumping the version.
    // Production activation goes through `accept_block`, which reads the schedule
    // from the accepted block's header so it matches what the block log carries.
    #[cfg(test)]
    fn activate_producer_schedule(
        &mut self,
        producers: Vec<ProducerKey>,
    ) -> Result<(), ChainError> {
        self.active_schedule = ProducerSchedule {
            version: self.active_schedule.version + 1,
            producers,
        };
        info!(
            "activated producer schedule version {}",
            self.active_schedule.version
        );
        Ok(())
    }

    // Authenticate a block against a schedule: recover the signer from the
    // producer signature over the header's sig digest and require it to be the
    // block producer's key in `schedule`. The caller passes the schedule active as
    // of the block's parent (`schedule_active_for_parent`).
    fn verify_block_signature(
        &self,
        block: &SignedBlock,
        schedule: &ProducerSchedule,
        signing_state: &HeaderSigningState,
    ) -> Result<PublicKey, ChainError> {
        let header = &block.signed_block_header.header;
        let digest = if self
            .node_config
            .as_ref()
            .is_some_and(|config| config.antelope_block_signatures)
        {
            signing_state.signing_digest(header)?
        } else {
            header.sig_digest()?
        };
        let signer = block
            .signed_block_header
            .signature
            .recover_public_key(&digest)?;
        Self::verify_block_signer(block, schedule, &signer)?;
        Ok(signer)
    }

    fn verify_block_signer(
        block: &SignedBlock,
        schedule: &ProducerSchedule,
        signer: &PublicKey,
    ) -> Result<(), ChainError> {
        let header = &block.signed_block_header.header;
        let expected = schedule
            .block_signing_key(&header.producer)
            .ok_or_else(|| {
                ChainError::BlockError(format!(
                    "block producer {} is not in the active schedule",
                    header.producer
                ))
            })?;
        if signer != expected {
            return Err(ChainError::BlockError(format!(
                "block signature recovered {signer}, expected {expected} for producer {} in schedule version {}",
                header.producer, schedule.version
            )));
        }
        Ok(())
    }

    /// Verify a block against the schedule active as of its parent, execute it
    /// speculatively, and require our re-derived action and transaction merkle
    /// roots to match the ones the header commits to. The VM reproduces block
    /// ids bit-for-bit (see `block_ids_replay_bit_for_bit_from_serialized_bytes`),
    /// so a divergent re-execution is rejected here rather than silently
    /// accepted — there is no path that skips the root check.
    pub async fn verify_block(
        &mut self,
        block: &SignedBlock,
        mempool: &mut Mempool,
    ) -> Result<(), ChainError> {
        self.verify_block_impl(block, None, mempool, true, false)
    }

    /// Synchronous block-verification entry point for blocking worker threads
    /// so slow contract execution cannot starve Tokio async workers (#128§2).
    pub fn verify_block_sync(
        &mut self,
        block: &SignedBlock,
        mempool: &mut Mempool,
    ) -> Result<(), ChainError> {
        self.verify_block_impl(block, None, mempool, true, false)
    }

    /// Consume a migration-only proof produced by the header authenticator.
    /// The controller independently resolves and compares the active producer
    /// key, skipping only the already-completed secp256k1 recovery.
    #[doc(hidden)]
    pub async fn verify_authenticated_migration_block(
        &mut self,
        authenticated: &AuthenticatedMigrationBlock,
        mempool: &mut Mempool,
    ) -> Result<(), ChainError> {
        self.verify_block_impl(
            &authenticated.block,
            Some(&authenticated.signer),
            mempool,
            true,
            false,
        )
    }

    /// Replay a historical block whose execution and header authentication are
    /// trusted by the migration importer. The old Leap fixtures predate the
    /// current packed-transaction digest representation, so their committed
    /// transaction root cannot be reconstructed from the JSON transaction
    /// payload. The replay harness compares the resulting state and SHiP
    /// deltas against frozen golden data instead of requiring either root to
    /// be reconstructed from that legacy payload.
    #[cfg(test)]
    async fn verify_authenticated_historical_replay_block(
        &mut self,
        authenticated: &AuthenticatedMigrationBlock,
        mempool: &mut Mempool,
    ) -> Result<(), ChainError> {
        self.verify_block_impl(
            &authenticated.block,
            Some(&authenticated.signer),
            mempool,
            false,
            true,
        )
    }

    fn verify_block_impl(
        &mut self,
        block: &SignedBlock,
        recovered_signer: Option<&PublicKey>,
        mempool: &mut Mempool,
        validate_semantic_roots: bool,
        historical_replay: bool,
    ) -> Result<(), ChainError> {
        let block_id = block.id()?;
        if self.verified_blocks.contains_key(&block_id) {
            return Ok(());
        } else if let Some(block_log) = &self.block_log {
            if let Ok(existing_block) = block_log.read_block(block.block_num()) {
                let existing_block = SignedBlock::read(existing_block.as_slice(), &mut 0)?;

                if existing_block.id()? == block_id {
                    self.verified_blocks.insert(block_id, block.clone());
                    warn!(
                        "block {} already exists in block log, skipping verification",
                        block_id
                    );
                    return Ok(());
                } else {
                    warn!(
                        "block {} has same block number as existing block in block log but different id, rejecting",
                        block_id
                    );
                    return Err(ChainError::NetworkError(format!(
                        "block with id {} has same block number as existing block in block log but different id",
                        block_id
                    )));
                }
            }
        }

        self.ensure_protocol_version_supported(block.block_num())?;

        // Verify the block. Authenticate the signature against the schedule active
        // as of this block's parent — folding in any pending ancestor's change —
        // rather than whatever happens to be accepted right now, so two nodes
        // reach the same verdict regardless of accept timing.
        block.validate_syntactically(&self.db)?;
        let header_cert = block.signed_block_header.header.activation_certificate()?;
        if let Some(gate) = &self.migration_activation_gate {
            if block.block_num() == gate.halt_height + 1 {
                let cert = header_cert.as_ref().ok_or_else(|| {
                    ChainError::BlockError(format!(
                        "block {} is missing required migration activation COMMIT certificate",
                        block.block_num()
                    ))
                })?;
                gate.verify_certificate(cert)?;
            } else if header_cert.is_some() {
                return Err(ChainError::BlockError(format!(
                    "block {} carries unexpected migration activation certificate (only allowed at {})",
                    block.block_num(),
                    gate.halt_height + 1
                )));
            }
        } else if header_cert.is_some() {
            return Err(ChainError::BlockError(
                "block carries migration activation certificate on a chain without sealed start configured"
                    .into(),
            ));
        }
        let mut block_schedule_state = self.schedule_state_for_parent(block.previous_id())?;
        let schedule_promoted =
            block_schedule_state.apply_header(&block.signed_block_header.header)?;
        let block_schedule = block_schedule_state.active;
        let signing_schedule = if self.validator_signing_decoupled {
            if schedule_promoted
                && let Some(node) = self.node_config.as_ref()
                && block_schedule.block_signing_key(&node.producer_name)
                    != self
                        .validator_schedule
                        .block_signing_key(&node.producer_name)
            {
                warn!(
                    "verified DPoS schedule version {} excluded or rotated validator producer {}; keeping Avalanche validator signing schedule active",
                    block_schedule.version, node.producer_name
                );
            }
            &self.validator_schedule
        } else {
            &block_schedule
        };
        let parent_signing_state = self.header_signing_state_for_parent(block.previous_id())?;
        let parent_timestamp = self.timestamp_for_parent(block.previous_id())?;
        let now_timestamp: BlockTimestamp = TimePoint::now().into();
        if !historical_replay {
            block
                .signed_block_header
                .header
                .validate_timestamp(&parent_timestamp, &now_timestamp)?;
        }
        let block_signer = if let Some(signer) = recovered_signer {
            Self::verify_block_signer(block, signing_schedule, signer)?;
            signer.clone()
        } else {
            self.verify_block_signature(block, signing_schedule, &parent_signing_state)?
        };
        // Surface duplicate-producer misconfiguration: on a standard DPoS chain,
        // if a peer block carries our configured `producer_name` (and is not a
        // block this node already built/verified), report it loudly so operators
        // spot two validators sharing one producer name immediately instead of
        // silently rotating turns. On #122-decoupled imported chains every
        // validator intentionally shares the canonical `producer_name` and
        // `genesis.initial_key`, so skip when decoupled and `block_signer`
        // matches our configured schedule key; still report if a different
        // signer key is seen. Only producers report it: an API/history node also
        // configures a `producer_name` but never signs, so it would flag every
        // block. The report is emitted once per offending `(producer, signer)`
        // pair.
        let expected_decoupled_signer = self
            .validator_signing_decoupled
            .then(|| {
                self.node_config.as_ref().and_then(|node| {
                    self.validator_schedule
                        .block_signing_key(&node.producer_name)
                })
            })
            .flatten();
        if let Some(node) = self.node_config.as_ref()
            && node.block_production_enabled
            && block.signed_block_header.header.producer == node.producer_name
            && expected_decoupled_signer.is_none_or(|expected| expected != &block_signer)
            && self
                .logged_duplicate_producers
                .insert((node.producer_name, block_signer))
        {
            error!(
                "duplicate producer name detected: verified peer block {} (id {}) signed as our configured producer {}; ensure each validator uses a distinct producer_name",
                block.block_num(),
                block_id,
                node.producer_name
            );
        }
        self.block_active_schedule = block_schedule;
        self.block_pending_schedule = block_schedule_state.pending;

        let parent_block_id = block.previous_id().clone();
        let block_status = BlockStatus::Verifying;
        // Reconcile the pending chain to the parent, reusing any already-executed
        // prefix instead of re-running every unaccepted ancestor.
        self.replay_accepted_state_to(parent_block_id.clone(), &block_status, mempool)?;

        // This block's own session sits on top of the reconciled parent state. If
        // execution or validation below fails, each early return undoes the arena
        // session explicitly, leaving the pending chain at the parent.
        self.db.arena_start_undo_session(); // the block session; retained on the pending chain

        // The arena has no RAII undo hook, so every failure path below mirrors the
        // undo explicitly before returning, keeping the session stack depth right.
        // First-time validation of a peer's block: neither its signatures nor its
        // resource receipts have been checked here, so both validations are
        // mandatory. The migration entry point is restricted to blocks whose
        // header authentication was prepared by `MigrationBlockAuthenticator`;
        // it deliberately uses the trusted replay path needed by the offline
        // historical importer and never handles live peer admission.
        let (authorization_check, resource_mode) = if recovered_signer.is_some() {
            (
                AuthorizationCheck::AlreadyValidated,
                if historical_replay {
                    BlockResourceMode::ReplayHistoricalReceipts
                } else {
                    BlockResourceMode::ReplayValidatedReceipts
                },
            )
        } else {
            (
                AuthorizationCheck::Required,
                BlockResourceMode::ValidateReceipts,
            )
        };
        self.db
            .set_historical_replay_compatibility(historical_replay);
        let execution = self.execute_block(
            block,
            &block_status,
            mempool,
            authorization_check,
            resource_mode,
        );
        self.db.set_historical_replay_compatibility(false);
        let (transaction_traces, transaction_mroot, action_mroot, _proposed_schedule) =
            match execution {
                Ok(v) => v,
                Err(e) => {
                    self.db.arena_undo();
                    return Err(e);
                }
            };

        let semantic_validation = if validate_semantic_roots {
            block.validate_semantically(transaction_mroot, action_mroot)
        } else {
            Ok(())
        };
        if let Err(e) = semantic_validation {
            self.db.arena_undo();
            return Err(e);
        }

        let block_id = block.id()?;
        self.verified_blocks.insert(block_id, block.clone());

        // Retain the executed block on the pending chain so `accept_block` can
        // commit it without re-executing. The arena session stays open in lockstep.
        self.pending_chain.push(PendingBlock {
            id: block_id,
            parent: parent_block_id,
            traces: transaction_traces,
        });

        Ok(())
    }

    pub fn accept_block(&mut self, block_id: &Id, mempool: &mut Mempool) -> Result<(), ChainError> {
        self.accept_block_inner(block_id, mempool, None)
    }

    /// Accept a migration block with the exact source bytes bound during
    /// authentication, avoiding an otherwise redundant full block repack.
    #[doc(hidden)]
    pub fn accept_authenticated_migration_block(
        &mut self,
        authenticated: &AuthenticatedMigrationBlock,
        mempool: &mut Mempool,
    ) -> Result<(), ChainError> {
        let block_id = authenticated.block.id()?;
        self.accept_block_inner(&block_id, mempool, authenticated.packed())
    }

    fn accept_block_inner(
        &mut self,
        block_id: &Id,
        mempool: &mut Mempool,
        source_packed: Option<&[u8]>,
    ) -> Result<(), ChainError> {
        let block = {
            self.verified_blocks
                .get(block_id)
                .cloned()
                .ok_or(ChainError::NetworkError(format!(
                    "block with id {} not verified",
                    block_id
                )))?
        };
        self.ensure_protocol_version_supported(block.block_num())?;

        // Resolve every fallible property of the accepted header before touching
        // speculative state or publishing any log. Once chainbase and the arena
        // are committed below, the rest of this function is infallible.
        let accepted_block_id = block.id().map_err(|error| {
            ChainError::BlockError(format!("failed to calculate accepted block id: {error}"))
        })?;
        if accepted_block_id != *block_id {
            return Err(ChainError::BlockError(format!(
                "verified block cache key {block_id} does not match packed block id {accepted_block_id}"
            )));
        }
        let mut accepted_schedule_state = ProducerScheduleState {
            active: self.active_schedule.clone(),
            pending: self.pending_schedule.clone(),
        };
        accepted_schedule_state.apply_header(&block.signed_block_header.header)?;
        let mut accepted_signing_state =
            self.header_signing_state_for_parent(block.previous_id())?;
        accepted_signing_state.accept(&block)?;

        // Pack the block before touching the pending chain. In the fast path below
        // the front session is `remove`d from the chain but only detached from
        // auto-undo by `push()` afterwards; a fallible step in between (like this
        // pack) that bailed via `?` would drop the front session and wrongly undo
        // the chain *tip* (the front is the stack bottom). Doing it here keeps the
        // remove(0)→push() window free of fallible operations.
        let packed_block = match source_packed {
            Some(bytes) => Cow::Borrowed(bytes),
            None => Cow::Owned(block.pack().map_err(|e| {
                ChainError::TransactionError(format!("failed to pack block {}: {}", block_id, e))
            })?),
        };

        // The three files form one logical accept record when state-history is
        // enabled. Capture all restore points before changing candidate state,
        // so a failed append (including a partial write inside the failing log)
        // can remove the whole record. Migration replay still checkpoints the
        // idle SHiP logs, which keeps rollback handling identical and cheap.
        let block_checkpoint = self
            .block_log
            .as_ref()
            .ok_or_else(|| ChainError::InternalError("block log not initialized".to_string()))?
            .checkpoint()
            .map_err(|error| {
                ChainError::InternalError(format!("failed to checkpoint block log: {error}"))
            })?;
        let trace_checkpoint = self
            .trace_log
            .as_ref()
            .ok_or_else(|| ChainError::InternalError("trace log not initialized".to_string()))?
            .checkpoint()
            .map_err(|error| {
                ChainError::InternalError(format!("failed to checkpoint trace log: {error}"))
            })?;
        let chain_state_log = self.chain_state_log.as_ref().ok_or_else(|| {
            ChainError::InternalError("chain state log not initialized".to_string())
        })?;
        let chain_state_checkpoint = chain_state_log.checkpoint().map_err(|error| {
            ChainError::InternalError(format!("failed to checkpoint chain state log: {error}"))
        })?;

        // Fast path: consensus accepts blocks in order, so the accepted block is
        // the front of the pending chain (its parent is the last accepted block,
        // which the chain invariant guarantees). Commit that retained session and
        // reuse its traces rather than re-executing. The rest of the chain stays
        // live: chainbase commits only the oldest undo state.
        let front_matches = self
            .pending_chain
            .first()
            .map(|p| p.id == *block_id)
            .unwrap_or(false);

        // A state-history delta is read from the top arena undo session. Remove
        // speculative descendants first so this accepted block cannot publish a
        // child block's changes as its own delta.
        if front_matches {
            self.unwind_pending_to(1)?;
        }
        let transaction_traces = if front_matches {
            let front = self.pending_chain.remove(0);
            // `execute_block` removes accepted transactions from the mempool as it
            // runs; the retained pass did not (build pops them while assembling,
            // verify never touches the mempool), so mirror that here.
            for receipt in &block.transactions {
                if let Some(transaction) = receipt.packed_trx() {
                    mempool.remove_transaction(transaction.id());
                }
            }
            front.traces
        } else {
            // Fallback: the block is not the retained front (e.g. a fork sibling
            // won, or nothing is pending). Discard the pending chain and execute
            // the block fresh on top of the last accepted state.
            if block.previous_id() != &self.last_accepted_block_id {
                return Err(ChainError::NetworkError(format!(
                    "cannot accept block {} out of order: its parent is not the last accepted block",
                    block_id
                )));
            }
            self.clear_pending()?;
            self.db.arena_start_undo_session(); // the fallback accept session; committed below
            let block_status = BlockStatus::Accepting;
            // Fallback accept re-executes from scratch. This is a rare path (a
            // fork sibling won, or nothing was pending) and it is not guaranteed
            // that this block came through `verify_block` here, so check.
            match self.execute_block(
                &block,
                &block_status,
                mempool,
                AuthorizationCheck::Required,
                BlockResourceMode::ValidateReceipts,
            ) {
                Ok((transaction_traces, _, _, _)) => transaction_traces,
                Err(e) => {
                    self.db.arena_undo();
                    return Err(ChainError::DatabaseError(format!(
                        "failed to execute block {}: {}",
                        block_id, e
                    )));
                }
            }
        };

        // Publish SHiP payloads before the block-log record, which is the
        // durable accepted-state marker on restart. A one-shot migration replay
        // can omit these derived payloads while preserving block validation,
        // execution, Arena commits, and the canonical block log. Roll all logs
        // and the arena session back if any reversible append fails.
        let append_result = (|| -> Result<(), ChainError> {
            let state_history_enabled = self
                .node_config
                .as_ref()
                .is_none_or(|config| config.state_history_enabled);
            if state_history_enabled {
                self.store_traces(block_id, &transaction_traces)?;
                self.store_chain_state(block_id)?;
            }
            let block_log = self.block_log.as_ref().expect("block log was preflighted");
            let append = if self.bulk_replay_mode() {
                block_log.append_deferred_sync(*block_id, &packed_block)
            } else {
                block_log.append(*block_id, &packed_block)
            };
            append.map_err(|e| {
                ChainError::InternalError(format!(
                    "failed to append block {} to block log: {}",
                    block_id, e
                ))
            })?;
            Ok(())
        })();
        if let Err(error) = append_result {
            let rollback_errors = self.rollback_accept_logs(
                &block_checkpoint,
                &trace_checkpoint,
                &chain_state_checkpoint,
            );
            self.db.arena_undo();
            for receipt in &block.transactions {
                if let Some(transaction) = receipt.packed_trx() {
                    mempool.add_transaction(transaction.clone());
                }
            }
            if rollback_errors.is_empty() {
                return Err(error);
            }
            return Err(ChainError::fatal_consistency(format!(
                "block accept failed ({error}) and log rollback was incomplete: {}",
                rollback_errors.join("; ")
            )));
        }
        self.verified_blocks.remove(block_id);
        self.last_accepted_block = block.clone();
        self.last_accepted_block_id = accepted_block_id;
        self.header_signing_state = accepted_signing_state;
        self.db.commit(block.block_num() as i64)?;
        // The block log already holds this block; make its state change
        // durable too, so a kill from here on restarts at this block. The
        // block is accepted and committed, so a failure cannot be undone:
        // stop rather than keep running on state that would not survive.
        let wal_max_bytes = self.node_config.as_ref().map_or(
            pulsevm_database::DEFAULT_ARENA_WAL_MAX_BYTES,
            |config| {
                jittered_wal_threshold(
                    config.arena_wal_max_bytes,
                    config.producer_name.to_string().as_bytes(),
                    self.db_path.as_deref().unwrap_or("").as_bytes(),
                    &self.node_identity,
                )
            },
        );
        // A bulk migration replay checkpoints for itself when it finishes and
        // would pay an fsync per block for a log it never reads.
        if !self.bulk_replay_mode() {
            self.db.arena_flush_wal(wal_max_bytes).map_err(|error| {
                ChainError::fatal_consistency(format!(
                    "block {} was accepted but its state change could not be made durable: {error}",
                    block.block_num()
                ))
            })?;
        }
        for upgrade in self
            .protocol_upgrade_schedule
            .activated_upgrades(block.block_num())
            .iter()
            .copied()
            .filter(|upgrade| upgrade.activation_height == block.block_num())
        {
            let (digest, activation_height) = upgrade.activation_record();
            self.db
                .append_activated_protocol_feature(digest, activation_height)?;
        }
        self.validate_persisted_protocol_state(block.block_num(), false)?;

        if accepted_schedule_state.active.version != self.active_schedule.version {
            info!(
                "activated producer schedule version {}",
                accepted_schedule_state.active.version
            );
        }
        self.active_schedule = accepted_schedule_state.active;
        self.pending_schedule = accepted_schedule_state.pending;

        self.preferred_id = accepted_block_id;
        for receipt in &block.transactions {
            if let Some(transaction) = receipt.packed_trx() {
                mempool.remove_transaction(transaction.id());
            }
        }

        // Hashing the complete Arena is proportional to all live chain state.
        // Never pay that cost unless something will actually consume it: debug
        // output, or an operator who asked for the root at a fixed cadence
        // (`state_root_log_every` in the chain config, off by default). The cadence logs at
        // info level because a host such as MetalGo filters plugin output by its
        // own level, and a cross-node comparison needs the lines to arrive.
        let log_every = self
            .node_config
            .as_ref()
            .map_or(0, |config| config.state_root_log_every);
        let due = log_every > 0 && u64::from(block.block_num()) % log_every == 0;
        if due || spdlog::default_logger().should_log(spdlog::Level::Debug) {
            if let Some(root) = self.db.arena_state_root() {
                if due {
                    info!(
                        "arena state root at block {}: {}",
                        block.block_num(),
                        hex::encode(root)
                    );
                } else {
                    debug!(
                        "arena state root at block {}: {}",
                        block.block_num(),
                        hex::encode(root)
                    );
                }
            }
        }

        if self.get_state() == &vm::State::NormalOp {
            info!(
                "block {} accepted successfully with {} transactions",
                block_id,
                block.transactions.len()
            );
        } else if block.block_num() % 1000 == 0 {
            info!(
                "block {} accepted successfully with {} transactions, current state: {:?}",
                block_id,
                block.transactions.len(),
                self.get_state()
            );
        }

        Ok(())
    }

    /// Make every accepted-history log durable before a bulk replay persists
    /// its Arena checkpoint. Normal nodes sync their block log on every accept;
    /// migration replay deliberately batches that barrier and must call this
    /// first so a crash can leave only a log tail ahead of durable state.
    pub fn sync_accepted_logs(&self) -> Result<(), ChainError> {
        for (name, log) in [
            ("block", self.block_log.as_ref()),
            ("trace", self.trace_log.as_ref()),
            ("chain state", self.chain_state_log.as_ref()),
        ] {
            log.ok_or_else(|| ChainError::InternalError(format!("{name} log not initialized")))?
                .sync_data()
                .map_err(|error| {
                    ChainError::InternalError(format!("failed to sync {name} log: {error}"))
                })?;
        }
        Ok(())
    }

    pub fn reject_block(&mut self, block_id: &Id, mempool: &mut Mempool) -> Result<(), ChainError> {
        // If the rejected block is on the pending chain, unwind it and everything
        // built on top of it (its descendants can no longer be accepted either),
        // restoring the live database to the state below it.
        if let Some(idx) = self.pending_chain.iter().position(|p| &p.id == block_id) {
            self.unwind_pending_to(idx)?;
        }

        let block = {
            self.verified_blocks
                .get(block_id)
                .cloned()
                .ok_or(ChainError::NetworkError(format!(
                    "block with id {} not verified",
                    block_id
                )))?
        };

        // Add transactions back to the mempool, restoring the CPU each was
        // billed so a fork rollback does not shrink the payer's reservation.
        for receipt in &block.transactions {
            if let Some(transaction) = receipt.packed_trx() {
                let _ = mempool.try_add_transaction_with_cpu(
                    transaction.clone(),
                    u64::from(receipt.cpu_usage_us()),
                );
            }
        }

        self.verified_blocks.remove(block_id);

        Ok(())
    }

    /// Undo and remove a block built locally whose caller was cancelled before
    /// publishing it to the consensus engine, restoring its input transactions
    /// to the mempool. No-op if the block was already accepted or removed.
    pub fn discard_unpublished_built_block(
        &mut self,
        block_id: &Id,
        mempool: &mut Mempool,
    ) -> bool {
        let Some(previous_id) = self.verified_blocks.get(block_id).map(|b| *b.previous_id()) else {
            return false;
        };
        if self.preferred_id == *block_id {
            self.preferred_id = previous_id;
        }
        self.reject_block(block_id, mempool).is_ok()
    }

    // Build and run the implicit `pulse::onblock` action that heads every block,
    // mirroring EOSIO. It is not a block transaction, so it never touches the
    // transaction merkle; it only contributes its action-receipt digests to the
    // action merkle, which the caller prepends ahead of the block's own actions.
    //
    // The action data is the pending block header with both merkle roots left at
    // zero (they aren't known until the block is assembled). `build_block` and
    // `execute_block` derive it from the same fields, so producer and validator
    // feed byte-identical data into the action digest.
    //
    // onblock is billed to nobody, needs no signature, and must never halt the
    // chain: it runs in its own child session that is discarded on failure, and
    // a failure yields no digests (identical on every node, since it is
    // deterministic), so the merkles still agree.
    fn set_context_active_schedule(
        &self,
        trx_context: &TransactionContext,
    ) -> Result<(), ChainError> {
        trx_context.set_producer_schedules(
            self.block_active_schedule.producers.clone(),
            self.block_active_schedule.version,
            self.block_pending_schedule
                .as_ref()
                .map(|schedule| (schedule.producers.clone(), schedule.version)),
        )
    }

    fn run_onblock(
        &mut self,
        protocol_context: ProtocolExecutionContext,
        pending_block_timestamp: &BlockTimestamp,
        previous: Id,
        block_status: &BlockStatus,
        historical_replay: bool,
    ) -> Result<
        (
            VecDeque<Digest>,
            Option<Vec<ProducerKey>>,
            Option<TransactionTrace>,
        ),
        ChainError,
    > {
        // Antelope's implicit onblock action carries the exact header of the
        // current head (the parent), not a partially assembled header for the
        // block being executed. This distinction is consensus-visible through
        // the action receipt digest even when the block has no transactions.
        let mut header = if previous == self.last_accepted_block_id {
            // Sequential replay already retains the complete parent. Avoid
            // cloning all of its transaction receipts merely to pack its header
            // for the next implicit onblock action.
            self.last_accepted_block.signed_block_header.header.clone()
        } else {
            self.get_block(previous)?
                .ok_or_else(|| {
                    ChainError::BlockError(format!(
                        "cannot execute onblock without parent block {}",
                        previous
                    ))
                })?
                .signed_block_header
                .header
                .clone()
        };
        // The frozen Leap replay corpus was captured with the implicit onblock
        // action carrying the current block timestamp. Live production and
        // validation retain the parent-header behavior above; only historical
        // fixture replay needs this compatibility form.
        if historical_replay {
            header.timestamp = *pending_block_timestamp;
        }
        let header_bytes = header.pack().map_err(|e| {
            ChainError::SerializationError(format!("failed to pack onblock header: {}", e))
        })?;

        let system = self.db.system_accounts().system;
        let action = Action::new(
            system,
            ONBLOCK_NAME,
            header_bytes,
            vec![PermissionLevel::new(system.as_u64(), ACTIVE_NAME.as_u64())],
        );

        // Offline XPR migration can reproduce the pinned common onblock path
        // without allocating the implicit TransactionContext/trace graph. All
        // consensus-visible state, resource billing, sequence increments, and
        // receipt hashing remain on the ordinary implementations below; any
        // boundary/layout mismatch unwinds this nested session and falls back.
        if self.db.xpr_native_replay_enabled() {
            let profiling = super::replay_profile::enabled();
            let direct_started = profiling.then(Instant::now);
            let mut direct_profile = super::replay_profile::NativeOnblockTiming::default();
            let metadata_started = profiling.then(Instant::now);
            let metadata = self
                .db
                .action_execution_metadata(system.as_u64(), system.as_u64())?;
            direct_profile.metadata =
                metadata_started.map_or(Duration::ZERO, |started| started.elapsed());
            self.db.arena_start_undo_session();
            let direct = (|| -> Result<Option<VecDeque<Digest>>, ChainError> {
                let transition_started = profiling.then(Instant::now);
                if !super::xpr_native_replay::try_apply_system_onblock_direct(
                    &mut self.db,
                    *pending_block_timestamp,
                    &action,
                    &metadata.code_hash,
                )? {
                    return Ok(None);
                }
                direct_profile.state_transition =
                    transition_started.map_or(Duration::ZERO, |started| started.elapsed());

                let account_usage_started = profiling.then(Instant::now);
                ResourceLimitsManager::update_account_usage(
                    &mut self.db,
                    &system,
                    pending_block_timestamp.slot(),
                )?;
                direct_profile.account_usage =
                    account_usage_started.map_or(Duration::ZERO, |started| started.elapsed());
                let receipt_started = profiling.then(Instant::now);
                let (global_sequence, recv_sequence, auth_sequences) = self
                    .db
                    .next_action_sequences(system.as_u64(), &[system.as_u64()])?;
                let action_return_value = self
                    .db
                    .protocol_feature_activated(ACTION_RETURN_VALUE_FEATURE_DIGEST)
                    .then_some(&[][..]);
                let mut receipt = ActionReceipt::new(
                    system,
                    generate_action_digest(&action, action_return_value),
                    global_sequence,
                    recv_sequence,
                    CanonicalMap::new(),
                    metadata.code_sequence as u32,
                    metadata.abi_sequence as u32,
                );
                receipt.add_auth_sequence(system.as_u64(), auth_sequences[0]);
                direct_profile.receipt =
                    receipt_started.map_or(Duration::ZERO, |started| started.elapsed());
                let resources_started = profiling.then(Instant::now);
                let min_cpu = self.db.chain_config()?.min_transaction_cpu_usage;
                // onblock is an implicit system transaction with no account CPU
                // ceiling. It still contributes its fixed bill to account and
                // block usage, but cannot fail an input-transaction quota check.
                ResourceLimitsManager::add_transaction_usage(
                    &mut self.db,
                    &system,
                    u64::from(min_cpu),
                    0,
                    pending_block_timestamp.slot(),
                    false,
                )?;
                direct_profile.resources =
                    resources_started.map_or(Duration::ZERO, |started| started.elapsed());
                let digest_started = profiling.then(Instant::now);
                let digest = receipt.digest()?;
                direct_profile.receipt +=
                    digest_started.map_or(Duration::ZERO, |started| started.elapsed());
                Ok(Some(VecDeque::from([digest])))
            })();
            match direct {
                Ok(Some(digests)) => {
                    self.db.arena_squash();
                    direct_profile.total =
                        direct_started.map_or(Duration::ZERO, |started| started.elapsed());
                    super::replay_profile::record_native_onblock(direct_profile);
                    // This fast path reproduces XPR's historical replay corpus
                    // without allocating the implicit TransactionContext/trace
                    // graph, so it has no TransactionTrace to hand back. A
                    // SHiP consumer following a chain running with native
                    // replay enabled sees the same sequence-number gap this
                    // function closes for the general path below; this is a
                    // narrower, known residual limited to that offline mode.
                    return Ok((digests, None, None));
                }
                Ok(None) => self.db.arena_undo(),
                Err(error) => {
                    self.db.arena_undo();
                    debug!("direct XPR onblock declined: {error}");
                }
            }
        }

        let trx = Transaction::new(TransactionHeader::default(), vec![], vec![action]);
        let packed = PackedTransaction::from_signed_transaction(SignedTransaction::new(
            trx.clone(),
            Vec::new(),
            vec![],
        ))?;

        let trx_id = *packed.id();
        self.db.arena_start_undo_session(); // the onblock session
        let mut trx_context = TransactionContext::new(
            self.db.clone(),
            self.wasm_runtime.clone(),
            protocol_context,
            pending_block_timestamp.clone(),
            &trx_id,
            *block_status,
            packed,
            self.max_transaction_time_ms(),
        );
        self.set_context_active_schedule(&trx_context)?;

        let executed = (|| -> Result<TransactionResult, ChainError> {
            trx_context.init_for_implicit_trx(&trx)?;
            trx_context.exec(&trx)?;
            trx_context.finalize()
        })();

        match executed {
            Ok(result) => {
                self.db.arena_squash(); // fold onblock into the block
                Ok((
                    result.action_receipt_digests,
                    result.proposed_schedule,
                    Some(result.trace),
                ))
            }
            Err(e) => {
                // onblock is invoked speculatively at the head of every block, but
                // whether the deployed system contract implements it is chain
                // dependent. A contract with no onblock handler makes its dispatcher
                // assert "unknown action" on the implicit call — expected on such a
                // chain, so it is logged at debug rather than warned on every block.
                // Any other failure (a genuine onblock bug with a different assert,
                // or a machinery error) still warns. Either way the failure is
                // deterministic and yields no action receipt, so every node agrees
                // on the merkles and the block still forms.
                if e.to_string().contains("unknown action") {
                    debug!("onblock not implemented by the system contract, skipping");
                } else {
                    warn!("onblock failed, skipping: {}", e);
                }
                self.db.arena_undo(); // a failed onblock leaves no trace
                Ok((VecDeque::new(), None, None))
            }
        }
    }

    /// Execute every transaction in `block`.
    ///
    /// `authorization_check` must be `Required` and `resource_mode` must be
    /// `ValidateReceipts` unless this node has already fully verified this exact
    /// block. Both are explicit so a caller cannot accidentally turn first-time
    /// consensus validation into trusted replay.
    pub fn execute_block(
        &mut self,
        block: &SignedBlock,
        block_status: &BlockStatus,
        mempool: &mut Mempool,
        authorization_check: AuthorizationCheck,
        resource_mode: BlockResourceMode,
    ) -> Result<
        (
            Vec<TransactionTrace>,
            Digest,
            Digest,
            Option<Vec<ProducerKey>>,
        ),
        ChainError,
    > {
        let replay_profiling = super::replay_profile::enabled();
        let block_profile_started = replay_profiling.then(Instant::now);
        // Revalidate here instead of relying on a caller's guard: replay,
        // fallback accept, and future callers must not reach consensus writes
        // without a context for this exact candidate height.
        let protocol_context = self.ensure_protocol_version_supported(block.block_num())?;
        let collect_transaction_traces = self
            .node_config
            .as_ref()
            .is_none_or(|config| config.state_history_enabled);
        let mut transaction_traces: Vec<TransactionTrace> = Vec::new();
        let mut transaction_receipts: VecDeque<TransactionReceipt> = VecDeque::new();
        let mut action_receipt_digests: VecDeque<Digest> = VecDeque::new();
        let mut xpr_bot_oracle_cache = super::xpr_native_replay::DirectBotOracleCache::default();
        let mut dependency_reports = Vec::<TransactionDependencies>::new();
        let mut untracked_transactions = 0usize;
        self.prepare_protocol_execution()?;
        self.blocks_executed += 1;

        let mut schedule_state = self.schedule_state_for_parent(block.previous_id())?;
        let schedule_promoted = schedule_state.apply_header(&block.signed_block_header.header)?;
        self.block_active_schedule = schedule_state.active;
        self.block_pending_schedule = schedule_state.pending;

        // Protocol features take effect at the start of the block, before the
        // implicit onblock action and ordinary transactions. The extension is
        // signed, decoded, and applied inside the block's undo session, so a
        // rejected block or fork unwind restores the preactivation queue.
        let protocol_feature_activations = block
            .signed_block_header
            .header
            .protocol_feature_activations()?;
        if !protocol_feature_activations.is_empty() {
            let digests: Vec<[u8; 32]> = protocol_feature_activations
                .iter()
                .map(|digest| digest.0)
                .collect();
            self.db
                .activate_protocol_features(&digests, block.block_num())?;
        }

        if let Some(header_schedule) = block.signed_block_header.header.new_schedule()? {
            let (proposal_block, packed) = self.db.proposed_schedule().ok_or_else(|| {
                ChainError::BlockError(
                    "block carries new_producers without an on-chain proposed schedule".into(),
                )
            })?;
            if proposal_block >= block.block_num() {
                return Err(ChainError::BlockError(format!(
                    "block {} promotes a schedule proposed in non-prior block {}",
                    block.block_num(),
                    proposal_block
                )));
            }
            let proposed = ProducerSchedule::read_bounded(&packed).map_err(|error| {
                ChainError::BlockError(format!("invalid stored proposed schedule: {error}"))
            })?;
            if proposed != header_schedule {
                let first_difference = proposed
                    .producers
                    .iter()
                    .zip(&header_schedule.producers)
                    .position(|(proposed, header)| proposed != header)
                    .map_or_else(
                        || {
                            format!(
                                "producer count differs: proposed {}, header {}",
                                proposed.producers.len(),
                                header_schedule.producers.len()
                            )
                        },
                        |index| {
                            format!(
                                "producer {index} differs: proposed {:?}, header {:?}",
                                proposed.producers[index], header_schedule.producers[index]
                            )
                        },
                    );
                return Err(ChainError::BlockError(format!(
                    "block new_producers does not match the on-chain proposed schedule: \
                     proposed version {}, header version {}; {first_difference}",
                    proposed.version, header_schedule.version
                )));
            }
            self.db.clear_proposed_schedule()?;
        }

        let expired_started = replay_profiling.then(Instant::now);
        self.db
            .clear_expired_input_transactions(&block.timestamp().to_time_point())?;
        let expired_elapsed = expired_started.map_or(Duration::ZERO, |started| started.elapsed());

        // onblock heads the block: its action digests precede every transaction's.
        let header = &block.signed_block_header.header;
        let onblock_started = replay_profiling.then(Instant::now);
        let (onblock_digests, mut proposed_schedule, onblock_trace) = self.run_onblock(
            protocol_context,
            &header.timestamp,
            header.previous,
            block_status,
            matches!(resource_mode, BlockResourceMode::ReplayHistoricalReceipts),
        )?;
        let onblock_elapsed = onblock_started.map_or(Duration::ZERO, |started| started.elapsed());
        action_receipt_digests.extend(onblock_digests);
        if collect_transaction_traces && let Some(trace) = onblock_trace {
            transaction_traces.push(trace);
        }
        if schedule_promoted {
            let producers = self.block_active_schedule.producers.clone();
            self.update_producers_authority(&producers)?;
        }
        // Mirror build_block: onblock's proposal counts like any transaction's,
        // overridden by a later transaction's — keeping verify's re-execution in
        // agreement with what the producer folded into the header.

        let transactions_started = replay_profiling.then(Instant::now);
        for receipt in &block.transactions {
            // Gate new wire variants before replay-only native shortcuts, too.
            if let Some(transaction) = receipt.packed_trx() {
                transaction
                    .get_signed_transaction()
                    .check_signature_protocol(protocol_context)?;
            }
            let transaction_resource_mode = match resource_mode {
                BlockResourceMode::ValidateReceipts => TransactionResourceMode::ValidateReceipt {
                    cpu_us: receipt.cpu_usage_us(),
                    net_words: receipt.net_usage_words(),
                },
                BlockResourceMode::ReplayValidatedReceipts
                | BlockResourceMode::ReplayHistoricalReceipts => {
                    TransactionResourceMode::ReplayReceipt {
                        cpu_us: receipt.cpu_usage_us(),
                        net_words: receipt.net_usage_words(),
                        bill_first_authorizer: resource_mode
                            == BlockResourceMode::ReplayHistoricalReceipts,
                    }
                }
            };
            let transaction_started = replay_profiling.then(Instant::now);
            let timestamp = &block.signed_block_header.header.timestamp;
            let transaction_id: [u8; 32] = receipt.transaction_id().as_bytes().try_into().unwrap();
            let deferred = self.db.arena_deferred_transaction(transaction_id);

            // Offline migration does not publish transaction traces. For the
            // overwhelmingly common pinned bot/oracle receipt, reproduce the
            // same accepted-block checks, state writes, resource billing and
            // action receipt digests directly instead of allocating the general
            // TransactionContext/ActionTrace graph. Any unsupported boundary
            // declines before mutation and continues through the canonical path.
            if deferred.is_none()
                && !collect_transaction_traces
                && *XPR_BATCHED_REPLAY_ENABLED
                && authorization_check == AuthorizationCheck::AlreadyValidated
                && resource_mode == BlockResourceMode::ReplayValidatedReceipts
                && receipt.status() == &crate::chain::transaction::TransactionStatus::Executed
            {
                if let Some(transaction) = receipt.packed_trx() {
                    if let Some(digests) =
                        super::transaction_context::try_execute_xpr_mechanics_from_block(
                            &mut self.db,
                            &mut xpr_bot_oracle_cache,
                            transaction.get_transaction(),
                            receipt.transaction_id(),
                            timestamp,
                            receipt.cpu_usage_us(),
                            receipt.net_usage_words(),
                        )?
                    {
                        if let Some(started) = transaction_started {
                            super::replay_profile::record_transaction(
                                "direct_mechanics",
                                started.elapsed(),
                            );
                        }
                        transaction_receipts.push_back(receipt.clone());
                        action_receipt_digests.extend(digests);
                        if block_status == &BlockStatus::Accepting {
                            mempool.remove_transaction(transaction.id());
                        }
                        continue;
                    }
                    if let Some(digests) =
                        super::transaction_context::try_execute_xpr_bot_from_block(
                            &mut self.db,
                            &mut xpr_bot_oracle_cache,
                            transaction.get_transaction(),
                            receipt.transaction_id(),
                            timestamp,
                            receipt.cpu_usage_us(),
                            receipt.net_usage_words(),
                        )?
                    {
                        if let Some(started) = transaction_started {
                            super::replay_profile::record_transaction(
                                "direct_bot",
                                started.elapsed(),
                            );
                        }
                        transaction_receipts.push_back(receipt.clone());
                        action_receipt_digests.extend(digests);
                        if block_status == &BlockStatus::Accepting {
                            mempool.remove_transaction(transaction.id());
                        }
                        continue;
                    }
                }
            }
            // A canonical transaction (including setcode/setabi) must observe
            // every preceding native row update and may invalidate the typed
            // layouts or code hashes. Flush and clear at this exact boundary.
            xpr_bot_oracle_cache.flush(&mut self.db, *timestamp)?;
            // Materialize block-level native rows before the canonical
            // transaction opens its nested undo session. If that transaction
            // later fails, its undo must not roll back state produced by an
            // earlier accepted transaction in the same block.
            self.db.flush_xpr_native_rows()?;
            let (result, reproduced_receipt) = if let Some(deferred) = deferred {
                let now = timestamp.to_time_point().time_since_epoch().count();
                let disable_deferred_stage_1 = self
                    .db
                    .protocol_feature_activated(DISABLE_DEFERRED_TRXS_STAGE_1_FEATURE_DIGEST);
                if !disable_deferred_stage_1 && deferred.delay_until > now {
                    return Err(ChainError::BlockError(format!(
                        "block includes deferred transaction {} before its delay_until",
                        receipt.transaction_id()
                    )));
                }
                if receipt.packed_trx().is_some() {
                    return Err(ChainError::BlockError(format!(
                        "block embeds generated transaction {} instead of using its ID receipt",
                        receipt.transaction_id()
                    )));
                }
                // The generated object is retired before its payload executes,
                // so the payer can reuse the refunded RAM within that payload.
                // A rejected block unwinds both this refund and the removal in
                // the block's surrounding Arena session.
                retire_deferred_transaction(
                    &mut self.db,
                    transaction_id,
                    deferred.payer,
                    deferred.packed_trx.len(),
                )?;
                let result = match receipt.status() {
                    crate::chain::transaction::TransactionStatus::Expired => {
                        if (!disable_deferred_stage_1 && deferred.expiration >= now)
                            || receipt.cpu_usage_us() != 0
                            || receipt.net_usage_words() != 0
                        {
                            return Err(ChainError::BlockError(format!(
                                "block has an invalid expired receipt for generated transaction {}",
                                receipt.transaction_id()
                            )));
                        }
                        let mut trace = TransactionTrace::default();
                        trace.id = *receipt.transaction_id();
                        trace.block_num = self.last_accepted_block().block_num() + 1;
                        trace.block_time = timestamp.clone();
                        trace.scheduled = true;
                        trace.receipt = crate::chain::transaction::TransactionReceiptHeader::new(
                            crate::chain::transaction::TransactionStatus::Expired,
                            0,
                            0u32.into(),
                        );
                        TransactionResult {
                            trace,
                            billed_cpu_time_us: 0,
                            action_receipt_digests: VecDeque::new(),
                            proposed_schedule: None,
                            dependencies: None,
                        }
                    }
                    crate::chain::transaction::TransactionStatus::Executed => {
                        if disable_deferred_stage_1 || deferred.expiration < now {
                            return Err(ChainError::BlockError(format!(
                                "block executes expired generated transaction {}",
                                receipt.transaction_id()
                            )));
                        }
                        let transaction = PackedTransaction::from_deferred_transaction_bytes(
                            Bytes::from(deferred.packed_trx.clone()),
                        )?;
                        if transaction.id().as_bytes() != deferred.trx_id {
                            return Err(ChainError::BlockError(format!(
                                "Arena generated transaction {} does not match its packed bytes",
                                receipt.transaction_id()
                            )));
                        }
                        self.execute_transaction_with_protocol_authorization(
                            &transaction,
                            protocol_context,
                            timestamp,
                            block_status,
                            transaction_resource_mode,
                            AuthorizationCheck::AlreadyValidated,
                            true,
                            None,
                        )?
                    }
                    crate::chain::transaction::TransactionStatus::SoftFail => {
                        if disable_deferred_stage_1 || deferred.expiration < now {
                            return Err(ChainError::BlockError(format!(
                                "block soft-fails expired generated transaction {}",
                                receipt.transaction_id()
                            )));
                        }
                        self.execute_deferred_onerror(&deferred, timestamp, block_status)?
                    }
                    crate::chain::transaction::TransactionStatus::HardFail => {
                        if disable_deferred_stage_1
                            || deferred.expiration < now
                            || receipt.net_usage_words() != 0
                        {
                            return Err(ChainError::BlockError(format!(
                                "block has an invalid hard_fail receipt for generated transaction {}",
                                receipt.transaction_id()
                            )));
                        }
                        let transaction = PackedTransaction::from_deferred_transaction_bytes(
                            Bytes::from(deferred.packed_trx.clone()),
                        )?;
                        let account = transaction
                            .get_transaction()
                            .first_authorizer()
                            .ok_or_else(|| {
                                ChainError::BlockError(
                                    "hard_fail generated transaction has no authorizer".into(),
                                )
                            })?;
                        ResourceLimitsManager::add_transaction_usage(
                            &mut self.db,
                            &Name::new(account),
                            receipt.cpu_usage_us() as u64,
                            0,
                            timestamp.slot(),
                            false,
                        )?;
                        let mut trace = TransactionTrace::default();
                        trace.id = *receipt.transaction_id();
                        trace.block_num = self.last_accepted_block().block_num() + 1;
                        trace.block_time = timestamp.clone();
                        trace.scheduled = true;
                        trace.receipt = crate::chain::transaction::TransactionReceiptHeader::new(
                            crate::chain::transaction::TransactionStatus::HardFail,
                            receipt.cpu_usage_us(),
                            0u32.into(),
                        );
                        TransactionResult {
                            trace,
                            billed_cpu_time_us: receipt.cpu_usage_us(),
                            action_receipt_digests: VecDeque::new(),
                            proposed_schedule: None,
                            dependencies: None,
                        }
                    }
                    crate::chain::transaction::TransactionStatus::Delayed => {
                        return Err(ChainError::BlockError(format!(
                            "block marks generated transaction {} as delayed",
                            receipt.transaction_id()
                        )));
                    }
                };
                (result, receipt.clone())
            } else {
                let transaction = receipt.packed_trx().ok_or_else(|| {
                    ChainError::BlockError(format!(
                        "block references unknown generated transaction {}",
                        receipt.transaction_id()
                    ))
                })?;
                let result = self.execute_transaction_with_protocol(
                    transaction,
                    protocol_context,
                    timestamp,
                    block_status,
                    transaction_resource_mode,
                    authorization_check,
                    None,
                )?;
                (result, receipt.clone())
            };

            if let Some(started) = transaction_started {
                super::replay_profile::record_transaction("canonical", started.elapsed());
            }

            if &result.trace.receipt.status != receipt.status()
                || result.trace.receipt.cpu_usage_us != receipt.cpu_usage_us()
                || result.trace.receipt.net_usage_words.0 != receipt.net_usage_words()
            {
                return Err(ChainError::BlockError(format!(
                    "replayed transaction receipt {} differs from the source header",
                    receipt.transaction_id()
                )));
            }

            // Add trace to traces
            if collect_transaction_traces {
                transaction_traces.push(result.trace.clone());
            }
            if *PARALLEL_WAVE_TELEMETRY_ENABLED {
                if let Some(dependencies) = result.dependencies.clone() {
                    dependency_reports.push(dependencies);
                } else {
                    untracked_transactions += 1;
                }
            }
            transaction_receipts.push_back(reproduced_receipt);
            action_receipt_digests.extend(result.action_receipt_digests);
            if result.proposed_schedule.is_some() {
                proposed_schedule = result.proposed_schedule;
            }

            // Remove from mempool if we have it
            if block_status == &BlockStatus::Accepting {
                if let Some(transaction) = receipt.packed_trx() {
                    mempool.remove_transaction(transaction.id());
                }
            }
        }
        let transactions_elapsed =
            transactions_started.map_or(Duration::ZERO, |started| started.elapsed());

        let flush_started = replay_profiling.then(Instant::now);
        xpr_bot_oracle_cache.flush(&mut self.db, *block.timestamp())?;
        let flush_elapsed = flush_started.map_or(Duration::ZERO, |started| started.elapsed());

        if *PARALLEL_WAVE_TELEMETRY_ENABLED && !block.transactions.is_empty() {
            let estimate = estimate_parallel_waves(&dependency_reports);
            info!(
                "parallel wave telemetry block={} transactions={} tracked={} untracked={} waves={} max_width={} conflict_pairs={}",
                block.block_num(),
                block.transactions.len(),
                estimate.transactions,
                untracked_transactions,
                estimate.waves,
                estimate.max_width,
                estimate.conflict_pairs,
            );
        }

        let merkle_started = replay_profiling.then(Instant::now);
        let transaction_mroot = self.calculate_trx_merkle(&transaction_receipts)?;
        let action_mroot = self.calculate_action_merkle(&mut action_receipt_digests)?;
        let merkle_elapsed = merkle_started.map_or(Duration::ZERO, |started| started.elapsed());

        let resources_started = replay_profiling.then(Instant::now);
        self.finalize_block_resources(block.block_num())?;
        let resources_elapsed =
            resources_started.map_or(Duration::ZERO, |started| started.elapsed());

        if let Some(started) = block_profile_started {
            super::replay_profile::record_block(
                block.block_num(),
                super::replay_profile::BlockTiming {
                    total: started.elapsed(),
                    expired: expired_elapsed,
                    onblock: onblock_elapsed,
                    transactions: transactions_elapsed,
                    native_flush: flush_elapsed,
                    merkle: merkle_elapsed,
                    resources: resources_elapsed,
                },
            );
        }

        Ok((
            transaction_traces,
            transaction_mroot,
            action_mroot,
            proposed_schedule,
        ))
    }

    // Apply the end-of-block resource-limit bookkeeping. This is part of the
    // block's committed state and must run identically whether the block is
    // executed via `execute_block` (verify/accept) or assembled in `build_block`,
    // otherwise a retained build session would commit state that diverges from
    // what validators compute.
    // The elastic CPU/NET block parameters derived from the chain config: the
    // per-block ceiling (max) and the target the elastic limit relaxes toward.
    fn block_elastic_parameters(
        &self,
    ) -> Result<(ElasticLimitParameters, ElasticLimitParameters), ChainError> {
        let chain_config = self.db.chain_config()?;
        let cpu_elastic_parameters = ElasticLimitParameters::new(
            eos_percent(
                chain_config.max_block_cpu_usage as u64,
                chain_config.target_block_cpu_usage_pct,
            ),
            chain_config.max_block_cpu_usage as u64,
            BLOCK_CPU_USAGE_AVERAGE_WINDOW_MS / BLOCK_INTERVAL_MS,
            MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER,
            make_ratio(99, 100),
            make_ratio(1000, 999),
        );
        let net_elastic_parameters = ElasticLimitParameters::new(
            eos_percent(
                chain_config.max_block_net_usage,
                chain_config.target_block_net_usage_pct,
            ),
            chain_config.max_block_net_usage,
            BLOCK_SIZE_AVERAGE_WINDOW_MS / BLOCK_INTERVAL_MS,
            MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER,
            make_ratio(99, 100),
            make_ratio(1000, 999),
        );
        Ok((cpu_elastic_parameters, net_elastic_parameters))
    }

    fn finalize_block_resources(&mut self, block_num: u32) -> Result<(), ChainError> {
        let (cpu_elastic_parameters, net_elastic_parameters) = self.block_elastic_parameters()?;
        ResourceLimitsManager::process_account_limit_updates(&mut self.db)?;
        ResourceLimitsManager::set_block_parameters(
            &mut self.db,
            &cpu_elastic_parameters,
            &net_elastic_parameters,
        )?;
        ResourceLimitsManager::process_block_usage(&mut self.db, block_num)?;

        Ok(())
    }

    /// Perform the inexpensive, state-aware checks required before a transaction
    /// enters the mempool.
    ///
    /// This deliberately does not create a transaction context or execute an
    /// action. Execution is deferred to block production, where the transaction
    /// is executed exactly once in the producer's block session. Validators then
    /// execute the produced block as usual. A transaction can therefore pass
    /// this preflight but become invalid before it is selected for a block; the
    /// block builder handles that by dropping it.
    pub fn validate_transaction_for_mempool(
        &self,
        packed_transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
    ) -> Result<(), ChainError> {
        self.mempool_admission_state()
            .validate_transaction(packed_transaction, pending_block_timestamp)
    }

    /// Clone the state handle used by advisory mempool preflight. It remains
    /// valid across controller mutation because `Database` clones share the
    /// synchronized arena backend.
    pub fn mempool_admission_state(&self) -> MempoolAdmissionState {
        MempoolAdmissionState {
            db: self.db.clone(),
            chain_id: self.chain_id.clone(),
            protocol_upgrade_schedule: self.protocol_upgrade_schedule.clone(),
            subjective_billing: self.subjective_billing.clone(),
            sealed_gate: self.sealed_start_gate_handle(),
        }
    }

    pub fn sealed_start_gate_handle(&self) -> SealedStartGateHandle {
        SealedStartGateHandle {
            gate: self.migration_activation_gate.clone(),
            db: self.db.clone(),
        }
    }

    /// True while a migration chain with `activation_signers` is still at H
    /// without a verified COMMIT certificate (#113).
    pub fn is_sealed_at_halt(&self) -> bool {
        self.sealed_start_gate_handle().is_sealed()
    }

    // This function will execute a transaction and roll it back instantly.
    // It is retained for speculative callers that need an execution result;
    // mempool admission uses `validate_transaction_for_mempool` instead.
    pub fn push_transaction(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
    ) -> Result<TransactionResult, ChainError> {
        // Admission targets the same preferred parent as the next build. A
        // state-summary request may have unwound its speculative session while
        // leaving the preference intact, so materialize that path before
        // deriving either the candidate height or its execution context.
        let parent_id = self.preferred_id;
        let mut replay_mempool = Mempool::new();
        self.replay_accepted_state_to(parent_id, block_status, &mut replay_mempool)?;
        let block_height = BlockHeader::num_from_id(&parent_id) + 1;
        let protocol_context = self.ensure_protocol_version_supported(block_height)?;
        let schedule_state = self.schedule_state_for_parent(&parent_id)?;
        self.block_active_schedule = schedule_state.active;
        self.block_pending_schedule = schedule_state.pending;
        let db = self.db.clone();
        db.arena_start_undo_session();
        if let Err(error) = self.prepare_protocol_execution() {
            // Admission executes the same activation boundary as block
            // production, but its outer session is always discarded.
            db.arena_undo();
            return Err(error);
        }
        let result = self.execute_transaction_with_protocol(
            transaction,
            protocol_context,
            pending_block_timestamp,
            block_status,
            TransactionResourceMode::Measure,
            AuthorizationCheck::Required,
            None,
        );
        // Mempool admission is advisory: revert the arena session on both the
        // success and error paths.
        db.arena_undo();
        result
    }

    /// Speculatively execute a transaction at push against the current state
    /// and roll back every effect. A failure is returned to the sender with
    /// the same error block production would produce; unlike `push_transaction`
    /// it does not retain a subjective bill, because a refused push was never
    /// admitted and must not charge the payer for an attempt.
    ///
    /// Execute `transaction` speculatively against the preferred committed state
    /// (without replaying pooled transactions) and roll back every effect.
    ///
    /// If the direct check fails and this node holds un-preferred speculative
    /// blocks in `verified_blocks` containing transactions matching `transaction`,
    /// retry on top of those un-preferred transactions so a transaction pushed
    /// right after `build_block` (before `set_preference` arrives) is not
    /// falsely refused.
    pub fn preflight_direct_for_mempool(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
    ) -> Result<(), ChainError> {
        self.preflight_direct_for_mempool_with_usage(transaction, pending_block_timestamp, None)
            .map(|_| ())
    }

    /// Execute `transaction` speculatively against the preferred committed state
    /// (with fallback to unpreferred verified blocks) and return the measured
    /// billed CPU points so mempool admission can reserve the transaction's
    /// actual expected CPU cost against `pending_payer_usages`.
    pub fn preflight_direct_for_mempool_with_usage(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        pending_payer_usages: Option<&BTreeMap<u64, crate::chain::mempool::PendingPayerUsage>>,
    ) -> Result<u64, ChainError> {
        let direct = self.preflight_against_state(
            transaction,
            pending_block_timestamp,
            &[],
            pending_payer_usages,
        );
        match direct {
            Ok(cpu) => Ok(cpu),
            Err(error) if error.is_block_resource_exhausted() => Err(error),
            Err(direct_error) => {
                let unpreferred = self.matching_unpreferred_verified_transactions(transaction);
                if unpreferred.is_empty() {
                    return Err(direct_error);
                }
                match self.preflight_with_pending_for_mempool_with_usage(
                    transaction,
                    pending_block_timestamp,
                    &unpreferred,
                    pending_payer_usages,
                ) {
                    Ok(cpu) => Ok(cpu),
                    Err(_) => Err(direct_error),
                }
            }
        }
    }

    /// Collect transactions sitting in verified-but-not-yet-preferred blocks
    /// (e.g. a block this node just built before `set_preference` arrives) that
    /// match `target`'s preflight dependency keys.
    fn matching_unpreferred_verified_transactions(
        &self,
        target: &PackedTransaction,
    ) -> Vec<PackedTransaction> {
        if self.verified_blocks.is_empty() {
            return Vec::new();
        }
        let preferred_path_ids: HashSet<Id> = self
            .verified_path_from_accepted(&self.preferred_id)
            .map(|path| path.into_iter().filter_map(|b| b.id().ok()).collect())
            .unwrap_or_default();
        let (target_keys, _) = crate::chain::mempool::extract_preflight_keys(target);
        if target_keys.is_empty() {
            return Vec::new();
        }
        let mut candidates: Vec<&SignedBlock> = self
            .verified_blocks
            .iter()
            .filter(|(id, _)| !preferred_path_ids.contains(id))
            .map(|(_, block)| block)
            .collect();
        candidates.sort_by_key(|block| block.block_num());

        let mut matched = Vec::new();
        for block in candidates {
            for receipt in &block.transactions {
                if let Some(tx) = receipt.packed_trx() {
                    if tx.id() == target.id() {
                        continue;
                    }
                    let (keys, _) = crate::chain::mempool::extract_preflight_keys(tx);
                    if keys.iter().any(|k| target_keys.contains(k)) {
                        matched.push(tx.clone());
                        if matched.len() >= MAX_PREFLIGHT_POOL_REPLAY {
                            return matched;
                        }
                    }
                }
            }
        }
        matched
    }

    /// Execute `transaction` speculatively against the preferred state with
    /// pre-selected `pending` transactions replayed ahead of it, rolling back
    /// every effect.
    pub fn preflight_with_pending_for_mempool(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        pending: &[PackedTransaction],
    ) -> Result<(), ChainError> {
        self.preflight_with_pending_for_mempool_with_usage(
            transaction,
            pending_block_timestamp,
            pending,
            None,
        )
        .map(|_| ())
    }

    pub fn preflight_with_pending_for_mempool_with_usage(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        pending: &[PackedTransaction],
        pending_payer_usages: Option<&BTreeMap<u64, crate::chain::mempool::PendingPayerUsage>>,
    ) -> Result<u64, ChainError> {
        let start = pending.len().saturating_sub(MAX_PREFLIGHT_POOL_REPLAY);
        self.preflight_against_state(
            transaction,
            pending_block_timestamp,
            &pending[start..],
            pending_payer_usages,
        )
    }

    /// Speculatively execute a transaction at push against the current state
    /// and roll back every effect. A failure is returned to the sender with
    /// the same error block production would produce; unlike `push_transaction`
    /// it does not retain a subjective bill, because a refused push was never
    /// admitted and must not charge the payer for an attempt.
    ///
    /// `pending` is the node's own pooled transactions, in execution order.
    /// They are replayed ahead of `transaction` inside the same rolled-back
    /// session, so a transaction that depends on one already admitted is
    /// preflighted against the state it will actually see, as nodeos does with
    /// its pending block. Without this, a client that sends two dependent
    /// transactions back to back had the second refused at push (Paul,
    /// 2026-12-16: 40 of 40 refused where nodeos accepted all 40).
    pub fn preflight_transaction_for_mempool(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        pending: &[PackedTransaction],
    ) -> Result<(), ChainError> {
        // Try the transaction against committed state first: that is the common
        // case and costs one execution. Only a transaction that fails there is
        // retried on top of the pooled transactions, so a dependent pair is
        // accepted without making every push pay for a pool replay.
        let direct = self.preflight_direct_for_mempool(transaction, pending_block_timestamp);
        match direct {
            Ok(()) => Ok(()),
            Err(error) if pending.is_empty() || error.is_block_resource_exhausted() => Err(error),
            Err(direct_error) => {
                match self.preflight_with_pending_for_mempool(
                    transaction,
                    pending_block_timestamp,
                    pending,
                ) {
                    Ok(()) => Ok(()),
                    // Report the direct failure: it is the one the sender would
                    // see without the pool, and the replay only adds state.
                    Err(_) => Err(direct_error),
                }
            }
        }
    }

    /// Execute `transaction` speculatively against the preferred state with
    /// `pending` replayed ahead of it, then roll every effect back.
    fn preflight_against_state(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        pending: &[PackedTransaction],
        pending_payer_usages: Option<&BTreeMap<u64, crate::chain::mempool::PendingPayerUsage>>,
    ) -> Result<u64, ChainError> {
        struct ArenaUndoGuard(Option<Database>);
        impl ArenaUndoGuard {
            fn start(db: Database) -> Self {
                db.arena_start_undo_session();
                Self(Some(db))
            }
            fn squash(&mut self) {
                if let Some(db) = self.0.take() {
                    db.arena_squash();
                }
            }
            fn undo(&mut self) {
                if let Some(db) = self.0.take() {
                    db.arena_undo();
                }
            }
        }
        impl Drop for ArenaUndoGuard {
            fn drop(&mut self) {
                if let Some(db) = self.0.take() {
                    db.arena_undo();
                }
            }
        }

        let parent_id = self.preferred_id;
        let mut replay_mempool = Mempool::new();
        self.replay_accepted_state_to(parent_id, &BlockStatus::Building, &mut replay_mempool)?;
        let block_height = BlockHeader::num_from_id(&parent_id) + 1;
        let protocol_context = self.ensure_protocol_version_supported(block_height)?;
        let schedule_state = self.schedule_state_for_parent(&parent_id)?;
        self.block_active_schedule = schedule_state.active;
        self.block_pending_schedule = schedule_state.pending;
        let db = self.db.clone();
        // Guards guarantee every opened undo session unwinds even if a
        // pooled replay or preflight execution panics.
        let mut outer_guard = ArenaUndoGuard::start(db.clone());
        self.prepare_protocol_execution()?;
        // Replay the pooled transactions ahead of this one under a bounded
        // wall-clock budget. Each runs in its own nested session so a pooled
        // transaction that fails (it may be waiting on state that has not
        // arrived) leaves no trace and does not stop the replay: only the new
        // transaction's own failure is reported.
        const PREFLIGHT_POOL_REPLAY_BUDGET: std::time::Duration =
            std::time::Duration::from_millis(50);
        let replay_started = std::time::Instant::now();
        for pooled in pending {
            if pooled.id() == transaction.id() {
                continue;
            }
            if replay_started.elapsed() >= PREFLIGHT_POOL_REPLAY_BUDGET {
                break;
            }
            let mut inner_guard = ArenaUndoGuard::start(db.clone());
            let replayed = self.execute_transaction_with_protocol(
                pooled,
                protocol_context,
                pending_block_timestamp,
                &BlockStatus::Building,
                TransactionResourceMode::Preflight,
                AuthorizationCheck::Required,
                None,
            );
            match replayed {
                Ok(_) => inner_guard.squash(),
                Err(_) => inner_guard.undo(),
            }
        }
        let result = self.execute_transaction_with_protocol(
            transaction,
            protocol_context,
            pending_block_timestamp,
            &BlockStatus::Building,
            TransactionResourceMode::Preflight,
            AuthorizationCheck::Required,
            None,
        );
        outer_guard.undo();
        // Enforce after rolling back the speculative session so `get_account_cpu_limit`
        // reflects the pre-transaction quota without double-counting `measured_cpu`
        // that `finalize()` recorded inside the rolled-back session.
        result.and_then(|res| {
            let measured_cpu = u64::from(res.billed_cpu_time_us);
            if let Some(pending_usages) = pending_payer_usages
                && !pending_usages.is_empty()
                && let Some(first_authorizer) = transaction.get_transaction().first_authorizer()
            {
                let only_bill_first = self.db.protocol_feature_activated(
                    crate::chain::transaction_context::ONLY_BILL_FIRST_AUTHORIZER_FEATURE_DIGEST,
                );
                let mut billed_accounts: BTreeSet<u64> = BTreeSet::new();
                if only_bill_first {
                    billed_accounts.insert(first_authorizer);
                } else {
                    for action in &transaction.get_transaction().actions {
                        for auth in action.authorization() {
                            billed_accounts.insert(auth.actor());
                        }
                    }
                }
                let chain_config = self.db.chain_config()?;
                let min_cpu = chain_config.min_transaction_cpu_usage as u64;
                let cpu_window = self.db.get_account_cpu_usage_average_window()?;
                let net_window = self.db.get_account_net_usage_average_window()?;
                for payer_raw in billed_accounts {
                    let Some(pending_usage) = pending_usages.get(&payer_raw) else {
                        continue;
                    };
                    if pending_usage.tx_count == 0 {
                        continue;
                    }
                    let payer = Name::new(payer_raw);
                    let (cpu_limit, _) = ResourceLimitsManager::get_account_cpu_limit(
                        &self.db,
                        &payer,
                        Some(MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
                    )?;
                    if cpu_limit >= 0 {
                        let bill = self.subjective_billing.get_bill(
                            payer_raw,
                            pending_block_timestamp.slot(),
                            cpu_window,
                            net_window,
                        );
                        let queued_cpu = pending_usage.queued_cpu_points(min_cpu);
                        let remaining_cpu = (cpu_limit as u64)
                            .saturating_sub(bill.cpu)
                            .saturating_sub(queued_cpu);
                        if remaining_cpu < measured_cpu {
                            return Err(ChainError::TxCpuUsageExceeded(format!(
                                "payer {} cannot afford the transaction: available CPU {} after queued mempool usage is below its {} cost",
                                payer, remaining_cpu, measured_cpu
                            )));
                        }
                    }
                }
            }
            Ok(measured_cpu)
        })
    }

    /// Advisory execution with an explicit CPU budget in metering points.
    /// Same preamble and discard semantics as [`Self::push_transaction`],
    /// but the metering budget comes from the caller instead of chain-state
    /// rows. The caller converts the payer quota with
    /// `config::POINTS_PER_US` when those rows use a different unit than
    /// local metering (e.g. XPR mainnet microseconds vs points); on a native
    /// chain the rows already are points and no override is needed.
    pub fn simulate_transaction(
        &mut self,
        transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
        cpu_budget_points: u64,
    ) -> Result<TransactionResult, ChainError> {
        let parent_id = self.preferred_id;
        let mut replay_mempool = Mempool::new();
        self.replay_accepted_state_to(parent_id, block_status, &mut replay_mempool)?;
        let block_height = BlockHeader::num_from_id(&parent_id) + 1;
        let protocol_context = self.ensure_protocol_version_supported(block_height)?;
        let schedule_state = self.schedule_state_for_parent(&parent_id)?;
        self.block_active_schedule = schedule_state.active;
        self.block_pending_schedule = schedule_state.pending;
        let db = self.db.clone();
        db.arena_start_undo_session();
        if let Err(error) = self.prepare_protocol_execution() {
            db.arena_undo();
            return Err(error);
        }
        let result = self.execute_transaction_with_protocol(
            transaction,
            protocol_context,
            pending_block_timestamp,
            block_status,
            TransactionResourceMode::Measure,
            AuthorizationCheck::Required,
            Some(cpu_budget_points),
        );
        db.arena_undo();
        result
    }

    // This function will execute a transaction and commit it to the database
    // This is useful for applying a transaction to the blockchain
    pub fn execute_transaction(
        &mut self,
        packed_transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
    ) -> Result<TransactionResult, ChainError> {
        let block_height = BlockHeader::num_from_id(&self.pending_tip_id()) + 1;
        let protocol_context = self.ensure_protocol_version_supported(block_height)?;
        self.execute_transaction_with_protocol(
            packed_transaction,
            protocol_context,
            pending_block_timestamp,
            block_status,
            TransactionResourceMode::Measure,
            AuthorizationCheck::Required,
            None,
        )
    }

    /// As `execute_transaction`, but when `explicit_billed` is set (applying an
    /// already-validated block) it uses the block-recorded CPU/NET for receipt
    /// reconstruction and quota accounting — Antelope light/replay validation.
    fn max_transaction_time_ms(&self) -> u32 {
        self.node_config
            .as_ref()
            .map(|config| config.max_transaction_time_ms)
            .unwrap_or(30_000)
    }

    pub fn execute_transaction_billed(
        &mut self,
        packed_transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
        explicit_billed: Option<(u32, u32)>,
    ) -> Result<TransactionResult, ChainError> {
        let block_height = BlockHeader::num_from_id(&self.pending_tip_id()) + 1;
        let protocol_context = self.ensure_protocol_version_supported(block_height)?;
        self.execute_transaction_billed_with_authorization(
            packed_transaction,
            protocol_context,
            pending_block_timestamp,
            block_status,
            explicit_billed,
            false,
            false,
        )
    }

    /// Deferred execution variant which keeps the context alive on failure so
    /// the scheduler can produce XPR's objectively billed `hard_fail` receipt.
    fn execute_deferred_transaction_with_failure(
        &mut self,
        packed_transaction: &PackedTransaction,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
        published: i64,
    ) -> Result<TransactionResult, (ChainError, u32)> {
        let mut trx_context = TransactionContext::new(
            self.db.clone(),
            self.wasm_runtime.clone(),
            self.ensure_protocol_version_supported(
                BlockHeader::num_from_id(&self.pending_tip_id()) + 1,
            )
            .map_err(|error| (error, 0))?,
            pending_block_timestamp.clone(),
            packed_transaction.id(),
            *block_status,
            packed_transaction.clone(),
            self.max_transaction_time_ms(),
        );
        if let Err(error) = self.set_context_active_schedule(&trx_context) {
            return Err((error, 0));
        }
        let transaction = packed_transaction.get_transaction();
        if let Err(error) = trx_context.init_for_deferred_trx(
            packed_transaction
                .get_unprunable_size()
                .map_err(|error| (error, 0))?,
            packed_transaction
                .get_prunable_size()
                .map_err(|error| (error, 0))?,
            transaction,
            TimePoint::new(Microseconds::new(published)),
        ) {
            return Err((
                error,
                trx_context.failure_billed_cpu_time_us().unwrap_or_default(),
            ));
        }
        if let Err(error) = trx_context.exec(transaction) {
            return Err((
                error,
                trx_context.failure_billed_cpu_time_us().unwrap_or_default(),
            ));
        }
        trx_context.finalize().map_err(|error| (error, 0))
    }

    /// Execute the XPR `eosio::onerror` notification after a deferred
    /// transaction's action fails. Its trace deliberately keeps the original
    /// deferred transaction ID: the block receipt identifies the generated
    /// transaction, not this implicit callback envelope.
    fn execute_deferred_onerror(
        &mut self,
        deferred: &pulsevm_database::DeferredTransaction,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
    ) -> Result<TransactionResult, ChainError> {
        let data = deferred_onerror_payload(deferred.sender_id, &deferred.packed_trx)?;

        let sender = Name::new(deferred.sender);
        let action = Action::new(
            Name::from_str("eosio")?,
            ONERROR_NAME,
            data,
            vec![PermissionLevel::new(sender.as_u64(), ACTIVE_NAME.as_u64())],
        );
        let trx = Transaction::new(TransactionHeader::default(), vec![], vec![action.clone()]);
        let packed = PackedTransaction::from_signed_transaction(SignedTransaction::new(
            trx.clone(),
            Vec::new(),
            vec![],
        ))?;
        let transaction_id = Id::new(deferred.trx_id);
        let mut trx_context = TransactionContext::new(
            self.db.clone(),
            self.wasm_runtime.clone(),
            self.ensure_protocol_version_supported(
                BlockHeader::num_from_id(&self.pending_tip_id()) + 1,
            )?,
            pending_block_timestamp.clone(),
            &transaction_id,
            *block_status,
            packed,
            self.max_transaction_time_ms(),
        );
        self.set_context_active_schedule(&trx_context)?;
        trx_context.init_for_implicit_trx(&trx)?;
        trx_context.schedule_action(action, &sender, false, 0, 0)?;
        trx_context.execute_action(1, 0)?;
        let mut result = trx_context.finalize()?;
        result.trace.receipt.status = crate::chain::transaction::TransactionStatus::SoftFail;
        Ok(result)
    }

    fn execute_transaction_billed_with_authorization(
        &mut self,
        packed_transaction: &PackedTransaction,
        protocol_context: ProtocolExecutionContext,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
        explicit_billed: Option<(u32, u32)>,
        skip_authorization: bool,
        is_deferred: bool,
    ) -> Result<TransactionResult, ChainError> {
        let resource_mode = match explicit_billed {
            Some((cpu_us, net_words)) => TransactionResourceMode::ReplayReceipt {
                cpu_us,
                net_words,
                bill_first_authorizer: false,
            },
            None => TransactionResourceMode::Measure,
        };
        let authorization_check = if skip_authorization {
            AuthorizationCheck::AlreadyValidated
        } else {
            AuthorizationCheck::Required
        };
        self.execute_transaction_with_protocol_authorization(
            packed_transaction,
            protocol_context,
            pending_block_timestamp,
            block_status,
            resource_mode,
            authorization_check,
            is_deferred,
            None,
        )
    }

    // Nine context arguments plus the advisory budget override; grouping them
    // would churn every block-production and replay call site for no benefit.
    #[allow(clippy::too_many_arguments)]
    fn execute_transaction_with_protocol(
        &mut self,
        packed_transaction: &PackedTransaction,
        protocol_context: ProtocolExecutionContext,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
        resource_mode: TransactionResourceMode,
        authorization_check: AuthorizationCheck,
        explicit_cpu_budget: Option<u64>,
    ) -> Result<TransactionResult, ChainError> {
        self.execute_transaction_with_protocol_authorization(
            packed_transaction,
            protocol_context,
            pending_block_timestamp,
            block_status,
            resource_mode,
            authorization_check,
            false,
            explicit_cpu_budget,
        )
    }

    // Same arity note as `execute_transaction_with_protocol` above.
    #[allow(clippy::too_many_arguments)]
    fn execute_transaction_with_protocol_authorization(
        &mut self,
        packed_transaction: &PackedTransaction,
        protocol_context: ProtocolExecutionContext,
        pending_block_timestamp: &BlockTimestamp,
        block_status: &BlockStatus,
        resource_mode: TransactionResourceMode,
        authorization_check: AuthorizationCheck,
        is_deferred: bool,
        explicit_cpu_budget: Option<u64>,
    ) -> Result<TransactionResult, ChainError> {
        let trx = packed_transaction.get_transaction();
        let track_subjective_failure = resource_mode == TransactionResourceMode::Measure
            && *block_status != BlockStatus::Benchmarking;
        let (subjective_bill, cpu_window, net_window) = if track_subjective_failure {
            let cpu_window = self.db.get_account_cpu_usage_average_window()?;
            let net_window = self.db.get_account_net_usage_average_window()?;
            let bill = trx
                .first_authorizer()
                .map(|account| {
                    self.subjective_billing.get_bill(
                        account,
                        pending_block_timestamp.slot(),
                        cpu_window,
                        net_window,
                    )
                })
                .unwrap_or_default();
            (bill, cpu_window, net_window)
        } else {
            (SubjectiveBill::default(), 1, 1)
        };

        let (mut execution_db, dependency_tracker) =
            if *DEPENDENCY_TELEMETRY_ENABLED || *PARALLEL_WAVE_TELEMETRY_ENABLED {
                let (database, tracker) = self.db.clone_with_dependency_tracking();
                (database, Some(tracker))
            } else {
                (self.db.clone(), None)
            };

        let mut execution = (|| {
            let signed_transaction = packed_transaction.get_signed_transaction();
            signed_transaction.check_signature_protocol(protocol_context)?;
            let ml_dsa_cpu = check_ml_dsa_signature_budget(
                &signed_transaction,
                execution_db.chain_config()?.max_transaction_cpu_usage,
                protocol_context,
            )?;

            // Verify basic transaction validity
            if !is_deferred {
                signed_transaction
                    .transaction()
                    .validate(pending_block_timestamp)?;
            }

            // Signature/authority validation is deliberately independent from
            // receipt accounting. Only a transaction already validated by this
            // node (or a trusted offline migration receipt) may skip it.
            if authorization_check == AuthorizationCheck::Required {
                AuthorizationManager::check_authorization(
                    &mut execution_db,
                    &signed_transaction.transaction().actions,
                    &signed_transaction
                        .recovered_authority_keys_with_protocol(&self.chain_id, protocol_context)?,
                    &BTreeSet::new(),
                    seconds(signed_transaction.transaction().header.delay_sec.into()),
                    &BTreeSet::new(),
                )?;
            }

            let mut trx_context = TransactionContext::new(
                execution_db,
                self.wasm_runtime.clone(),
                protocol_context,
                pending_block_timestamp.clone(),
                packed_transaction.id(),
                *block_status,
                packed_transaction.clone(),
                self.max_transaction_time_ms(),
            );
            trx_context.set_subjective_bill(subjective_bill.cpu, subjective_bill.net);
            self.set_context_active_schedule(&trx_context)?;

            match resource_mode {
                TransactionResourceMode::Measure | TransactionResourceMode::Preflight => {}
                TransactionResourceMode::ValidateReceipt { .. } => {
                    trx_context.disable_subjective_deadline()?;
                }
                TransactionResourceMode::ReplayReceipt {
                    cpu_us, net_words, ..
                } => {
                    trx_context.set_explicit_billed(cpu_us, net_words)?;
                }
            }

            if is_deferred {
                trx_context.init_for_deferred_trx(
                    packed_transaction.get_unprunable_size()?,
                    packed_transaction.get_prunable_size()?,
                    &trx,
                    pending_block_timestamp.clone().into(),
                )?;
            } else if let TransactionResourceMode::ReplayReceipt {
                bill_first_authorizer,
                ..
            } = resource_mode
            {
                trx_context.init_for_input_trx_from_block(&trx, bill_first_authorizer)?;
            } else {
                trx_context.init_for_input_trx(
                    packed_transaction.get_unprunable_size()?,
                    packed_transaction.get_prunable_size()?,
                    &trx,
                )?;
            }
            // Advisory simulation runs against state whose CPU rows may use a
            // different unit than local metering (e.g. XPR mainnet
            // microseconds vs points); the caller then supplies the budget in
            // points explicitly instead of deriving it from those rows.
            if let Some(budget) = explicit_cpu_budget {
                trx_context.set_cpu_limit(budget.min(i64::MAX as u64) as i64)?;
            }
            trx_context.add_cpu_usage(ml_dsa_cpu)?;
            let executed_directly =
                if matches!(resource_mode, TransactionResourceMode::ReplayReceipt { .. })
                    && !is_deferred
                {
                    trx_context.try_exec_xpr_bot_direct(&trx)?
                } else {
                    false
                };
            if !executed_directly {
                // A canonical transaction may change any authority object. The
                // replay-only inline cache may span audited native transactions,
                // but it must never span this fallback boundary.
                trx_context.clear_xpr_inline_authorization_cache();
                if let Err(error) = trx_context.exec(&trx) {
                    if track_subjective_failure && !error.is_block_resource_exhausted() {
                        self.record_subjective_failure(
                            packed_transaction.id().0.0,
                            &trx_context,
                            pending_block_timestamp,
                            cpu_window,
                            net_window,
                        )?;
                    }
                    return Err(error);
                }
            }
            let result = match trx_context.finalize() {
                Ok(result) => result,
                Err(error) => {
                    if track_subjective_failure && !error.is_block_resource_exhausted() {
                        self.record_subjective_failure(
                            packed_transaction.id().0.0,
                            &trx_context,
                            pending_block_timestamp,
                            cpu_window,
                            net_window,
                        )?;
                    }
                    return Err(error);
                }
            };
            if let TransactionResourceMode::ValidateReceipt { cpu_us, net_words } = resource_mode {
                let measured_cpu_us = result.trace.receipt.cpu_usage_us;
                let measured_net_words = result.trace.receipt.net_usage_words.0;
                if measured_cpu_us != cpu_us || measured_net_words != net_words {
                    return Err(ChainError::BlockError(format!(
                        "transaction {} resource receipt mismatch: block declares CPU {} and NET {}, measured CPU {} and NET {}",
                        packed_transaction.id(),
                        cpu_us,
                        net_words,
                        measured_cpu_us,
                        measured_net_words
                    )));
                }
            }
            Ok(result)
        })();

        if let Some(tracker) = dependency_tracker {
            let report = tracker.snapshot();
            if let Ok(result) = &mut execution {
                result.dependencies = Some(report.clone());
            }
            let block_num = execution.as_ref().map_or_else(
                |_| self.last_accepted_block().block_num() + 1,
                |result| result.trace.block_num,
            );
            // Telemetry is explicitly opt-in and is commonly collected from
            // release replay binaries, whose default log level hides debug
            // records. Emit the requested report at info so operators do not
            // need to weaken the global log filter (and flood the replay with
            // unrelated debug output) to measure conflict rates.
            if *DEPENDENCY_TELEMETRY_ENABLED {
                info!(
                    "dependency telemetry block={} trx={} success={} complete={} exact_reads={} range_reads={} writes={} read_keys={:?} ranges={:?} write_keys={:?}",
                    block_num,
                    packed_transaction.id(),
                    execution.is_ok(),
                    report.is_complete(),
                    report.exact_read_count(),
                    report.range_read_count(),
                    report.write_count(),
                    report.exact_reads(),
                    report.range_reads(),
                    report.writes(),
                );
            }
        }

        execution
    }

    fn record_subjective_failure(
        &mut self,
        tx_id: [u8; 32],
        trx_context: &TransactionContext,
        pending_block_timestamp: &BlockTimestamp,
        cpu_window: u32,
        net_window: u32,
    ) -> Result<(), ChainError> {
        let bill = trx_context.failure_bill()?;
        self.subjective_billing.bill_failure_once(
            tx_id,
            bill.account.as_u64(),
            bill.cpu_usage,
            bill.net_usage,
            pending_block_timestamp.slot(),
            cpu_window,
            net_window,
        );
        Ok(())
    }

    pub fn last_accepted_block(&self) -> &SignedBlock {
        &self.last_accepted_block
    }

    pub fn active_producer_schedule(&self) -> &ProducerSchedule {
        &self.active_schedule
    }

    pub fn pending_producer_schedule(&self) -> Option<&ProducerSchedule> {
        self.pending_schedule.as_ref()
    }

    /// Collect recent accepted block transaction inclusions from `block_log`
    /// tail (plus `last_accepted_block`), oldest first, up to `max_entries`
    /// transactions. Used to seed the bounded status cache on node startup so
    /// recent `included` statuses survive restarts while preserving ageing.
    pub fn recent_block_tx_statuses(
        &self,
        max_entries: usize,
    ) -> (Option<TimePoint>, Vec<(u32, TimePoint, Vec<Id>)>) {
        if max_entries == 0 {
            return (
                Some(self.last_accepted_block.timestamp().to_time_point()),
                Vec::new(),
            );
        }
        let head_num = self.last_accepted_block.block_num();
        let head_time = self.last_accepted_block.timestamp().to_time_point();
        let earliest = self
            .block_log()
            .ok()
            .and_then(|log| log.range().map(|(first, _)| first))
            .unwrap_or(head_num);
        let max_blocks_to_scan = max_entries.clamp(256, 10_000) as u32;
        let stop_at = earliest.max(head_num.saturating_sub(max_blocks_to_scan));

        let mut blocks = Vec::new();
        let mut total_txs = 0usize;
        let mut height = head_num;
        loop {
            let block_opt = if height == head_num {
                Some(self.last_accepted_block.clone())
            } else {
                self.read_logged_block(height).ok().flatten()
            };
            if let Some(block) = block_opt {
                let tx_ids: Vec<Id> = block
                    .transactions
                    .iter()
                    .map(|receipt| *receipt.transaction_id())
                    .collect();
                if !tx_ids.is_empty() {
                    total_txs = total_txs.saturating_add(tx_ids.len());
                    blocks.push((block.block_num(), block.timestamp().to_time_point(), tx_ids));
                    if total_txs >= max_entries {
                        break;
                    }
                }
            }
            if height <= stop_at || height == 0 {
                break;
            }
            height -= 1;
        }
        blocks.reverse();
        (Some(head_time), blocks)
    }

    /// The lowest block this node can serve. A chain restored from state at a
    /// cut height, or one whose log was pruned, holds nothing below it, and
    /// `get_info` must say so rather than claim block 1. The head block is
    /// always served from memory, so it bounds the answer when the log is empty.
    pub fn earliest_available_block_num(&self) -> u32 {
        let head = self.last_accepted_block.block_num();
        match self.block_log().ok().and_then(|log| log.range()) {
            Some((first, _)) => first.min(head),
            None => head,
        }
    }

    pub fn get_block_by_height(&self, height: u32) -> Result<Option<SignedBlock>, ChainError> {
        if height == self.last_accepted_block.block_num() {
            return Ok(Some(self.last_accepted_block.clone()));
        }

        self.read_logged_block(height)
    }

    /// A block out of the block log, checked. The log has no checksums, and a power
    /// cut can leave the last bytes of an entry zeroed in place: the header and the
    /// length still read fine, and the block decoded and was SERVED, a different
    /// block from the one the network accepted. So an entry is accepted only if it
    /// decodes with nothing left over, is the height asked for, hashes to the id the
    /// log recorded for it, and its transactions hash to the root its header commits
    /// to. `Ok(None)` is only "no such block"; a damaged entry is an error that says
    /// so, never a missing block and never a wrong one.
    pub fn read_logged_block(&self, height: u32) -> Result<Option<SignedBlock>, ChainError> {
        let log = self.block_log()?;
        let bytes = match log.read_block(height) {
            Ok(bytes) => bytes,
            Err(ShLogError::NotFound(_)) => return Ok(None),
            Err(error) => {
                return Err(ChainError::DatabaseError(format!(
                    "the block log cannot read block {height}: {error}"
                )));
            }
        };
        let recorded_id = log.get_block_id(height).map_err(|error| {
            ChainError::DatabaseError(format!(
                "the block log has no readable id for block {height}: {error}"
            ))
        })?;
        decode_logged_block(&bytes, height, &recorded_id)
            .map(Some)
            .map_err(|why| {
                ChainError::DatabaseError(format!(
                    "the block log's entry for block {height} is damaged: {why}. The block cannot be repaired from this node's files: stop the node, move its data directory aside and resync it from its peers"
                ))
            })
    }

    /// Check the last `count` entries of the block log (see [`Self::read_logged_block`]).
    fn verify_block_log_tail(&self, start: u32, end: u32, count: u32) -> Result<(), ChainError> {
        let first = start.max(end.saturating_sub(count.saturating_sub(1)));
        for height in first..=end {
            if self.read_logged_block(height)?.is_none() {
                return Err(ChainError::DatabaseError(format!(
                    "the block log lists block {height} between {start} and {end} but holds no entry for it"
                )));
            }
        }
        Ok(())
    }

    /// Check the newest trace entries against their accepted blocks. The history
    /// log framing has no checksum, so an in-place zero write leaves an intact
    /// header and can otherwise be served as plausible empty traces.
    fn verify_trace_log_tail(&self, start: u32, end: u32, count: u32) -> Result<(), ChainError> {
        let Some(log) = self.trace_log.as_ref() else {
            return Ok(());
        };
        let Some((trace_start, trace_end)) = log.range() else {
            return Ok(());
        };
        let first = start
            .max(trace_start)
            .max(end.saturating_sub(count.saturating_sub(1)));
        let last = end.min(trace_end);
        if first > last {
            return Ok(());
        }
        for height in first..=last {
            let block = self.read_logged_block(height)?.ok_or_else(|| {
                ChainError::DatabaseError(format!(
                    "trace log entry at block {height} has no corresponding accepted block"
                ))
            })?;
            let block_id = block.id()?;
            let trace_id = log.get_block_id(height).map_err(|error| {
                ChainError::DatabaseError(format!(
                    "trace log has no readable block id at height {height}: {error}"
                ))
            })?;
            if trace_id != block_id {
                return Err(ChainError::DatabaseError(format!(
                    "trace log block id at height {height} does not match the accepted block"
                )));
            }
            let bytes = log.read_block(height).map_err(|error| {
                ChainError::DatabaseError(format!("trace log cannot read block {height}: {error}"))
            })?;
            let mut pos = 0;
            let traces = Vec::<crate::chain::transaction::TransactionTrace>::read(&bytes, &mut pos)
                .map_err(|error| {
                    ChainError::DatabaseError(format!(
                        "trace log entry at block {height} is damaged: {error}"
                    ))
                })?;
            if pos != bytes.len() {
                return Err(ChainError::DatabaseError(format!(
                    "trace log entry at block {height} has trailing bytes"
                )));
            }
            // onblock heads every block's trace entry when the system contract
            // implements it, so a successful block has one more trace than it
            // has transactions. A chain whose system contract does not
            // implement onblock never gets that extra entry (see
            // `run_onblock`'s "unknown action" case), so both counts are
            // legitimate; anything else is damage.
            let system = self.db.system_accounts().system;
            let onblock_trace = match traces.len().checked_sub(block.transactions.len()) {
                Some(1) => Some(&traces[0]),
                Some(0) => None,
                _ => {
                    return Err(ChainError::DatabaseError(format!(
                        "trace log entry at block {height} does not match the accepted block's transaction receipts"
                    )));
                }
            };
            if let Some(onblock_trace) = onblock_trace
                && !onblock_trace_is_well_formed(onblock_trace, height, system)
            {
                return Err(ChainError::DatabaseError(format!(
                    "trace log entry at block {height} has a malformed leading onblock trace"
                )));
            }
            let ordinary_traces = &traces[onblock_trace.is_some() as usize..];
            if ordinary_traces
                .iter()
                .zip(&block.transactions)
                .any(|(trace, receipt)| {
                    trace.block_num != height || &trace.id != receipt.transaction_id()
                })
            {
                return Err(ChainError::DatabaseError(format!(
                    "trace log entry at block {height} does not match the accepted block's transaction receipts"
                )));
            }
        }
        Ok(())
    }

    /// Check the newest chain-state entries for the same in-place-zero-write
    /// failure `verify_trace_log_tail` catches: an intact header over a
    /// truncated or zeroed body. There is no block-local oracle for table
    /// content the way trace entries have the block's own receipts, so this
    /// checks what is independently verifiable: the entry's block id matches
    /// the accepted block, and the payload decodes as a complete,
    /// unterminated-early `table_delta[]` sequence (the same decoder
    /// `pack_deltas`'s own round-trip test uses).
    fn verify_chain_state_log_tail(
        &mut self,
        start: u32,
        end: u32,
        count: u32,
    ) -> Result<(), ChainError> {
        let Some(log) = self.chain_state_log.as_ref() else {
            return Ok(());
        };
        let sidecar_refused = |error: ShLogError| {
            ChainError::DatabaseError(format!(
                "{error}. To start without the old records, stop the node, move {} out of the data directory and start again: new entries are checksummed from then on, entries already in the log are not",
                log.sums_path().display()
            ))
        };
        // Classified before the log is read, repaired only after it has passed:
        // a refused start leaves every file as it was found.
        let sidecar = log.inspect_checksum_sidecar().map_err(sidecar_refused)?;
        let (checked, unrecorded) =
            self.verify_chain_state_entries(log, &sidecar, start, end, count)?;
        let repair = log
            .repair_checksum_sidecar(&sidecar)
            .map_err(sidecar_refused)?;
        let lines =
            checksum_startup_lines(log.sums_path(), repair.as_ref(), checked, unrecorded, count);
        for (level, line) in &lines {
            if *level == spdlog::Level::Warn {
                warn!("{line}");
            } else {
                info!("{line}");
            }
        }
        #[cfg(test)]
        {
            self.checksum_startup_lines = lines;
        }
        Ok(())
    }

    /// The structure, block-id and checksum checks of the newest `count`
    /// chain-state entries. Returns how many were checked and how many of
    /// those had no checksum record to compare with.
    fn verify_chain_state_entries(
        &self,
        log: &StateHistoryLog,
        sidecar: &ChecksumSidecar,
        start: u32,
        end: u32,
        count: u32,
    ) -> Result<(u32, u32), ChainError> {
        let Some((state_start, state_end)) = log.range() else {
            return Ok((0, 0));
        };
        let first = start
            .max(state_start)
            .max(end.saturating_sub(count.saturating_sub(1)));
        let last = end.min(state_end);
        if first > last {
            return Ok((0, 0));
        }
        let mut unrecorded = 0;
        for height in first..=last {
            let block = self.read_logged_block(height)?.ok_or_else(|| {
                ChainError::DatabaseError(format!(
                    "chain state log entry at block {height} has no corresponding accepted block"
                ))
            })?;
            let block_id = block.id()?;
            let state_id = log.get_block_id(height).map_err(|error| {
                ChainError::DatabaseError(format!(
                    "chain state log has no readable block id at height {height}: {error}"
                ))
            })?;
            if state_id != block_id {
                return Err(ChainError::DatabaseError(format!(
                    "chain state log block id at height {height} does not match the accepted block"
                )));
            }
            let bytes = log.read_block(height).map_err(|error| {
                ChainError::DatabaseError(format!(
                    "chain state log cannot read block {height}: {error}"
                ))
            })?;
            pulsevm_database::parse_table_deltas(&bytes).map_err(|error| {
                ChainError::DatabaseError(format!(
                    "chain state log entry at block {height} is damaged: {error}"
                ))
            })?;
            // The structure check above cannot see a few bytes changed inside a
            // row: it still decodes. The checksum recorded at append can.
            // A damaged sidecar is refused too rather than skipped: skipping
            // would quietly run without the protection. It is not rebuilt here
            // because nothing independent of the sidecar can vouch for these
            // payloads, so a rebuild would bless whatever damage the log has.
            let recorded = log
                .verify_checksum_in(sidecar, height, &bytes)
                .map_err(|error| match error {
                    ShLogError::SidecarDamaged { .. } => ChainError::DatabaseError(format!(
                        "{error} (found while checking block {height}). To start without the old records, stop the node, move {} out of the data directory and start again: new entries are checksummed from then on, entries already in the log are not",
                        log.sums_path().display()
                    )),
                    _ => ChainError::DatabaseError(format!(
                        "chain state log entry at block {height} is damaged: its payload does not match the checksum recorded when it was written"
                    )),
                })?;
            if !recorded {
                unrecorded += 1;
            }
        }
        Ok((last - first + 1, unrecorded))
    }

    // ----- state sync (Avalanche StateSyncableVM) -------------------------
    //
    // The arena checkpoint is the canonical physical state payload (see
    // `Database::snapshot_bytes`). The summary itself is a small commitment; the
    // snapshot payload is fetched separately, chunk by chunk, over the AppRequest
    // channel (see `crate::chain::state_sync` and the node's sync manager). The
    // producing side caches the snapshot it advertised so it can serve those
    // chunks without re-snapshotting per request.

    /// Stage a state summary if the block just accepted is at a summary height (a
    /// multiple of `state_summary_interval`), copying its state out. Called under the
    /// controller right after an accept; the caller then releases the controller and
    /// builds the result (see [`StagedSummary`]). `None` when this height is not one,
    /// summaries are off, or the node is in a bulk replay.
    pub fn stage_summary_if_due(&mut self) -> Result<Option<StagedSummary>, ChainError> {
        let interval = self.state_summary_interval();
        let height = u64::from(self.last_accepted_block.block_num());
        // Snapshot construction pauses this validator for seconds at mainnet
        // state size. A node still bootstrapping after a restart would otherwise
        // build every aligned summary while replaying/catching up, then repeat
        // the expensive work on its next interval. Resume summaries once the
        // host reports normal operation.
        if interval == 0
            || height % interval != 0
            || self.bulk_replay_mode()
            || !self.state_sync_enabled()
            || matches!(
                self.state,
                vm::State::Bootstrapping | vm::State::StateSyncing
            )
        {
            return Ok(None);
        }
        self.stage_summary_now().map(Some)
    }

    /// Stage a summary of the last accepted block whatever its height. The copy
    /// is the only part that needs the controller (a memory copy of the rows and
    /// blob bytes: about a second at mainnet size).
    pub fn stage_summary_now(&mut self) -> Result<StagedSummary, ChainError> {
        // A verified child may have a live undo session materialized above the
        // accepted revision, and the copy must be the accepted state, so
        // speculation is unwound first (it is re-materialized when needed).
        self.clear_pending()?;
        let height = self.last_accepted_block.block_num();
        self.validate_persisted_protocol_state(height, false)?;
        if self.db.revision() != i64::from(height) {
            return Err(ChainError::InternalError(format!(
                "summary: the database is at revision {} but the accepted block is {height}",
                self.db.revision()
            )));
        }
        Ok(StagedSummary {
            job: self.db.freeze_snapshot(),
            pending: PendingSummary {
                height,
                block: self.last_accepted_block.clone(),
                schedule: self.active_schedule.clone(),
                protocol_commitment: self.protocol_upgrade_schedule.commitment(height),
            },
        })
    }

    /// How many blocks between state summaries (see the setting).
    pub fn state_summary_interval(&self) -> u64 {
        self.node_config
            .as_ref()
            .map(|config| config.state_summary_interval)
            .unwrap_or(0)
    }

    /// How far below the tip a summary must be before it is offered.
    pub fn state_summary_min_age(&self) -> u64 {
        self.node_config
            .as_ref()
            .map(|config| config.state_summary_min_age)
            .unwrap_or(0)
    }

    fn summary_from(
        block: &SignedBlock,
        schedule: &ProducerSchedule,
        protocol_commitment: crate::chain::protocol_features::ProtocolScheduleCommitment,
        state_root: [u8; 32],
        envelope_len: u64,
        hash: &[u8; 32],
        chunk_merkle_root: &[u8; 32],
    ) -> Result<StateSummary, ChainError> {
        let block_bytes = block
            .pack()
            .map_err(|e| ChainError::InternalError(format!("summary: pack block: {}", e)))?;
        let schedule_bytes = schedule
            .pack()
            .map_err(|e| ChainError::InternalError(format!("summary: pack schedule: {}", e)))?;
        let bytes = state_sync::encode_summary_bytes(
            &schedule_bytes,
            &block_bytes,
            envelope_len,
            hash,
            chunk_merkle_root,
            &state_root,
            protocol_commitment,
        );
        let id = state_sync::summary_id(block, schedule, &state_root, protocol_commitment)?;
        Ok(StateSummary {
            id,
            height: block.block_num() as u64,
            bytes,
        })
    }

    /// Read a summary's id and height without applying it.
    pub fn parse_state_summary(bytes: &[u8]) -> Result<(Id, u64), ChainError> {
        let target = state_sync::decode_summary_bytes(bytes)?;
        let protocol_commitment = target.protocol_commitment.ok_or_else(|| {
            ChainError::InternalError("summary: missing protocol commitment".into())
        })?;
        let id = state_sync::summary_id(
            &target.block,
            &target.schedule,
            &target.state_root,
            protocol_commitment,
        )?;
        Ok((id, target.height))
    }

    /// Parse a summary into a [`SyncTarget`] the sync manager can drive a
    /// download from.
    pub fn sync_target_from_summary(bytes: &[u8]) -> Result<state_sync::SyncTarget, ChainError> {
        state_sync::decode_summary_bytes(bytes)
    }

    /// Validate a peer summary against this node's configured protocol history
    /// before downloading or mutating state.
    pub fn validate_state_sync_target(
        &self,
        target: &state_sync::SyncTarget,
    ) -> Result<(), ChainError> {
        let height = u32::try_from(target.height).map_err(|_| {
            ChainError::BlockError(format!(
                "state-sync height {} exceeds the protocol height range",
                target.height
            ))
        })?;
        if height != target.block.block_num() {
            return Err(ChainError::BlockError(format!(
                "state-sync target height {} does not match block height {}",
                height,
                target.block.block_num()
            )));
        }
        self.validate_state_sync_protocol(height, target.protocol_commitment)
    }

    fn validate_state_sync_protocol(
        &self,
        block_height: u32,
        advertised: Option<crate::chain::protocol_features::ProtocolScheduleCommitment>,
    ) -> Result<(), ChainError> {
        self.ensure_protocol_version_supported(block_height)?;
        let expected = self.protocol_upgrade_schedule.commitment(block_height);
        match advertised {
            Some(commitment) if commitment == expected => Ok(()),
            Some(commitment) => Err(ChainError::BlockError(format!(
                "state-sync protocol commitment mismatch at height {block_height}: peer version {} / prefix {}, local version {} / prefix {}",
                commitment.protocol_version,
                hex::encode(commitment.activated_schedule_hash),
                expected.protocol_version,
                hex::encode(expected.activated_schedule_hash)
            ))),
            None if expected.protocol_version
                == crate::chain::protocol_features::GENESIS_PROTOCOL_VERSION
                && self
                    .protocol_upgrade_schedule
                    .activated_upgrades(block_height)
                    .is_empty() =>
            {
                // Backward compatibility for summaries produced before the
                // protocol commitment extension, only while history is pure v1.
                Ok(())
            }
            None => Err(ChainError::BlockError(format!(
                "state-sync summary at height {block_height} has no protocol commitment"
            ))),
        }
    }

    /// Apply a downloaded snapshot: swap the arena to it, re-base the block log to
    /// the snapshot's block, and adopt it as the tip.
    ///
    /// State sync fast-forwards past blocks this node never downloaded, so the
    /// block log can't stay gapless from genesis — it is re-based to start at the
    /// snapshot block, and the trace/chain-state logs are cleared to resume at the
    /// next accepted block. The schedule in force at the snapshot is persisted so
    /// a later restart recovers it. `envelope` has already been verified against
    /// the summary hash by the download driver; `restore_from_bytes` re-checks its
    /// internal checksum and its logical root against the root authenticated by
    /// the Avalanche summary id.
    pub fn apply_state_snapshot(
        &mut self,
        block: SignedBlock,
        schedule: ProducerSchedule,
        protocol_commitment: Option<crate::chain::protocol_features::ProtocolScheduleCommitment>,
        expected_state_root: [u8; 32],
        envelope: &[u8],
    ) -> Result<(), ChainError> {
        let block_height = block.block_num();
        self.validate_state_sync_protocol(block_height, protocol_commitment)?;
        let block_id = block.id()?;

        // The database revision advances one per accepted block, so the
        // snapshot's revision must equal the summary block's height. Check it
        // from the header first: a mismatch means the summary paired a block with
        // a snapshot of different state, and we reject it before the swap rather
        // than half-adopt an inconsistent tip.
        let header = pulsevm_database::peek_snapshot_header(envelope)?;
        if header.revision as u64 != block.block_num() as u64 {
            return Err(ChainError::InternalError(format!(
                "snapshot revision {} does not match summary block height {}",
                header.revision,
                block.block_num()
            )));
        }

        // Validate the configured root against the staged snapshot before
        // touching pending state or swapping the live arena. This keeps a
        // snapshot from another network fully non-destructive.
        self.db.validate_snapshot_system_account(envelope)?;

        // Finish every fallible pure preflight before changing live state.
        let packed_block = block
            .pack()
            .map_err(|e| ChainError::InternalError(format!("accept: pack block: {}", e)))?;
        self.block_log
            .as_ref()
            .ok_or_else(|| ChainError::InternalError("accept: no block log".into()))?;
        let packed_schedule = schedule
            .pack()
            .map_err(|e| ChainError::InternalError(format!("accept: pack schedule: {}", e)))?;
        let expected_protocol_records = self.configured_protocol_records(block_height);

        // Preflight the snapshot before disturbing speculative state, then mark
        // the multi-file installation window and replace the arena.
        let db = self.db.clone();
        let marker_installed = std::cell::Cell::new(false);
        self.clear_pending()?;
        self.begin_state_sync_install(block_height, &block_id)?;
        marker_installed.set(true);
        let restore_result = db.restore_from_bytes(envelope, &expected_state_root);
        if let Err(error) = restore_result {
            // Ordinary post-hook failures mean the database restore put the old
            // arena back. Remove the poison marker so normal bootstrap may retry.
            // Fatal restore failures keep it for startup to detect.
            if marker_installed.get() && !error.is_fatal_consistency() {
                self.clear_state_sync_install_marker()?;
            }
            return Err(error);
        }
        db.validate_system_account_state().map_err(|error| {
            ChainError::fatal_consistency(format!(
                "state sync installed state for the wrong system account: {error}"
            ))
        })?;
        if db.arena_state_root() != Some(expected_state_root) {
            return Err(ChainError::fatal_consistency(format!(
                "state sync installed a state root other than the authenticated root {}",
                hex::encode(expected_state_root)
            )));
        }
        db.replace_activated_protocol_features(expected_protocol_records)?;
        if db.arena_state_root() != Some(expected_state_root) {
            return Err(ChainError::fatal_consistency(
                "state sync protocol normalization changed the authenticated state root",
            ));
        }

        let publish_metadata = (|| -> Result<(), ChainError> {
            // Re-base the logs. The block log starts again at the snapshot block
            // so a restart reconstructs the tip from here; state-history has no
            // entries for a block this node never executed, so those logs clear.
            self.block_log
                .as_ref()
                .expect("block log was preflighted")
                .reset_to(block_id, &packed_block)
                .map_err(|e| ChainError::InternalError(format!("accept: rebase block log: {e}")))?;
            if let Some(log) = self.trace_log.as_ref() {
                log.clear().map_err(|e| {
                    ChainError::InternalError(format!("accept: clear trace log: {e}"))
                })?;
            }
            if let Some(log) = self.chain_state_log.as_ref() {
                log.clear().map_err(|e| {
                    ChainError::InternalError(format!("accept: clear chain state log: {e}"))
                })?;
            }

            // The re-based block log lacks the historical block that activated
            // this producer schedule, so persist an atomic checksummed base.
            self.write_synced_schedule(&packed_schedule)
        })();
        if let Err(error) = publish_metadata {
            return Err(ChainError::fatal_consistency(format!(
                "state sync installed arena revision {block_height}, but companion metadata publication failed: {error}"
            )));
        }

        self.active_schedule = schedule;
        // A snapshot carries only the active schedule. Any pending proposal this
        // node held before the sync belongs to a chain it no longer follows, and
        // promoting it on the next block would install a schedule the synced
        // chain never proposed.
        self.pending_schedule = None;

        self.last_accepted_block = block;
        self.last_accepted_block_id = block_id;
        self.preferred_id = block_id;
        self.verified_blocks.clear();
        self.clear_state_sync_install_marker()?;
        Ok(())
    }

    /// A node killed while installing a state-sync snapshot restarts with the
    /// install marker still in its data directory. The install is a swap of the
    /// arena, the block log and the history logs; a cut inside it can leave the
    /// pieces from two different heights, so nothing here can be trusted to
    /// continue. The node used to refuse to start until someone moved its data
    /// aside by hand, and the host then logged `error creating chain`.
    ///
    /// Everything this node wrote is state it fetched from its peers, so the
    /// recovery is the manual one done automatically: move the whole directory's
    /// contents into `state_sync_abandoned/<time>/` and start as a fresh node,
    /// which the host then state-syncs again. Quarantined data may contain the
    /// last usable checkpoint, so startup does not delete it before resync.
    fn quarantine_abandoned_state_sync(db_path: &str) -> Result<(), ChainError> {
        Self::quarantine_abandoned_state_sync_inner(db_path, None)
    }

    /// `stop_after` is for tests only: stop (as a kill would) after that many files
    /// have been moved.
    fn quarantine_abandoned_state_sync_inner(
        db_path: &str,
        stop_after: Option<usize>,
    ) -> Result<(), ChainError> {
        const QUARANTINE_DIR: &str = "state_sync_abandoned";
        let dir = Path::new(db_path);
        let install_marker = dir.join(STATE_SYNC_INSTALL_MARKER_FILE);
        let missing_marker = dir.join(MISSING_CHECKPOINT_MARKER_FILE);
        let install_incomplete = match fs::metadata(&install_marker) {
            Ok(_) => true,
            Err(error) if error.kind() == ErrorKind::NotFound => false,
            Err(error) => {
                return Err(ChainError::fatal_consistency(format!(
                    "cannot determine whether a state-sync publication is incomplete at {}: {error}",
                    install_marker.display()
                )));
            }
        };
        let missing_recovery_incomplete = missing_marker.exists();
        let checkpoint = Database::arena_state_file(dir);
        let checkpoint_missing = !checkpoint.exists()
            && [
                "block_log.log",
                "trace_log.log",
                "chain_state_log.log",
                "arena_wal.bin",
                "protocol_records.json",
                "accepted_protocol_schedule.bin",
            ]
            .iter()
            .any(|name| dir.join(name).exists());
        if !install_incomplete && !missing_recovery_incomplete && !checkpoint_missing {
            return Ok(());
        }
        let fail = |what: &str, error: &dyn std::fmt::Display| {
            ChainError::fatal_consistency(format!(
                "chain recovery at {} could not quarantine old data ({what}: {error}); move the contents aside and restart",
                dir.display()
            ))
        };
        if checkpoint_missing && !missing_recovery_incomplete && !install_incomplete {
            fs::write(&missing_marker, b"PVMMIS01")
                .and_then(|()| fs::File::open(&missing_marker)?.sync_all())
                .map_err(|e| fail("write the missing-checkpoint recovery marker", &e))?;
            sync_directory(dir).map_err(|e| fail("sync the recovery marker", &e))?;
        }
        let quarantine = dir.join(QUARANTINE_DIR);
        fs::create_dir_all(&quarantine).map_err(|e| fail("create the quarantine", &e))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let target = quarantine.join(format!("{stamp:039}"));
        fs::create_dir(&target).map_err(|e| fail("create the quarantine entry", &e))?;
        let mut moved = 0usize;
        let mut entries = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| fail("list the data directory", &e))? {
            let entry = entry.map_err(|e| fail("list the data directory", &e))?;
            if entry.file_name() == QUARANTINE_DIR {
                continue;
            }
            entries.push(entry);
        }
        // The marker goes LAST. While it is still in the directory the next start
        // finds it and repeats this move, so a kill part-way leaves a directory the
        // node can finish clearing. Moved first, a kill left a half-emptied
        // directory with no marker: an arena without its block log, or the reverse,
        // refused by a check with no automatic recovery.
        entries.sort_by_key(|entry| {
            let name = entry.file_name();
            name == STATE_SYNC_INSTALL_MARKER_FILE || name == MISSING_CHECKPOINT_MARKER_FILE
        });
        for entry in entries {
            if stop_after == Some(moved) {
                return Err(ChainError::InternalError("simulated kill".into()));
            }
            fs::rename(entry.path(), target.join(entry.file_name()))
                .map_err(|e| fail("move a file", &e))?;
            moved += 1;
        }
        sync_directory(dir).map_err(|e| fail("sync the data directory", &e))?;
        warn!(
            "ALARM event=state_sync.install_abandoned outcome=recovered: {} moved {moved} item(s) of this node's data to {} and starting fresh to sync again",
            if checkpoint_missing || missing_recovery_incomplete {
                "the Arena checkpoint is missing"
            } else {
                "a state-sync install was interrupted"
            },
            target.display()
        );
        Ok(())
    }

    fn ensure_no_incomplete_state_sync(db_path: &str) -> Result<(), ChainError> {
        let marker = Path::new(db_path).join(STATE_SYNC_INSTALL_MARKER_FILE);
        match fs::metadata(&marker) {
            Ok(_) => Err(ChainError::fatal_consistency(format!(
                "incomplete state-sync publication marker remains at {}; wipe and resync this node before restarting",
                marker.display()
            ))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(ChainError::fatal_consistency(format!(
                "cannot determine whether a state-sync publication is incomplete at {}: {error}",
                marker.display()
            ))),
        }
    }

    fn begin_state_sync_install(&self, block_height: u32, block_id: &Id) -> Result<(), ChainError> {
        let dir = Path::new(
            self.db_path
                .as_deref()
                .ok_or_else(|| ChainError::InternalError("accept: no db path".into()))?,
        );
        let marker = dir.join(STATE_SYNC_INSTALL_MARKER_FILE);
        let mut bytes = Vec::with_capacity(STATE_SYNC_INSTALL_MARKER_MAGIC.len() + 4 + 32);
        bytes.extend_from_slice(STATE_SYNC_INSTALL_MARKER_MAGIC);
        bytes.extend_from_slice(&block_height.to_le_bytes());
        bytes.extend_from_slice(block_id.as_bytes());

        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot create state-sync publication marker in {}: {error}",
                dir.display()
            ))
        })?;
        temp.write_all(&bytes).map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot write state-sync publication marker: {error}"
            ))
        })?;
        temp.as_file().sync_all().map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot sync state-sync publication marker: {error}"
            ))
        })?;
        temp.persist_noclobber(&marker).map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot install state-sync publication marker at {}: {}",
                marker.display(),
                error.error
            ))
        })?;
        sync_directory(dir).map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot sync state-sync publication marker directory: {error}"
            ))
        })
    }

    fn clear_state_sync_install_marker(&self) -> Result<(), ChainError> {
        let dir = Path::new(
            self.db_path
                .as_deref()
                .ok_or_else(|| ChainError::fatal_consistency("state sync lost its DB path"))?,
        );
        let marker = dir.join(STATE_SYNC_INSTALL_MARKER_FILE);
        fs::remove_file(&marker).map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot remove completed state-sync marker {}: {error}",
                marker.display()
            ))
        })?;
        sync_directory(dir).map_err(|error| {
            ChainError::fatal_consistency(format!(
                "cannot sync removal of completed state-sync marker: {error}"
            ))
        })
    }

    fn write_synced_schedule(&self, packed: &[u8]) -> Result<(), ChainError> {
        let dir = Path::new(
            self.db_path
                .as_deref()
                .ok_or_else(|| ChainError::InternalError("accept: no db path".into()))?,
        );
        let target = dir.join(SYNCED_SCHEDULE_FILE);
        let mut bytes = Vec::with_capacity(12 + packed.len() + 32);
        bytes.extend_from_slice(SYNCED_SCHEDULE_MAGIC);
        bytes.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        bytes.extend_from_slice(packed);
        bytes.extend_from_slice(Digest::hash(packed).as_bytes());

        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|error| {
            ChainError::InternalError(format!("accept: create schedule temp file: {error}"))
        })?;
        temp.write_all(&bytes).map_err(|error| {
            ChainError::InternalError(format!("accept: write schedule temp file: {error}"))
        })?;
        temp.as_file().sync_all().map_err(|error| {
            ChainError::InternalError(format!("accept: sync schedule temp file: {error}"))
        })?;
        temp.persist(&target).map_err(|error| {
            ChainError::InternalError(format!(
                "accept: install schedule at {}: {}",
                target.display(),
                error.error
            ))
        })?;
        sync_directory(dir).map_err(|error| {
            ChainError::InternalError(format!("accept: sync schedule directory: {error}"))
        })
    }

    /// Persist the small amount of accepted header state that is not stored in
    /// the Arena tables. This is restricted to an idle bulk-migration
    /// controller and is installed only after the caller has made the matching
    /// Arena revision and accepted logs durable.
    #[doc(hidden)]
    pub fn persist_migration_header_state(&self) -> Result<(), ChainError> {
        let config = self
            .node_config
            .as_ref()
            .ok_or_else(|| ChainError::InternalError("controller is not initialized".into()))?;
        if config.state_history_enabled {
            return Err(ChainError::InternalError(
                "migration header state is restricted to bulk replay".into(),
            ));
        }
        if !self.pending_chain.is_empty() {
            return Err(ChainError::InternalError(
                "cannot persist migration header state with pending blocks".into(),
            ));
        }
        let revision = u32::try_from(self.db.revision()).map_err(|_| {
            ChainError::InternalError("Arena revision is outside the block-height range".into())
        })?;
        if revision != self.last_accepted_block.block_num() {
            return Err(ChainError::fatal_consistency(format!(
                "Arena revision {revision} differs from accepted block {}",
                self.last_accepted_block.block_num()
            )));
        }
        let state = MigrationHeaderState {
            revision,
            block_id: self.last_accepted_block_id,
            schedule_state: ProducerScheduleState {
                active: self.active_schedule.clone(),
                pending: self.pending_schedule.clone(),
            },
            signing_state: self.header_signing_state.clone(),
        };
        let bytes = encode_migration_header_state(&state)?;
        let dir = Path::new(self.db_path.as_deref().ok_or_else(|| {
            ChainError::InternalError("migration header state has no database path".into())
        })?);
        let target = dir.join(MIGRATION_HEADER_STATE_FILE);
        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|error| {
            ChainError::InternalError(format!("create migration header state temp file: {error}"))
        })?;
        temp.write_all(&bytes).map_err(|error| {
            ChainError::InternalError(format!("write migration header state: {error}"))
        })?;
        temp.as_file().sync_all().map_err(|error| {
            ChainError::InternalError(format!("sync migration header state: {error}"))
        })?;
        temp.persist(&target).map_err(|error| {
            ChainError::InternalError(format!(
                "install migration header state at {}: {}",
                target.display(),
                error.error
            ))
        })?;
        sync_directory(dir).map_err(|error| {
            ChainError::InternalError(format!("sync migration header state directory: {error}"))
        })
    }

    fn load_migration_header_state(
        db_path: &str,
        revision: u32,
        block_id: Id,
    ) -> Result<Option<MigrationHeaderState>, ChainError> {
        let path = Path::new(db_path).join(MIGRATION_HEADER_STATE_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ChainError::DatabaseError(format!(
                    "read migration header state {}: {error}",
                    path.display()
                )));
            }
        };
        let state = decode_migration_header_state(&bytes)?;
        if state.revision != revision || state.block_id != block_id {
            warn!(
                "ignoring stale migration header state at revision {} block {} (Arena revision {revision} block {block_id})",
                state.revision, state.block_id
            );
            return Ok(None);
        }
        Ok(Some(state))
    }

    fn load_synced_schedule(db_path: &str) -> Result<Option<ProducerSchedule>, ChainError> {
        let path = Path::new(db_path).join(SYNCED_SCHEDULE_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ChainError::DatabaseError(format!(
                    "failed to read synced producer schedule {}: {error}",
                    path.display()
                )));
            }
        };
        if bytes.len() < 12 + 32 || &bytes[..8] != SYNCED_SCHEDULE_MAGIC {
            return Err(ChainError::DatabaseError(format!(
                "synced producer schedule {} has an invalid header",
                path.display()
            )));
        }
        let packed_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let expected_len = 12usize
            .checked_add(packed_len)
            .and_then(|len| len.checked_add(32))
            .ok_or_else(|| {
                ChainError::DatabaseError("synced producer schedule length overflow".into())
            })?;
        if bytes.len() != expected_len {
            return Err(ChainError::DatabaseError(format!(
                "synced producer schedule {} declares {packed_len} packed bytes but contains {} total bytes",
                path.display(),
                bytes.len()
            )));
        }
        let packed = &bytes[12..12 + packed_len];
        if Digest::hash(packed).as_bytes() != &bytes[12 + packed_len..] {
            return Err(ChainError::DatabaseError(format!(
                "synced producer schedule {} failed its checksum",
                path.display()
            )));
        }
        let schedule = ProducerSchedule::read_bounded(packed).map_err(|error| {
            ChainError::DatabaseError(format!(
                "failed to decode synced producer schedule {}: {error}",
                path.display()
            ))
        })?;
        Ok(Some(schedule))
    }

    pub fn get_block_id_for_num(&self, height: u32) -> Result<Option<Id>, ChainError> {
        let block = self.get_block_by_height(height)?;

        match block {
            None => Ok(None),
            Some(block) => Ok(Some(block.id()?)),
        }
    }

    pub fn get_block(&self, id: Id) -> Result<Option<SignedBlock>, ChainError> {
        if self.verified_blocks.contains_key(&id) {
            return Ok(self.verified_blocks.get(&id).cloned());
        }

        let num = BlockHeader::num_from_id(&id);

        self.get_block_by_height(num)
    }

    pub fn parse_block(&self, bytes: &Vec<u8>) -> Result<SignedBlock, ControllerError> {
        let mut pos = 0;
        let block = SignedBlock::read(bytes, &mut pos)
            .map_err(|e| ControllerError::GenesisError(format!("Failed to parse block: {}", e)))?;
        Ok(block)
    }

    pub fn set_preferred_id(&mut self, id: Id) {
        self.preferred_id = id;
    }

    pub fn find_apply_handler(
        receiver: &Name,
        scope: &Name,
        act: &Name,
        system: Name,
    ) -> Option<ApplyHandlerFn> {
        if *receiver == system && *scope == system {
            return NATIVE_SYSTEM_HANDLERS.get(act).copied();
        }
        APPLY_HANDLERS.get(&(*receiver, *scope, *act)).copied()
    }

    pub fn get_wasm_runtime(&self) -> &WasmRuntime {
        &self.wasm_runtime
    }

    pub fn database(&self) -> Database {
        self.db.clone()
    }

    /// The node-local CPU bill, in points, that `account` carries from earlier
    /// failed input transactions right now. It never reaches consensus state;
    /// RPC reports it so a payer can see why a transaction it can otherwise
    /// afford is being refused.
    pub fn subjective_cpu_bill(&self, account: &Name) -> Result<u64, ChainError> {
        let now: BlockTimestamp = TimePoint::now().into();
        Ok(self
            .subjective_billing
            .get_bill(
                account.as_u64(),
                now.slot(),
                self.db.get_account_cpu_usage_average_window()?,
                self.db.get_account_net_usage_average_window()?,
            )
            .cpu)
    }

    /// Best-effort migration replay look-ahead for direct WASM receivers.
    ///
    /// Compilation is state-independent and can run on the runtime's worker
    /// pool while earlier blocks execute. Transactions themselves remain in
    /// canonical order. Sorting by frequency makes the bounded queue favor the
    /// contracts most likely to remove a synchronous compile stall.
    #[doc(hidden)]
    pub fn schedule_migration_wasm_precompiles(&self, blocks: &[AuthenticatedMigrationBlock]) {
        let mut frequencies = HashMap::<u64, usize>::new();
        for authenticated in blocks {
            for receipt in &authenticated.block().transactions {
                let Some(packed) = receipt.packed_trx() else {
                    continue;
                };
                for action in &packed.get_transaction().actions {
                    *frequencies.entry(action.account().as_u64()).or_default() += 1;
                }
            }
        }
        let mut receivers: Vec<_> = frequencies.into_iter().collect();
        receivers.sort_unstable_by(|(left_name, left_count), (right_name, right_count)| {
            right_count
                .cmp(left_count)
                .then_with(|| left_name.cmp(right_name))
        });
        for (receiver, _) in receivers {
            let Ok((code_hash, vm_type, vm_version)) = self.db.account_code_hash_vm(receiver)
            else {
                continue;
            };
            if code_hash == [0; 32] {
                continue;
            }
            self.wasm_runtime
                .schedule_database_precompile(&self.db, code_hash, vm_type, vm_version);
        }
    }

    /// Snapshot the accepted header-authentication state for the bulk XPR
    /// importer. The returned verifier is deliberately unavailable to normal
    /// nodes and cannot be created while speculative blocks are pending.
    #[doc(hidden)]
    pub fn migration_block_authenticator(&self) -> Result<MigrationBlockAuthenticator, ChainError> {
        let config = self.node_config.as_ref().ok_or_else(|| {
            ChainError::InternalError("controller is not initialized".to_string())
        })?;
        if config.state_history_enabled && !config.allow_replay_recovery {
            return Err(ChainError::InternalError(
                "header authentication pipelining is restricted to migration or opted-in replay"
                    .to_string(),
            ));
        }
        if !self.pending_chain.is_empty() {
            return Err(ChainError::InternalError(
                "cannot snapshot migration authentication state with pending blocks".to_string(),
            ));
        }
        Ok(MigrationBlockAuthenticator {
            antelope_block_signatures: config.antelope_block_signatures,
            schedule_state: ProducerScheduleState {
                active: self.active_schedule.clone(),
                pending: self.pending_schedule.clone(),
            },
            signing_state: self.header_signing_state.clone(),
            previous_id: self.last_accepted_block_id,
        })
    }

    pub fn chain_id(&self) -> &Id {
        &self.chain_id
    }

    /// The id assigned by the MetalGo subnet. This can differ from
    /// [`Self::chain_id`] when a migration genesis pins the Antelope signing id.
    pub fn platform_chain_id(&self) -> &Id {
        &self.platform_chain_id
    }

    pub fn calculate_trx_merkle(
        &self,
        receipts: &VecDeque<TransactionReceipt>,
    ) -> Result<Digest, ChainError> {
        let mut trx_digests = VecDeque::new();

        for receipt in receipts {
            let digest = receipt.digest().map_err(|e| {
                ChainError::TransactionError(format!(
                    "failed to calculate transaction digest: {}",
                    e
                ))
            })?;
            trx_digests.push_back(digest);
        }

        Ok(merkle(&mut trx_digests))
    }

    pub fn calculate_action_merkle(
        &self,
        digests: &mut VecDeque<Digest>,
    ) -> Result<Digest, ChainError> {
        Ok(merkle(digests))
    }

    pub fn trace_log(&self) -> Option<&StateHistoryLog> {
        self.trace_log.as_ref()
    }

    pub fn chain_state_log(&self) -> Option<&StateHistoryLog> {
        self.chain_state_log.as_ref()
    }

    pub async fn get_block_id(&self, block_num: u32) -> Result<Option<Id>, ChainError> {
        let trace_log = self.trace_log();
        let chain_state_log = self.chain_state_log();
        let block_log = self.block_log()?;

        if let Some(log) = trace_log {
            if let Some(entry) = log.get_block_id(block_num).ok() {
                return Ok(Some(entry));
            }
        }

        if let Some(log) = chain_state_log {
            if let Some(entry) = log.get_block_id(block_num).ok() {
                return Ok(Some(entry));
            }
        }

        if let Some(entry) = block_log.get_block_id(block_num).ok() {
            return Ok(Some(entry));
        }

        Err(ChainError::InternalError(format!(
            "failed to get block id from logs"
        )))
    }

    pub fn block_log(&self) -> Result<&StateHistoryLog, ChainError> {
        self.block_log
            .as_ref()
            .ok_or_else(|| ChainError::InternalError("block log not initialized".to_string()))
    }

    pub fn store_traces(
        &mut self,
        block_id: &Id,
        transaction_traces: &Vec<TransactionTrace>,
    ) -> Result<(), ChainError> {
        match &self.trace_log {
            None => {
                return Err(ChainError::InternalError(
                    "trace log not initialized".to_string(),
                ));
            }
            Some(trace_log) => {
                let packed_transaction_traces = transaction_traces.pack().map_err(|e| {
                    ChainError::TransactionError(format!(
                        "failed to pack transaction traces for block {}: {}",
                        block_id, e
                    ))
                })?;

                trace_log
                    .append(block_id.clone(), &packed_transaction_traces)
                    .map_err(|e| {
                        ChainError::InternalError(format!("failed to append to trace log: {}", e))
                    })?;

                return Ok(());
            }
        }
    }

    pub fn store_chain_state(&mut self, block_id: &Id) -> Result<(), ChainError> {
        let Some(log) = self.chain_state_log.as_ref() else {
            // No-op only when the state-history log is absent.
            return Ok(());
        };
        // The first appended block gets a full snapshot; later blocks get the
        // per-block delta from the still-open undo session. Called before
        // `db.commit`, so removed rows are still resolvable.
        let full_snapshot = log.range().is_none();
        let chain_id = self.genesis_chain_id.0.0;
        let deltas = self.db.pack_deltas(full_snapshot, &chain_id);
        log.append(block_id.clone(), &deltas).map_err(|e| {
            ChainError::InternalError(format!("failed to append to chain state log: {}", e))
        })?;
        Ok(())
    }

    pub fn set_state(&mut self, state: vm::State) {
        self.state = state;
    }

    pub fn get_state(&self) -> &vm::State {
        &self.state
    }

    // Make the live database hold the state at `block_id` (which must be the last
    // accepted block or one of its verified descendants), leaving the pending
    // chain equal to the path from the last accepted block up to `block_id`.
    //
    // Rather than re-executing every block on that path, this reuses the longest
    // prefix already materialized on the pending chain: it unwinds only the
    // entries that diverge from the target path and executes only the blocks not
    // already applied. When the pending chain already matches the target path
    // (the common case — building or verifying on the current tip) it is a no-op.
    pub fn replay_accepted_state_to(
        &mut self,
        block_id: Id,
        block_status: &BlockStatus,
        mempool: &mut Mempool,
    ) -> Result<(), ChainError> {
        // Desired path from last_accepted (exclusive) up to the target (inclusive),
        // oldest first.
        let mut path: Vec<SignedBlock> = Vec::new();
        let mut cursor = block_id;
        while cursor != self.last_accepted_block_id {
            let block = self
                .verified_blocks
                .get(&cursor)
                .ok_or_else(|| {
                    ChainError::NetworkError(format!(
                        "block {} not found in verified blocks",
                        cursor
                    ))
                })?
                .clone();
            let prev = block.previous_id().clone();
            path.push(block);
            cursor = prev;
        }
        path.reverse();

        // Longest prefix of the pending chain that already matches the target path.
        let mut common = 0;
        while common < self.pending_chain.len()
            && common < path.len()
            && self.pending_chain[common].id == path[common].id()?
        {
            common += 1;
        }

        // Drop the divergent tail, then execute and retain the blocks not yet applied.
        self.unwind_pending_to(common)?;
        for block in &path[common..] {
            debug!(
                "replaying block {} onto pending chain (tip {})",
                block.id()?,
                self.pending_tip_id()
            );
            self.db.arena_start_undo_session(); // the replayed block's session
            // Every block on this path was read out of `verified_blocks` above,
            // so it already passed `verify_block` — including its authority
            // check — on this node. This is the one genuine light-validation
            // case, and it is the hot path (replay runs on every verify).
            let (traces, _transaction_mroot, _action_mroot, _proposed_schedule) = match self
                .execute_block(
                    block,
                    block_status,
                    mempool,
                    AuthorizationCheck::AlreadyValidated,
                    BlockResourceMode::ReplayValidatedReceipts,
                ) {
                Ok(v) => v,
                Err(e) => {
                    self.db.arena_undo(); // undo the session on the error
                    return Err(e);
                }
            };
            self.pending_chain.push(PendingBlock {
                id: block.id()?,
                parent: block.previous_id().clone(),
                traces,
            });
        }

        Ok(())
    }

    fn update_producers_authority(&mut self, producers: &[ProducerKey]) -> Result<(), ChainError> {
        let num_producers = producers.len() as u32;

        let update_permission = |db: &mut Database,
                                 actor: Name,
                                 permission: Name,
                                 threshold: u32|
         -> Result<(), ChainError> {
            let mut auth = Authority::new(threshold, vec![], vec![], vec![]);

            for producer in producers {
                auth.accounts.push(PermissionLevelWeight::new(
                    PermissionLevel::new(producer.producer_name.into(), ACTIVE_NAME.into()),
                    1,
                ));
            }

            db.modify_permission_authority(actor.into(), permission.into(), &auth)?;

            Ok(())
        };
        let calculate_threshold = |numerator: u32, denominator: u32| -> u32 {
            (num_producers * numerator) / denominator + 1
        };

        let prods = self.db.system_accounts().prods;
        update_permission(
            &mut self.db,
            prods,
            ACTIVE_NAME,
            calculate_threshold(2, 3), // more than 2/3 of producers must sign
        )?;
        update_permission(
            &mut self.db,
            prods,
            MAJORITY_PRODUCERS_PERMISSION_NAME,
            calculate_threshold(1, 2), // more than 1/2 of producers must sign
        )?;
        update_permission(
            &mut self.db,
            prods,
            MINORITY_PRODUCERS_PERMISSION_NAME,
            calculate_threshold(1, 3), // more than 1/3 of producers must sign
        )?;

        Ok(())
    }
}

/// Whether `trace` is the implicit `onblock` transaction of block `height`.
///
/// The first action trace is the onblock call to the system account itself. A
/// system contract may notify other accounts or send inline actions from it, and
/// each shows up as a further action trace, so any number of them may follow. They
/// must still be what execution produces: ordinals run 1, 2, 3 in order, only the
/// first is a root, every other one was created by an earlier action, and all
/// belong to this transaction and block. Anything else is a damaged entry.
fn onblock_trace_is_well_formed(trace: &TransactionTrace, height: u32, system: Name) -> bool {
    if trace.block_num != height {
        return false;
    }
    let Some(first) = trace.action_traces.first() else {
        return false;
    };
    if first.act.account != system
        || first.act.name != ONBLOCK_NAME
        || first.receiver != system
        || first.creator_action_ordinal != 0
    {
        return false;
    }
    trace
        .action_traces
        .iter()
        .enumerate()
        .all(|(index, action)| {
            let ordinal = index as u32 + 1;
            action.action_ordinal == ordinal
                && action.block_num == height
                && action.trx_id == trace.id
                && (index == 0 || (1..ordinal).contains(&action.creator_action_ordinal))
        })
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::Path,
        str::FromStr,
        sync::Arc,
        vec,
    };

    use pulsevm_database::{
        Authority,
        Database,
        KeyWeight,
        MigrationManifest,
        TimePointSec,
    };
    use pulsevm_proc_macros::{
        NumBytes,
        Read,
        Write,
    };
    use pulsevm_serialization::Write;
    use serde_json::json;
    use tempfile::TempDir;
    use tokio::{
        runtime,
        sync::RwLock,
    };

    #[cfg(feature = "arena-shadow")]
    use crate::chain::abi::AbiDefinition;
    use crate::{
        ACTIVE_NAME,
        PRODS_NAME,
        block::MAX_FUTURE_BLOCK_TIME_SLOTS,
        chain::{
            asset::{
                Asset,
                Symbol,
            },
            authority::PermissionLevel,
            pulse_contract::{
                NewAccount,
                SetAbi,
                SetCode,
                UpdateAuth,
            },
            transaction::{
                Action,
                Transaction,
                TransactionHeader,
            },
        },
        crypto::{
            PrivateKey,
            Signature,
        },
    };

    use super::*;
    use crate::CODE_NAME;

    #[derive(Debug, Clone, PartialEq, Eq, Hash, Read, Write, NumBytes)]
    struct Create {
        issuer: Name,
        max_supply: Asset,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash, Read, Write, NumBytes)]
    struct Transfer {
        from: Name,
        to: Name,
        quantity: Asset,
        memo: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Hash, Read, Write, NumBytes)]
    struct Issue {
        to: Name,
        quantity: Asset,
        memo: String,
    }

    // System-contract action args for the bootstrap test.
    // eosio.system::init(unsigned_int version, symbol core).
    #[derive(Debug, Clone, Read, Write, NumBytes)]
    struct SystemInit {
        version: pulsevm_serialization::VarUint32,
        core: Symbol,
    }

    fn get_temp_dir() -> TempDir {
        tempfile::tempdir().expect("failed to create temp dir")
    }

    fn activate_test_features(
        controller: &Controller,
        features: &[[u8; 32]],
    ) -> Result<(), ChainError> {
        for feature in features {
            controller.db.preactivate_protocol_feature(*feature)?;
        }
        controller.db.activate_protocol_features(features, 1)
    }

    #[test]
    fn migration_header_state_round_trips_and_rejects_corruption() {
        let key = PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
            .unwrap()
            .get_public_key();
        let active = ProducerSchedule {
            version: 7,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("eosio").unwrap(),
                block_signing_key: key.clone(),
            }],
        };
        let pending = ProducerSchedule {
            version: 8,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("producer").unwrap(),
                block_signing_key: key,
            }],
        };
        let state = MigrationHeaderState {
            revision: 42,
            block_id: Id::new([9; 32]),
            schedule_state: ProducerScheduleState {
                active: active.clone(),
                pending: Some(pending.clone()),
            },
            signing_state: HeaderSigningState {
                blockroot_merkle: IncrementalBlockMerkle {
                    active_nodes: vec![Digest([1; 32]), Digest([2; 32])],
                    node_count: 42,
                },
                pending_schedule_hash: Digest([3; 32]),
            },
        };

        let bytes = encode_migration_header_state(&state).unwrap();
        let decoded = decode_migration_header_state(&bytes).unwrap();
        assert_eq!(decoded.revision, 42);
        assert_eq!(decoded.block_id, state.block_id);
        assert_eq!(decoded.schedule_state.active, active);
        assert_eq!(decoded.schedule_state.pending, Some(pending));
        assert_eq!(
            decoded.signing_state.blockroot_merkle.active_nodes,
            state.signing_state.blockroot_merkle.active_nodes
        );
        assert_eq!(
            decoded.signing_state.pending_schedule_hash,
            state.signing_state.pending_schedule_hash
        );

        let mut corrupted = bytes;
        corrupted[12] ^= 1;
        assert!(decode_migration_header_state(&corrupted).is_err());
    }

    fn generate_genesis(private_key: &PrivateKey) -> Vec<u8> {
        let genesis = json!(
        {
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": private_key.get_public_key().to_string(),
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                // Point-denominated budgets (see config::POINTS_PER_US): a row
                // write costs ~16k points now that the db intrinsics are metered,
                // and the multi-index reference contract does thousands of ops, so
                // the old microsecond-scale 150k is far too small. Match the real
                // chain's genesis.json so tests run under the deployed limits.
                "max_block_cpu_usage": 3000000000u64,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                // The test transaction builders use TimePointSec::maximum() as the
                // expiration ("never expires"); allow that by widening the lifetime
                // window well past the default one hour.
                "max_transaction_lifetime": 4294967295u32,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        });
        genesis.to_string().into_bytes()
    }

    fn create_account(
        private_key: &PrivateKey,
        account: Name,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        create_account_with_expiration(private_key, account, chain_id, TimePointSec::maximum())
    }

    fn create_account_with_expiration(
        private_key: &PrivateKey,
        account: Name,
        chain_id: Id,
        expiration: TimePointSec,
    ) -> Result<PackedTransaction, ChainError> {
        create_account_with_cpu_cap(private_key, account, chain_id, expiration, 0)
    }

    /// `max_cpu_usage_ms` is the header byte a client sets to cap its own CPU.
    fn create_account_with_cpu_cap(
        private_key: &PrivateKey,
        account: Name,
        chain_id: Id,
        expiration: TimePointSec,
        max_cpu_usage_ms: u8,
    ) -> Result<PackedTransaction, ChainError> {
        let trx = Transaction::new(
            TransactionHeader::new(expiration, 0, 0, 0u32.into(), max_cpu_usage_ms, 0u32.into()),
            vec![],
            vec![Action::new(
                Name::from_str("pulse")?,
                Name::from_str("newaccount")?,
                NewAccount {
                    creator: Name::from_str("pulse")?,
                    name: account,
                    owner: Authority::new(
                        1,
                        vec![KeyWeight::new(private_key.get_public_key().into_k1(), 1)],
                        vec![],
                        vec![],
                    ),
                    active: Authority::new(
                        1,
                        vec![KeyWeight::new(private_key.get_public_key().into_k1(), 1)],
                        vec![],
                        vec![],
                    ),
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            )],
        )
        .sign(&private_key, &chain_id)?;
        let packed_trx = PackedTransaction::from_signed_transaction(trx)?;
        Ok(packed_trx)
    }

    fn create_account_from_system(
        private_key: &PrivateKey,
        system: Name,
        account: Name,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        let authority = Authority::new(
            1,
            vec![KeyWeight::new(private_key.get_public_key().into_k1(), 1)],
            vec![],
            vec![],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                system,
                NEWACCOUNT_NAME,
                NewAccount {
                    creator: system,
                    name: account,
                    owner: authority.clone(),
                    active: authority,
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(system.as_u64(), ACTIVE_NAME.as_u64())],
            )],
        )
        .sign(private_key, &chain_id)?;
        Ok(PackedTransaction::from_signed_transaction(trx)?)
    }

    fn set_code(
        private_key: &PrivateKey,
        account: Name,
        wasm_bytes: Vec<u8>,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                Name::from_str("pulse").unwrap(),
                Name::from_str("setcode").unwrap(),
                SetCode {
                    account,
                    vm_type: 0,
                    vm_version: 0,
                    code: Arc::new(wasm_bytes.into()),
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(account.as_u64(), ACTIVE_NAME.as_u64())],
            )],
        )
        .sign(&private_key, &chain_id)?;
        let packed_trx = PackedTransaction::from_signed_transaction(trx)?;
        Ok(packed_trx)
    }

    fn set_abi(
        private_key: &PrivateKey,
        account: Name,
        abi: Vec<u8>,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                SETABI_NAME,
                SetAbi {
                    account,
                    abi: Arc::new(abi.into()),
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(account.as_u64(), ACTIVE_NAME.as_u64())],
            )],
        )
        .sign(private_key, &chain_id)?;
        Ok(PackedTransaction::from_signed_transaction(trx)?)
    }

    #[tokio::test]
    async fn native_setabi_stores_opaque_xpr_payload() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let db = controller.database();
        let before_metadata = db
            .arena_account_metadata(PULSE_NAME.as_u64())
            .expect("system account metadata exists");
        let before_abi = db
            .arena_account_abi_bytes(PULSE_NAME.as_u64())
            .expect("system account ABI exists");
        let before_ram = db.get_account_ram_usage(PULSE_NAME.as_u64())?;

        // This is intentionally not a serialized AbiDefinition. XPR nodeos
        // accepts setabi bytes opaquely and Mainnet contains such a payload.
        let opaque_abi = vec![0xff, 0x00, 0x01];
        let timestamp = *controller.last_accepted_block().timestamp();
        let result = controller.execute_transaction(
            &set_abi(&private_key, PULSE_NAME, opaque_abi.clone(), chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        )?;

        assert_eq!(
            db.arena_account_abi_bytes(PULSE_NAME.as_u64()),
            Some(opaque_abi.clone())
        );
        assert_eq!(
            db.arena_account_metadata(PULSE_NAME.as_u64())
                .expect("system account metadata still exists")
                .abi_sequence,
            before_metadata.abi_sequence + 1
        );
        assert_eq!(
            result.trace.action_traces[0]
                .receipt
                .as_ref()
                .expect("setabi action has a receipt")
                .abi_sequence
                .0,
            (before_metadata.abi_sequence + 1) as u32
        );
        assert_eq!(
            db.get_account_ram_usage(PULSE_NAME.as_u64())?,
            before_ram + opaque_abi.len() as i64 - before_abi.len() as i64
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_setcode_receipt_uses_post_execution_sequence() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let db = controller.database();
        let before = db
            .arena_account_metadata(PULSE_NAME.as_u64())
            .expect("system account metadata exists");
        let wasm = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "apply") (param i64 i64 i64)))"#,
        )
        .expect("valid wasm");
        let timestamp = *controller.last_accepted_block().timestamp();
        let result = controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        )?;

        let after = db
            .arena_account_metadata(PULSE_NAME.as_u64())
            .expect("system account metadata still exists");
        assert_eq!(after.code_sequence, before.code_sequence + 1);
        assert_eq!(
            result.trace.action_traces[0]
                .receipt
                .as_ref()
                .expect("setcode action has a receipt")
                .code_sequence
                .0,
            after.code_sequence as u32
        );
        Ok(())
    }

    // The start function writes a byte; apply asserts it is there, so the
    // transaction only succeeds if the deferred start function really ran.
    const START_SECTION_WAT: &str = r#"(module
        (import "env" "pulse_assert" (func $assert (param i32 i32 i32)))
        (memory (export "memory") 1)
        (data (i32.const 8) "start did not run\00")
        (func $init (i32.store8 (i32.const 100) (i32.const 1)))
        (start $init)
        (func (export "apply") (param i64 i64 i64)
            (call $assert (i32.load8_u (i32.const 100)) (i32.const 8) (i32.const 17))))"#;

    #[cfg(feature = "protocol_feature_wasm_start_sections")]
    fn init_controller_with_upgrades(
        upgrades: &[u8],
    ) -> Result<(Controller, PrivateKey, Id, TempDir), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes = generate_genesis(&private_key);
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize_with_protocol_upgrades(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            upgrades,
            temp_path.path().to_str().unwrap(),
        )?;
        Ok((controller, private_key, chain_id, temp_path))
    }

    #[tokio::test]
    async fn setcode_with_a_start_section_is_refused_before_protocol_v2() -> Result<(), ChainError>
    {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let wasm = wat::parse_str(START_SECTION_WAT).expect("valid wasm");
        let timestamp = *controller.last_accepted_block().timestamp();
        let result = controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        );
        assert!(
            result.is_err(),
            "a start section must not deploy under protocol version 1"
        );
        Ok(())
    }

    #[cfg(feature = "protocol_feature_wasm_start_sections")]
    #[tokio::test]
    async fn setcode_with_a_start_section_deploys_and_runs_under_protocol_v2()
    -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_controller_with_upgrades(
            br#"{"protocol_upgrades":[{"protocol_version":2,"activation_height":2}]}"#,
        )?;
        let wasm = wat::parse_str(START_SECTION_WAT).expect("valid wasm");
        let timestamp = *controller.last_accepted_block().timestamp();
        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        )?;
        let transaction = call_contract(
            &private_key,
            PULSE_NAME,
            Name::from_str("anything")?,
            &7u8,
            chain_id,
        )?;
        let result =
            controller.execute_transaction(&transaction, &timestamp, &BlockStatus::Building)?;
        assert_eq!(result.trace.action_traces.len(), 1);
        Ok(())
    }

    // The start function runs when the module is instantiated for an action,
    // so its work must be billed to that action like any other code. A start
    // function that ran unmetered would let a contract do unbounded work for the
    // minimum bill on every call.
    #[cfg(feature = "protocol_feature_wasm_start_sections")]
    #[tokio::test]
    async fn a_start_function_is_metered_and_billed_to_the_action() -> Result<(), ChainError> {
        const SPIN: &str = r#"(loop $again
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $again (i32.lt_u (local.get $i) (i32.const 3000000))))"#;
        let with_start = format!(
            r#"(module
                (memory (export "memory") 1)
                (func $init (local $i i32) {SPIN})
                (start $init)
                (func (export "apply") (param i64 i64 i64)))"#
        );
        let without_start = r#"(module
                (memory (export "memory") 1)
                (func (export "apply") (param i64 i64 i64)))"#;

        let (mut controller, private_key, chain_id, _temp) = init_controller_with_upgrades(
            br#"{"protocol_upgrades":[{"protocol_version":2,"activation_height":2}]}"#,
        )?;
        let with_name = Name::from_str("withstart")?;
        let without_name = Name::from_str("nostart")?;
        let now = TimePointSec::now().sec_since_epoch();

        // Each step is a real block: built, then accepted, so what is read below
        // is the receipt the chain committed, not a speculative trace.
        let mut mempool = Mempool::new();
        for name in [with_name, without_name] {
            mempool.add_transaction(create_account_with_expiration(
                &private_key,
                name,
                chain_id,
                TimePointSec::new(now + 1800),
            )?);
        }
        let block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;

        let mut mempool = Mempool::new();
        for (name, wat_text) in [
            (with_name, with_start.as_str()),
            (without_name, without_start),
        ] {
            mempool.add_transaction(set_code(
                &private_key,
                name,
                wat::parse_str(wat_text).expect("valid wasm"),
                chain_id,
            )?);
        }
        let block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;

        let calls = [
            call_contract(
                &private_key,
                with_name,
                Name::from_str("go")?,
                &1u8,
                chain_id,
            )?,
            call_contract(
                &private_key,
                without_name,
                Name::from_str("go")?,
                &1u8,
                chain_id,
            )?,
        ];
        let mut mempool = Mempool::new();
        for call in &calls {
            mempool.add_transaction(call.clone());
        }
        let block = controller.build_block(&mut mempool).await?;
        let billed = |id: &Id| -> u64 {
            let receipt = block
                .transactions
                .iter()
                .find(|receipt| receipt.transaction_id() == id)
                .expect("the call is in the block");
            assert!(matches!(
                receipt.status(),
                crate::chain::transaction::TransactionStatus::Executed
            ));
            u64::from(receipt.cpu_usage_us())
        };
        let (with, without) = (billed(&calls[0].id()), billed(&calls[1].id()));
        assert!(
            with > without * 10,
            "a three-million-iteration start function must dominate the bill the block commits: with {with}, without {without}"
        );
        controller.accept_block(&block.id()?, &mut mempool)?;
        Ok(())
    }

    #[tokio::test]
    async fn forward_setcode_executes_the_newly_installed_code() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        controller.db.preactivate_protocol_feature(
            crate::chain::apply_context::FORWARD_SETCODE_FEATURE_DIGEST,
        )?;
        controller.db.activate_protocol_features(
            &[crate::chain::apply_context::FORWARD_SETCODE_FEATURE_DIGEST],
            1,
        )?;
        let wasm = wat::parse_str(
            r#"(module
                (import "env" "eosio_assert" (func $assert (param i32 i32)))
                (memory (export "memory") 1)
                (data (i32.const 8) "forwarded\00")
                (func (export "apply") (param i64 i64 i64)
                    (call $assert (i32.const 0) (i32.const 8))))"#,
        )
        .expect("valid wasm");
        let timestamp = *controller.last_accepted_block().timestamp();
        let error = match controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        ) {
            Ok(_) => panic!("FORWARD_SETCODE must execute the newly installed contract"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("forwarded"),
            "unexpected setcode execution error: {error}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wasm_action_return_value_is_committed_to_receipt_digest() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let feature = crate::chain::transaction::ACTION_RETURN_VALUE_FEATURE_DIGEST;
        controller.db.preactivate_protocol_feature(feature)?;
        controller.db.activate_protocol_features(&[feature], 1)?;

        let account = Name::from_str("returnvalue")?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let status = BlockStatus::Building;
        controller.execute_transaction(
            &create_account(&private_key, account, chain_id)?,
            &timestamp,
            &status,
        )?;
        let wasm = wat::parse_str(
            r#"(module
                (import "env" "set_action_return_value" (func $set_return (param i32 i32)))
                (memory (export "memory") 1)
                (data (i32.const 8) "result")
                (func (export "apply") (param i64 i64 i64)
                    (call $set_return (i32.const 8) (i32.const 6))))"#,
        )
        .expect("valid wasm");
        controller.execute_transaction(
            &set_code(&private_key, account, wasm, chain_id)?,
            &timestamp,
            &status,
        )?;

        let transaction = call_contract(
            &private_key,
            account,
            Name::from_str("return")?,
            &7u8,
            chain_id,
        )?;
        let action = transaction.get_transaction().actions[0].clone();
        let result = controller.execute_transaction(&transaction, &timestamp, &status)?;
        let trace = &result.trace.action_traces[0];
        assert_eq!(trace.return_value, b"result");
        assert_eq!(
            trace.receipt.as_ref().expect("action receipt").act_digest,
            generate_action_digest(&action, Some(b"result")),
        );
        Ok(())
    }

    #[tokio::test]
    async fn notification_return_value_is_scoped_to_its_receiver() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let feature = crate::chain::transaction::ACTION_RETURN_VALUE_FEATURE_DIGEST;
        controller.db.preactivate_protocol_feature(feature)?;
        controller.db.activate_protocol_features(&[feature], 1)?;

        let first = Name::from_str("returnfirst")?;
        let returning = Name::from_str("returnnotify")?;
        let following = Name::from_str("returnafter")?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let status = BlockStatus::Building;
        for account in [first, returning, following] {
            controller.execute_transaction(
                &create_account(&private_key, account, chain_id)?,
                &timestamp,
                &status,
            )?;
        }

        let notifier = wat::parse_str(format!(
            r#"(module
                (import "env" "require_recipient" (func $notify (param i64)))
                (memory (export "memory") 1)
                (func (export "apply") (param i64 i64 i64)
                    (call $notify (i64.const {}))
                    (call $notify (i64.const {}))))"#,
            returning.as_u64() as i64,
            following.as_u64() as i64,
        ))
        .expect("valid notifier wasm");
        let returner = wat::parse_str(
            r#"(module
                (import "env" "set_action_return_value" (func $return (param i32 i32)))
                (memory (export "memory") 1)
                (data (i32.const 8) "result")
                (func (export "apply") (param i64 i64 i64)
                    (call $return (i32.const 8) (i32.const 6))))"#,
        )
        .expect("valid returning notification wasm");
        let noop = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "apply") (param i64 i64 i64)))"#,
        )
        .expect("valid no-op notification wasm");
        for (account, code) in [(first, notifier), (returning, returner), (following, noop)] {
            controller.execute_transaction(
                &set_code(&private_key, account, code, chain_id)?,
                &timestamp,
                &status,
            )?;
        }

        let transaction = call_contract(
            &private_key,
            first,
            Name::from_str("notify")?,
            &Vec::<u8>::new(),
            chain_id,
        )?;
        let action = transaction.get_transaction().actions[0].clone();
        let result = controller.execute_transaction(&transaction, &timestamp, &status)?;
        let traces = result.trace.action_traces();
        assert_eq!(traces.len(), 3);
        assert_eq!(traces[0].receiver(), &first);
        assert_eq!(traces[1].receiver(), &returning);
        assert_eq!(traces[2].receiver(), &following);
        assert_eq!(traces[1].return_value, b"result");
        assert!(traces[2].return_value.is_empty());
        assert_eq!(
            traces[0].receipt.as_ref().unwrap().act_digest,
            generate_action_digest(&action, Some(b"")),
        );
        assert_eq!(
            traces[1].receipt.as_ref().unwrap().act_digest,
            generate_action_digest(&action, Some(b"result")),
        );
        assert_eq!(
            traces[2].receipt.as_ref().unwrap().act_digest,
            generate_action_digest(&action, Some(b"")),
        );
        Ok(())
    }

    fn call_contract<T: Write>(
        private_key: &PrivateKey,
        account: Name,
        action: Name,
        action_data: &T,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                account,
                action,
                action_data.pack().unwrap(),
                vec![PermissionLevel::new(account.as_u64(), ACTIVE_NAME.as_u64())],
            )],
        )
        .sign(&private_key, &chain_id)?;
        let packed_trx = PackedTransaction::from_signed_transaction(trx)?;
        Ok(packed_trx)
    }

    #[tokio::test]
    async fn notified_receiver_can_require_another_recipient() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let status = BlockStatus::Building;
        let first = Name::from_str("notifya")?;
        let second = Name::from_str("notifyb")?;
        let third = Name::from_str("notifyc")?;

        for account in [first, second, third] {
            controller.execute_transaction(
                &create_account(&private_key, account, chain_id)?,
                &timestamp,
                &status,
            )?;
        }

        let notifying_contract = |recipient: Name| {
            wat::parse_str(format!(
                r#"
                (module
                  (import "env" "require_recipient" (func $notify (param i64)))
                  (memory (export "memory") 1)
                  (func (export "apply") (param i64 i64 i64)
                    (call $notify (i64.const {}))))
                "#,
                recipient.as_u64() as i64
            ))
            .expect("valid notification contract")
        };
        let noop_contract = wat::parse_str(
            r#"
            (module
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)))
            "#,
        )
        .expect("valid no-op contract");

        for (account, code) in [
            (first, notifying_contract(second)),
            (second, notifying_contract(third)),
            (third, noop_contract),
        ] {
            controller.execute_transaction(
                &set_code(&private_key, account, code, chain_id)?,
                &timestamp,
                &status,
            )?;
        }

        let result = controller.execute_transaction(
            &call_contract(
                &private_key,
                first,
                Name::from_str("notify")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &timestamp,
            &status,
        )?;
        let receivers = result
            .trace
            .action_traces
            .iter()
            .map(|trace| {
                trace
                    .receipt
                    .as_ref()
                    .expect("every scheduled notification must execute")
                    .receiver
            })
            .collect::<Vec<_>>();

        assert_eq!(receivers, vec![first, second, third]);
        Ok(())
    }

    fn fmt_res(r: &Result<TransactionResult, ChainError>) -> String {
        match r {
            Ok(_) => "OK".to_string(),
            Err(e) => format!("ERR: {e}"),
        }
    }

    /// End-to-end bootstrap of the real system contract
    /// (reference_contracts/pulse_system.wasm) on this node: deploy the token,
    /// create and issue the core token, create the fee/stake accounts the system
    /// contract hardcodes (pulse.ram/ramfee/rex/stake — decoded from the wasm),
    /// deploy the 80KB privileged system contract onto `pulse`, run `init`, bring
    /// the RAM market to life with `setram`, and settle a real `buyrambsys`
    /// purchase — the full resource-market path runs on this node.
    ///
    /// Action signatures match the Proton eosio.system source (our wasm is a
    /// smaller build of it); args are packed directly here rather than via the ABI.
    #[tokio::test]
    async fn bootstrap_system_contract() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        // Realistic CPU/NET limits (the committed genesis.json values, tx 1e9 /
        // block 3e9), not the deliberately-tiny test genesis whose 150000 tx CPU
        // budget can't even afford to deploy an 80KB contract.
        let genesis_bytes = json!({
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": private_key.get_public_key().to_string(),
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000u32,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000u32,
                "min_transaction_cpu_usage": 100,
                "max_transaction_lifetime": 4294967295u32,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        })
        .to_string()
        .into_bytes();
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            temp_path.path().to_str().unwrap(),
        )?;
        let chain_id = controller.chain_id().clone();
        let status = BlockStatus::Building;

        // On main, genesis CPU/NET limits only take effect from end-of-block
        // (set_block_parameters runs in finalize, not initialize), so block 1 is
        // capped at the C++ default ~2M and can't afford an 80KB setcode. Advance
        // one block so the genesis limits are live before we deploy — the block
        // needs at least one transaction (empty blocks are gated), so create an
        // ordinary account to carry it.
        {
            let mempool = Arc::new(RwLock::new(Mempool::new()));
            let mut mempool = mempool.write().await;
            mempool.add_transaction(create_account(
                &private_key,
                Name::from_str("alice")?,
                chain_id,
            )?);
            let block = controller.build_block(&mut mempool).await?;
            controller.accept_block(&block.id()?, &mut mempool)?;
            eprintln!("SPIKE: advanced to block {}", block.block_num());
        }
        let ts = controller.last_accepted_block().timestamp().clone();

        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let system_wasm =
            fs::read(root.join(Path::new("reference_contracts/pulse_system.wasm"))).unwrap();
        let token_wasm =
            fs::read(root.join(Path::new("reference_contracts/pulse_token.wasm"))).unwrap();

        let pulse = Name::from_str("pulse")?;
        let token = Name::from_str("pulse.token")?;
        // The core symbol init() records must equal the one the token is created
        // with; derive both from the same Asset so they can't drift.
        let max_supply = Asset::from_str("1000000000.0000 PULSE").unwrap();
        let core = max_supply.symbol;

        // Run one boot action; each step is a precondition for the next, so any
        // failure fails the test with the offending step named.
        macro_rules! step {
            ($label:expr, $trx:expr) => {{
                let r = controller.execute_transaction(&$trx, &ts, &status);
                eprintln!("BOOT {}: {}", $label, fmt_res(&r));
                assert!(r.is_ok(), "boot step failed [{}]: {}", $label, fmt_res(&r));
            }};
        }

        // --- Bootstrap the token ---
        step!(
            "1 newaccount pulse.token",
            create_account(&private_key, token, chain_id)?
        );
        step!(
            "2 setcode pulse_token",
            set_code(&private_key, token, token_wasm, chain_id)?
        );
        // create() requires the token contract's own authority.
        step!(
            "3 token create",
            call_contract(
                &private_key,
                token,
                Name::from_str("create")?,
                &Create {
                    issuer: pulse,
                    max_supply,
                },
                chain_id,
            )?
        );
        // issue() requires the issuer's (pulse's) authority, not the contract's.
        step!(
            "4 token issue",
            call_contract_as(
                &private_key,
                token,
                Name::from_str("issue")?,
                &Issue {
                    to: pulse,
                    quantity: Asset::from_str("1000000.0000 PULSE").unwrap(),
                    memo: "spike".to_string(),
                },
                pulse,
                chain_id,
            )?
        );

        // The system contract hardcodes these fee/stake accounts (decoded straight
        // from the wasm's embedded name constants); init and the resource market
        // reference them, so they must exist before init runs.
        for acct in ["pulse.ram", "pulse.ramfee", "pulse.rex", "pulse.stake"] {
            step!(
                format!("4b newaccount {acct}"),
                create_account(&private_key, Name::from_str(acct)?, chain_id)?
            );
        }

        // --- Deploy + initialize the system contract ---
        eprintln!("SPIKE: pulse_system.wasm is {} bytes", system_wasm.len());
        step!(
            "5 setcode pulse_system onto pulse",
            set_code(&private_key, pulse, system_wasm, chain_id)?
        );
        step!(
            "6 system init",
            call_contract(
                &private_key,
                pulse,
                Name::from_str("init")?,
                &SystemInit {
                    version: pulsevm_serialization::VarUint32(0),
                    core,
                },
                chain_id,
            )?
        );

        // --- Drive the resource market / governance ---
        // init leaves the RAM market with no base liquidity in this build
        // (free_ram() is 0 until max_ram_size is set), so a purchase prices to 0
        // bytes. setram raises max_ram_size and adds the delta to the market base,
        // bringing it to life. Signature (Proton eosio.system): setram(uint64).
        #[derive(Debug, Clone, Read, Write, NumBytes)]
        struct SetRam {
            max_ram_size: u64,
        }
        step!(
            "6b setram",
            call_contract(
                &private_key,
                pulse,
                Name::from_str("setram")?,
                &SetRam {
                    max_ram_size: 16 * 1024 * 1024 * 1024,
                },
                chain_id,
            )?
        );

        // alice was created by the native newaccount handler, which (like EOSIO)
        // leaves her resource limits unlimited (-1). buyram grants the receiver
        // `current_ram_limit + gift`, so on an unlimited account that underflows to
        // a tiny value and the account can't cover the rows the purchase writes. On
        // a real chain the system contract's own newaccount meters accounts first;
        // this 80KB build doesn't expose setalimits, so provision alice directly
        // through the node (the same effect) before buying.
        let alice = Name::from_str("alice")?;
        {
            let mut db = controller.database();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1_000_000)?;
        }

        // Drive the RAM market. Signatures confirmed against the Proton
        // eosio.system source (this wasm is a smaller build of that contract):
        // buyrambsys(name payer, name receiver, uint32 bytes) reserves a fixed
        // number of RAM bytes, priced through the bancor market.
        #[derive(Debug, Clone, Read, Write, NumBytes)]
        struct BuyRamB {
            payer: Name,
            receiver: Name,
            bytes: u32,
        }
        step!(
            "7 buyrambsys for alice",
            call_contract(
                &private_key,
                pulse,
                Name::from_str("buyrambsys")?,
                &BuyRamB {
                    payer: pulse,
                    receiver: alice,
                    bytes: 8192,
                },
                chain_id,
            )?
        );

        eprintln!("BOOT: system contract bootstrapped, initialized, and RAM purchased");
        Ok(())
    }

    // Like `call_contract`, but authorizes an arbitrary actor@active instead of the
    // contract account — needed for actions whose required authority is the caller
    // (e.g. token `issue`, authorized by the issuer) rather than the contract.
    fn call_contract_as<T: Write>(
        private_key: &PrivateKey,
        contract: Name,
        action: Name,
        action_data: &T,
        authorizer: Name,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                contract,
                action,
                action_data.pack().unwrap(),
                vec![PermissionLevel::new(
                    authorizer.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            )],
        )
        .sign(&private_key, &chain_id)?;
        let packed_trx = PackedTransaction::from_signed_transaction(trx)?;
        Ok(packed_trx)
    }
    /// Decode a symbol_code (the raw `u64` a token contract uses as the `stat`
    /// table scope) back to its ticker string: ASCII chars packed low byte first.
    fn symbol_code_to_string(mut code: u64) -> String {
        let mut s = String::new();
        while code != 0 {
            let c = (code & 0xFF) as u8;
            if !c.is_ascii_uppercase() {
                return String::new();
            }
            s.push(c as char);
            code >>= 8;
        }
        s
    }

    /// Re-serve each captured RPC formatter query off the arena and require it to
    /// reproduce the frozen C++ output (semantic JSON equality). Covers the
    /// arena-backed formatters wired so far; account_info records are skipped
    /// until it is wired.
    fn verify_rpc_golden(controller: &Controller, golden_path: &str) -> Result<(), ChainError> {
        let db = controller.database();
        let text = fs::read_to_string(golden_path).expect("read rpc golden");
        let records: Vec<serde_json::Value> =
            serde_json::from_str(&text).expect("parse rpc golden");

        let as_u64 = |v: &serde_json::Value, k: &str| v[k].as_u64().unwrap();
        let parse = |s: &str| -> serde_json::Value { serde_json::from_str(s).expect("json") };

        let mut checked = 0u64;
        let mut mismatches = 0u64;
        let mut by_kind: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for r in &records {
            let kind = r["kind"].as_str().unwrap();
            let expected = r.get("output").map(|o| parse(o.as_str().unwrap()));
            let got = match kind {
                "table_rows_json" => Some(db.get_table_rows(
                    true,
                    as_u64(r, "code"),
                    &as_u64(r, "scope").to_string(),
                    as_u64(r, "table"),
                    "",
                    "",
                    "",
                    100,
                    "i64",
                    "1",
                    "dec",
                    false,
                    true,
                )?),
                "table_rows_raw" => Some(db.get_table_rows(
                    false,
                    as_u64(r, "code"),
                    &as_u64(r, "scope").to_string(),
                    as_u64(r, "table"),
                    "",
                    "",
                    "",
                    100,
                    "i64",
                    "1",
                    "dec",
                    false,
                    true,
                )?),
                "currency_balance" => {
                    Some(db.rpc_get_currency_balance(as_u64(r, "code"), as_u64(r, "account"))?)
                }
                "currency_stats" => Some(
                    db.rpc_get_currency_stats(as_u64(r, "code"), r["symbol"].as_str().unwrap())?,
                ),
                "table_by_scope" => {
                    Some(db.rpc_get_table_by_scope(as_u64(r, "code"), as_u64(r, "table"), 100)?)
                }
                "account_info" => {
                    let out = expected.as_ref().unwrap();
                    let head_num = out["head_block_num"].as_u64().unwrap() as u32;
                    Some(db.get_account_info_without_core_symbol(
                        as_u64(r, "account"),
                        head_num,
                        &controller.last_accepted_block().timestamp().to_time_point(),
                    )?)
                }
                _ => None,
            };
            if let (Some(got), Some(expected)) = (got, expected) {
                let got = parse(&got);
                if got != expected {
                    mismatches += 1;
                    eprintln!("RPC {kind} mismatch:");
                    match (got.as_object(), expected.as_object()) {
                        (Some(g), Some(w)) => {
                            for (k, wv) in w {
                                if g.get(k) != Some(wv) {
                                    eprintln!("  field {k}: got {:?} want {wv}", g.get(k));
                                }
                            }
                        }
                        _ => eprintln!("  got {got}\n  want {expected}"),
                    }
                    continue;
                }
                checked += 1;
                *by_kind.entry(kind.to_string()).or_default() += 1;
            }
        }
        assert!(checked > 0, "verified no RPC records");
        assert_eq!(mismatches, 0, "{mismatches} RPC formatter outputs diverged");
        eprintln!("RPC verify: {checked} arena formatter outputs match the C++ golden {by_kind:?}");
        Ok(())
    }

    /// Freeze the C++ RPC formatter outputs over the real replayed contract state
    /// into a JSON file, so the arena reimplementation and the Rust ABI serializer
    /// can be built and validated against a C++-attested oracle after the bridge is
    /// removed. Records, per real `(code, scope, table)`: `get_table_rows` in both
    /// JSON and raw form, `get_table_by_scope`, `get_currency_balance` /
    /// `get_currency_stats` for token tables, `get_account_info`, and each code's
    /// raw ABI (so the serializer has the definition its rows decode against).
    fn capture_rpc_golden(controller: &Controller, out_path: &str) -> Result<(), ChainError> {
        use serde_json::json;

        let db = controller.database();
        let head_num = controller.last_accepted_block().block_num();
        let head_time = controller.last_accepted_block().timestamp().to_time_point();

        // Enumerate every real (code, scope, table) from the arena's contract-table
        // state (36-byte records: code, scope, table, payer as u64 LE, count u32 LE).
        let table_bytes = db.arena_contract_table_state_bytes().unwrap_or_default();
        let mut tables: Vec<(u64, u64, u64)> = Vec::new();
        let mut p = 0;
        while p + 36 <= table_bytes.len() {
            let u = |o: usize| u64::from_le_bytes(table_bytes[o..o + 8].try_into().unwrap());
            tables.push((u(p), u(p + 8), u(p + 16)));
            p += 36;
        }

        let accounts_table = Name::from_str("accounts")?.as_u64();
        let stat_table = Name::from_str("stat")?.as_u64();

        let mut records: Vec<serde_json::Value> = Vec::new();

        // Each distinct code's ABI (the definition the row decoder needs), and a
        // set of accounts to query get_account_info for.
        let mut codes: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        let mut accounts: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        for &(code, scope, table) in &tables {
            codes.insert(code);
            if table == accounts_table {
                accounts.insert(scope);
            }
        }
        for name in ["pulse", "pulse.token", "pulse.msig", "pulse.ram"] {
            if let Ok(n) = Name::from_str(name) {
                accounts.insert(n.as_u64());
            }
        }

        for &code in &codes {
            if let Some(abi) = db.arena_account_abi_bytes(code) {
                records.push(json!({"kind": "abi", "code": code, "abi_hex": hex::encode(&abi)}));
            }
        }

        let mut core_symbol: Option<String> = None;
        for &(code, scope, table) in &tables {
            let scope_str = Name::new(scope).to_string();
            for json_mode in [true, false] {
                if let Ok(output) = db.get_table_rows(
                    json_mode, code, &scope_str, table, "", "", "", 100, "", "", "", false, true,
                ) {
                    records.push(json!({
                        "kind": if json_mode { "table_rows_json" } else { "table_rows_raw" },
                        "code": code, "scope": scope, "table": table, "output": output,
                    }));
                }
            }
            if table == accounts_table
                && let Ok(output) = db.get_currency_balance_without_symbol(code, scope)
            {
                records.push(json!({
                    "kind": "currency_balance", "code": code, "account": scope, "output": output,
                }));
            }
            if table == stat_table {
                let symbol = symbol_code_to_string(scope);
                if !symbol.is_empty() {
                    if core_symbol.is_none() {
                        core_symbol = Some(symbol.clone());
                    }
                    if let Ok(output) = db.get_currency_stats(code, &symbol) {
                        records.push(json!({
                            "kind": "currency_stats", "code": code, "symbol": symbol, "output": output,
                        }));
                    }
                }
            }
        }

        // get_table_by_scope for each distinct (code, table).
        let mut code_table: std::collections::BTreeSet<(u64, u64)> =
            std::collections::BTreeSet::new();
        for &(code, _scope, table) in &tables {
            code_table.insert((code, table));
        }
        for (code, table) in code_table {
            if let Ok(output) = db.get_table_by_scope(code, table, "", "", 100, false) {
                records.push(json!({
                    "kind": "table_by_scope", "code": code, "table": table, "output": output,
                }));
            }
        }

        // get_account_info (auto core symbol, and — for a real core symbol — the
        // expected-core-symbol variant, which decodes the system-contract structs).
        for &account in &accounts {
            if let Ok(output) =
                db.get_account_info_without_core_symbol(account, head_num, &head_time)
            {
                records.push(json!({
                    "kind": "account_info", "account": account, "output": output,
                }));
            }
            if let Some(sym) = &core_symbol
                && let Ok(output) =
                    db.get_account_info_with_core_symbol(account, sym, head_num, &head_time)
            {
                records.push(json!({
                    "kind": "account_info_core", "account": account, "symbol": sym, "output": output,
                }));
            }
        }

        let body = serde_json::to_string_pretty(&records)
            .map_err(|e| ChainError::InternalError(format!("serialize rpc golden: {e}")))?;
        std::fs::write(out_path, body)
            .map_err(|e| ChainError::InternalError(format!("write rpc golden: {e}")))?;
        eprintln!(
            "captured {} RPC golden records to {out_path}",
            records.len()
        );
        Ok(())
    }
    /// Proves we can reconstruct a real testnet block header from the getBlock
    /// JSON: rebuild block 2's header from `a-chain-alpine-rpc` (timestamp slot =
    /// (unix_ms - 946684800000)/500, hex digests, defaults for the unused header
    /// fields) and check calculate_id() reproduces the block's real id. This
    /// nails the timestamp round-trip — the only fiddly part of feeding real
    /// blocks into replay + the cross-impl diff.
    #[test]
    fn reconstruct_testnet_block2_header_id() {
        let hexd = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let header = BlockHeader {
            timestamp: pulsevm_database::BlockTimestamp { slot: 1676935919 },
            producer: Name::from_str("pulse").unwrap(),
            confirmed: 0,
            previous: Id::from_str(
                "000000017ba27a5af30bd801863775add48d21100c72ba8904ee8c88fa98ec23",
            )
            .unwrap(),
            transaction_mroot: Digest(hexd(
                "2c120a750efa0e284ff1650c510aa39e7a9238d85b5827ba2f09f728a7fb6af7",
            )),
            action_mroot: Digest(hexd(
                "ba245130138acfc919e5aa1ad4aeadc100a4b420598931f6ef88f6d987de481e",
            )),
            schedule_version: 0,
            new_producers: None,
            header_extensions: vec![],
        };
        let got = header.calculate_id().unwrap();
        let expected =
            Id::from_str("000000020aacb295ab19375a5c59dbdd5678f8287cdf7395bc42f73fcdc820b4")
                .unwrap();
        assert_eq!(
            got, expected,
            "reconstructed block 2 id mismatch: got {got}"
        );
    }

    /// ISO block timestamp -> Antelope slot (500ms interval, 2000-01-01 epoch).
    fn iso_to_slot(iso: &str) -> u32 {
        let fmt = if iso.contains('.') {
            "%Y-%m-%dT%H:%M:%S%.f"
        } else {
            "%Y-%m-%dT%H:%M:%S"
        };
        let dt = chrono::NaiveDateTime::parse_from_str(iso.trim_end_matches('Z'), fmt).unwrap();
        let epoch = chrono::NaiveDate::from_ymd_opt(2000, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        ((dt - epoch).num_milliseconds() / 500) as u32
    }

    /// Reconstruct a SignedBlock from the getBlock JSON `result` object — the
    /// header (proven id-exact) plus every transaction rebuilt from its wire
    /// data (signatures, compression, packed_trx, packed_context_free_data), so
    /// the block re-derives the same merkle roots on replay.
    fn reconstruct_block(r: &serde_json::Value) -> Result<SignedBlock, ChainError> {
        use crate::chain::{
            block::SignedBlockHeader,
            crypto::Signature,
            transaction::{
                PackedTransaction,
                TransactionCompression,
                TransactionReceipt,
                TransactionReceiptHeader,
                TransactionStatus,
            },
        };
        use pulsevm_crypto::Bytes;
        use pulsevm_serialization::VarUint32;
        use std::collections::VecDeque;

        let hexd32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let header = BlockHeader {
            timestamp: pulsevm_database::BlockTimestamp {
                slot: iso_to_slot(r["timestamp"].as_str().unwrap()),
            },
            producer: Name::from_str(r["producer"].as_str().unwrap())?,
            confirmed: r["confirmed"].as_u64().unwrap() as u16,
            previous: Id::from_str(r["previous"].as_str().unwrap())
                .map_err(|_| ChainError::BlockError("bad previous id".into()))?,
            transaction_mroot: Digest(hexd32(r["transaction_mroot"].as_str().unwrap())),
            action_mroot: Digest(hexd32(r["action_mroot"].as_str().unwrap())),
            schedule_version: 0,
            new_producers: None,
            header_extensions: vec![],
        };

        let mut txs: VecDeque<TransactionReceipt> = VecDeque::new();
        for t in r["transactions"].as_array().unwrap() {
            let status = match t["status"].as_str().unwrap() {
                "executed" => TransactionStatus::Executed,
                other => {
                    return Err(ChainError::BlockError(format!(
                        "unhandled tx status {other}"
                    )));
                }
            };
            let cpu = t["cpu_usage_us"].as_u64().unwrap() as u32;
            let net = t["net_usage_words"].as_u64().unwrap() as u32;
            let trx = &t["trx"];
            if !trx.is_object() {
                return Err(ChainError::BlockError(
                    "pruned transaction (id only)".into(),
                ));
            }
            let mut sigs = Vec::new();
            for s in trx["signatures"].as_array().unwrap() {
                sigs.push(
                    Signature::from_str(s.as_str().unwrap())
                        .map_err(|e| ChainError::BlockError(format!("signature parse: {e:?}")))?,
                );
            }
            let compression = match trx["compression"].as_str().unwrap() {
                "none" | "0" => TransactionCompression::None,
                "zlib" | "1" => TransactionCompression::Zlib,
                other => return Err(ChainError::BlockError(format!("compression: {other}"))),
            };
            let packed_trx: Bytes = hex::decode(trx["packed_trx"].as_str().unwrap())
                .unwrap()
                .into();
            let cfd: Bytes = hex::decode(trx["packed_context_free_data"].as_str().unwrap())
                .unwrap()
                .into();
            let packed = PackedTransaction::new(sigs, compression, cfd, packed_trx)?;
            let receipt_header = TransactionReceiptHeader::new(status, cpu, VarUint32(net));
            txs.push_back(TransactionReceipt::new(receipt_header, packed));
        }

        Ok(SignedBlock {
            signed_block_header: SignedBlockHeader {
                header,
                signature: Signature::default(),
            },
            transactions: txs,
            block_extensions: vec![],
        })
    }

    /// The arena-only canonical serialization of every state table, keyed by the
    /// same table names the golden roots record. This is the golden-mode builder:
    /// it reads the arena alone (no chainbase), so it is what the replay verifies
    /// against the recorded roots.
    fn arena_impl_tables(db: &Database) -> Result<Vec<(&'static str, Vec<u8>)>, ChainError> {
        Ok(db.arena_state_table_bytes())
    }

    /// Replay real testnet blocks (fetched via scripts/fetch-blocks.sh into
    /// PULSEVM_RPC_BLOCKS_DIR) into a fresh node. When
    /// `PULSEVM_GOLDEN_ROOTS` is set, every table's state root must match the
    /// frozen reference value. Ignored by default because the block corpus is
    /// external to the repository.
    #[tokio::test]
    #[ignore]
    async fn replay_testnet_blocks() -> Result<(), ChainError> {
        let Ok(dir) = std::env::var("PULSEVM_RPC_BLOCKS_DIR") else {
            eprintln!("set PULSEVM_RPC_BLOCKS_DIR (see scripts/fetch-blocks.sh) to run");
            return Ok(());
        };
        let chain_id =
            Id::from_str("531a7002b4a4b67987f8706c01b965c76ffc3ad301608ac61a1f738cba6c3a9a")
                .unwrap();
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let config_bytes = json!({"producer_name":"pulse","producer_key":"PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez"})
            .to_string()
            .into_bytes();

        let mut files: Vec<_> = fs::read_dir(&dir)
            .expect("blocks dir")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .collect();
        files.sort();

        // Fixtures may store the block under a JSON-RPC `result` wrapper (a raw
        // getBlock response) or at the top level (just the block). Accept either,
        // so a wrapper mismatch can't silently make every block parse as block 0
        // and get skipped — which passes the test while replaying nothing.
        fn block_body(v: &serde_json::Value) -> &serde_json::Value {
            match v.get("result") {
                Some(r) if !r.is_null() => r,
                _ => v,
            }
        }

        // The genesis initial_timestamp is block 1's timestamp; the committed
        // genesis.json may carry a placeholder, so patch it to the real one so
        // our genesis block (and the genesis accounts' creation dates) match.
        let b1: serde_json::Value =
            serde_json::from_slice(&fs::read(files.first().expect("no block fixtures")).unwrap())
                .unwrap();
        let b1r = block_body(&b1);
        assert_eq!(
            b1r["block_num"].as_u64(),
            Some(1),
            "first fixture must be block 1"
        );
        let ts = b1r["timestamp"].as_str().unwrap().trim_end_matches(".000");
        let mut g: serde_json::Value =
            serde_json::from_slice(&fs::read(repo_root.join("genesis.json")).unwrap()).unwrap();
        g["initial_timestamp"] = json!(ts);

        // The committed genesis.json also carries a placeholder initial_key, so
        // recover the real system-account key from the first signed transaction
        // (using the real chain_id) and patch it in — otherwise pulse@active
        // won't have the key its transactions are signed with.
        for f in &files {
            let v: serde_json::Value = serde_json::from_slice(&fs::read(f).unwrap()).unwrap();
            let r = block_body(&v);
            if r["transactions"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false)
            {
                let b = reconstruct_block(r)?;
                let keys = b.transactions[0]
                    .packed_trx()
                    .expect("fixture contains a packed transaction")
                    .get_signed_transaction()
                    .recovered_keys(&chain_id)?;
                if let Some(k) = keys.iter().next() {
                    g["initial_key"] = json!(k.to_string());
                }
                break;
            }
        }
        let genesis_bytes = serde_json::to_vec(&g).unwrap();

        let mempool = Arc::new(RwLock::new(Mempool::new()));
        let mut mempool = mempool.write().await;
        let mut controller = Controller::new();
        let temp = get_temp_dir();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes,
            temp.path().to_str().unwrap(),
        )?;

        // Our genesis (block 1) must match the testnet's, or block 2 won't chain.
        let genesis_id = controller.last_accepted_block().id()?;
        let start = controller.last_accepted_block().block_num() + 1;
        let expected_last = files
            .iter()
            .filter_map(|f| {
                let v: serde_json::Value = serde_json::from_slice(&fs::read(f).ok()?).ok()?;
                block_body(&v)["block_num"].as_u64().map(|n| n as u32)
            })
            .max()
            .expect("no block fixtures");
        assert_eq!(
            genesis_id.to_string(),
            b1r["id"].as_str().unwrap(),
            "our genesis block id != testnet block 1 id — genesis mismatch"
        );

        // getBlock omits the producer signature, so reconstruct_block leaves a
        // placeholder that can't be recovered — block signing/verification landed
        // after this fixture was captured. To still exercise the real
        // verify -> accept path (and the schedule logic that guards it), seed the
        // block-signing schedule with a key we hold (the block-signing key is
        // independent of the genesis account key) and re-sign each reconstructed
        // block with it below. Nothing in this fixture changes the schedule, so it
        // stays this single producer throughout.
        let block_signer =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        controller.active_schedule = ProducerSchedule {
            version: 0,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("pulse")?,
                block_signing_key: block_signer.get_public_key(),
            }],
        };

        // These fixtures are accepted historical blocks captured from Leap.
        // Their receipts contain Leap's committed wall-clock CPU bills, which
        // are intentionally different from PulseVM's local deterministic
        // metering floor. Authenticate the re-signed headers through the
        // migration verifier so replay uses those committed receipts while
        // still checking the block signature and transaction execution. The
        // golden state/SHiP comparisons below validate the replay result. Keep state history
        // enabled after taking the header-only authenticator snapshot because this test
        // also verifies SHiP output.
        let mut authenticator = {
            let state_history = controller
                .node_config
                .as_mut()
                .expect("replay controller config")
                .state_history_enabled;
            controller
                .node_config
                .as_mut()
                .expect("replay controller config")
                .state_history_enabled = false;
            let authenticator = controller.migration_block_authenticator()?;
            controller
                .node_config
                .as_mut()
                .expect("replay controller config")
                .state_history_enabled = state_history;
            authenticator
        };

        // Incremental durability: append the database delta to a WAL after every
        // accepted block, exactly as a running node would, so the crash-recovery
        // reconstruction at the end runs over a real per-block flush cadence.
        let wal = temp.path().join("arena.wal");
        let ckpt = temp.path().join("arena_checkpoint.bin");

        // Restart the database once around the middle of the run to prove it
        // resumes from disk and continues replaying afterward.
        let restart_at = start + (files.len() as u32) / 2;
        let mut restarted = false;

        // Golden per-block arena roots. `PULSEVM_GOLDEN_ROOTS` names a frozen
        // reference file. A per-block root is a stable fingerprint over every
        // arena table's canonical state bytes.
        let golden_file = std::env::var("PULSEVM_GOLDEN_ROOTS").ok();
        // Per-(block, table) roots, so a mismatch names the exact diverging table.
        let golden_roots: Option<std::collections::HashMap<(u32, String), u64>> =
            golden_file.as_ref().map(|p| {
                fs::read_to_string(p)
                    .expect("read golden roots")
                    .lines()
                    .filter_map(|l| {
                        let mut it = l.split_whitespace();
                        let n: u32 = it.next()?.parse().ok()?;
                        let table = it.next()?.to_string();
                        let r = u64::from_str_radix(it.next()?, 16).ok()?;
                        Some(((n, table), r))
                    })
                    .collect()
            });
        // SHiP delta verify: `PULSEVM_SHIP_VERIFY` names the gunzipped golden
        // (`<block_num> <hex>` per line, captured from the C++ `pack_deltas`).
        // Each block's chain-state deltas, read back out of the log after accept,
        // must reproduce the golden line byte-for-byte.
        let ship_golden: Option<std::collections::HashMap<u32, Vec<u8>>> =
            std::env::var("PULSEVM_SHIP_VERIFY").ok().map(|p| {
                fs::read_to_string(&p)
                    .expect("read ship golden")
                    .lines()
                    .filter_map(|l| {
                        let mut it = l.split_whitespace();
                        let n: u32 = it.next()?.parse().ok()?;
                        let bytes = hex::decode(it.next()?).ok()?;
                        Some((n, bytes))
                    })
                    .collect()
            });
        let mut ship_verified = 0u32;

        let mut replayed = 0u32;
        for f in &files {
            let v: serde_json::Value = serde_json::from_slice(&fs::read(f).unwrap()).unwrap();
            let r = block_body(&v);
            let n = r["block_num"].as_u64().unwrap_or(0) as u32;
            if n < start {
                continue;
            }
            let mut block = reconstruct_block(r)?;
            // Sign with the scheduled key so verify_block authenticates it (see
            // the block_signer note above).
            let sig_digest = block.signed_block_header.header.sig_digest()?;
            block.signed_block_header.signature = block_signer.sign(&sig_digest)?;
            let authenticated = authenticator.authenticate(block)?;
            if let Err(e) = controller
                .verify_authenticated_historical_replay_block(&authenticated, &mut mempool)
                .await
            {
                eprintln!("stalled applying block {n}: {e:?}");
                break;
            }
            controller.accept_authenticated_migration_block(&authenticated, &mut mempool)?;
            controller.set_preferred_id(authenticated.block().id()?);
            controller.database().arena_flush_delta(&wal)?;

            // Read this block's chain-state deltas back out of the log and check
            // them against the C++ golden, byte-for-byte.
            if let Some(golden) = &ship_golden {
                let got = controller
                    .chain_state_log()
                    .expect("chain state log")
                    .read_block(n)
                    .unwrap_or_else(|e| panic!("read chain_state_log block {n}: {e:?}"));
                match golden.get(&n) {
                    Some(want) if want == &got => ship_verified += 1,
                    Some(want) => {
                        let at = got
                            .iter()
                            .zip(want.iter())
                            .position(|(a, b)| a != b)
                            .unwrap_or(want.len().min(got.len()));
                        let lo = at.saturating_sub(8);
                        panic!(
                            "SHiP delta mismatch at block {n}: got {} bytes, want {} bytes; \
                             first diff at offset {at}\n  got : {}\n  want: {}",
                            got.len(),
                            want.len(),
                            hex::encode(&got[lo..(at + 16).min(got.len())]),
                            hex::encode(&want[lo..(at + 16).min(want.len())]),
                        );
                    }
                    None => panic!("SHiP golden has no entry for block {n}"),
                }
            }

            // Build the canonical bytes for every arena table.
            let tables = arena_impl_tables(&controller.database())?;

            // Per-table arena root: a fingerprint over one arena table's canonical
            // bytes, recorded/verified table by table so a mismatch names the table.
            let table_root = |arena: &[u8]| -> u64 {
                use std::hash::{
                    Hash,
                    Hasher,
                };
                let mut h = std::collections::hash_map::DefaultHasher::new();
                arena.hash(&mut h);
                h.finish()
            };

            // Check each arena table against the frozen reference set.
            if let Some(golden) = &golden_roots {
                let mut mismatch = None;
                for (name, arena) in &tables {
                    let h = table_root(arena);
                    if let Some(&g) = golden.get(&(n, name.to_string()))
                        && g != h
                    {
                        mismatch = Some(format!("table {name}: arena {h:016x} != golden {g:016x}"));
                        break;
                    }
                }
                if let Some(m) = mismatch {
                    eprintln!("golden mismatch at block {n}, {m} (matched up to {replayed})");
                    break;
                }
                replayed = n;
                if !restarted && n >= restart_at {
                    assert!(
                        controller.database().arena_restart(&ckpt)?,
                        "arena restart should reload the database"
                    );
                    restarted = true;
                }
                continue;
            }
            replayed = n;

            // Restart once, mid-chain: checkpoint, drop the live state, reload
            // from disk, and keep going.
            if !restarted && n >= restart_at {
                assert!(
                    controller.database().arena_restart(&ckpt)?,
                    "arena restart should reload the database"
                );
                restarted = true;
            }
        }

        // Guard against a silent no-op: if the harness ever parses no real blocks
        // (a fixture-shape or numbering mismatch), `replayed` stays below the
        // first block and the whole cross-check ran on nothing. Fail loudly rather
        // than report a green run over zero blocks.
        assert!(
            replayed >= start,
            "replay covered no blocks (replayed up to {replayed}, expected >= {start}) — \
             fixture/harness mismatch"
        );

        if let Some(golden) = &ship_golden {
            assert!(
                ship_verified > 0,
                "SHiP verify was requested but no blocks were checked"
            );
            assert_eq!(
                ship_verified,
                expected_last.saturating_sub(start).saturating_add(1),
                "SHiP verification stopped before the final fixture block"
            );
            eprintln!(
                "SHiP chain-state deltas matched the C++ golden byte-for-byte for {ship_verified} blocks \
                 (golden has {} entries)",
                golden.len()
            );
        }

        // RPC fixture capture is opt-in and terminal.
        if let Ok(out) = std::env::var("PULSEVM_CAPTURE_RPC") {
            capture_rpc_golden(&controller, &out)?;
            return Ok(());
        }

        // Re-serve each captured formatter query and require semantic equality
        // with the frozen reference output.
        if let Ok(golden) = std::env::var("PULSEVM_VERIFY_RPC") {
            verify_rpc_golden(&controller, &golden)?;
            return Ok(());
        }

        if golden_roots.is_some() {
            assert_eq!(
                replayed, expected_last,
                "historical replay stopped before the final fixture block"
            );
            eprintln!(
                "replayed real testnet blocks up to {replayed}; every per-block arena state root matched the frozen reference set"
            );
            return Ok(());
        }
        Ok(())
    }
    #[tokio::test]
    async fn test_initialize() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes = generate_genesis(&private_key);
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            temp_path.path().to_str().unwrap(),
        )?;
        assert_eq!(controller.last_accepted_block().block_num(), 1);
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let block_status = BlockStatus::Building;
        controller.execute_transaction(
            &create_account(&private_key, Name::from_str("glenn")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &create_account(&private_key, Name::from_str("marshall")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let pulse_token_contract =
            fs::read(root.join(Path::new("reference_contracts/pulse_token.wasm"))).unwrap();
        controller.execute_transaction(
            &set_code(
                &private_key,
                Name::from_str("glenn")?,
                pulse_token_contract,
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("glenn")?,
                Name::from_str("create")?,
                &Create {
                    issuer: Name::from_str("glenn")?,
                    max_supply: Asset::new(1000000, Symbol(1162826500)),
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("glenn")?,
                Name::from_str("issue")?,
                &Issue {
                    to: Name::from_str("glenn")?,
                    quantity: Asset {
                        amount: 1000000,
                        symbol: Symbol(1162826500), // "PLUS" in ASCII
                    },
                    memo: "Initial transfer".to_string(),
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("glenn")?,
                Name::from_str("transfer")?,
                &Transfer {
                    from: Name::from_str("glenn")?,
                    to: Name::from_str("marshall")?,
                    quantity: Asset {
                        amount: 5000,
                        symbol: Symbol(1162826500), // "PLUS" in ASCII
                    },
                    memo: "Initial transfer".to_string(),
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        Ok(())
    }

    #[tokio::test]
    async fn protocol_feature_activation_round_trips_through_built_block() -> Result<(), ChainError>
    {
        let (mut producer, private_key, chain_id, _producer_temp) = init_test_controller()?;
        let feature = [
            0xef, 0x43, 0x11, 0x2c, 0x65, 0x43, 0xb8, 0x8d, 0xb2, 0x28, 0x3a, 0x2e, 0x07, 0x72,
            0x78, 0xc3, 0x15, 0xae, 0x2c, 0x84, 0x71, 0x9a, 0x8b, 0x25, 0xf2, 0x5c, 0xc8, 0x85,
            0x65, 0xfb, 0xea, 0x99,
        ];
        producer.db.preactivate_protocol_feature(feature)?;

        let account = Name::from_str("featuretest")?;
        let mut producer_mempool = Mempool::new();
        producer_mempool.add_transaction(create_account(&private_key, account, chain_id)?);
        let block = producer.build_block(&mut producer_mempool).await?;
        let activations = block
            .signed_block_header
            .header
            .protocol_feature_activations()?;
        assert_eq!(activations, vec![Digest(feature)]);
        assert!(producer.db.protocol_feature_activated(feature));
        assert!(producer.db.preactivated_protocol_features().is_empty());

        let (mut validator, _validator_key, _validator_chain_id, _validator_temp) =
            init_test_controller()?;
        validator.db.preactivate_protocol_feature(feature)?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        assert!(validator.db.protocol_feature_activated(feature));
        assert!(validator.db.preactivated_protocol_features().is_empty());
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert!(validator.db.protocol_feature_activated(feature));
        Ok(())
    }

    #[tokio::test]
    async fn custom_system_account_is_seeded_and_exposed_to_runtime() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "system_account": "eosio",
            "producer_name": "eosio",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();

        controller.initialize(
            &chain_id,
            &config_bytes,
            &generate_genesis(&private_key),
            temp_path.path().to_str().unwrap(),
        )?;

        let db = controller.database();
        let names = db.system_accounts();
        assert_eq!(names.system.to_string(), "eosio");
        assert!(db.is_account(names.system.as_u64())?);
        assert!(db.is_account(names.prods.as_u64())?);
        assert!(!db.is_account(PULSE_NAME.as_u64())?);
        assert!(
            Controller::find_apply_handler(
                &names.system,
                &names.system,
                &NEWACCOUNT_NAME,
                names.system,
            )
            .is_some()
        );

        let timestamp = controller.last_accepted_block().timestamp().clone();
        controller.execute_transaction(
            &create_account_from_system(
                &private_key,
                names.system,
                Name::from_str("alice")?,
                chain_id,
            )?,
            &timestamp,
            &BlockStatus::Building,
        )?;
        assert!(db.is_account(Name::from_str("alice")?.as_u64())?);
        Ok(())
    }

    #[test]
    fn xpr_mainnet_genesis_reproduces_canonical_block_one() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("384da888112027f0321850a169f737c33e53b388aad48b5adace4bab97f437e0")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let config_bytes = json!({
            "system_account": "eosio",
            "native_system_contract": false,
            "antelope_block_signatures": true,
            "producer_name": "eosio",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        let genesis_bytes =
            include_bytes!("../../../../tools/xpr-chainbase-export/xpr-mainnet-genesis.json")
                .to_vec();
        let temp = get_temp_dir();
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes,
            temp.path().to_str().unwrap(),
        )?;

        assert_eq!(controller.genesis_chain_id, chain_id);
        assert_eq!(
            controller.last_accepted_block().id()?.to_string(),
            "000000018421bd47ce23d4c47706e0bb98604157afedc67d56d05c82d5aa10c5"
        );
        assert_eq!(
            controller
                .last_accepted_block()
                .signed_block_header
                .header
                .action_mroot,
            Digest(chain_id.0.0)
        );
        Ok(())
    }

    #[test]
    fn platform_chain_id_may_differ_from_genesis_derived_id() -> Result<(), ChainError> {
        let platform_chain_id = Id::new([0x11; 32]);
        let genesis_chain_id =
            Id::from_str("384da888112027f0321850a169f737c33e53b388aad48b5adace4bab97f437e0")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let config_bytes = json!({
            "system_account": "eosio",
            "native_system_contract": false,
            "antelope_block_signatures": true,
            "producer_name": "eosio",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        let genesis_bytes =
            include_bytes!("../../../../tools/xpr-chainbase-export/xpr-mainnet-genesis.json")
                .to_vec();
        let temp = get_temp_dir();
        let mut controller = Controller::new();

        controller.initialize(
            &platform_chain_id,
            &config_bytes,
            &genesis_bytes,
            temp.path().to_str().unwrap(),
        )?;

        assert_eq!(controller.chain_id(), &platform_chain_id);
        assert_eq!(controller.platform_chain_id(), &platform_chain_id);
        assert_eq!(controller.genesis_chain_id, genesis_chain_id);
        assert_ne!(controller.platform_chain_id(), &controller.genesis_chain_id);
        Ok(())
    }

    #[tokio::test]
    async fn xpr_mainnet_canonical_block_two_replays() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("384da888112027f0321850a169f737c33e53b388aad48b5adace4bab97f437e0")
                .unwrap();
        let config_bytes = json!({
            "system_account": "eosio",
            "native_system_contract": false,
            "antelope_block_signatures": true,
            "producer_name": "eosio",
            "producer_key": "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        })
        .to_string()
        .into_bytes();
        let genesis_bytes =
            include_bytes!("../../../../tools/xpr-chainbase-export/xpr-mainnet-genesis.json")
                .to_vec();
        let temp = get_temp_dir();
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes,
            temp.path().to_str().unwrap(),
        )?;

        let parent = controller.last_accepted_block();
        let mut block = SignedBlock::new(
            parent.id()?,
            BlockTimestamp::new(parent.timestamp().slot() + 10),
            Name::from_str("eosio")?,
            VecDeque::new(),
            Digest::default(),
            Digest(
                hex::decode("508211b515e600e67737f3f4de83b3d74b6000c4bd2bf8951ec13a8d2cfc0792")
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
        );
        block.signed_block_header.signature = Signature::from_str(
            "SIG_K1_K9pFVXCf4A6HDm4k7A7wnhqxSxvxC43cVEJh5PoZmKVcyvHQBrYsWMcaBKjbJBrS2at6qsKSYunuZ6gE67fkHaQv9c4HPA",
        )?;
        assert_eq!(
            block.id()?.to_string(),
            "00000002f6d64c4a3ed0dda0bd465d7f7cac8a87fe220ba30f0f0385a994b492"
        );

        let header_digest = Digest::hash(&block.signed_block_header.header.pack()?);
        let mut header_and_root = header_digest.0.to_vec();
        header_and_root.extend_from_slice(&parent.id()?.0.0);
        let header_root_digest = Digest::hash(&header_and_root);
        let schedule_hash = Digest::hash(&controller.active_schedule.pack()?);
        let mut signing_payload = header_root_digest.0.to_vec();
        signing_payload.extend_from_slice(&schedule_hash.0);
        let antelope_signing_digest = Digest::hash(&signing_payload);
        assert_eq!(
            block
                .signed_block_header
                .signature
                .recover_public_key(&antelope_signing_digest)?,
            controller.active_schedule.producers[0].block_signing_key
        );

        let mut mempool = Mempool::new();
        controller.verify_block(&block, &mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;
        assert_eq!(controller.last_accepted_block().id()?, block.id()?);
        Ok(())
    }

    fn init_test_controller() -> Result<(Controller, PrivateKey, Id, TempDir), ChainError> {
        let temp = get_temp_dir();
        let (controller, key, chain_id) = open_test_controller(&temp, &[])?;
        Ok((controller, key, chain_id, temp))
    }

    fn init_test_controller_with_config(
        extra: serde_json::Value,
    ) -> Result<(Controller, PrivateKey, Id, TempDir), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let temp_path = get_temp_dir();
        let mut config = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        });
        config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        controller.initialize(
            &chain_id,
            &config.to_string().into_bytes(),
            &generate_genesis(&private_key).to_vec(),
            temp_path.path().to_str().unwrap(),
        )?;
        Ok((controller, private_key, chain_id, temp_path))
    }

    fn init_test_controller_with_protocol_upgrades(
        upgrade_bytes: &[u8],
    ) -> Result<(Controller, PrivateKey, Id, TempDir), ChainError> {
        let temp = get_temp_dir();
        let (controller, key, chain_id) = open_test_controller(&temp, upgrade_bytes)?;
        Ok((controller, key, chain_id, temp))
    }

    fn open_test_controller(
        dir: &TempDir,
        upgrades: &[u8],
    ) -> Result<(Controller, PrivateKey, Id), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes = generate_genesis(&private_key);
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize_with_protocol_upgrades(
            &chain_id,
            &config_bytes,
            &genesis_bytes,
            upgrades,
            dir.path().to_str().unwrap(),
        )?;
        Ok((controller, private_key, chain_id))
    }

    #[tokio::test]
    async fn ml_dsa_accounts_activate_verify_bill_and_survive_restart() -> Result<(), ChainError> {
        use crate::{
            OWNER_NAME,
            pulse_contract::UpdateAuth,
            transaction::{
                TransactionReceiptHeader,
                TransactionStatus,
            },
        };
        use pulsevm_crypto::{
            AuthorityPublicKey,
            MlDsaParameterSet,
            MlDsaPrivateKey,
        };
        let (_, private_key, chain_id, _) = init_test_controller()?;
        let config = serde_json::to_vec(
            &json!({"producer_name":"pulse", "producer_key":private_key.to_string()}),
        )
        .unwrap();
        let genesis = generate_genesis(&private_key);
        let upgrades = br#"{"protocol_upgrades":[{"protocol_version":5,"activation_height":3}]}"#;
        let producer_dir = get_temp_dir();
        let validator_dir = get_temp_dir();
        let mut producer = Controller::new();
        let mut validator = Controller::new();
        producer.initialize_with_protocol_upgrades(
            &chain_id,
            &config,
            &genesis,
            upgrades,
            producer_dir.path().to_str().unwrap(),
        )?;
        validator.initialize_with_protocol_upgrades(
            &chain_id,
            &config,
            &genesis,
            upgrades,
            validator_dir.path().to_str().unwrap(),
        )?;
        let accounts =
            ["mldsaone", "mldsatwo", "mldsathree"].map(|name| Name::from_str(name).unwrap());
        let keys = [
            MlDsaParameterSet::MlDsa44,
            MlDsaParameterSet::MlDsa65,
            MlDsaParameterSet::MlDsa87,
        ]
        .map(|parameters| MlDsaPrivateKey::from_seed(parameters, [13; 32]));
        let create =
            |account: Name, key: &MlDsaPrivateKey| -> Result<PackedTransaction, ChainError> {
                let authority = Authority::new_from_public_key(key.public_key());
                let action = Action::new(
                    PULSE_NAME,
                    NEWACCOUNT_NAME,
                    NewAccount {
                        creator: PULSE_NAME,
                        name: account,
                        owner: authority.clone(),
                        active: authority,
                    }
                    .pack()?,
                    vec![PermissionLevel::new(
                        PULSE_NAME.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                );
                PackedTransaction::from_signed_transaction(
                    Transaction::new(
                        TransactionHeader::new(
                            TimePointSec::maximum(),
                            0,
                            0,
                            0u32.into(),
                            0,
                            0u32.into(),
                        ),
                        vec![],
                        vec![action],
                    )
                    .sign(&private_key, &chain_id)?,
                )
            };
        let timestamp = *producer.last_accepted_block().timestamp();
        let rejected_creation = create(accounts[0], &keys[0])?;
        producer.db.arena_start_undo_session();
        let rejected =
            producer.execute_transaction(&rejected_creation, &timestamp, &BlockStatus::Building);
        producer.db.arena_undo();
        assert!(
            rejected
                .err()
                .unwrap()
                .to_string()
                .contains("protocol version 5")
        );
        assert!(!producer.db.is_account(accounts[0].as_u64())?);

        let mut p_pool = Mempool::new();
        let mut v_pool = Mempool::new();
        // H - 1 retains exactly the legacy block and state behavior.
        p_pool.add_transaction(create_account(
            &private_key,
            Name::from_str("legacy")?,
            chain_id,
        )?);
        let legacy = producer.build_block(&mut p_pool).await?;
        assert_eq!(legacy.block_num(), 2);
        validator.verify_block(&legacy, &mut v_pool).await?;
        producer.accept_block(&legacy.id()?, &mut p_pool)?;
        validator.accept_block(&legacy.id()?, &mut v_pool)?;
        producer.set_preferred_id(legacy.id()?);
        validator.set_preferred_id(legacy.id()?);
        assert_eq!(
            producer.db.arena_state_root(),
            validator.db.arena_state_root()
        );

        for (account, key) in accounts.iter().zip(&keys) {
            p_pool.add_transaction(create(*account, key)?);
        }
        let activation = producer.build_block(&mut p_pool).await?;
        assert_eq!(activation.block_num(), 3);
        assert_eq!(activation.transactions.len(), 3);
        validator.verify_block(&activation, &mut v_pool).await?;
        producer.accept_block(&activation.id()?, &mut p_pool)?;
        validator.accept_block(&activation.id()?, &mut v_pool)?;
        producer.set_preferred_id(activation.id()?);
        validator.set_preferred_id(activation.id()?);
        assert_eq!(
            producer.db.arena_state_root(),
            validator.db.arena_state_root()
        );

        // H + 1: rotate active authorities using the original ML-DSA keys.
        let replacements = [
            MlDsaParameterSet::MlDsa44,
            MlDsaParameterSet::MlDsa65,
            MlDsaParameterSet::MlDsa87,
        ]
        .map(|parameters| MlDsaPrivateKey::from_seed(parameters, [14; 32]));
        for ((account, key), replacement) in accounts.iter().zip(&keys).zip(&replacements) {
            let action = Action::new(
                PULSE_NAME,
                UPDATEAUTH_NAME,
                UpdateAuth {
                    account: *account,
                    permission: ACTIVE_NAME,
                    parent: OWNER_NAME,
                    auth: Authority::new(
                        2,
                        vec![
                            KeyWeight::new(private_key.get_public_key().into_k1(), 1),
                            KeyWeight::new(replacement.public_key(), 1),
                        ],
                        vec![],
                        vec![],
                    ),
                }
                .pack()?,
                vec![PermissionLevel::new(account.as_u64(), OWNER_NAME.as_u64())],
            );
            let transaction = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::maximum(),
                        0,
                        0,
                        0u32.into(),
                        0,
                        0u32.into(),
                    ),
                    vec![],
                    vec![action],
                ),
                vec![],
                vec![],
            )
            .sign_ml_dsa(key, &chain_id)?;
            p_pool.add_transaction(PackedTransaction::from_signed_transaction(transaction)?);
        }
        let signed = producer.build_block(&mut p_pool).await?;
        assert_eq!(signed.block_num(), 4);
        assert_eq!(signed.transactions.len(), 3);
        for receipt in &signed.transactions {
            let transaction = receipt.packed_trx().unwrap().get_signed_transaction();
            assert_eq!(
                u64::from(receipt.cpu_usage_us()),
                transaction.ml_dsa_cpu_usage()? + 100
            );
        }
        let mut underbilled = signed.clone();
        let receipt = underbilled.transactions.front().unwrap().clone();
        *underbilled.transactions.front_mut().unwrap() = TransactionReceipt::new(
            TransactionReceiptHeader::new(
                TransactionStatus::Executed,
                receipt.cpu_usage_us() - 1,
                receipt.net_usage_words().into(),
            ),
            receipt.packed_trx().unwrap().clone(),
        );
        underbilled.signed_block_header.signature =
            private_key.sign(&underbilled.signed_block_header.header.sig_digest()?)?;
        let before_rejection = validator.db.arena_state_root();
        assert!(
            validator
                .verify_block(&underbilled, &mut v_pool)
                .await
                .is_err()
        );
        assert_eq!(validator.db.arena_state_root(), before_rejection);
        validator.verify_block(&signed, &mut v_pool).await?;
        producer.accept_block(&signed.id()?, &mut p_pool)?;
        validator.accept_block(&signed.id()?, &mut v_pool)?;
        assert_eq!(
            producer.db.arena_state_root(),
            validator.db.arena_state_root()
        );
        producer.set_preferred_id(signed.id()?);
        validator.set_preferred_id(signed.id()?);
        for (account, key) in accounts.iter().zip(&replacements) {
            let action = Action::new(
                *account,
                Name::from_str("test")?,
                vec![],
                vec![PermissionLevel::new(account.as_u64(), ACTIVE_NAME.as_u64())],
            );
            let transaction = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::maximum(),
                        0,
                        0,
                        0u32.into(),
                        0,
                        0u32.into(),
                    ),
                    vec![],
                    vec![action],
                ),
                vec![],
                vec![],
            )
            .sign_ml_dsa(key, &chain_id)?
            .sign(&private_key, &chain_id)?;
            p_pool.add_transaction(PackedTransaction::from_signed_transaction(transaction)?);
        }
        let mixed = producer.build_block(&mut p_pool).await?;
        assert_eq!(mixed.transactions.len(), 3);
        validator.verify_block(&mixed, &mut v_pool).await?;
        producer.accept_block(&mixed.id()?, &mut p_pool)?;
        validator.accept_block(&mixed.id()?, &mut v_pool)?;
        assert_eq!(
            producer.db.arena_state_root(),
            validator.db.arena_state_root()
        );
        let root = producer.db.arena_state_root();
        producer.shutdown()?;
        drop(producer);
        let mut reopened = Controller::new();
        reopened.initialize_with_protocol_upgrades(
            &chain_id,
            &config,
            &genesis,
            upgrades,
            producer_dir.path().to_str().unwrap(),
        )?;
        assert_eq!(reopened.db.arena_state_root(), root);
        for (account, key) in accounts.iter().zip(&replacements) {
            assert_eq!(
                reopened
                    .db
                    .arena_permission_authority(account.as_u64(), ACTIVE_NAME.as_u64())
                    .unwrap()
                    .keys[1]
                    .key,
                AuthorityPublicKey::from(key.public_key())
            );
        }
        Ok(())
    }

    #[test]
    fn ml_dsa_signature_budget_bounds_are_checked_before_crypto() -> Result<(), ChainError> {
        use pulsevm_crypto::{
            MlDsaParameterSet,
            MlDsaPrivateKey,
        };
        let protocol = ProtocolUpgradeSchedule::from_upgrade_bytes(
            br#"{"protocol_upgrades":[{"protocol_version":5,"activation_height":2}]}"#,
        )
        .unwrap()
        .execution_context(2)
        .unwrap();
        let key = MlDsaPrivateKey::from_seed(MlDsaParameterSet::MlDsa65, [1; 32]);
        let mut trx = Transaction::default();
        trx.header.max_cpu_usage = u8::MAX;
        let transaction =
            SignedTransaction::new(trx, vec![], vec![]).sign_ml_dsa(&key, &Id::default())?;
        let cpu = transaction.ml_dsa_cpu_usage()?;
        assert_eq!(
            check_ml_dsa_signature_budget(&transaction, cpu as u32, protocol)?,
            cpu
        );
        assert!(check_ml_dsa_signature_budget(&transaction, cpu as u32 - 1, protocol).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn ml_dsa_unused_host_import_rejects_legacy_execution() -> Result<(), ChainError> {
        let (mut controller, key, chain_id, _dir) = init_test_controller()?;
        let account = Name::from_str("mldsahost")?;
        let timestamp = *controller.last_accepted_block().timestamp();
        controller.execute_transaction(
            &create_account(&key, account, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        )?;
        let wasm = wat::parse_str(r#"(module
            (import "env" "verify_mldsa" (func (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
            (import "env" "assert_verify_mldsa" (func (param i32 i32 i32 i32 i32 i32 i32 i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64)))"#).unwrap();
        controller.execute_transaction(
            &set_code(&key, account, wasm, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        )?;
        let call = call_contract(&key, account, Name::from_str("test")?, &0u8, chain_id)?;
        controller.db.arena_start_undo_session();
        let rejected = controller.execute_transaction(&call, &timestamp, &BlockStatus::Building);
        controller.db.arena_undo();
        assert!(
            rejected
                .err()
                .unwrap()
                .to_string()
                .contains("protocol version 5")
        );
        controller.protocol_upgrade_schedule = ProtocolUpgradeSchedule::from_upgrade_bytes(
            br#"{"protocol_upgrades":[{"protocol_version":5,"activation_height":2}]}"#,
        )
        .unwrap();
        controller.db.arena_start_undo_session();
        let activated = controller.execute_transaction(&call, &timestamp, &BlockStatus::Building);
        controller.db.arena_undo();
        activated?;
        // A cached instance from v5 must not enable imports on a legacy fork.
        controller.protocol_upgrade_schedule = ProtocolUpgradeSchedule::default();
        controller.db.arena_start_undo_session();
        let rejected = controller.execute_transaction(&call, &timestamp, &BlockStatus::Building);
        controller.db.arena_undo();
        assert!(
            rejected
                .err()
                .unwrap()
                .to_string()
                .contains("protocol version 5")
        );
        Ok(())
    }

    #[tokio::test]
    async fn due_deferred_transaction_executes_without_mempool_signature_admission()
    -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let scheduled = create_account(&private_key, Name::from_str("deferred")?, chain_id)?;
        let trx_id: [u8; 32] = scheduled.id().as_bytes().try_into().unwrap();
        let producer_ram_before = controller.db.get_account_ram_usage(PULSE_NAME.as_u64())?;
        controller.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            7,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        ResourceLimitsManager::add_pending_ram_usage(
            &mut controller.db,
            &PULSE_NAME,
            generated_transaction_billable_size(scheduled.packed_trx_bytes().len())?,
        )?;

        let mut mempool = Mempool::new();
        let block = controller.build_block(&mut mempool).await?;
        assert_eq!(block.transactions.len(), 1);
        assert_eq!(block.transactions[0].transaction_id(), scheduled.id());

        let (mut validator, _validator_key, _validator_chain_id, _validator_temp) =
            init_test_controller()?;
        validator.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            7,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        let validator_ram_before = validator.db.get_account_ram_usage(PULSE_NAME.as_u64())?;
        ResourceLimitsManager::add_pending_ram_usage(
            &mut validator.db,
            &PULSE_NAME,
            generated_transaction_billable_size(scheduled.packed_trx_bytes().len())?,
        )?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert_eq!(validator.db.deferred_transaction_count(), 0);
        assert_eq!(
            validator.db.get_account_ram_usage(PULSE_NAME.as_u64())?,
            validator_ram_before,
            "validator must refund the generated transaction RAM bill"
        );
        assert!(
            validator
                .db
                .is_account(Name::from_str("deferred")?.as_u64())?
        );

        controller.accept_block(&block.id()?, &mut mempool)?;
        assert_eq!(controller.db.deferred_transaction_count(), 0);
        assert_eq!(
            controller.db.get_account_ram_usage(PULSE_NAME.as_u64())?,
            producer_ram_before,
            "producer must refund the generated transaction RAM bill"
        );
        assert!(
            controller
                .db
                .is_account(Name::from_str("deferred")?.as_u64())?
        );
        Ok(())
    }

    #[tokio::test]
    async fn deferred_payer_can_reuse_refunded_ram_during_execution() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let payer = Name::from_str("deferpayer")?;
        let timestamp = controller.last_accepted_block().timestamp().clone();
        controller.execute_transaction(
            &create_account(&private_key, payer, chain_id)?,
            &timestamp,
            &BlockStatus::Building,
        )?;

        let wasm = wat::parse_str(
            r#"
            (module
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)))
            "#,
        )
        .map_err(|error| ChainError::InternalError(error.to_string()))?;
        let code_ram = i64::try_from(wasm.len()).unwrap()
            * i64::from(pulsevm_constants::SETCODE_RAM_BYTES_MULTIPLIER);
        let scheduled = set_code(&private_key, payer, wasm, chain_id)?;
        let trx_id: [u8; 32] = scheduled.id().as_bytes().try_into().unwrap();
        let generated_ram =
            generated_transaction_billable_size(scheduled.packed_trx_bytes().len())?;
        let ram_before = controller.db.get_account_ram_usage(payer.as_u64())?;
        controller.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            11,
            payer.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        ResourceLimitsManager::add_pending_ram_usage(&mut controller.db, &payer, generated_ram)?;
        controller.db.set_account_limits(
            payer.as_u64(),
            ram_before + generated_ram.max(code_ram),
            1_000_000,
            1_000_000,
        )?;

        let mut mempool = Mempool::new();
        let block = controller.build_block(&mut mempool).await?;
        assert_eq!(block.transactions.len(), 1);
        assert_eq!(block.transactions[0].transaction_id(), scheduled.id());
        controller.accept_block(&block.id()?, &mut mempool)?;

        assert_eq!(controller.db.deferred_transaction_count(), 0);
        assert!(
            controller.db.get_account_ram_usage(payer.as_u64())?
                <= ram_before + generated_ram.max(code_ram),
            "the payload must execute after its generated-transaction RAM is refunded"
        );
        assert_ne!(
            controller.db.account_code_hash_vm(payer.as_u64())?.0,
            [0; 32]
        );

        let (mut validator, validator_key, validator_chain_id, _validator_temp) =
            init_test_controller()?;
        let validator_timestamp = validator.last_accepted_block().timestamp().clone();
        validator.execute_transaction(
            &create_account(&validator_key, payer, validator_chain_id)?,
            &validator_timestamp,
            &BlockStatus::Building,
        )?;
        let validator_ram_before = validator.db.get_account_ram_usage(payer.as_u64())?;
        validator.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            11,
            payer.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        ResourceLimitsManager::add_pending_ram_usage(&mut validator.db, &payer, generated_ram)?;
        validator.db.set_account_limits(
            payer.as_u64(),
            validator_ram_before + generated_ram.max(code_ram),
            1_000_000,
            1_000_000,
        )?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert_eq!(validator.db.deferred_transaction_count(), 0);
        assert_ne!(
            validator.db.account_code_hash_vm(payer.as_u64())?.0,
            [0; 32]
        );
        Ok(())
    }

    #[tokio::test]
    async fn expired_deferred_transaction_retires_with_id_only_receipt() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _producer_temp) = init_test_controller()?;
        let scheduled = create_account(&private_key, Name::from_str("expired")?, chain_id)?;
        let trx_id: [u8; 32] = scheduled.id().as_bytes().try_into().unwrap();
        producer.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            9,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            0,
            0,
            scheduled.packed_trx_bytes(),
        )?;

        let mut producer_mempool = Mempool::new();
        let block = producer.build_block(&mut producer_mempool).await?;
        assert_eq!(block.transactions.len(), 1);
        assert!(block.transactions[0].packed_trx().is_none());
        assert_eq!(block.transactions[0].transaction_id(), scheduled.id());
        assert_eq!(
            block.transactions[0].status(),
            &crate::chain::transaction::TransactionStatus::Expired
        );
        assert_eq!(producer.db.deferred_transaction_count(), 0);
        assert!(
            !producer
                .db
                .is_account(Name::from_str("expired")?.as_u64())?
        );

        let (mut validator, _validator_key, _validator_chain_id, _validator_temp) =
            init_test_controller()?;
        validator.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            9,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            0,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert_eq!(validator.db.deferred_transaction_count(), 0);
        assert!(
            !validator
                .db
                .is_account(Name::from_str("expired")?.as_u64())?
        );
        Ok(())
    }

    #[test]
    fn deferred_onerror_payload_uses_xpr_uint128_and_bytes_encoding() -> Result<(), ChainError> {
        let packed = vec![0xab; 128];
        let payload = deferred_onerror_payload(0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00, &packed)?;
        assert_eq!(
            &payload[..16],
            &0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128.to_le_bytes()
        );
        // 128 is encoded as a two-byte Antelope varuint32: 0x80, 0x01.
        assert_eq!(&payload[16..18], &[0x80, 0x01]);
        assert_eq!(&payload[18..], packed.as_slice());
        Ok(())
    }

    #[tokio::test]
    async fn failed_deferred_transaction_runs_onerror_as_soft_fail() -> Result<(), ChainError> {
        fn install_onerror_handler(
            controller: &mut Controller,
            private_key: &PrivateKey,
            chain_id: Id,
        ) -> Result<(), ChainError> {
            // The deferred action carries a one-byte empty `bytes` argument,
            // while XPR's onerror payload includes the uint128 sender id and
            // raw sent transaction. This gives the scheduler a deterministic
            // failure to turn into a soft_fail receipt.
            let wasm = wat::parse_str(&format!(
                r#"
                (module
                  (import "env" "eosio_assert" (func $assert (param i32 i32)))
                  (import "env" "action_data_size" (func $action_data_size (result i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 8) "deferred failure\00")
                  (func (export "apply") (param i64 i64 i64)
                    (block $handled
                      (br_if $handled
                        (i32.gt_u (call $action_data_size) (i32.const 16)))
                      (call $assert (i32.const 0) (i32.const 8)))))
                "#,
            ))
            .map_err(|error| {
                ChainError::InternalError(format!("compile onerror test wasm: {error}"))
            })?;
            let timestamp = controller.last_accepted_block().timestamp().clone();
            // The callback's action code is `eosio`, exactly as on XPR. The
            // minimal test genesis has only `pulse`, so create the source
            // system account before scheduling that action to pulse as receiver.
            controller.execute_transaction(
                &create_account(private_key, Name::from_str("eosio")?, chain_id)?,
                &timestamp,
                &BlockStatus::Building,
            )?;
            controller.execute_transaction(
                &set_code(private_key, PULSE_NAME, wasm, chain_id)?,
                &timestamp,
                &BlockStatus::Building,
            )?;
            Ok(())
        }

        let (mut producer, private_key, chain_id, _producer_temp) = init_test_controller()?;
        install_onerror_handler(&mut producer, &private_key, chain_id)?;
        let scheduled = call_contract(
            &private_key,
            PULSE_NAME,
            Name::from_str("fail")?,
            &Vec::<u8>::new(),
            chain_id,
        )?;
        let trx_id: [u8; 32] = scheduled.id().as_bytes().try_into().unwrap();
        producer.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;

        let mut producer_mempool = Mempool::new();
        let block = producer.build_block(&mut producer_mempool).await?;
        assert_eq!(block.transactions.len(), 1);
        assert_eq!(
            block.transactions[0].status(),
            &crate::chain::transaction::TransactionStatus::SoftFail
        );
        assert_eq!(producer.db.deferred_transaction_count(), 0);

        let (mut validator, _validator_key, validator_chain_id, _validator_temp) =
            init_test_controller()?;
        install_onerror_handler(&mut validator, &private_key, validator_chain_id)?;
        validator.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert_eq!(validator.db.deferred_transaction_count(), 0);

        Ok(())
    }

    #[tokio::test]
    async fn failed_deferred_transaction_retires_after_onerror_hard_failure()
    -> Result<(), ChainError> {
        fn install_failing_onerror_handler(
            controller: &mut Controller,
            private_key: &PrivateKey,
            chain_id: Id,
        ) -> Result<(), ChainError> {
            // Permit only the native setcode action used to install this Wasm.
            // The deferred `fail` action and its eosio::onerror callback both
            // deterministically assert, exercising the hard-failure path.
            let wasm = wat::parse_str(&format!(
                r#"
                (module
                  (import "env" "eosio_assert" (func $assert (param i32 i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 8) "deferred failure\00")
                  (func (export "apply") (param i64 i64 i64)
                    (block $handled
                      (br_if $handled
                        (i64.eq (local.get 2) (i64.const {})))
                      (call $assert (i32.const 0) (i32.const 8)))))
                "#,
                SETCODE_NAME.as_u64() as i64,
            ))
            .map_err(|error| {
                ChainError::InternalError(format!("compile hard-fail test wasm: {error}"))
            })?;
            let timestamp = controller.last_accepted_block().timestamp().clone();
            controller.execute_transaction(
                &create_account(private_key, Name::from_str("eosio")?, chain_id)?,
                &timestamp,
                &BlockStatus::Building,
            )?;
            controller.execute_transaction(
                &set_code(private_key, PULSE_NAME, wasm, chain_id)?,
                &timestamp,
                &BlockStatus::Building,
            )?;
            Ok(())
        }

        let (mut producer, private_key, chain_id, _producer_temp) = init_test_controller()?;
        install_failing_onerror_handler(&mut producer, &private_key, chain_id)?;
        let scheduled = call_contract(
            &private_key,
            PULSE_NAME,
            Name::from_str("fail")?,
            &Vec::<u8>::new(),
            chain_id,
        )?;
        let trx_id: [u8; 32] = scheduled.id().as_bytes().try_into().unwrap();
        producer.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            7,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;

        let mut producer_mempool = Mempool::new();
        let block = producer.build_block(&mut producer_mempool).await?;
        assert_eq!(block.transactions.len(), 1);
        assert!(block.transactions[0].packed_trx().is_none());
        assert_eq!(block.transactions[0].transaction_id(), scheduled.id());
        assert_eq!(
            block.transactions[0].status(),
            &crate::chain::transaction::TransactionStatus::HardFail
        );
        assert_eq!(producer.db.deferred_transaction_count(), 0);

        let (mut validator, _validator_key, validator_chain_id, _validator_temp) =
            init_test_controller()?;
        install_failing_onerror_handler(&mut validator, &private_key, validator_chain_id)?;
        validator.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            7,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert_eq!(validator.db.deferred_transaction_count(), 0);

        Ok(())
    }
    // Bit-for-bit block-id parity across serialization and re-execution. A
    // producer builds a real chain — onblock runs at the head of every block,
    // plus an account-creating transaction — and each block is round-tripped
    // through the wire format. A fresh node (new database from the same genesis)
    // then replays every block through the production verify path, which enforces
    // the action and transaction merkle roots. Every replayed block id must equal
    // the producer's, and the reconstructed state must agree. This is the
    // property that lets any node re-execute the chain and arrive at identical
    // block ids, with no escape hatch.
    #[tokio::test]
    async fn block_ids_replay_bit_for_bit_from_serialized_bytes() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();

        let names = ["aaa", "bbb", "ccc", "ddd", "eee"];
        let mut wire_blocks: Vec<Vec<u8>> = Vec::new();
        let mut expected_ids: Vec<Id> = Vec::new();

        for name in names {
            p_mempool.add_transaction(create_account(
                &private_key,
                Name::from_str(name)?,
                chain_id,
            )?);
            let block = producer.build_block(&mut p_mempool).await?;
            producer.accept_block(&block.id()?, &mut p_mempool)?;
            producer.set_preferred_id(block.id()?);

            expected_ids.push(block.id()?);
            wire_blocks.push(block.pack()?);
        }

        // Fresh node, new database, same genesis and chain id.
        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();

        for (i, bytes) in wire_blocks.iter().enumerate() {
            let block = SignedBlock::read(bytes.as_slice(), &mut 0)?;
            // Serialization must preserve the id (which commits to both roots).
            assert_eq!(
                block.id()?,
                expected_ids[i],
                "serialized block {i} did not round-trip to the same id"
            );
            // verify_block re-derives and enforces the merkle roots; a divergent
            // re-execution (onblock receipt, sequences, trx receipts) fails here.
            validator.verify_block(&block, &mut v_mempool).await?;
            validator.accept_block(&block.id()?, &mut v_mempool)?;
            validator.set_preferred_id(block.id()?);
        }

        assert_eq!(
            validator.last_accepted_block_id,
            *expected_ids.last().unwrap(),
            "validator tip does not match the producer tip"
        );
        // The chain re-executed into the same state: every account is present.
        let db = validator.database();
        for name in names {
            assert!(
                db.arena_account_exists(Name::from_str(name)?.as_u64()),
                "account {name} missing after replay"
            );
        }

        Ok(())
    }

    // A block built directly on the last accepted block retains its executed
    // state, and accept_block commits that retained state without re-executing.
    #[tokio::test]
    async fn test_build_accept_reuses_pending_state() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;

        // build_block validates transaction lifetime against the real clock, so
        // use an expiration a minute out rather than the far-future default.
        let expiration = TimePointSec::new(TimePointSec::now().sec_since_epoch() + 60);
        let glenn = Name::from_str("glenn")?;
        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account_with_expiration(
            &private_key,
            glenn,
            chain_id,
            expiration,
        )?);

        let base_block_num = controller.last_accepted_block().block_num();

        let block = controller.build_block(&mut mempool).await?;
        let block_id = block.id()?;

        // Build retained the executed state on top of the accepted base.
        assert_eq!(controller.pending_chain.len(), 1);
        let pending = &controller.pending_chain[0];
        assert_eq!(pending.id, block_id);
        assert_eq!(pending.parent, controller.last_accepted_block_id);

        controller.accept_block(&block_id, &mut mempool)?;

        // The fast path consumed the retained state rather than leaving it live.
        assert!(controller.pending_chain.is_empty());
        assert_eq!(controller.last_accepted_block_id, block_id);
        assert_eq!(
            controller.last_accepted_block().block_num(),
            base_block_num + 1
        );

        // The account created by the block is present in committed state, proving
        // the retained session was committed rather than discarded.
        assert!(
            controller.database().arena_account_exists(glenn.as_u64()),
            "accepted account should exist in committed state"
        );

        Ok(())
    }

    #[tokio::test]
    async fn build_block_prunes_expired_mempool_transactions() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let expiration = TimePointSec::new(TimePointSec::now().sec_since_epoch() - 1);
        let expired = create_account_with_expiration(
            &private_key,
            Name::from_str("expired")?,
            chain_id,
            expiration,
        )?;
        let mut mempool = Mempool::new();
        mempool.add_transaction(expired.clone());

        let heartbeat = controller.build_block(&mut mempool).await?;
        assert!(
            heartbeat.transactions.is_empty(),
            "expired transactions must not be included"
        );
        assert!(
            !mempool.contains(expired.id()),
            "building must evict expired transactions even when called without the timer"
        );
        Ok(())
    }

    // Paul, 2026-12-13: "A valid transaction that does not fit in the block
    // is failed and dropped." Dropping it is wrong (Leap carries it to the
    // next block) and reporting it as an execution failure is worse: 260 of
    // 500 valid transfers were lost that way, and their status never
    // recovered.
    #[tokio::test]
    async fn a_transaction_that_does_not_fit_the_block_stays_pooled() -> Result<(), ChainError> {
        // Measure what one account creation bills against the block, then
        // allow the block half again as much: the first transaction fits and
        // the second cannot.
        let (mut probe, private_key, chain_id, _probe_temp) = init_test_controller()?;
        let one = create_account(&private_key, Name::from_str("one")?, chain_id.clone())?;
        let mut probe_pool = Mempool::new();
        probe_pool.add_transaction(one);
        let probed = probe.build_block_with_outcomes(&mut probe_pool).await?;
        let cost = u64::from(probed.block.transactions[0].cpu_usage_us());
        assert!(cost > 0, "account creation must bill something");

        // Twice one transaction's cost: the block's own onblock work plus the
        // first transaction fits, and the second cannot.
        let (mut controller, private_key, chain_id, _temp) =
            init_controller_with_block_cpu_limit(cost * 2)?;
        let first = create_account(&private_key, Name::from_str("fits")?, chain_id.clone())?;
        let second = create_account(&private_key, Name::from_str("waits")?, chain_id)?;
        let mut mempool = Mempool::new();
        mempool.add_transaction(first.clone());
        mempool.add_transaction(second.clone());

        let outcome = controller
            .build_block_with_outcomes(&mut mempool)
            .await
            .expect("the first transaction fits the block");
        assert!(
            outcome.failed_transactions.is_empty(),
            "a block out of budget is not an execution failure"
        );
        assert_eq!(
            outcome.block.transactions.len(),
            1,
            "the block holds exactly one of the two account creations"
        );
        assert_eq!(
            outcome.block.transactions[0].transaction_id(),
            first.id(),
            "the first transaction is the one the block holds"
        );
        assert!(
            mempool.contains(second.id()),
            "the transaction that does not fit must stay pooled"
        );
        let included: Vec<Id> = outcome
            .block
            .transactions
            .iter()
            .map(|receipt| receipt.transaction_id().clone())
            .collect();
        assert_eq!(included, vec![first.id().clone()]);

        // The next block has a fresh budget and must carry the deferred one.
        controller.set_preferred_id(outcome.block.id()?);
        let next = controller.build_block_with_outcomes(&mut mempool).await?;
        assert!(next.failed_transactions.is_empty());
        assert_eq!(
            next.block.transactions.len(),
            1,
            "the deferred transaction is included in the next block"
        );
        assert_eq!(next.block.transactions[0].transaction_id(), second.id());
        assert!(!mempool.contains(second.id()));
        Ok(())
    }

    #[tokio::test]
    async fn a_second_empty_build_inside_the_interval_is_the_expected_skip()
    -> Result<(), ChainError> {
        let (mut controller, _key, _chain_id, _temp) = init_test_controller()?;
        let mut mempool = Mempool::new();
        let first = controller.build_block(&mut mempool).await?;
        controller.set_preferred_id(first.id()?);

        let error = controller.build_block(&mut mempool).await.unwrap_err();

        assert!(error.is_empty_block_skipped(), "{error}");
        assert!(!error.is_fatal_consistency());
        Ok(())
    }

    #[tokio::test]
    async fn the_empty_block_interval_comes_from_the_node_config() -> Result<(), ChainError> {
        // One slot: any later build is already past the interval.
        let (mut controller, _key, _chain_id, _temp) =
            init_test_controller_with_config(json!({"empty_block_interval_ms": 500}))?;
        let mut mempool = Mempool::new();
        let first = controller.build_block(&mut mempool).await?;
        controller.set_preferred_id(first.id()?);

        let second = controller.build_block(&mut mempool).await?;

        assert!(second.transactions.is_empty());
        assert_eq!(second.block_num(), first.block_num() + 1);
        Ok(())
    }

    // The heartbeat asks for an empty block only when this says the parent is
    // old enough, so it has to agree with the builder's own refusal.
    #[tokio::test]
    async fn preferred_head_age_agrees_with_the_empty_block_refusal() -> Result<(), ChainError> {
        let (mut controller, _key, _chain_id, _temp) = init_test_controller()?;
        let interval = controller.empty_block_interval();
        let mut mempool = Mempool::new();

        let age = controller
            .preferred_head_age()
            .expect("genesis is a known parent");
        assert!(age >= interval, "{age:?}");
        let first = controller.build_block(&mut mempool).await?;
        controller.set_preferred_id(first.id()?);

        let age = controller
            .preferred_head_age()
            .expect("the new block is known");
        assert!(age < interval, "{age:?}");
        let error = controller.build_block(&mut mempool).await.unwrap_err();
        assert!(error.is_empty_block_skipped(), "{error}");

        controller.set_preferred_id(Id::default());
        assert_eq!(controller.preferred_head_age(), None);
        Ok(())
    }

    // Refusing to start here used to stall the whole chain under MetalGo.
    #[test]
    fn an_out_of_range_empty_block_interval_starts_at_the_default() -> Result<(), ChainError> {
        for ms in [0u64, 100, 3_600_000] {
            let (controller, _key, _chain_id, _temp) =
                init_test_controller_with_config(json!({"empty_block_interval_ms": ms}))?;
            assert_eq!(
                controller.empty_block_interval(),
                std::time::Duration::from_secs(5)
            );
        }
        Ok(())
    }

    #[test]
    fn the_heartbeat_interval_follows_the_configured_empty_block_interval() -> Result<(), ChainError>
    {
        for (ms, expected) in [
            (500u64, 500u64),
            (750, 1_000),
            (5_000, 5_000),
            (60_000, 60_000),
        ] {
            let (controller, _key, _chain_id, _temp) =
                init_test_controller_with_config(json!({"empty_block_interval_ms": ms}))?;
            assert_eq!(
                controller.empty_block_interval(),
                std::time::Duration::from_millis(expected),
                "{ms}"
            );
        }
        Ok(())
    }

    // Rejecting a retained pending block undoes its state and restores the base.
    #[tokio::test]
    async fn test_reject_discards_pending_state() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;

        let expiration = TimePointSec::new(TimePointSec::now().sec_since_epoch() + 60);
        let glenn = Name::from_str("glenn")?;
        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account_with_expiration(
            &private_key,
            glenn,
            chain_id,
            expiration,
        )?);

        let base_block_id = controller.last_accepted_block_id;

        let block = controller.build_block(&mut mempool).await?;
        let block_id = block.id()?;
        assert!(!controller.pending_chain.is_empty());

        controller.reject_block(&block_id, &mut mempool)?;

        assert!(controller.pending_chain.is_empty());
        assert_eq!(controller.last_accepted_block_id, base_block_id);
        assert!(
            !controller.database().arena_account_exists(glenn.as_u64()),
            "rejected block's state must not persist in the database"
        );

        Ok(())
    }

    #[tokio::test]
    async fn peer_verifies_child_before_accepting_protocol_activation() -> Result<(), ChainError> {
        let upgrades = br#"{"protocol_upgrades":[{"protocol_version":2,"activation_height":2}]}"#;
        let producer_dir = get_temp_dir();
        let peer_dir = get_temp_dir();
        let (mut producer, key, chain_id) = open_test_controller(&producer_dir, upgrades)?;
        let (mut peer, _, _) = open_test_controller(&peer_dir, upgrades)?;
        let mut producer_pool = Mempool::new();
        let mut peer_pool = Mempool::new();

        producer_pool.add_transaction(create_account(&key, Name::from_str("aaa")?, chain_id)?);
        let activation = producer.build_block(&mut producer_pool).await?;
        assert_eq!(activation.block_num(), 2);
        producer.accept_block(&activation.id()?, &mut producer_pool)?;
        peer.verify_block(&activation, &mut peer_pool).await?;

        producer_pool.add_transaction(create_account(&key, Name::from_str("bbb")?, chain_id)?);
        let child = producer.build_block(&mut producer_pool).await?;
        producer.accept_block(&child.id()?, &mut producer_pool)?;
        peer.verify_block(&child, &mut peer_pool).await?;
        assert_eq!(peer.last_accepted_block().block_num(), 1);
        assert!(peer.db.activated_protocol_features()?.is_empty());

        peer.accept_block(&activation.id()?, &mut peer_pool)?;
        peer.accept_block(&child.id()?, &mut peer_pool)?;
        let records = producer.db.activated_protocol_features()?;
        assert_eq!(records.len(), 1);
        assert_eq!(peer.db.activated_protocol_features()?, records);
        assert_eq!(peer.db.arena_state_root(), producer.db.arena_state_root());
        peer.shutdown()?;
        drop(peer);

        assert!(matches!(
            open_test_controller(&peer_dir, &[]),
            Err(ChainError::BlockError(message)) if message.contains("activation record(s)")
        ));
        let (restarted, _, _) = open_test_controller(&peer_dir, upgrades)?;
        assert_eq!(restarted.last_accepted_block_id, child.id()?);
        assert_eq!(restarted.db.activated_protocol_features()?, records);
        Ok(())
    }

    // newaccount refuses a WebAuthn authority key without WEBAUTHN_KEY only from
    // protocol version 4. A release that predates the rule accepted the key, so
    // blocks it built below the activation height must still verify here.

    const WEBAUTHN_KEY_FEATURE: [u8; 32] = [
        0x4f, 0xca, 0x8b, 0xd8, 0x2b, 0xbd, 0x18, 0x1e, 0x71, 0x4e, 0x28, 0x3f, 0x83, 0xe1, 0xb4,
        0x5d, 0x95, 0xca, 0x5a, 0xf4, 0x0f, 0xb8, 0x9a, 0xd3, 0x97, 0x7b, 0x65, 0x3c, 0x44, 0x8f,
        0x78, 0xc2,
    ];
    const V4_AT_HEIGHT_3: &[u8] =
        br#"{"protocol_upgrades":[{"protocol_version":4,"activation_height":3}]}"#;

    fn webauthn_newaccount(
        private_key: &PrivateKey,
        account: &str,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let point: [u8; 33] = p256::SecretKey::from_slice(&[7u8; 32])
            .unwrap()
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let authority = Authority::new(
            1,
            vec![KeyWeight::new(
                pulsevm_crypto::AuthorityPublicKey::WebAuthn {
                    point,
                    user_presence: 1,
                    rpid: "example.com".into(),
                },
                1,
            )],
            vec![],
            vec![],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                NEWACCOUNT_NAME,
                NewAccount {
                    creator: PULSE_NAME,
                    name: Name::from_str(account)?,
                    owner: authority.clone(),
                    active: authority,
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            )],
        )
        .sign(private_key, &chain_id)?;
        Ok(PackedTransaction::from_signed_transaction(trx)?)
    }

    async fn accept_webauthn_block(
        controller: &mut Controller,
        key: &PrivateKey,
        chain_id: Id,
        account: &str,
    ) -> Result<(SignedBlock, usize), ChainError> {
        let mut mempool = Mempool::new();
        mempool.add_transaction(webauthn_newaccount(key, account, chain_id)?);
        let block = controller.build_block(&mut mempool).await?;
        let included = block.transactions.len();
        controller.accept_block(&block.id()?, &mut mempool)?;
        Ok((block, included))
    }

    fn webauthn_updateauth(
        private_key: &PrivateKey,
        chain_id: Id,
    ) -> Result<PackedTransaction, ChainError> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let point: [u8; 33] = p256::SecretKey::from_slice(&[7u8; 32])
            .unwrap()
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let authority = Authority::new(
            1,
            vec![KeyWeight::new(
                pulsevm_crypto::AuthorityPublicKey::WebAuthn {
                    point,
                    user_presence: 1,
                    rpid: "example.com".into(),
                },
                1,
            )],
            vec![],
            vec![],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                UPDATEAUTH_NAME,
                UpdateAuth {
                    account: PULSE_NAME,
                    permission: ACTIVE_NAME,
                    parent: Name::from_str("owner")?,
                    auth: authority,
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            )],
        )
        .sign(private_key, &chain_id)?;
        Ok(PackedTransaction::from_signed_transaction(trx)?)
    }

    // updateauth got the same WEBAUTHN_KEY check in the same change as newaccount,
    // so the previous release accepted a WebAuthn key there too. Same gate.
    #[tokio::test]
    async fn webauthn_updateauth_below_v4_is_accepted_and_at_v4_is_refused()
    -> Result<(), ChainError> {
        let dir = get_temp_dir();
        let (mut controller, key, chain_id) = open_test_controller(&dir, V4_AT_HEIGHT_3)?;

        // Height 2, below v4: the legacy behaviour keeps the key.
        let mut mempool = Mempool::new();
        mempool.add_transaction(webauthn_updateauth(&key, chain_id)?);
        let below = controller.build_block(&mut mempool).await?;
        assert_eq!(below.block_num(), 2);
        assert_eq!(below.transactions.len(), 1, "the legacy rule keeps the key");
        controller.accept_block(&below.id()?, &mut mempool)?;

        // Height 3 is v4: the same update is refused and dropped. Check the
        // refusal on a fresh chain too, so the first update's side effect on
        // pulse@active cannot be what rejects it.
        let fresh_dir = get_temp_dir();
        let (mut fresh, fresh_key, fresh_chain_id) =
            open_test_controller(&fresh_dir, V4_AT_HEIGHT_3)?;
        let (_, included) =
            accept_webauthn_block(&mut fresh, &fresh_key, fresh_chain_id, "filler").await?;
        assert_eq!(included, 1);
        let probe = webauthn_updateauth(&fresh_key, fresh_chain_id)?;
        let stamp = *fresh.last_accepted_block().timestamp();
        let Err(error) = fresh.push_transaction(&probe, &stamp, &BlockStatus::Building) else {
            panic!("admission accepted a WebAuthn updateauth at v4");
        };
        assert!(error.to_string().contains("WEBAUTHN_KEY"), "{error}");
        let mut pool = Mempool::new();
        pool.add_transaction(probe);
        let at_v4 = fresh.build_block(&mut pool).await?;
        assert_eq!(at_v4.block_num(), 3);
        assert_eq!(at_v4.transactions.len(), 0, "dropped at the first v4 block");
        Ok(())
    }

    #[tokio::test]
    async fn webauthn_newaccount_below_v4_is_accepted_by_admission_build_and_verify()
    -> Result<(), ChainError> {
        let producer_dir = get_temp_dir();
        let validator_dir = get_temp_dir();
        let (mut producer, key, chain_id) = open_test_controller(&producer_dir, V4_AT_HEIGHT_3)?;
        let (mut validator, _, _) = open_test_controller(&validator_dir, V4_AT_HEIGHT_3)?;

        // Advisory execution applies the rule for the height being built (2,
        // below v4) and rolls itself back.
        let probe = webauthn_newaccount(&key, "webauthnone", chain_id)?;
        let stamp = *producer.last_accepted_block().timestamp();
        producer.push_transaction(&probe, &stamp, &BlockStatus::Building)?;

        let mut mempool = Mempool::new();
        mempool.add_transaction(probe);
        let block = producer.build_block(&mut mempool).await?;
        assert_eq!(block.block_num(), 2);
        assert_eq!(block.transactions.len(), 1, "the legacy rule keeps the key");
        let mut validator_pool = Mempool::new();
        validator.verify_block(&block, &mut validator_pool).await?;
        producer.accept_block(&block.id()?, &mut mempool)?;
        validator.accept_block(&block.id()?, &mut validator_pool)?;
        assert_eq!(
            validator.database().arena_state_root(),
            producer.database().arena_state_root()
        );
        Ok(())
    }

    #[tokio::test]
    async fn webauthn_newaccount_at_v4_is_refused_by_admission_and_build() -> Result<(), ChainError>
    {
        let dir = get_temp_dir();
        let (mut controller, key, chain_id) = open_test_controller(&dir, V4_AT_HEIGHT_3)?;
        let (_, included) = accept_webauthn_block(&mut controller, &key, chain_id, "below").await?;
        assert_eq!(included, 1);

        let probe = webauthn_newaccount(&key, "atfour", chain_id)?;
        let stamp = *controller.last_accepted_block().timestamp();
        let Err(error) = controller.push_transaction(&probe, &stamp, &BlockStatus::Building) else {
            panic!("admission accepted a WebAuthn newaccount at v4");
        };
        assert!(error.to_string().contains("WEBAUTHN_KEY"), "{error}");

        let (block, included) =
            accept_webauthn_block(&mut controller, &key, chain_id, "atfour").await?;
        assert_eq!(block.block_num(), 3);
        assert_eq!(
            included, 0,
            "the transaction is dropped at the first v4 block"
        );
        assert!(
            !controller
                .database()
                .arena_account_exists(Name::from_str("atfour")?.as_u64())
        );
        Ok(())
    }

    // The case that motivated the gate: a validator on the previous release
    // (no rule, modelled by a chain with no upgrades) builds a block with the
    // key at the activation height. A v4 node must refuse it from that height
    // and not before.
    #[tokio::test]
    async fn a_block_from_a_release_without_the_rule_is_refused_only_from_v4()
    -> Result<(), ChainError> {
        let old_dir = get_temp_dir();
        let new_dir = get_temp_dir();
        let (mut old, key, chain_id) = open_test_controller(&old_dir, &[])?;
        let (mut new, _, _) = open_test_controller(&new_dir, V4_AT_HEIGHT_3)?;
        let mut new_pool = Mempool::new();

        let (below, included) = accept_webauthn_block(&mut old, &key, chain_id, "below").await?;
        assert_eq!(included, 1);
        new.verify_block(&below, &mut new_pool).await?;
        new.accept_block(&below.id()?, &mut new_pool)?;

        let (at_v4, included) = accept_webauthn_block(&mut old, &key, chain_id, "atfour").await?;
        assert_eq!((at_v4.block_num(), included), (3, 1));
        let error = new.verify_block(&at_v4, &mut new_pool).await.unwrap_err();
        assert!(error.to_string().contains("WEBAUTHN_KEY"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn webauthn_newaccount_is_accepted_at_v4_once_the_feature_is_active()
    -> Result<(), ChainError> {
        let dir = get_temp_dir();
        let (mut controller, key, chain_id) = open_test_controller(&dir, V4_AT_HEIGHT_3)?;
        controller
            .db
            .preactivate_protocol_feature(WEBAUTHN_KEY_FEATURE)?;
        let (block, _) = accept_webauthn_block(&mut controller, &key, chain_id, "below").await?;
        assert_eq!(block.block_num(), 2);
        assert!(
            controller
                .db
                .protocol_feature_activated(WEBAUTHN_KEY_FEATURE)
        );

        let (block, included) =
            accept_webauthn_block(&mut controller, &key, chain_id, "atfour").await?;
        assert_eq!((block.block_num(), included), (3, 1));
        assert!(
            controller
                .database()
                .arena_account_exists(Name::from_str("atfour")?.as_u64())
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_webauthn_rule_survives_a_restart_across_the_activation_height()
    -> Result<(), ChainError> {
        let dir = get_temp_dir();
        let (mut controller, key, chain_id) = open_test_controller(&dir, V4_AT_HEIGHT_3)?;
        accept_webauthn_block(&mut controller, &key, chain_id, "below").await?;
        controller.shutdown()?;
        drop(controller);

        let (mut reopened, _, _) = open_test_controller(&dir, V4_AT_HEIGHT_3)?;
        assert!(
            reopened
                .database()
                .arena_account_exists(Name::from_str("below")?.as_u64())
        );
        let (_, included) = accept_webauthn_block(&mut reopened, &key, chain_id, "atfour").await?;
        assert_eq!(included, 0, "still refused from v4 after the restart");
        Ok(())
    }

    // Nothing changes for a chain whose schedule never reaches v4.
    #[tokio::test]
    async fn a_chain_scheduled_only_to_v3_keeps_accepting_webauthn_newaccount()
    -> Result<(), ChainError> {
        let dir = get_temp_dir();
        let upgrades = br#"{"protocol_upgrades":[{"protocol_version":3,"activation_height":2}]}"#;
        let (mut controller, key, chain_id) = open_test_controller(&dir, upgrades)?;
        for (i, name) in ["firstone", "secondone", "thirdone"]
            .into_iter()
            .enumerate()
        {
            let (_, included) =
                accept_webauthn_block(&mut controller, &key, chain_id, name).await?;
            assert_eq!(included, 1, "block {} under v3", i + 2);
        }
        Ok(())
    }

    // Verifying a second block on top of a still-pending first block reuses the
    // first block's execution. Accepting the first must then unwind the child so
    // SHiP packs the first block's own undo record, and accepting the cached child
    // re-executes it on the newly accepted base.
    #[tokio::test]
    async fn test_accept_unwinds_pending_descendants_before_packing_ship_delta()
    -> Result<(), ChainError> {
        // Producer builds two chained blocks (b3 on top of the still-pending b2).
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("aaa")?,
            chain_id,
        )?);
        let b2 = producer.build_block(&mut p_mempool).await?;
        producer.set_preferred_id(b2.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("bbb")?,
            chain_id,
        )?);
        let b3 = producer.build_block(&mut p_mempool).await?;
        assert_eq!(b3.previous_id(), &b2.id()?);

        // A reference validator accepts each block without a pending descendant;
        // its SHiP payloads are the expected per-block deltas.
        let (mut reference, _pk, _cid, _r_temp) = init_test_controller()?;
        let mut r_mempool = Mempool::new();
        reference.verify_block(&b2, &mut r_mempool).await?;
        reference.accept_block(&b2.id()?, &mut r_mempool)?;
        let expected_b2_delta = reference.chain_state_log().unwrap().read_block(2).unwrap();

        // This validator verifies both before accepting either.
        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();

        validator.verify_block(&b2, &mut v_mempool).await?;
        assert_eq!(validator.pending_chain.len(), 1);
        assert_eq!(validator.blocks_executed, 1);

        validator.verify_block(&b3, &mut v_mempool).await?;
        assert_eq!(validator.pending_chain.len(), 2);
        // b2 was NOT re-executed to establish b3's parent state — only b3 ran.
        // The old replay-from-last-accepted behavior would have made this 3.
        assert_eq!(validator.blocks_executed, 2);

        validator.accept_block(&b2.id()?, &mut v_mempool)?;
        assert!(validator.pending_chain.is_empty());
        assert!(
            !validator
                .database()
                .arena_account_exists(Name::from_str("bbb")?.as_u64()),
            "accepting b2 left its speculative child state materialized"
        );
        assert_eq!(
            validator.chain_state_log().unwrap().read_block(2).unwrap(),
            expected_b2_delta,
            "b2 SHiP payload included its pending child's state"
        );

        reference.verify_block(&b3, &mut r_mempool).await?;
        reference.accept_block(&b3.id()?, &mut r_mempool)?;
        let expected_b3_delta = reference.chain_state_log().unwrap().read_block(3).unwrap();

        validator.accept_block(&b3.id()?, &mut v_mempool)?;
        assert!(validator.pending_chain.is_empty());

        // b2 reused its retained execution; cached b3 ran once more only because
        // accepting b2 had to unwind it before reading b2's top undo session.
        assert_eq!(validator.blocks_executed, 3);
        assert_eq!(validator.last_accepted_block_id, b3.id()?);
        assert_eq!(validator.last_accepted_block().block_num(), 3);
        assert_eq!(
            validator.chain_state_log().unwrap().read_block(3).unwrap(),
            expected_b3_delta,
            "fallback acceptance produced a different b3 SHiP delta"
        );

        // Both accounts are present in committed state.
        let db = validator.database();
        assert!(db.arena_account_exists(Name::from_str("aaa")?.as_u64()));
        assert!(db.arena_account_exists(Name::from_str("bbb")?.as_u64()));

        Ok(())
    }

    #[tokio::test]
    async fn test_accept_log_failures_roll_back_state_logs_arena_and_mempool()
    -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let mut mempool = Mempool::new();
        let account = Name::from_str("logrollback")?;
        let transaction = create_account(&private_key, account, chain_id)?;
        let transaction_id = *transaction.id();
        mempool.add_transaction(transaction.clone());

        let accepted_id_before = controller.last_accepted_block_id;
        let revision_before = controller.db.revision();
        let arena_root_before = controller.db.arena_state_root();
        let block_range_before = controller.block_log()?.range();
        let trace_range_before = controller.trace_log().unwrap().range();
        let state_range_before = controller.chain_state_log().unwrap().range();

        let block = controller.build_block(&mut mempool).await?;
        let block_id = block.id()?;
        // Build consumed it; put it back to prove failed accept does not perform
        // the externally visible mempool removal.
        assert!(mempool.add_transaction(transaction));

        // Block-log is published last as the restart commit marker, so this
        // failure rolls back both already-written SHiP logs as well.
        controller.block_log()?.fail_next_append_after_log_sync();
        let block_log_error = controller
            .accept_block(&block_id, &mut mempool)
            .unwrap_err();
        assert!(!block_log_error.is_fatal_consistency());
        assert!(block_log_error.to_string().contains("block log"));
        assert_eq!(controller.last_accepted_block_id, accepted_id_before);
        assert_eq!(controller.db.revision(), revision_before);
        assert_eq!(controller.db.arena_state_root(), arena_root_before);
        assert_eq!(controller.block_log()?.range(), block_range_before);
        assert_eq!(controller.trace_log().unwrap().range(), trace_range_before);
        assert_eq!(
            controller.chain_state_log().unwrap().range(),
            state_range_before
        );
        assert!(controller.pending_chain.is_empty());
        assert!(controller.verified_blocks.contains_key(&block_id));
        assert!(mempool.contains(&transaction_id));
        assert!(!controller.database().arena_account_exists(account.as_u64()));

        // The retry uses fallback execution. Fail its chain-state append after
        // the trace append, exercising an intermediate cross-log rollback too.
        controller.chain_state_log().unwrap().fail_next_append();
        let chain_state_error = controller
            .accept_block(&block_id, &mut mempool)
            .unwrap_err();
        assert!(!chain_state_error.is_fatal_consistency());
        assert!(chain_state_error.to_string().contains("chain state log"));
        assert_eq!(controller.last_accepted_block_id, accepted_id_before);
        assert_eq!(controller.db.revision(), revision_before);
        assert_eq!(controller.db.arena_state_root(), arena_root_before);
        assert_eq!(controller.block_log()?.range(), block_range_before);
        assert_eq!(controller.trace_log().unwrap().range(), trace_range_before);
        assert_eq!(
            controller.chain_state_log().unwrap().range(),
            state_range_before
        );
        assert!(mempool.contains(&transaction_id));
        assert!(!controller.database().arena_account_exists(account.as_u64()));

        controller.accept_block(&block_id, &mut mempool)?;
        assert_eq!(controller.last_accepted_block_id, block_id);
        assert!(!mempool.contains(&transaction_id));
        assert!(controller.database().arena_account_exists(account.as_u64()));
        #[cfg(feature = "arena-shadow")]
        assert!(controller.database().arena_account_exists(account.as_u64()));
        assert_eq!(controller.block_log()?.range().unwrap().1, 2);
        assert_eq!(controller.trace_log().unwrap().range().unwrap().1, 2);
        assert_eq!(controller.chain_state_log().unwrap().range().unwrap().1, 2);

        Ok(())
    }

    #[tokio::test]
    async fn test_accept_can_omit_derived_state_history_for_migration() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        {
            // A replay job: state history off and the replay opt-in on.
            let config = controller
                .node_config
                .as_mut()
                .expect("test controller is initialized");
            config.state_history_enabled = false;
            config.allow_replay_recovery = true;
        }

        let trace_range_before = controller.trace_log().unwrap().range();
        let state_range_before = controller.chain_state_log().unwrap().range();
        let block_syncs_before = controller.block_log()?.data_sync_count();
        let trace_syncs_before = controller.trace_log().unwrap().data_sync_count();
        let state_syncs_before = controller.chain_state_log().unwrap().data_sync_count();
        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("migration")?,
            chain_id,
        )?);
        let block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;

        assert_eq!(controller.last_accepted_block().block_num(), 2);
        assert_eq!(controller.block_log()?.range().unwrap().1, 2);
        assert_eq!(controller.trace_log().unwrap().range(), trace_range_before);
        assert_eq!(
            controller.chain_state_log().unwrap().range(),
            state_range_before
        );
        assert_eq!(
            controller.block_log()?.data_sync_count(),
            block_syncs_before,
            "migration accept must defer the block-log durability barrier"
        );

        controller.sync_accepted_logs()?;
        assert_eq!(
            controller.block_log()?.data_sync_count(),
            block_syncs_before + 1
        );
        assert_eq!(
            controller.trace_log().unwrap().data_sync_count(),
            trace_syncs_before + 1
        );
        assert_eq!(
            controller.chain_state_log().unwrap().data_sync_count(),
            state_syncs_before + 1
        );
        Ok(())
    }

    #[tokio::test]
    async fn migration_authenticator_recovers_signature_ahead_of_execution()
    -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _producer_temp) = init_test_controller()?;
        let (mut verifier, _private_key, _chain_id, _verifier_temp) = init_test_controller()?;
        assert!(verifier.migration_block_authenticator().is_err());
        verifier
            .node_config
            .as_mut()
            .expect("test controller is initialized")
            .state_history_enabled = false;

        let mut authenticator = verifier.migration_block_authenticator()?;
        let mut tampered_authenticator = verifier.migration_block_authenticator()?;
        let mut producer_mempool = Mempool::new();
        producer_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("pipeline")?,
            chain_id,
        )?);
        let block = producer.build_block(&mut producer_mempool).await?;
        let mut tampered = tampered_authenticator.authenticate(block.clone())?;
        tampered.signer = PrivateKey::random().get_public_key();
        let mut verifier_mempool = Mempool::new();
        let error = verifier
            .verify_authenticated_migration_block(&tampered, &mut verifier_mempool)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("block signature recovered"));
        assert_eq!(verifier.blocks_executed, 0);

        let authenticated = authenticator.authenticate(block)?;
        let block_id = authenticated.block().id()?;

        verifier
            .verify_authenticated_migration_block(&authenticated, &mut verifier_mempool)
            .await?;
        verifier.accept_block(&block_id, &mut verifier_mempool)?;
        assert_eq!(verifier.last_accepted_block_id, block_id);
        assert_eq!(verifier.blocks_executed, 1);
        Ok(())
    }

    #[tokio::test]
    async fn opted_in_replay_rewinds_all_log_tails_after_last_durable_checkpoint()
    -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let genesis_bytes = generate_genesis(&private_key);
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "state_history_enabled": true,
            "allow_replay_recovery": true,
        })
        .to_string()
        .into_bytes();
        let temp = get_temp_dir();
        let db_path = temp.path().to_str().unwrap();

        let mut controller = Controller::new();
        controller.initialize(&chain_id, &config_bytes, &genesis_bytes, db_path)?;
        let mut mempool = Mempool::new();

        let durable_account = Name::from_str("durable")?;
        mempool.add_transaction(create_account(&private_key, durable_account, chain_id)?);
        let durable_block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&durable_block.id()?, &mut mempool)?;
        controller.sync_accepted_logs()?;
        controller.database().close()?;
        assert_eq!(controller.database().revision(), 2);

        let orphan_account = Name::from_str("orphan")?;
        mempool.add_transaction(create_account(&private_key, orphan_account, chain_id)?);
        let orphan_block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&orphan_block.id()?, &mut mempool)?;
        assert_eq!(controller.database().revision(), 3);
        assert_eq!(controller.block_log()?.range().unwrap().1, 3);
        assert_eq!(controller.trace_log().unwrap().range().unwrap().1, 3);
        assert_eq!(controller.chain_state_log().unwrap().range().unwrap().1, 3);
        drop(controller);
        // A replay job's data directory has a checkpoint but no usable
        // write-ahead log (a directory from before the log existed).
        remove_arena_wal(db_path);

        let mut reopened = Controller::new();
        reopened.initialize(&chain_id, &config_bytes, &genesis_bytes, db_path)?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        assert_eq!(reopened.database().revision(), 2);
        assert_eq!(reopened.block_log()?.range().unwrap().1, 2);
        assert_eq!(reopened.trace_log().unwrap().range().unwrap().1, 2);
        assert_eq!(reopened.chain_state_log().unwrap().range().unwrap().1, 2);
        assert!(
            reopened
                .database()
                .arena_account_exists(durable_account.as_u64())
        );
        assert!(
            !reopened
                .database()
                .arena_account_exists(orphan_account.as_u64())
        );
        drop(reopened);

        let mut already_recovered = Controller::new();
        already_recovered.initialize(&chain_id, &config_bytes, &genesis_bytes, db_path)?;
        assert_eq!(already_recovered.last_accepted_block().block_num(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn replay_recovery_remains_opt_in_for_state_history_nodes() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let genesis_bytes = generate_genesis(&private_key);
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "state_history_enabled": true,
        })
        .to_string()
        .into_bytes();
        let temp = get_temp_dir();
        let db_path = temp.path().to_str().unwrap();

        let mut controller = Controller::new();
        controller.initialize(&chain_id, &config_bytes, &genesis_bytes, db_path)?;
        let mut mempool = Mempool::new();

        let durable_account = Name::from_str("durable")?;
        mempool.add_transaction(create_account(&private_key, durable_account, chain_id)?);
        let durable_block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&durable_block.id()?, &mut mempool)?;
        controller.sync_accepted_logs()?;
        controller.database().close()?;

        let orphan_account = Name::from_str("orphan")?;
        mempool.add_transaction(create_account(&private_key, orphan_account, chain_id)?);
        let orphan_block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&orphan_block.id()?, &mut mempool)?;
        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("orphantwo")?,
            chain_id,
        )?);
        let second_orphan = controller.build_block(&mut mempool).await?;
        controller.accept_block(&second_orphan.id()?, &mut mempool)?;
        drop(controller);
        // No usable log: a directory from before the write-ahead log existed,
        // or one whose log was lost. More than the one-block crash window is
        // then a real mismatch, and it stays opt-in to rewind.
        remove_arena_wal(db_path);

        let mut reopened = Controller::new();
        let error = reopened
            .initialize(&chain_id, &config_bytes, &genesis_bytes, db_path)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("database revision 2 does not match block log end 4")
        );
        Ok(())
    }

    fn remove_arena_wal(db_path: &str) {
        let wal = std::path::Path::new(db_path).join("arena_wal.bin");
        match std::fs::remove_file(&wal) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("remove {}: {error}", wal.display()),
        }
    }

    /// The byte offset where each complete frame of a write-ahead log ends.
    fn wal_frame_ends(db_path: &str) -> Vec<usize> {
        let data = std::fs::read(std::path::Path::new(db_path).join("arena_wal.bin"))
            .expect("the log exists");
        // A 40-byte header (8 of format, 32 of key), then [length][payload][32-byte
        // checksum] per record.
        let (mut ends, mut at) = (Vec::new(), 40usize);
        while at + 8 <= data.len() {
            let len = u64::from_le_bytes(data[at..at + 8].try_into().unwrap()) as usize;
            at += 8 + len + 32;
            ends.push(at);
        }
        ends
    }

    struct CrashChain {
        chain_id: Id,
        private_key: PrivateKey,
        genesis: Vec<u8>,
        config: Vec<u8>,
        /// Keeps a scratch directory alive; `None` when pointed at one.
        _temp: Option<TempDir>,
        dir: String,
    }

    impl CrashChain {
        fn new(extra_config: serde_json::Value) -> Result<Self, ChainError> {
            let temp = get_temp_dir();
            let dir = temp.path().to_str().unwrap().to_string();
            Self::build(extra_config, Some(temp), dir)
        }

        /// The same chain over a directory some other process also uses.
        fn at(dir: &str) -> Result<Self, ChainError> {
            Self::build(json!({}), None, dir.to_string())
        }

        fn build(
            extra_config: serde_json::Value,
            temp: Option<TempDir>,
            dir: String,
        ) -> Result<Self, ChainError> {
            let chain_id =
                Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                    .unwrap();
            let private_key =
                PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
            let mut config = json!({
                "producer_name": "pulse",
                "producer_key": private_key.to_string(),
                "state_history_enabled": true,
            });
            config
                .as_object_mut()
                .unwrap()
                .extend(extra_config.as_object().unwrap().clone());
            Ok(Self {
                chain_id,
                genesis: generate_genesis(&private_key),
                private_key,
                config: config.to_string().into_bytes(),
                _temp: temp,
                dir,
            })
        }

        fn path(&self) -> &str {
            &self.dir
        }

        fn open(&self) -> Result<Controller, ChainError> {
            let mut controller = Controller::new();
            controller.initialize(&self.chain_id, &self.config, &self.genesis, self.path())?;
            Ok(controller)
        }

        /// Accept one block that creates `name`.
        async fn accept(&self, controller: &mut Controller, name: &str) -> Result<(), ChainError> {
            let mut mempool = Mempool::new();
            mempool.add_transaction(create_account(
                &self.private_key,
                Name::from_str(name)?,
                self.chain_id,
            )?);
            let block = controller.build_block(&mut mempool).await?;
            controller.accept_block(&block.id()?, &mut mempool)
        }
    }

    // The failure Paul saw on the box: a node killed after the cut refused to
    // start because the arena on disk was still at the restore revision while
    // the block log had moved on. The arena used to reach disk only on a clean
    // shutdown.
    #[tokio::test]
    async fn a_killed_node_restarts_at_its_last_accepted_block() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["first", "second", "third"] {
            chain.accept(&mut controller, name).await?;
        }
        let root = controller.database().arena_state_root();
        // No close(): this is what kill -9 leaves behind.
        drop(controller);

        let mut reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 4);
        assert_eq!(reopened.database().revision(), 4);
        assert_eq!(reopened.block_log()?.range().unwrap().1, 4);
        assert_eq!(reopened.database().arena_state_root(), root);
        for name in ["first", "second", "third"] {
            assert!(
                reopened
                    .database()
                    .arena_account_exists(Name::from_str(name)?.as_u64()),
                "{name} must survive the kill"
            );
        }
        // The recovered node is a working node: it takes the next block.
        chain.accept(&mut reopened, "fourth").await?;
        assert_eq!(reopened.last_accepted_block().block_num(), 5);
        Ok(())
    }

    // Paul's round-13 image: a power cut leaves zeros after the end of the trace,
    // chain-state or block log (the file was extended, the data never landed). On
    // a real node the logs are opened with magic 0, which a zero header matches, so
    // the zeros used to be read as entries for block 0 and the node refused to
    // start ("missed a block in trace_log.log recovery is not contiguous at block
    // 0"). This uses the node's own open path, not a fixture magic.
    #[tokio::test]
    async fn zero_tails_on_the_three_history_logs_do_not_stop_a_node() -> Result<(), ChainError> {
        for zeros in [40usize, 48, 581, 4096] {
            for log_name in ["trace_log", "chain_state_log", "block_log"] {
                let chain = CrashChain::new(json!({}))?;
                let mut controller = chain.open()?;
                for name in ["first", "second", "third"] {
                    chain.accept(&mut controller, name).await?;
                }
                let root = controller.database().arena_state_root();
                drop(controller);

                let path = std::path::Path::new(chain.path()).join(format!("{log_name}.log"));
                let good_len = std::fs::metadata(&path).unwrap().len();
                {
                    use std::io::Write;
                    let mut file = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap();
                    file.write_all(&vec![0u8; zeros]).unwrap();
                }

                let mut reopened = chain.open().map_err(|error| {
                    ChainError::InternalError(format!(
                        "{zeros} zero bytes on {log_name} stopped the node: {error}"
                    ))
                })?;
                assert_eq!(
                    reopened.last_accepted_block().block_num(),
                    4,
                    "{log_name} {zeros}"
                );
                assert_eq!(
                    reopened.database().arena_state_root(),
                    root,
                    "{log_name} {zeros}: same state"
                );
                assert_eq!(
                    std::fs::metadata(&path).unwrap().len(),
                    good_len,
                    "{log_name} {zeros}: the zeros are cut off"
                );
                // The node carries on, and its history stays contiguous.
                chain.accept(&mut reopened, "fourth").await?;
                assert_eq!(
                    reopened.last_accepted_block().block_num(),
                    5,
                    "{log_name} {zeros}"
                );
            }
        }
        Ok(())
    }

    // A node cut during a state-sync install restarts with the marker in its
    // directory. It used to refuse ("wipe and resync this node before restarting")
    // and the host logged `error creating chain`. Now it moves its own data aside
    // and starts fresh, keeping the old files, and is a working node.
    #[tokio::test]
    async fn a_node_cut_during_a_state_sync_install_starts_over_by_itself() -> Result<(), ChainError>
    {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["first", "second", "third"] {
            chain.accept(&mut controller, name).await?;
        }
        let tip = controller.last_accepted_block().id()?;
        controller.begin_state_sync_install(4, &tip)?;
        // No clean stop: the cut.
        drop(controller);
        let dir = std::path::Path::new(chain.path());
        assert!(dir.join(STATE_SYNC_INSTALL_MARKER_FILE).exists());

        let mut reopened = chain.open().map_err(|error| {
            ChainError::InternalError(format!("the node did not recover by itself: {error}"))
        })?;
        assert_eq!(
            reopened.last_accepted_block().block_num(),
            1,
            "a fresh node, to be synced again"
        );
        assert!(!dir.join(STATE_SYNC_INSTALL_MARKER_FILE).exists());
        let kept: Vec<_> = std::fs::read_dir(dir.join("state_sync_abandoned"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(kept.len(), 1, "the old data is kept, not deleted");
        assert!(
            kept[0].path().join(STATE_SYNC_INSTALL_MARKER_FILE).exists(),
            "and it is the interrupted install's directory"
        );
        // It is a working node: it takes blocks.
        chain.accept(&mut reopened, "fresh").await?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_missing_checkpoint_with_old_logs_is_quarantined_and_boots_fresh()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "oldstate").await?;
        let expected_old_tip = controller.last_accepted_block().block_num();
        drop(controller);

        let dir = std::path::Path::new(chain.path());
        std::fs::remove_file(Database::arena_state_file(dir))
            .map_err(|error| ChainError::InternalError(error.to_string()))?;
        let mut reopened = chain.open().map_err(|error| {
            ChainError::InternalError(format!(
                "a missing Arena checkpoint with a block log should quarantine and restart fresh: {error}"
            ))
        })?;
        assert_eq!(reopened.last_accepted_block().block_num(), 1);
        assert_eq!(reopened.block_log()?.range().unwrap(), (1, 1));

        let entries: Vec<_> = std::fs::read_dir(dir.join("state_sync_abandoned"))
            .map_err(|error| ChainError::InternalError(error.to_string()))?
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].path().join("block_log.log").exists());
        assert!(
            entries[0]
                .path()
                .join(MISSING_CHECKPOINT_MARKER_FILE)
                .exists()
        );
        assert!(expected_old_tip > 1);
        chain.accept(&mut reopened, "fresh").await?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_missing_checkpoint_quarantine_finishes_on_restart()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "oldstate").await?;
        drop(controller);
        let dir = std::path::Path::new(chain.path());
        std::fs::remove_file(Database::arena_state_file(dir))
            .map_err(|error| ChainError::InternalError(error.to_string()))?;

        let interrupted = Controller::quarantine_abandoned_state_sync_inner(chain.path(), Some(2));
        assert!(interrupted.is_err(), "simulate a cut during quarantine");
        assert!(dir.join(MISSING_CHECKPOINT_MARKER_FILE).exists());

        let reopened = chain.open().map_err(|error| {
            ChainError::InternalError(format!(
                "restart did not finish a missing-checkpoint quarantine: {error}"
            ))
        })?;
        assert_eq!(reopened.last_accepted_block().block_num(), 1);
        assert!(!dir.join(MISSING_CHECKPOINT_MARKER_FILE).exists());
        assert!(reopened.block_log()?.range().is_some());
        Ok(())
    }

    // The quarantine moves files one at a time. A kill part-way must leave the
    // marker in place so the next start finishes the job: with the marker moved
    // first, the directory was left half-emptied and refused with no recovery.
    #[tokio::test]
    async fn a_kill_in_the_middle_of_the_quarantine_is_finished_by_the_next_start()
    -> Result<(), ChainError> {
        for kill_after in 0..6 {
            let chain = CrashChain::new(json!({}))?;
            let mut controller = chain.open()?;
            for name in ["one", "two"] {
                chain.accept(&mut controller, name).await?;
            }
            let tip = controller.last_accepted_block().id()?;
            controller.begin_state_sync_install(3, &tip)?;
            drop(controller);
            let dir = std::path::Path::new(chain.path());

            let killed =
                Controller::quarantine_abandoned_state_sync_inner(chain.path(), Some(kill_after));
            assert!(
                killed.is_err(),
                "the simulated kill after {kill_after} files"
            );
            assert!(
                dir.join(STATE_SYNC_INSTALL_MARKER_FILE).exists(),
                "the marker is still there after {kill_after} files moved, so a restart knows"
            );

            let mut reopened = chain.open().map_err(|error| {
                ChainError::InternalError(format!(
                    "a kill after {kill_after} files left a directory the node refuses: {error}"
                ))
            })?;
            assert_eq!(
                reopened.last_accepted_block().block_num(),
                1,
                "{kill_after}"
            );
            assert!(
                !dir.join(STATE_SYNC_INSTALL_MARKER_FILE).exists(),
                "{kill_after}"
            );
            chain.accept(&mut reopened, "fresh").await?;
        }
        Ok(())
    }

    // A system contract that implements onblock gets one more trace entry per
    // block than it has transactions (onblock heads it). Paul's rehearsal
    // report found SHiP sequences had "one gap per block (the missing
    // onblock)": run_onblock computed the receipt digests for the action
    // merkle but never kept the TransactionTrace docode produces, so onblock
    // never reached trace_log. Confirms it is now recorded, named and
    // addressed correctly, and that the corresponding tail check on restart
    // (which must now expect one extra entry) still passes.
    #[tokio::test]
    async fn onblock_gets_its_own_trace_entry_when_the_system_contract_implements_it()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        let mut mempool = Mempool::new();
        // Dispatches every action as a no-op, so onblock never hits "unknown
        // action" the way a bare genesis system account does.
        let noop = r#"
            (module
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)))
            "#;
        mempool.add_transaction(set_code(
            &chain.private_key,
            PULSE_NAME,
            wat::parse_str(noop).expect("valid noop contract"),
            chain.chain_id,
        )?);
        let deployment = controller.build_block(&mut mempool).await?;
        controller.accept_block(&deployment.id()?, &mut mempool)?;
        controller.set_preferred_id(deployment.id()?);

        // onblock now dispatches into the deployed contract, alongside one
        // ordinary transaction: proves both the count (two entries, not one)
        // and the ordering (onblock first).
        mempool.add_transaction(create_account(
            &chain.private_key,
            Name::from_str("carol")?,
            chain.chain_id,
        )?);
        let mixed = controller.build_block(&mut mempool).await?;
        let mixed_num = mixed.block_num();
        assert_eq!(mixed.transactions.len(), 1);
        controller.accept_block(&mixed.id()?, &mut mempool)?;

        let system = controller.database().system_accounts().system;
        let bytes = controller
            .trace_log()
            .unwrap()
            .read_block(mixed_num)
            .unwrap();
        let mut pos = 0;
        let mixed_traces = Vec::<TransactionTrace>::read(&bytes, &mut pos).unwrap();
        assert_eq!(mixed_traces.len(), 2);
        assert_eq!(mixed_traces[0].action_traces.len(), 1);
        assert_eq!(mixed_traces[0].action_traces[0].act.account, system);
        assert_eq!(mixed_traces[0].action_traces[0].act.name, ONBLOCK_NAME);
        assert_ne!(mixed_traces[1].action_traces[0].act.name, ONBLOCK_NAME);

        drop(controller);
        // The startup tail check must accept the onblock-plus-ordinary shape,
        // having just computed the exact same counts as above from the
        // persisted log.
        chain.open()?;
        Ok(())
    }

    // A system contract's onblock may notify another account (or send inline
    // actions), and then the implicit transaction has several action traces: the
    // onblock itself, then one per notification. The restart check used to demand
    // exactly one, so a clean restart of a history node refused its own log while
    // the chain kept accepting blocks.
    #[tokio::test]
    async fn an_onblock_that_notifies_another_account_restarts_cleanly() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        let mut mempool = Mempool::new();
        let carol = Name::from_str("carol")?;
        mempool.add_transaction(create_account(&chain.private_key, carol, chain.chain_id)?);
        let account_block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&account_block.id()?, &mut mempool)?;
        controller.set_preferred_id(account_block.id()?);

        let notifier = format!(
            r#"(module
                (import "env" "require_recipient" (func $notify (param i64)))
                (memory (export "memory") 1)
                (func (export "apply") (param i64 i64 i64)
                    (call $notify (i64.const {}))))"#,
            carol.as_u64() as i64
        );
        mempool.add_transaction(set_code(
            &chain.private_key,
            PULSE_NAME,
            wat::parse_str(notifier).expect("valid notifier contract"),
            chain.chain_id,
        )?);
        let deployment = controller.build_block(&mut mempool).await?;
        controller.accept_block(&deployment.id()?, &mut mempool)?;
        controller.set_preferred_id(deployment.id()?);

        // From here every block's onblock notifies carol, beside one ordinary
        // transaction.
        mempool.add_transaction(create_account(
            &chain.private_key,
            Name::from_str("dave")?,
            chain.chain_id,
        )?);
        let block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;

        let bytes = controller
            .trace_log()
            .unwrap()
            .read_block(block.block_num())
            .unwrap();
        let mut pos = 0;
        let traces = Vec::<TransactionTrace>::read(&bytes, &mut pos).unwrap();
        let onblock = &traces[0];
        assert_eq!(
            onblock.action_traces.len(),
            2,
            "onblock plus its notification"
        );
        assert_eq!(onblock.action_traces[1].receiver, carol);
        drop(controller);

        chain.open()?;
        Ok(())
    }

    fn onblock_action_trace(
        system: Name,
        receiver: Name,
        ordinal: u32,
        creator: u32,
        height: u32,
        trx_id: Id,
    ) -> crate::chain::transaction::ActionTrace {
        let act = Action::new(system, ONBLOCK_NAME, vec![], vec![]);
        crate::chain::transaction::ActionTrace::new(
            trx_id,
            height,
            BlockTimestamp::new(1),
            act,
            receiver,
            false,
            ordinal,
            creator,
            0,
            CanonicalMap::default(),
        )
    }

    #[test]
    fn onblock_trace_shape_accepts_notifications_and_refuses_the_malformed() {
        let system = Name::from_str("pulse").unwrap();
        let carol = Name::from_str("carol").unwrap();
        let id = Id::new([7; 32]);
        let at = |receiver, ordinal, creator| {
            onblock_action_trace(system, receiver, ordinal, creator, 9, id)
        };
        let trace_of = |action_traces| {
            let mut trace = TransactionTrace::default();
            trace.id = id;
            trace.block_num = 9;
            trace.action_traces = action_traces;
            trace
        };
        let ok = |trace: &TransactionTrace| onblock_trace_is_well_formed(trace, 9, system);

        assert!(ok(&trace_of(vec![at(system, 1, 0)])), "the plain shape");
        assert!(
            ok(&trace_of(vec![
                at(system, 1, 0),
                at(carol, 2, 1),
                at(carol, 3, 1)
            ])),
            "notifications"
        );
        assert!(!ok(&trace_of(vec![])), "no action at all");
        assert!(
            !ok(&trace_of(vec![at(carol, 1, 0)])),
            "first action not the system's"
        );
        assert!(
            !ok(&trace_of(vec![at(system, 1, 0), at(carol, 2, 0)])),
            "a second root action"
        );
        assert!(
            !ok(&trace_of(vec![at(system, 1, 0), at(carol, 3, 1)])),
            "ordinals must run 1, 2, 3"
        );
        assert!(
            !ok(&trace_of(vec![at(system, 1, 0), at(carol, 2, 2)])),
            "an action cannot be its own creator"
        );
        assert!(
            !ok(&trace_of(vec![at(system, 1, 0), at(carol, 2, 5)])),
            "creator must be an earlier action"
        );
        let mut foreign = trace_of(vec![at(system, 1, 0)]);
        foreign.block_num = 8;
        assert!(!ok(&foreign), "wrong block");
        let mut other_trx = trace_of(vec![at(system, 1, 0), at(carol, 2, 1)]);
        other_trx.action_traces[1].trx_id = Id::new([8; 32]);
        assert!(!ok(&other_trx), "an action from another transaction");
    }

    #[tokio::test]
    async fn an_in_place_zeroed_trace_entry_is_refused_on_restart() -> Result<(), ChainError> {
        use std::io::{
            Read as _,
            Seek,
            SeekFrom,
            Write,
        };

        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "tracecheck").await?;
        drop(controller);

        let path = Path::new(chain.path()).join("trace_log.log");
        let mut header = [0u8; 48];
        let mut file =
            fs::File::open(&path).map_err(|error| ChainError::InternalError(error.to_string()))?;
        file.read_exact(&mut header)
            .map_err(|error| ChainError::InternalError(error.to_string()))?;
        let payload_len = u64::from_le_bytes(header[40..48].try_into().unwrap()) as usize;
        drop(file);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|error| ChainError::InternalError(error.to_string()))?;
        file.seek(SeekFrom::Start(48))
            .and_then(|_| file.write_all(&vec![0u8; payload_len]))
            .and_then(|_| file.sync_all())
            .map_err(|error| ChainError::InternalError(error.to_string()))?;

        match chain.open() {
            Err(error) => assert!(
                error.to_string().contains("trace log entry at block 2"),
                "unexpected diagnostic: {error}"
            ),
            Ok(_) => panic!("a zeroed in-place trace entry must not be served"),
        }
        Ok(())
    }

    // Mirrors an_in_place_zeroed_trace_entry_is_refused_on_restart: the same
    // physical log framing and the same failure mode (an intact header over a
    // zeroed payload), but on chain_state_log.log, which Paul's rehearsal
    // report found was "kept silently" where the trace log was already
    // refused.
    #[tokio::test]
    async fn an_in_place_zeroed_chain_state_entry_is_refused_on_restart() -> Result<(), ChainError>
    {
        use std::io::{
            Read as _,
            Seek,
            SeekFrom,
            Write,
        };

        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "statecheck").await?;
        drop(controller);

        let path = Path::new(chain.path()).join("chain_state_log.log");
        let mut header = [0u8; 48];
        let mut file =
            fs::File::open(&path).map_err(|error| ChainError::InternalError(error.to_string()))?;
        file.read_exact(&mut header)
            .map_err(|error| ChainError::InternalError(error.to_string()))?;
        let payload_len = u64::from_le_bytes(header[40..48].try_into().unwrap()) as usize;
        drop(file);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|error| ChainError::InternalError(error.to_string()))?;
        file.seek(SeekFrom::Start(48))
            .and_then(|_| file.write_all(&vec![0u8; payload_len]))
            .and_then(|_| file.sync_all())
            .map_err(|error| ChainError::InternalError(error.to_string()))?;

        match chain.open() {
            Err(error) => assert!(
                error
                    .to_string()
                    .contains("chain state log entry at block 2"),
                "unexpected diagnostic: {error}"
            ),
            Ok(_) => panic!("a zeroed in-place chain-state entry must not be served"),
        }
        Ok(())
    }

    /// Run a node for three accepted blocks, then damage 8 bytes of its
    /// chain-state log and return the data directory. `at` picks the 8 bytes
    /// within one entry: an offset into the entry (header included), or `None`
    /// for the last 8 bytes of its payload. `entry` is the index of the entry.
    async fn chain_state_log_with_damage(
        entry: usize,
        at: Option<usize>,
        flip: bool,
    ) -> Result<CrashChain, ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["aa", "bb", "cc"] {
            chain.accept(&mut controller, name).await?;
        }
        drop(controller);
        let path = Path::new(chain.path()).join("chain_state_log.log");
        let mut bytes = fs::read(&path).unwrap();
        let mut starts = vec![];
        let mut pos = 0usize;
        while pos + 48 <= bytes.len() {
            starts.push(pos);
            let size = u64::from_le_bytes(bytes[pos + 40..pos + 48].try_into().unwrap()) as usize;
            pos += 48 + size;
        }
        let start = starts[entry];
        let size = u64::from_le_bytes(bytes[start + 40..start + 48].try_into().unwrap()) as usize;
        let from = start + at.unwrap_or(48 + size - 8);
        for byte in &mut bytes[from..from + 8] {
            *byte = if flip { *byte ^ 0xff } else { 0 };
        }
        fs::write(&path, bytes).unwrap();
        Ok(chain)
    }

    fn history_files(chain: &CrashChain) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(chain.path())
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let name = entry.file_name().to_string_lossy().into_owned();
                (name.starts_with("chain_state_log") || name.starts_with("trace_log"))
                    .then(|| (name, fs::read(entry.path()).unwrap()))
            })
            .collect();
        files.sort();
        files
    }

    // Paul's rehearsal: 8 changed bytes inside a chain-state entry were kept and
    // served, while a wholesale zeroed payload was refused. A row that is still
    // a well-formed row decodes, so the structure check cannot see it; the
    // checksum recorded at append can.
    #[tokio::test]
    async fn eight_damaged_bytes_inside_a_chain_state_entry_are_refused_on_restart()
    -> Result<(), ChainError> {
        for (entry, at, flip) in [
            (2usize, None, false), // the newest entry's last 8 payload bytes, zeroed
            (2, None, true),       // ... or flipped
            (2, Some(100), false), // inside the newest entry's payload
            (0, Some(100), true),  // an older entry, still within the checked tail
        ] {
            let chain = chain_state_log_with_damage(entry, at, flip).await?;
            let error = chain
                .open()
                .err()
                .unwrap_or_else(|| panic!("entry {entry} at {at:?} flip={flip}: must refuse"))
                .to_string();
            assert!(
                error.contains("chain state log entry at block") && error.contains("is damaged"),
                "{error}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_undamaged_chain_state_log_still_restarts_with_checksums_present()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["aa", "bb", "cc"] {
            chain.accept(&mut controller, name).await?;
        }
        drop(controller);
        assert!(
            Path::new(chain.path())
                .join("chain_state_log.sums")
                .exists()
        );
        let mut reopened = chain.open()?;
        chain.accept(&mut reopened, "dd").await?;
        drop(reopened);
        chain.open()?;
        Ok(())
    }

    // A log written before checksums existed has no sidecar: it must keep
    // starting (absence of a record is not damage).
    #[tokio::test]
    async fn a_chain_state_log_without_a_checksum_file_still_restarts() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "aa").await?;
        drop(controller);
        fs::remove_file(Path::new(chain.path()).join("chain_state_log.sums")).unwrap();
        chain.open()?;
        Ok(())
    }

    // Rehearsal findings on the sidecar itself: one flipped byte refused a good
    // log while blaming the log. Damage to a complete record, to the header, or
    // in the middle of the file must refuse naming the sidecar, leave the files
    // as found, and start again once the sidecar is moved as the message says.
    // (Bytes past the last whole record are a torn tail, handled below.)
    #[tokio::test]
    async fn a_damaged_checksum_sidecar_is_refused_as_sidecar_damage() -> Result<(), ChainError> {
        type Damage = fn(&mut Vec<u8>);
        let damages: [(&str, Damage); 3] = [
            ("one flipped byte", |bytes| {
                let at = bytes.len() - 30;
                bytes[at] ^= 0x01;
            }),
            ("bad header", |bytes| bytes[0] ^= 0x01),
            ("mid-file garbage", |bytes| {
                bytes.splice(8 + 60..8 + 60, [0xab; 3]);
            }),
        ];
        for (what, damage) in damages {
            let chain = CrashChain::new(json!({}))?;
            let mut controller = chain.open()?;
            for name in ["aa", "bb", "cc"] {
                chain.accept(&mut controller, name).await?;
            }
            drop(controller);
            let sums = Path::new(chain.path()).join("chain_state_log.sums");
            let mut bytes = fs::read(&sums).unwrap();
            damage(&mut bytes);
            fs::write(&sums, bytes).unwrap();
            let before = history_files(&chain);

            let error = chain
                .open()
                .err()
                .unwrap_or_else(|| panic!("{what}: a damaged sidecar must not be skipped"))
                .to_string();

            assert!(error.contains("chain_state_log.sums"), "{what}: {error}");
            assert!(
                error.contains("the log itself was not shown to be damaged"),
                "{what}: {error}"
            );
            assert!(
                !error.contains("chain state log entry at block"),
                "{what}: the log must not be blamed: {error}"
            );
            assert!(error.contains("move"), "{what}: {error}");
            assert_eq!(history_files(&chain), before, "{what}: files untouched");

            fs::remove_file(&sums).unwrap();
            let mut controller = chain.open()?;
            chain.accept(&mut controller, "dd").await?;
            drop(controller);
            chain.open()?;
        }
        Ok(())
    }

    async fn chain_with_three_blocks() -> Result<(CrashChain, std::path::PathBuf), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["aa", "bb", "cc"] {
            chain.accept(&mut controller, name).await?;
        }
        drop(controller);
        let sums = Path::new(chain.path()).join("chain_state_log.sums");
        Ok((chain, sums))
    }

    fn warned(controller: &Controller, needle: &str) -> bool {
        controller
            .checksum_startup_lines
            .iter()
            .any(|(level, line)| *level == spdlog::Level::Warn && line.contains(needle))
    }

    // Rehearsal: a sidecar ending in a partial record (a power cut, the file
    // is not fsynced; or stray bytes appended) refused start. When every
    // record before it passes its own check it is now cut back to the record
    // grid with a warning, and the earlier records are still enforced.
    #[tokio::test]
    async fn a_torn_sidecar_tail_is_cut_back_with_a_warning() -> Result<(), ChainError> {
        for (what, tail) in [("three stray bytes", 3u64), ("a torn last record", 53)] {
            let (chain, sums) = chain_with_three_blocks().await?;
            let clean = fs::read(&sums).unwrap();
            let mut bytes = clean.clone();
            if tail == 3 {
                bytes.extend_from_slice(&[0xab; 3]);
            } else {
                bytes.truncate(clean.len() - 7);
            }
            fs::write(&sums, &bytes).unwrap();

            let mut controller = chain.open()?;

            let cut_to = if tail == 3 {
                clean.len()
            } else {
                clean.len() - 60
            };
            assert_eq!(fs::read(&sums).unwrap(), clean[..cut_to], "{what}");
            assert!(
                warned(&controller, "was cut back"),
                "{what}: {:?}",
                controller.checksum_startup_lines
            );
            if tail != 3 {
                assert!(
                    warned(&controller, "1 of the 3 newest chain-state entries"),
                    "{what}: {:?}",
                    controller.checksum_startup_lines
                );
            }
            // New records land on the grid: the next start checks them.
            chain.accept(&mut controller, "dd").await?;
            drop(controller);
            let reopened = chain.open()?;
            if tail == 3 {
                assert!(
                    !warned(&reopened, "no checksum record"),
                    "{what}: {:?}",
                    reopened.checksum_startup_lines
                );
            }
        }
        Ok(())
    }

    // The earlier records survive the cut and still refuse a damaged entry.
    #[tokio::test]
    async fn after_a_torn_sidecar_tail_earlier_entries_are_still_checked() -> Result<(), ChainError>
    {
        let chain = chain_state_log_with_damage(0, Some(100), true).await?;
        let sums = Path::new(chain.path()).join("chain_state_log.sums");
        let mut bytes = fs::read(&sums).unwrap();
        bytes.extend_from_slice(&[0xab; 3]);
        fs::write(&sums, &bytes).unwrap();
        let before = history_files(&chain);

        let error = chain.open().err().expect("must refuse").to_string();

        assert!(
            error.contains("chain state log entry at block") && error.contains("is damaged"),
            "{error}"
        );
        assert_eq!(history_files(&chain), before, "files untouched");
        Ok(())
    }

    // Rehearsal: a node that ran a552c519 has a header-less sidecar with 52-byte
    // records and refused to start, stalling the other validators until the
    // file was deleted by hand. It is now moved aside (kept) with a warning.
    #[tokio::test]
    async fn an_old_format_sidecar_is_moved_aside_and_the_node_starts() -> Result<(), ChainError> {
        let (chain, sums) = chain_with_three_blocks().await?;
        let old: Vec<u8> = (0..4u8).flat_map(|i| [i; 52]).collect();
        fs::write(&sums, &old).unwrap();
        let aside = Path::new(chain.path()).join("chain_state_log.sums.old-format");

        let mut controller = chain.open()?;

        assert!(!sums.exists());
        assert_eq!(fs::read(&aside).unwrap(), old);
        assert!(
            warned(&controller, "chain_state_log.sums.old-format"),
            "{:?}",
            controller.checksum_startup_lines
        );
        assert!(
            warned(&controller, "until 16 new blocks"),
            "{:?}",
            controller.checksum_startup_lines
        );
        chain.accept(&mut controller, "dd").await?;
        drop(controller);
        chain.open()?;
        assert_eq!(
            fs::read(&aside).unwrap(),
            old,
            "the moved file is not touched again"
        );
        Ok(())
    }

    // Rehearsal: with the sidecar moved away the node started without a line,
    // even with the newest entry damaged. It must say how many of the checked
    // entries had nothing to compare with.
    #[tokio::test]
    async fn a_missing_sidecar_is_named_at_start_up() -> Result<(), ChainError> {
        let (chain, sums) = chain_with_three_blocks().await?;
        let controller = chain.open()?;
        assert!(
            controller
                .checksum_startup_lines
                .iter()
                .any(|(level, line)| *level == spdlog::Level::Info && line.contains("matched")),
            "{:?}",
            controller.checksum_startup_lines
        );
        drop(controller);

        fs::remove_file(&sums).unwrap();
        let controller = chain.open()?;
        assert!(
            warned(&controller, "3 of the 3 newest chain-state entries"),
            "{:?}",
            controller.checksum_startup_lines
        );
        Ok(())
    }

    // Both ways a damaged history log is refused at open must leave every file
    // as it was found: a refusal that first rewrote the index or cut the log
    // destroys the evidence and, for a cut, the entries after the damage.
    #[tokio::test]
    async fn refusing_a_damaged_chain_state_log_does_not_touch_its_files() -> Result<(), ChainError>
    {
        for (entry, at, what) in [
            (
                0usize,
                8usize,
                "a damaged block id (the log cannot be re-indexed)",
            ),
            (0, 40, "a damaged size field in the first entry"),
        ] {
            let chain = chain_state_log_with_damage(entry, Some(at), true).await?;
            let before = history_files(&chain);
            assert!(chain.open().is_err(), "{what}: must refuse");
            assert_eq!(
                history_files(&chain),
                before,
                "{what}: refusing must not change any file"
            );
        }
        Ok(())
    }

    // Abandoned installs are evidence and may contain usable checkpoint files;
    // restart never removes one before a successful resync is verified.
    #[tokio::test]
    async fn abandoned_installs_are_never_pruned_on_restart() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        for name in ["one", "two", "three", "four"] {
            let mut controller = chain.open()?;
            let tip = controller.last_accepted_block().id()?;
            chain.accept(&mut controller, name).await?;
            controller.begin_state_sync_install(2, &tip)?;
            drop(controller);
        }
        let _ = chain.open()?;
        let kept =
            std::fs::read_dir(std::path::Path::new(chain.path()).join("state_sync_abandoned"))
                .unwrap()
                .count();
        assert_eq!(kept, 4);
        Ok(())
    }

    #[test]
    fn checkpoint_row_checks_apply_only_while_the_arena_is_the_checkpoint() {
        assert!(
            checkpoint_state_checks_apply(413, 413),
            "first boot, and a restart before a block"
        );
        assert!(
            !checkpoint_state_checks_apply(414, 413),
            "once a block is built the arena is live state, not the checkpoint"
        );
        assert!(!checkpoint_state_checks_apply(9_000_000, 413));
    }

    // ---- Crash-point enumeration -------------------------------------------------
    //
    // An accept writes four files in a fixed order, each synced before the next:
    // the trace log, the chain-state log, the block log (the marker that the block
    // was accepted) and the arena write-ahead log. Whatever the power does, the
    // disk holds a PREFIX of that order, plus possibly a torn piece of the next
    // file. The hand-written crash tests pick a few of these; this builds every
    // one from a real run and requires each to recover to a height the
    // never-stopped reference agrees with, then take another block.

    fn history_record_ends(path: &std::path::Path) -> Vec<u64> {
        // [magic u64][block id 32][payload size u64][payload], back to back.
        let data = std::fs::read(path).unwrap();
        let (mut ends, mut at) = (Vec::new(), 0usize);
        while at + 48 <= data.len() {
            let size = u64::from_le_bytes(data[at + 40..at + 48].try_into().unwrap()) as usize;
            at += 48 + size;
            ends.push(at as u64);
        }
        ends
    }

    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn every_crash_point_in_an_accept_recovers_to_a_height_the_reference_agrees_with()
    -> Result<(), ChainError> {
        // The reference: a node that never stops, its root recorded at every height.
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        let mut roots = std::collections::BTreeMap::new();
        roots.insert(
            controller.last_accepted_block().block_num(),
            controller.database().arena_state_root(),
        );
        for name in ["one", "two", "three", "four"] {
            chain.accept(&mut controller, name).await?;
            roots.insert(
                controller.last_accepted_block().block_num(),
                controller.database().arena_state_root(),
            );
        }
        let top = controller.last_accepted_block().block_num();
        drop(controller);

        let source = std::path::Path::new(chain.path());
        // The order an accept writes in, and the file each step writes.
        let steps = [
            "trace_log.log",
            "chain_state_log.log",
            "block_log.log",
            "arena_wal.bin",
        ];
        let last_record_start = |file: &str| -> u64 {
            let path = source.join(file);
            if file == "arena_wal.bin" {
                let ends = wal_frame_ends(chain.path());
                ends[ends.len() - 2] as u64
            } else {
                let ends = history_record_ends(&path);
                ends[ends.len() - 2]
            }
        };
        let full_len = |file: &str| std::fs::metadata(source.join(file)).unwrap().len();

        enum Torn {
            Nothing,
            HalfTheRecord,
            OneByteShort,
            ZerosForTheRecord,
        }
        let mut scenarios = 0usize;
        for done in 0..=steps.len() {
            let torn_variants: &[Torn] = if done == steps.len() {
                &[Torn::Nothing]
            } else {
                &[
                    Torn::Nothing,
                    Torn::HalfTheRecord,
                    Torn::OneByteShort,
                    Torn::ZerosForTheRecord,
                ]
            };
            for torn in torn_variants {
                let scratch = get_temp_dir();
                let crashed = scratch.path().join("node");
                copy_dir(source, &crashed);
                // The index files are not fsynced; the node rebuilds them.
                for index in [
                    "trace_log.index",
                    "chain_state_log.index",
                    "block_log.index",
                ] {
                    let _ = std::fs::remove_file(crashed.join(index));
                }
                for (position, file) in steps.iter().enumerate() {
                    let start = last_record_start(file);
                    let target = crashed.join(file);
                    let handle = std::fs::OpenOptions::new()
                        .write(true)
                        .open(&target)
                        .unwrap();
                    if position < done {
                        continue; // this step finished: the file holds the block
                    }
                    let record = full_len(file) - start;
                    if position == done {
                        match torn {
                            Torn::Nothing => handle.set_len(start).unwrap(),
                            Torn::HalfTheRecord => handle.set_len(start + record / 2).unwrap(),
                            Torn::OneByteShort => handle.set_len(start + record - 1).unwrap(),
                            Torn::ZerosForTheRecord => {
                                // The file was extended; the data never landed.
                                handle.set_len(start).unwrap();
                                use std::io::Write;
                                let mut tail = std::fs::OpenOptions::new()
                                    .append(true)
                                    .open(&target)
                                    .unwrap();
                                tail.write_all(&vec![0u8; record as usize]).unwrap();
                            }
                        }
                    } else {
                        handle.set_len(start).unwrap(); // not reached yet
                    }
                }

                let node = CrashChain::at(crashed.to_str().unwrap())?;
                let label = format!(
                    "crash after {done} of {} steps, {}",
                    steps.len(),
                    match torn {
                        Torn::Nothing => "nothing of the next file",
                        Torn::HalfTheRecord => "half of the next record",
                        Torn::OneByteShort => "the next record one byte short",
                        Torn::ZerosForTheRecord => "the next file extended with zeros",
                    }
                );
                let mut reopened = node.open().map_err(|error| {
                    ChainError::InternalError(format!(
                        "{label}: the node refused to start: {error}"
                    ))
                })?;
                // The block counts only once the write-ahead log has it: before
                // that the block log is at most one ahead of the arena and is
                // rewound, which the host replaces from peers.
                let expected = if done == steps.len() { top } else { top - 1 };
                assert_eq!(
                    reopened.last_accepted_block().block_num(),
                    expected,
                    "{label}: recovered height"
                );
                assert_eq!(
                    reopened.database().arena_state_root(),
                    roots[&expected],
                    "{label}: the state root at that height differs from the reference"
                );
                node.accept(&mut reopened, "after").await.map_err(|error| {
                    ChainError::InternalError(format!("{label}: the next block failed: {error}"))
                })?;
                assert_eq!(
                    reopened.last_accepted_block().block_num(),
                    expected + 1,
                    "{label}: the next block"
                );
                scenarios += 1;
            }
        }
        // 4 steps x 4 torn variants, plus the finished case.
        assert_eq!(scenarios, steps.len() * 4 + 1);
        Ok(())
    }

    // ---- State summaries at fixed heights ---------------------------------------

    fn publish_summary(
        controller: &mut Controller,
        store: &crate::chain::summary_store::SummaryStore,
    ) -> Result<crate::chain::summary_store::StoredSummary, ChainError> {
        store.register(controller.stage_summary_now()?.build()?)
    }

    // The host accepts a summary only if over half the validator weight returns the
    // same one for the same height, so every validator must stage one at the same
    // heights: the multiples of the interval, whatever else is going on.
    #[tokio::test]
    async fn a_summary_is_staged_exactly_at_the_multiples_of_the_interval() -> Result<(), ChainError>
    {
        let chain = CrashChain::new(json!({"state_summary_interval": 3}))?;
        let mut controller = chain.open()?;
        let mut staged_at = Vec::new();
        for name in ["one", "two", "three", "four", "five", "six", "seven"] {
            chain.accept(&mut controller, name).await?;
            if let Some(staged) = controller.stage_summary_if_due()? {
                assert_eq!(
                    staged.height(),
                    u64::from(controller.last_accepted_block().block_num())
                );
                staged_at.push(staged.height());
            }
        }
        assert_eq!(
            staged_at,
            vec![3, 6],
            "heights 2 to 8 hold two multiples of 3"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_interval_of_zero_stages_nothing() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({"state_summary_interval": 0}))?;
        let mut controller = chain.open()?;
        for name in ["one", "two", "three", "four"] {
            chain.accept(&mut controller, name).await?;
            assert!(controller.stage_summary_if_due()?.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_history_provider_can_disable_state_sync_summaries() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({
            "state_summary_interval": 2,
            "state_sync_enabled": false,
        }))?;
        let mut controller = chain.open()?;
        assert!(!controller.state_sync_enabled());
        for name in ["one", "two", "three", "four"] {
            chain.accept(&mut controller, name).await?;
            assert!(controller.stage_summary_if_due()?.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_observer_starts_without_a_signing_key_and_cannot_build_blocks()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({
            "block_production_enabled": false,
            "producer_key": null,
            "state_sync_enabled": false,
        }))?;
        let mut controller = chain.open()?;
        assert!(!controller.block_production_enabled());
        let error = controller
            .build_block(&mut Mempool::new())
            .await
            .expect_err("observer nodes must not build producer blocks");
        assert!(error.to_string().contains("block production is disabled"));
        Ok(())
    }

    #[tokio::test]
    async fn a_bootstrapping_node_defers_expensive_summaries_until_normal_operation()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({"state_summary_interval": 2}))?;
        let mut controller = chain.open()?;
        controller.set_state(vm::State::Bootstrapping);
        for name in ["one", "two", "three"] {
            chain.accept(&mut controller, name).await?;
            assert!(controller.stage_summary_if_due()?.is_none());
        }

        controller.set_state(vm::State::NormalOp);
        chain.accept(&mut controller, "four").await?;
        assert!(controller.stage_summary_if_due()?.is_none());
        chain.accept(&mut controller, "five").await?;
        assert_eq!(
            controller.stage_summary_if_due()?.unwrap().height(),
            6,
            "the next aligned height is produced after catch-up"
        );
        Ok(())
    }

    // The point of fixed heights and of building off the controller: a summary for
    // an aligned height is built while the chain keeps accepting blocks, is offered
    // once it is old enough, is served from disk, and a fresh node that state-syncs
    // from it lands exactly in the state at that height, not at the tip.
    #[tokio::test]
    async fn a_summary_built_while_blocks_are_accepted_is_offered_from_disk_and_syncs_a_fresh_node()
    -> Result<(), ChainError> {
        use crate::chain::summary_store::SummaryStore;
        let chain = CrashChain::new(json!({"state_summary_interval": 3}))?;
        let mut producer = chain.open()?;
        let mut staged = None;
        for name in ["one", "two"] {
            chain.accept(&mut producer, name).await?;
            staged = producer.stage_summary_if_due()?.or(staged);
        }
        let staged = staged.expect("height 3 is a multiple of the interval");
        let aligned = staged.height();
        let root_at_aligned = producer.database().arena_state_root().unwrap();
        assert_eq!(aligned, 3);

        // The controller is free: blocks are accepted while the snapshot is built.
        let built = std::thread::spawn(move || staged.build());
        for name in ["three", "four", "five"] {
            chain.accept(&mut producer, name).await?;
        }
        let built = built.join().unwrap()?;
        assert_eq!(built.height, aligned, "the summary of the height it copied");
        assert_eq!(built.state_root, root_at_aligned);
        let summaries = get_temp_dir();
        let store = SummaryStore::open(summaries.path().join("summaries"))?;
        store.register(built)?;
        let tip = u64::from(producer.last_accepted_block().block_num());
        assert!(tip > aligned + 1, "the tip has moved well past the summary");

        // Offered once old enough, never earlier.
        assert!(store.newest_at_or_below(aligned - 1).is_none());
        let offered = store
            .newest_at_or_below(tip)
            .expect("an old enough summary");
        assert_eq!(offered.height, aligned);

        // A fresh node downloads it from the files and lands exactly there.
        let syncer_chain = CrashChain::new(json!({}))?;
        let mut syncer = syncer_chain.open()?;
        let target = Controller::sync_target_from_summary(&offered.bytes)?;
        syncer.validate_state_sync_target(&target)?;
        let (hash, height) = (target.hash, target.height);
        let downloaded = crate::chain::state_sync::download_snapshot(&target, |off, len| {
            let chunk = store.read_chunk(height, &hash, off, len);
            async move { chunk }
        })
        .await?;
        syncer.apply_state_snapshot(
            target.block.clone(),
            target.schedule.clone(),
            target.protocol_commitment,
            target.state_root,
            &downloaded,
        )?;
        assert_eq!(syncer.last_accepted_block().block_num(), aligned as u32);
        assert_eq!(syncer.database().arena_state_root(), Some(root_at_aligned));
        Ok(())
    }

    // Killed again and again: each recovery must leave a log the next one can
    // extend, and a clean shutdown must fold the log into the checkpoint.
    #[tokio::test]
    async fn repeated_kills_and_a_clean_stop_all_keep_the_chain() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "one").await?;
        drop(controller);

        let mut controller = chain.open()?;
        assert_eq!(controller.last_accepted_block().block_num(), 2);
        chain.accept(&mut controller, "two").await?;
        drop(controller);

        let mut controller = chain.open()?;
        assert_eq!(controller.last_accepted_block().block_num(), 3);
        chain.accept(&mut controller, "three").await?;
        controller.sync_accepted_logs()?;
        controller.database().close()?;
        assert!(
            !std::path::Path::new(chain.path())
                .join("arena_wal.bin")
                .exists(),
            "a clean shutdown folds the log into the checkpoint"
        );
        let root = controller.database().arena_state_root();
        drop(controller);

        let controller = chain.open()?;
        assert_eq!(controller.last_accepted_block().block_num(), 4);
        assert_eq!(controller.database().arena_state_root(), root);
        Ok(())
    }

    // The block log is appended before the arena commit is durable. A kill in
    // that window leaves one accepted block ahead of intact state; restart
    // revalidates and replays it without needing the offline-replay opt-in.
    #[tokio::test]
    async fn a_kill_between_the_block_log_and_the_state_flush_replays_the_accepted_block()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "kept").await?;
        chain.accept(&mut controller, "lost").await?;
        drop(controller);

        // The state flush for the last block never happened.
        let ends = wal_frame_ends(chain.path());
        assert_eq!(ends.len(), 2);
        let wal = std::path::Path::new(chain.path()).join("arena_wal.bin");
        let file = std::fs::OpenOptions::new().write(true).open(&wal).unwrap();
        file.set_len(ends[0] as u64).unwrap();
        drop(file);

        let mut reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        assert_eq!(reopened.database().revision(), 2);
        assert_eq!(reopened.block_log()?.range().unwrap().1, 2);
        assert_eq!(reopened.trace_log().unwrap().range().unwrap().1, 2);
        assert_eq!(reopened.chain_state_log().unwrap().range().unwrap().1, 2);
        let mut mempool = Mempool::new();
        assert!(
            reopened
                .recover_pending_accepted_block(&mut mempool)
                .await?
        );
        assert_eq!(reopened.last_accepted_block().block_num(), 3);
        assert_eq!(reopened.database().revision(), 3);
        assert_eq!(reopened.block_log()?.range().unwrap().1, 3);
        assert_eq!(reopened.trace_log().unwrap().range().unwrap().1, 3);
        assert_eq!(reopened.chain_state_log().unwrap().range().unwrap().1, 3);
        assert!(
            reopened
                .database()
                .arena_account_exists(Name::from_str("kept")?.as_u64())
        );
        assert!(
            reopened
                .database()
                .arena_account_exists(Name::from_str("lost")?.as_u64())
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_damaged_one_ahead_block_is_dropped_for_host_refetch() -> Result<(), ChainError> {
        use std::io::{
            Read as _,
            Seek,
            SeekFrom,
            Write,
        };

        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "kept").await?;
        chain.accept(&mut controller, "refetchme").await?;
        let serialized = controller.block_log()?.read_block(3).unwrap();
        drop(controller);

        // Simulate a kill after the block log was written but before the Arena
        // WAL frame for block 3 became durable, then damage that logged block.
        let ends = wal_frame_ends(chain.path());
        let wal = Path::new(chain.path()).join("arena_wal.bin");
        let file = fs::OpenOptions::new().write(true).open(wal).unwrap();
        file.set_len(ends[0] as u64).unwrap();
        drop(file);
        let path = Path::new(chain.path()).join("block_log.log");
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        let payload = bytes
            .windows(serialized.len())
            .position(|window| window == serialized)
            .expect("the one-ahead block is present");
        let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.seek(SeekFrom::Start((payload + serialized.len() - 1) as u64))
            .unwrap();
        file.write_all(&[0]).unwrap();
        file.sync_all().unwrap();

        let reopened = chain.open().map_err(|error| {
            ChainError::InternalError(format!("damaged one-ahead tail should be dropped: {error}"))
        })?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        assert_eq!(reopened.block_log()?.range().unwrap().1, 2);
        assert_eq!(reopened.trace_log().unwrap().range().unwrap().1, 2);
        assert_eq!(reopened.chain_state_log().unwrap().range().unwrap().1, 2);
        assert!(
            !reopened
                .database()
                .arena_account_exists(Name::from_str("refetchme")?.as_u64())
        );
        Ok(())
    }

    // What an operator can do to the log by hand, or a disk can do to it. Each
    // case is one Paul ran against a live node.
    #[tokio::test]
    async fn damage_to_the_log_is_either_survived_or_refused_by_name() -> Result<(), ChainError> {
        let log_of = |chain: &CrashChain| std::path::Path::new(chain.path()).join("arena_wal.bin");

        // A zero-length record header appended: the plugin used to hang at start-up
        // with nothing logged. It is a torn write, trimmed, and the node starts.
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "one").await?;
        drop(controller);
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(log_of(&chain))
                .unwrap();
            file.write_all(&0u64.to_le_bytes()).unwrap();
        }
        let mut reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        chain.accept(&mut reopened, "two").await?;
        drop(reopened);

        // A byte flipped in the middle of the log, with records after it: refused,
        // by name, with the reason. Applying what follows would build state on a
        // hole, and it used to be accepted silently.
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["a", "b", "c"] {
            chain.accept(&mut controller, name).await?;
        }
        drop(controller);
        let ends = wal_frame_ends(chain.path());
        let mut bytes = std::fs::read(log_of(&chain)).unwrap();
        let inside_second = (ends[0] + ends[1]) / 2;
        bytes[inside_second] ^= 0x40;
        std::fs::write(log_of(&chain), bytes).unwrap();
        let error = chain
            .open()
            .err()
            .expect("a damaged log must not start")
            .to_string();
        assert!(error.contains("altered, not cut short"), "{error}");

        // The same flip in the last record is what a crash mid-write leaves: that
        // block is dropped (the block log, one ahead, is rewound) and the node starts.
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        for name in ["a", "b"] {
            chain.accept(&mut controller, name).await?;
        }
        drop(controller);
        let ends = wal_frame_ends(chain.path());
        let mut bytes = std::fs::read(log_of(&chain)).unwrap();
        let inside_last = (ends[0] + ends[1]) / 2;
        bytes[inside_last] ^= 0x40;
        std::fs::write(log_of(&chain), bytes).unwrap();
        let reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        assert_eq!(reopened.block_log()?.range().unwrap().1, 2);
        Ok(())
    }

    #[test]
    fn checkpoint_folds_are_spread_across_nodes_and_never_below_the_setting() {
        let base = 4 * 1024 * 1024 * 1024u64;
        let mut seen = std::collections::BTreeSet::new();
        for node in 0..32 {
            let threshold = jittered_wal_threshold(
                base,
                format!("producer{node}").as_bytes(),
                format!("/data/node{node}").as_bytes(),
                &[],
            );
            assert!(threshold >= base, "never folds earlier than configured");
            assert!(threshold < base * 2, "at most as much again");
            seen.insert(threshold);
        }
        assert!(
            seen.len() > 24,
            "nodes get different thresholds: {}",
            seen.len()
        );
        // A node's own threshold does not move between runs.
        assert_eq!(
            jittered_wal_threshold(base, b"pulse", b"/data", b"n"),
            jittered_wal_threshold(base, b"pulse", b"/data", b"n")
        );
        assert_eq!(jittered_wal_threshold(0, b"a", b"b", b"c"), 0);
        assert_eq!(jittered_wal_threshold(u64::MAX, b"a", b"b", b"c"), u64::MAX);

        // The nodes of a migrated network share one producer name, and hosts can
        // share a data path: same name and same path, only the node id differs.
        let by_node: std::collections::BTreeSet<u64> = (0..16u8)
            .map(|id| jittered_wal_threshold(base, b"eosio", b"/var/lib/pulsevm", &[id; 20]))
            .collect();
        assert!(
            by_node.len() > 12,
            "the node id separates otherwise identical nodes: {}",
            by_node.len()
        );
        // With nothing but the same inputs there is nothing to separate them
        // by, which is why the node id is an input.
        assert_eq!(
            jittered_wal_threshold(base, b"eosio", b"/var/lib/pulsevm", b""),
            jittered_wal_threshold(base, b"eosio", b"/var/lib/pulsevm", b"")
        );
    }

    // State history off is an ordinary block-producer setting, not an offline
    // replay. It used to defer the block-log fsync and write no per-block log, so
    // a killed node came back with nothing since its last clean stop and had to
    // re-fetch every block from its peers.
    #[tokio::test]
    async fn a_node_with_state_history_off_keeps_its_blocks_through_a_kill()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({"state_history_enabled": false}))?;
        let mut controller = chain.open()?;
        for name in ["one", "two", "three"] {
            chain.accept(&mut controller, name).await?;
        }
        let root = controller.database().arena_state_root();
        drop(controller);

        let mut reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 4);
        assert_eq!(reopened.database().arena_state_root(), root);
        chain.accept(&mut reopened, "four").await?;
        assert_eq!(reopened.last_accepted_block().block_num(), 5);
        Ok(())
    }

    // Paul's sustained-load stall: at about three blocks a second the chain ran
    // ten seconds ahead of the clock and verifiers began refusing its blocks.
    // This runs a producer against a virtual clock, once as the builder used to
    // (take the next slot whenever asked) and once paced, and checks the one
    // thing the network cares about: how far ahead of the clock block time gets.
    #[test]
    fn pacing_keeps_block_time_at_the_clock_under_load() {
        const SLOT_US: i64 = 500_000;
        let epoch = BlockTimestamp::new(10_000)
            .to_time_point()
            .time_since_epoch()
            .count();
        let slot_of = |micros: i64| ((micros - epoch) / SLOT_US) as i64 + 10_000;
        // A new block is wanted every 300 ms of the clock (about 3.3 a second).
        let request_every_us = 300_000i64;

        let run = |paced: bool| -> i64 {
            let mut now = epoch + 10;
            let mut parent = slot_of(now);
            let mut worst_ahead = 0i64;
            for _ in 0..600 {
                if paced {
                    loop {
                        match pace_block_build(parent as u32 + 1, now, 2) {
                            SlotPacing::Ready => break,
                            SlotPacing::Wait(wait) => now += wait.as_micros() as i64,
                            SlotPacing::TooFarAhead { slots_ahead } => {
                                panic!("a paced producer never gets {slots_ahead} slots ahead")
                            }
                        }
                    }
                }
                // What build_block stamps: the clock, or one past the parent.
                let stamped = slot_of(now).max(parent + 1);
                worst_ahead = worst_ahead.max(stamped - slot_of(now));
                parent = stamped;
                now += request_every_us;
            }
            worst_ahead
        };

        let unpaced = run(false);
        assert!(
            unpaced > i64::from(MAX_FUTURE_BLOCK_TIME_SLOTS),
            "the old builder runs past what verifiers accept: {unpaced} slots ahead"
        );
        let paced = run(true);
        assert_eq!(
            paced, 0,
            "a paced builder never stamps a block ahead of the clock"
        );
    }

    #[test]
    fn pacing_waits_for_a_near_slot_and_refuses_a_distant_one() {
        let slot = 20_000u32;
        let starts = BlockTimestamp::new(slot)
            .to_time_point()
            .time_since_epoch()
            .count();
        assert_eq!(pace_block_build(slot, starts, 2), SlotPacing::Ready);
        assert_eq!(pace_block_build(slot, starts + 1, 2), SlotPacing::Ready);
        assert_eq!(
            pace_block_build(slot, starts - 200_000, 2),
            SlotPacing::Wait(std::time::Duration::from_micros(200_000))
        );
        // Exactly two slots early is the longest it will wait; one more is a
        // chain that has already drifted, answered without sleeping.
        assert!(matches!(
            pace_block_build(slot, starts - 1_000_000, 2),
            SlotPacing::Wait(_)
        ));
        assert_eq!(
            pace_block_build(slot, starts - 1_000_001, 2),
            SlotPacing::TooFarAhead { slots_ahead: 3 }
        );
        assert_eq!(
            pace_block_build(slot, starts - 5_000_000, 2),
            SlotPacing::TooFarAhead { slots_ahead: 10 }
        );
    }

    // The service waits for a slot at most MAX_WAIT_SLOTS (6, i.e. 3 s) ahead of
    // its clock and refuses a slot further out; verifiers accept 20. A node whose
    // clock runs behind its peers sees the next slot that far ahead, so these are
    // the skews it rides out and the one it reports instead of sleeping through.
    #[test]
    fn pacing_rides_out_a_clock_three_seconds_behind_and_reports_more() {
        const MAX_WAIT_SLOTS: u32 = 6;
        let slot = 30_000u32;
        let starts = BlockTimestamp::new(slot)
            .to_time_point()
            .time_since_epoch()
            .count();
        for slots_behind in [1i64, 5, 6] {
            let now = starts - slots_behind * 500_000;
            assert_eq!(
                pace_block_build(slot, now, MAX_WAIT_SLOTS),
                SlotPacing::Wait(std::time::Duration::from_micros(
                    (slots_behind * 500_000) as u64
                )),
                "{slots_behind} slots behind is waited out"
            );
        }
        // One microsecond past six slots is the first skew it refuses.
        for slots_behind in [7i64, 10, 19] {
            let now = starts - slots_behind * 500_000;
            assert_eq!(
                pace_block_build(slot, now, MAX_WAIT_SLOTS),
                SlotPacing::TooFarAhead {
                    slots_ahead: slots_behind as u32
                },
                "{slots_behind} slots behind is reported"
            );
        }
        // The verifiers' own allowance (20 slots) is wider than the wait, so a
        // block built after waiting is never one a peer would refuse as too new.
        assert!(MAX_WAIT_SLOTS < 20);
    }

    // A contract that rewrites one table row with as many bytes as the action
    // carries. Rewriting it at different sizes frees blob slots and reuses them,
    // which is the state a restart used to lose track of.
    const CHURN_WAT: &str = r#"(module
        (import "env" "action_data_size" (func $size (result i32)))
        (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
        (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
        (import "env" "db_store_i64"
            (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
        (import "env" "db_update_i64" (func $update (param i32 i64 i32 i32)))
        (memory (export "memory") 1)
        (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (local $n i32) (local $itr i32)
            (local.set $n (call $size))
            (drop (call $read (i32.const 0) (local.get $n)))
            (local.set $itr (call $find (local.get $r) (i64.const 1) (i64.const 2) (i64.const 1)))
            (if (i32.lt_s (local.get $itr) (i32.const 0))
                (then (drop (call $store (i64.const 1) (i64.const 2) (local.get $r)
                    (i64.const 1) (i32.const 0) (local.get $n))))
                (else (call $update (local.get $itr) (local.get $r)
                    (i32.const 0) (local.get $n))))))"#;

    // The thing five live nodes disagreed about: a node that restarted computed a
    // different state root from its first transaction on, while the nodes that
    // never stopped agreed with each other. A producer feeds two followers, one of
    // which is killed or cleanly stopped at random points while the other runs
    // throughout, and after every block all three must hold the same root. Each
    // test above compares a node with itself; only this one compares it with a
    // node that did not go through the restart.
    #[tokio::test]
    async fn nodes_that_restart_stay_in_agreement_with_nodes_that_never_stop()
    -> Result<(), ChainError> {
        let producer_chain = CrashChain::new(json!({}))?;
        let steady_chain = CrashChain::new(json!({}))?;
        let restarted_chain = CrashChain::new(json!({}))?;
        let mut producer = producer_chain.open()?;
        let mut steady = steady_chain.open()?;
        let mut restarted = restarted_chain.open()?;
        let churn = Name::from_str("churn")?;
        let key = &producer_chain.private_key;
        let chain_id = producer_chain.chain_id;
        let now = TimePointSec::now().sec_since_epoch();

        // Deterministic, so a failing step reproduces.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };

        let mut restarts = (0u32, 0u32);
        // Short enough that block time stays inside what a verifier accepts: this
        // producer is not paced, and each block it builds is a slot past its
        // parent (see `pacing_keeps_block_time_at_the_clock_under_load`).
        for step in 0..18u32 {
            let transaction = match step {
                0 => create_account_with_expiration(
                    key,
                    churn,
                    chain_id,
                    TimePointSec::new(now + 1800),
                )?,
                1 => set_code(
                    key,
                    churn,
                    wat::parse_str(CHURN_WAT).expect("valid wasm"),
                    chain_id,
                )?,
                _ => {
                    // A different number of bytes most blocks, so the row's blob is
                    // freed and a differently sized one is taken.
                    let length = 2 + (step as usize * 7 + next(5) as usize) % 13;
                    let mut data = vec![step as u8; length];
                    data[0] = (step >> 8) as u8;
                    call_contract(key, churn, Name::from_str("go")?, &data, chain_id)?
                }
            };
            let mut mempool = Mempool::new();
            mempool.add_transaction(transaction);
            let block = producer.build_block(&mut mempool).await?;
            let id = block.id()?;
            producer.accept_block(&id, &mut mempool)?;
            for follower in [&mut steady, &mut restarted] {
                let mut follower_mempool = Mempool::new();
                follower.verify_block(&block, &mut follower_mempool).await?;
                follower.accept_block(&id, &mut follower_mempool)?;
            }
            let expected = producer.database().arena_state_root();
            assert_eq!(
                steady.database().arena_state_root(),
                expected,
                "step {step}: the node that never stopped differs from the producer"
            );
            assert_eq!(
                restarted.database().arena_state_root(),
                expected,
                "step {step}: the restarted node differs from the nodes that never stopped, in {:?}",
                restarted
                    .database()
                    .arena_tables_differing_from(&steady.database())
            );

            match next(4) {
                0 => {
                    // kill -9
                    drop(restarted);
                    restarted = restarted_chain.open()?;
                    restarts.0 += 1;
                }
                1 => {
                    // a clean stop
                    restarted.shutdown()?;
                    drop(restarted);
                    restarted = restarted_chain.open()?;
                    restarts.1 += 1;
                }
                _ => {}
            }
            assert_eq!(
                restarted.database().arena_state_root(),
                expected,
                "step {step}: the node differs from the others right after its restart"
            );
        }
        assert!(
            restarts.0 >= 2 && restarts.1 >= 2,
            "both kinds of restart ran: {restarts:?}"
        );
        assert!(restarted.database().arena_account_exists(churn.as_u64()));
        Ok(())
    }

    // State history that was off while blocks were accepted cannot be turned back
    // on over a gap in logs that hold history. Paul hit this: the node came up and
    // then refused its next block as "missed a block in trace_log.log", and only a
    // resync fixed it. The refusal names a fix (move the logs aside), and the fix
    // has to work: round 11's first version refused an empty log too, so the node
    // it told to move them aside was refused again.
    #[tokio::test]
    async fn state_history_switched_back_on_over_a_gap_is_refused_and_the_named_fix_works()
    -> Result<(), ChainError> {
        let on = CrashChain::new(json!({}))?;
        let mut controller = on.open()?;
        on.accept(&mut controller, "withhist").await?;
        on.accept(&mut controller, "withhist2").await?;
        drop(controller);

        // Off for two more blocks.
        let off = CrashChain::build(
            json!({"state_history_enabled": false}),
            None,
            on.path().to_string(),
        )?;
        let mut controller = off.open()?;
        off.accept(&mut controller, "quiet").await?;
        off.accept(&mut controller, "quieter").await?;
        drop(controller);

        // Off again after the gap is fine.
        drop(off.open()?);

        // On over the gap: the logs hold blocks 2..3 and the block log ends at 5.
        let error = on
            .open()
            .err()
            .expect("state history cannot be switched back on over a gap")
            .to_string();
        assert!(
            error.contains("ends at block 3")
                && error.contains("block log ends at 5")
                && error.contains("move the trace and chain-state log files"),
            "{error}"
        );

        // The fix the message names: move the history logs out of the directory.
        let mut moved = 0;
        for entry in std::fs::read_dir(on.path()).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name.starts_with("trace_log") || name.starts_with("chain_state_log") {
                std::fs::remove_file(&path).unwrap();
                moved += 1;
            }
        }
        assert!(moved >= 2, "the trace and chain-state log files were found");
        let mut restarted = on.open()?;
        assert_eq!(restarted.last_accepted_block().block_num(), 5);
        // History starts again at the next block, and accepts it.
        on.accept(&mut restarted, "afterfix").await?;
        assert_eq!(restarted.last_accepted_block().block_num(), 6);
        assert_eq!(restarted.trace_log().unwrap().range().unwrap().0, 6);
        Ok(())
    }

    // Round 11: with state history off, a node whose arena was more than one block
    // behind its own block log was silently rewound (nine blocks) and left to
    // refetch them. Only the explicit replay opt-in may do that.
    #[tokio::test]
    async fn a_node_with_state_history_off_is_not_silently_rewound_by_more_than_a_block()
    -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({"state_history_enabled": false}))?;
        let mut controller = chain.open()?;
        for name in ["one", "two", "three"] {
            chain.accept(&mut controller, name).await?;
        }
        drop(controller);
        // Lose the log of accepted blocks: arena at its checkpoint (block 1), block
        // log at 4.
        let wal = std::path::Path::new(chain.path()).join("arena_wal.bin");
        std::fs::remove_file(&wal).unwrap();
        let error = chain
            .open()
            .err()
            .expect("three blocks of gap is not a crash window")
            .to_string();
        assert!(error.contains("does not match block log end"), "{error}");
        Ok(())
    }

    // A block-log header and index can survive a power cut while the record
    // payload is zeroed in place. The log's range still looks healthy, but serving
    // that block would hand peers a block with an id different from the accepted
    // one. Startup checks the recent tail and refuses the damaged data directory.
    #[tokio::test]
    async fn a_zeroed_block_log_entry_is_refused_with_a_resync_diagnosis() -> Result<(), ChainError>
    {
        use std::io::{
            Read,
            Seek,
            SeekFrom,
            Write,
        };

        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        let mut mempool = Mempool::new();
        for name in ["kept", "second", "third", "fourth"] {
            mempool.add_transaction(create_account(
                &chain.private_key,
                Name::from_str(name)?,
                chain.chain_id,
            )?);
        }
        let accepted = controller.build_block(&mut mempool).await?;
        controller.accept_block(&accepted.id()?, &mut mempool)?;
        let block = controller
            .block_log()?
            .read_block(2)
            .expect("accepted block is in the block log");
        drop(controller);

        let path = std::path::Path::new(chain.path()).join("block_log.log");
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .expect("block log can be opened")
            .read_to_end(&mut bytes)
            .expect("block log can be read");
        let payload = bytes
            .windows(block.len())
            .position(|window| window == block)
            .expect("serialized block is present in the block log");
        // Match Paul's observed failure shape: the record header and length stay
        // intact while the last 581 bytes of an accepted block are zeroed in place.
        assert!(
            block.len() > 581,
            "the test block must cover the damaged tail"
        );
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("block log can be opened for mutation");
        file.seek(SeekFrom::Start((payload + block.len() - 581) as u64))
            .expect("block payload position is seekable");
        file.write_all(&[0; 581])
            .expect("block payload can be zeroed");
        file.sync_all().expect("zeroed payload is flushed");

        let error = chain
            .open()
            .err()
            .expect("a damaged recent block must prevent startup")
            .to_string();
        assert!(error.contains("block 2 is damaged"), "{error}");
        assert!(error.contains("resync"), "{error}");
        Ok(())
    }

    // An accept writes the trace and chain-state logs before the block log, which
    // is the marker that the block is accepted. A kill after those two and before
    // the block log leaves their tails one block ahead of an otherwise consistent
    // node. The restart used to leave the tails in place, and the node's next
    // block then failed with "missed a block in trace_log.log: expected block 15,
    // got 14". A real SIGKILL found it; this builds the same window by hand.
    #[tokio::test]
    async fn history_log_tails_past_the_block_log_are_dropped_on_restart() -> Result<(), ChainError>
    {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "kept").await?;
        chain.accept(&mut controller, "unpublished").await?;
        // Block 3 reached the history logs but not the block log or the state.
        controller.block_log()?.truncate_after(2).unwrap();
        drop(controller);
        let ends = wal_frame_ends(chain.path());
        let wal = std::path::Path::new(chain.path()).join("arena_wal.bin");
        let file = std::fs::OpenOptions::new().write(true).open(&wal).unwrap();
        file.set_len(ends[0] as u64).unwrap();
        drop(file);

        let mut reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 2);
        assert_eq!(reopened.database().revision(), 2);
        assert_eq!(
            reopened.trace_log().unwrap().range().unwrap().1,
            2,
            "the trace log must not keep a block the node never accepted"
        );
        assert_eq!(reopened.chain_state_log().unwrap().range().unwrap().1, 2);
        // The node's next block is block 3 again, and it can be appended.
        chain.accept(&mut reopened, "again").await?;
        assert_eq!(reopened.last_accepted_block().block_num(), 3);
        assert_eq!(reopened.trace_log().unwrap().range().unwrap().1, 3);
        Ok(())
    }

    // A kill in the middle of the log write leaves a partial record. It must be
    // discarded, and the next block must be appended on a clean boundary, or
    // the following restart would find every later record hidden behind it.
    #[tokio::test]
    async fn a_partial_log_record_is_discarded_and_later_records_survive() -> Result<(), ChainError>
    {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "whole").await?;
        drop(controller);

        let wal = std::path::Path::new(chain.path()).join("arena_wal.bin");
        let good_len = std::fs::metadata(&wal).unwrap().len();
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().append(true).open(&wal).unwrap();
            // A length prefix promising far more bytes than were written.
            file.write_all(&(1u64 << 20).to_le_bytes()).unwrap();
            file.write_all(&[7u8; 13]).unwrap();
        }

        let mut controller = chain.open()?;
        assert_eq!(controller.last_accepted_block().block_num(), 2);
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), good_len);
        chain.accept(&mut controller, "after").await?;
        drop(controller);

        let controller = chain.open()?;
        assert_eq!(controller.last_accepted_block().block_num(), 3);
        assert!(
            controller
                .database()
                .arena_account_exists(Name::from_str("after")?.as_u64())
        );
        Ok(())
    }

    // Serving a snapshot to a syncing peer exports the arena from a running
    // node, possibly while a built block is waiting to be accepted. That export
    // must not make the log forget the rows that block wrote: it would then be
    // accepted, flushed without them, and the next kill would restart with a
    // block log that says the account exists and a state that does not have it.
    #[tokio::test]
    async fn exporting_a_snapshot_does_not_break_crash_recovery() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({}))?;
        let mut controller = chain.open()?;
        chain.accept(&mut controller, "before").await?;

        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account(
            &chain.private_key,
            Name::from_str("pending")?,
            chain.chain_id,
        )?);
        let block = controller.build_block(&mut mempool).await?;
        let _snapshot = controller.database().snapshot_bytes()?;
        let _hash = controller.database().snapshot_sha256()?;
        controller.accept_block(&block.id()?, &mut mempool)?;
        let root = controller.database().arena_state_root();
        drop(controller);

        let reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 3);
        assert_eq!(reopened.database().arena_state_root(), root);
        for name in ["before", "pending"] {
            assert!(
                reopened
                    .database()
                    .arena_account_exists(Name::from_str(name)?.as_u64()),
                "{name} must survive"
            );
        }
        Ok(())
    }

    /// One account per block, named from the block number, so a block's effect
    /// can be looked for by name after a crash.
    fn kill9_account(block_num: u32) -> String {
        let mut name = String::from("kk");
        let mut rest = block_num;
        loop {
            name.push((b'a' + (rest % 5) as u8) as char);
            rest /= 5;
            if rest == 0 {
                return name;
            }
        }
    }

    const KILL9_DIR_ENV: &str = "PULSEVM_KILL9_CHILD_DIR";

    // The child half of the kill -9 test below. Run normally it does nothing; the
    // parent re-runs this test binary with the directory in the environment, and
    // then this keeps accepting blocks until it is killed. It reports a block only
    // after `accept_block` has returned, which is the moment the node tells the
    // network the block is accepted.
    #[cfg(unix)]
    #[tokio::test]
    async fn kill9_child_producer() -> Result<(), ChainError> {
        let Ok(dir) = std::env::var(KILL9_DIR_ENV) else {
            return Ok(());
        };
        let chain = CrashChain::at(&dir)?;
        let mut controller = chain.open()?;
        println!("OPENED {}", controller.last_accepted_block().block_num());
        // Bounded so a test that dies without killing it cannot leave it running.
        for _ in 0..3000 {
            // Unpaced, so kills land at every point of an accept, but never so
            // far ahead of the clock that the reference node below would refuse
            // these blocks as too far in the future.
            loop {
                let now = TimePoint::now().time_since_epoch().count();
                match pace_block_build(controller.next_block_slot()?, now, 6) {
                    SlotPacing::TooFarAhead { .. } => {
                        tokio::time::sleep(Duration::from_millis(500)).await
                    }
                    _ => break,
                }
            }
            let next = controller.last_accepted_block().block_num() + 1;
            chain.accept(&mut controller, &kill9_account(next)).await?;
            println!("ACCEPTED {next}");
        }
        Ok(())
    }

    /// Kills the child if the test ends first, so a failure cannot leak a process.
    #[cfg(unix)]
    struct ChildGuard(std::process::Child);

    #[cfg(unix)]
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // The real thing, not a simulation: a separate process accepts blocks, is sent
    // SIGKILL at a different moment each cycle (sometimes mid-write, which is the
    // case the torn-record and one-block-window tests construct by hand), and the
    // data directory it leaves must reopen at a block the child had reported
    // accepted, with every account those blocks created and a log that agrees with
    // the state. This is Paul's `kill -9` of a target node, for the VM itself.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_process_killed_with_sigkill_restarts_at_a_block_it_had_accepted()
    -> Result<(), ChainError> {
        use std::{
            io::{
                BufRead,
                BufReader,
            },
            process::{
                Command,
                Stdio,
            },
            sync::mpsc,
            time::Duration,
        };

        let temp = get_temp_dir();
        let dir = temp.path().to_str().unwrap().to_string();
        let mut previous_tip = 1u32;

        for cycle in 0..6u64 {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "chain::controller::tests::kill9_child_producer",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(KILL9_DIR_ENV, &dir)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("re-run the test binary as the child");
            let stdout = child.stdout.take().unwrap();
            let mut guard = ChildGuard(child);
            let (lines_tx, lines_rx) = mpsc::channel::<String>();
            let reader = std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if lines_tx.send(line).is_err() {
                        break;
                    }
                }
            });

            // Let it get going, then kill it at a different point each cycle.
            let mut accepted = Vec::new();
            let wanted = 2 + (cycle % 3) as usize;
            while accepted.len() < wanted {
                let line = lines_rx
                    .recv_timeout(Duration::from_secs(120))
                    .expect("the child must keep accepting blocks");
                if let Some(number) = line.strip_prefix("ACCEPTED ") {
                    accepted.push(number.trim().parse::<u32>().unwrap());
                }
            }
            std::thread::sleep(Duration::from_millis(cycle * 9));
            // SIGKILL: no shutdown, no destructors, no flush.
            guard.0.kill().expect("send SIGKILL");
            guard.0.wait().expect("reap the child");
            // Everything it wrote before dying is still in the pipe.
            reader.join().unwrap();
            for line in lines_rx.try_iter() {
                if let Some(number) = line.strip_prefix("ACCEPTED ") {
                    accepted.push(number.trim().parse::<u32>().unwrap());
                }
            }
            let reported = *accepted.iter().max().expect("it accepted blocks");
            assert!(reported > previous_tip, "cycle {cycle} made progress");

            let chain = CrashChain::at(&dir)?;
            let mut recovered = chain.open().unwrap_or_else(|error| {
                panic!("cycle {cycle}: the killed node must restart: {error}")
            });
            let tip = recovered.last_accepted_block().block_num();
            // Every block the child reported accepted is durable. The child may
            // have accepted one more before the signal arrived without the
            // parent reading its line, never fewer.
            assert!(
                tip >= reported && tip <= reported + 1,
                "cycle {cycle}: recovered block {tip}, child reported {reported}"
            );
            assert_eq!(recovered.database().revision(), i64::from(tip));
            assert_eq!(recovered.block_log()?.range().unwrap().1, tip);
            for block in 2..=tip {
                assert!(
                    recovered
                        .database()
                        .arena_account_exists(Name::from_str(&kill9_account(block))?.as_u64()),
                    "cycle {cycle}: block {block}'s account is missing after the kill"
                );
            }
            // The state must be the state, not merely a state that has the right
            // accounts: a node that replays the same blocks and never stops has
            // to hold exactly the same.
            let reference_chain = CrashChain::new(json!({}))?;
            let mut reference = reference_chain.open()?;
            for height in 2..=tip {
                let block = recovered
                    .get_block_by_height(height)?
                    .expect("the recovered node's log has the block");
                let mut replay = Mempool::new();
                reference.verify_block(&block, &mut replay).await?;
                reference.accept_block(&block.id()?, &mut replay)?;
            }
            assert_eq!(
                recovered.database().arena_state_root(),
                reference.database().arena_state_root(),
                "cycle {cycle}: the recovered node differs from one that never stopped, in {:?}",
                recovered
                    .database()
                    .arena_tables_differing_from(&reference.database())
            );
            // And the recovered node is a node: it takes the next block.
            chain
                .accept(&mut recovered, &kill9_account(tip + 1))
                .await?;
            previous_tip = tip + 1;
            // Left open and dropped without a shutdown: the next cycle starts
            // from exactly what this one leaves behind.
            drop(recovered);
        }
        Ok(())
    }

    // The log is bounded: past the configured size the next flush writes a new
    // checkpoint and starts the log over, and a kill after that still recovers.
    #[tokio::test]
    async fn the_log_is_folded_into_a_checkpoint_past_its_size_limit() -> Result<(), ChainError> {
        let chain = CrashChain::new(json!({"arena_wal_max_bytes": 1}))?;
        let mut controller = chain.open()?;
        for name in ["a", "b", "c"] {
            chain.accept(&mut controller, name).await?;
        }
        // Block 2 started a log, block 3 found it over the limit and wrote a
        // checkpoint instead (dropping the log), block 4 started a new one:
        // the log never holds more than the blocks since the last checkpoint.
        assert_eq!(wal_frame_ends(chain.path()).len(), 1);
        let root = controller.database().arena_state_root();
        drop(controller);

        let reopened = chain.open()?;
        assert_eq!(reopened.last_accepted_block().block_num(), 4);
        assert_eq!(reopened.database().arena_state_root(), root);
        Ok(())
    }

    // Consensus pipelines: while b2 is being accepted, b3 is already verified and
    // b4 (built on b3) arrives for verification. Accepting b2 unwinds the pending
    // chain, so b3 is no longer on it, but it is still a verified block and b4's
    // parent. Verification must resolve b4's parent from the verified blocks
    // rather than only the pending chain; otherwise the node rejects b4 with
    // "parent is unknown" and the chain stops making progress.
    #[tokio::test]
    async fn test_verify_child_of_verified_block_after_ancestor_accept() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        let mut blocks = Vec::new();
        for name in ["aaa", "bbb", "ccc"] {
            p_mempool.add_transaction(create_account(
                &private_key,
                Name::from_str(name)?,
                chain_id,
            )?);
            let block = producer.build_block(&mut p_mempool).await?;
            producer.set_preferred_id(block.id()?);
            blocks.push(block);
        }
        let (b2, b3, b4) = (&blocks[0], &blocks[1], &blocks[2]);
        assert_eq!(b4.previous_id(), &b3.id()?);

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        validator.verify_block(b2, &mut v_mempool).await?;
        validator.verify_block(b3, &mut v_mempool).await?;
        validator.accept_block(&b2.id()?, &mut v_mempool)?;
        assert!(validator.pending_chain.is_empty());

        validator.verify_block(b4, &mut v_mempool).await?;
        validator.accept_block(&b3.id()?, &mut v_mempool)?;
        validator.accept_block(&b4.id()?, &mut v_mempool)?;

        assert_eq!(validator.last_accepted_block_id, b4.id()?);
        let db = validator.database();
        for name in ["aaa", "bbb", "ccc"] {
            assert!(
                db.arena_account_exists(Name::from_str(name)?.as_u64()),
                "{name}"
            );
        }
        Ok(())
    }

    // The sequence a live testnet logged (heights 115 to 118). The last accepted
    // block is N, N+1 and N+2 are verified, and N+3, the child of N+2, arrives
    // for verification right after N is accepted. Its parent is two blocks ahead of
    // the last accepted block, which is the depth the old lookup could not see.
    #[tokio::test]
    async fn test_verify_child_two_ahead_of_last_accepted_block() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        let mut blocks = Vec::new();
        for name in ["aaa", "bbb", "ccc", "ddd"] {
            p_mempool.add_transaction(create_account(
                &private_key,
                Name::from_str(name)?,
                chain_id,
            )?);
            let block = producer.build_block(&mut p_mempool).await?;
            producer.set_preferred_id(block.id()?);
            blocks.push(block);
        }

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        validator.verify_block(&blocks[0], &mut v_mempool).await?;
        validator.verify_block(&blocks[1], &mut v_mempool).await?;
        validator.verify_block(&blocks[2], &mut v_mempool).await?;
        validator.accept_block(&blocks[0].id()?, &mut v_mempool)?;
        // Accepting the oldest unwound its two verified descendants.
        assert!(validator.pending_chain.is_empty());
        assert_eq!(validator.last_accepted_block_id, blocks[0].id()?);

        validator.verify_block(&blocks[3], &mut v_mempool).await?;
        for block in &blocks[1..] {
            validator.accept_block(&block.id()?, &mut v_mempool)?;
        }
        assert_eq!(validator.last_accepted_block_id, blocks[3].id()?);
        Ok(())
    }

    // The parent's producer schedule and signing state are derived by replaying the
    // headers of the blocks between the last accepted block and the parent. That
    // derivation must not depend on whether those blocks happen to sit on the
    // pending chain: accepting an ancestor unwinds them, and the result for the
    // same parent has to be identical before and after.
    #[tokio::test]
    async fn test_parent_state_is_the_same_on_and_off_the_pending_chain() -> Result<(), ChainError>
    {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        let mut blocks = Vec::new();
        for name in ["aaa", "bbb", "ccc"] {
            p_mempool.add_transaction(create_account(
                &private_key,
                Name::from_str(name)?,
                chain_id,
            )?);
            let block = producer.build_block(&mut p_mempool).await?;
            producer.set_preferred_id(block.id()?);
            blocks.push(block);
        }
        let parent = blocks[2].id()?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        for block in &blocks {
            validator.verify_block(block, &mut v_mempool).await?;
        }
        assert_eq!(validator.pending_chain.len(), 3);
        let schedule_on_chain = format!("{:?}", validator.schedule_state_for_parent(&parent)?);
        let signing_on_chain = format!("{:?}", validator.header_signing_state_for_parent(&parent)?);

        validator.accept_block(&blocks[0].id()?, &mut v_mempool)?;
        assert!(
            !validator.pending_chain.iter().any(|p| p.id == parent),
            "the parent should have been unwound from the pending chain"
        );
        // The base moved up one block, so the replay now starts from block 1; the
        // state for the same parent must still come out the same.
        assert_eq!(
            format!("{:?}", validator.schedule_state_for_parent(&parent)?),
            schedule_on_chain
        );
        assert_eq!(
            format!("{:?}", validator.header_signing_state_for_parent(&parent)?),
            signing_on_chain
        );
        Ok(())
    }

    // The fix must not make verification more permissive: a parent that was never
    // verified here, and does not lead back to the last accepted block through
    // verified blocks, is still refused with the same error.
    #[tokio::test]
    async fn test_verify_still_rejects_a_parent_that_was_never_verified() -> Result<(), ChainError>
    {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        let mut blocks = Vec::new();
        for name in ["aaa", "bbb", "ccc"] {
            p_mempool.add_transaction(create_account(
                &private_key,
                Name::from_str(name)?,
                chain_id,
            )?);
            let block = producer.build_block(&mut p_mempool).await?;
            producer.set_preferred_id(block.id()?);
            blocks.push(block);
        }

        // The validator saw block 1 only; block 3's parent (block 2) is unknown.
        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        validator.verify_block(&blocks[0], &mut v_mempool).await?;
        let error = validator
            .verify_block(&blocks[2], &mut v_mempool)
            .await
            .expect_err("a block whose parent was never verified must be refused");
        assert!(
            error.to_string().contains("is unknown"),
            "unexpected error: {error}"
        );
        // And it left nothing behind that could be mistaken for a verified block.
        assert!(!validator.verified_blocks.contains_key(&blocks[2].id()?));
        Ok(())
    }

    // With a fork, the parent has to be resolved along its own branch. b3 and b3'
    // are siblings; b4' is built on b3'. After b2 is accepted, b4' must verify
    // against b3''s ancestry, and the losing branch must leave no trace.
    #[tokio::test]
    async fn test_verified_parent_resolves_along_its_own_fork() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("aaa")?,
            chain_id,
        )?);
        let b2 = producer.build_block(&mut p_mempool).await?;

        producer.set_preferred_id(b2.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("bbb")?,
            chain_id,
        )?);
        let b3 = producer.build_block(&mut p_mempool).await?;

        producer.set_preferred_id(b2.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("ccc")?,
            chain_id,
        )?);
        let b3_alt = producer.build_block(&mut p_mempool).await?;
        assert_ne!(b3.id()?, b3_alt.id()?);

        producer.set_preferred_id(b3_alt.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("ddd")?,
            chain_id,
        )?);
        let b4_alt = producer.build_block(&mut p_mempool).await?;
        assert_eq!(b4_alt.previous_id(), &b3_alt.id()?);

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        validator.verify_block(&b2, &mut v_mempool).await?;
        validator.verify_block(&b3, &mut v_mempool).await?;
        validator.verify_block(&b3_alt, &mut v_mempool).await?;
        validator.accept_block(&b2.id()?, &mut v_mempool)?;

        validator.verify_block(&b4_alt, &mut v_mempool).await?;
        validator.accept_block(&b3_alt.id()?, &mut v_mempool)?;
        validator.accept_block(&b4_alt.id()?, &mut v_mempool)?;

        assert_eq!(validator.last_accepted_block_id, b4_alt.id()?);
        let db = validator.database();
        for name in ["aaa", "ccc", "ddd"] {
            assert!(
                db.arena_account_exists(Name::from_str(name)?.as_u64()),
                "{name} is on the accepted branch"
            );
        }
        assert!(
            !db.arena_account_exists(Name::from_str("bbb")?.as_u64()),
            "bbb belongs to the losing branch"
        );
        Ok(())
    }

    // Verifying a block on a competing fork reuses the common prefix, unwinds only
    // the divergent suffix, and executes only the new block. After accepting the
    // winning fork, the losing branch's state is absent.
    #[tokio::test]
    async fn test_pending_chain_reconciles_fork() -> Result<(), ChainError> {
        // Producer builds A, then two children of A: B and C (siblings).
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("aaa")?,
            chain_id,
        )?);
        let a = producer.build_block(&mut p_mempool).await?;

        producer.set_preferred_id(a.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("bbb")?,
            chain_id,
        )?);
        let b = producer.build_block(&mut p_mempool).await?;

        // Re-prefer A so the next build reconciles back to A (unwinding B) and
        // builds C as B's sibling.
        producer.set_preferred_id(a.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("ccc")?,
            chain_id,
        )?);
        let c = producer.build_block(&mut p_mempool).await?;
        assert_eq!(b.previous_id(), &a.id()?);
        assert_eq!(c.previous_id(), &a.id()?);
        assert_ne!(b.id()?, c.id()?);

        // Validator verifies A, then B, then diverges to C.
        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();

        validator.verify_block(&a, &mut v_mempool).await?;
        validator.verify_block(&b, &mut v_mempool).await?;
        assert_eq!(validator.pending_chain.len(), 2);
        assert_eq!(validator.blocks_executed, 2);

        // Verifying C reuses A (no re-execution), unwinds B, and executes C.
        validator.verify_block(&c, &mut v_mempool).await?;
        assert_eq!(validator.pending_chain.len(), 2);
        assert_eq!(validator.pending_chain[0].id, a.id()?);
        assert_eq!(validator.pending_chain[1].id, c.id()?);
        assert_eq!(validator.blocks_executed, 3); // A, B, C — each once, A not re-run.

        // Accept the winning fork A -> C.
        validator.accept_block(&a.id()?, &mut v_mempool)?;
        validator.accept_block(&c.id()?, &mut v_mempool)?;
        assert!(validator.pending_chain.is_empty());
        assert_eq!(validator.last_accepted_block_id, c.id()?);

        // aaa and ccc are committed; bbb (the losing branch) is not.
        let db = validator.database();
        assert!(db.arena_account_exists(Name::from_str("aaa")?.as_u64()));
        assert!(db.arena_account_exists(Name::from_str("ccc")?.as_u64()));
        assert!(!db.arena_account_exists(Name::from_str("bbb")?.as_u64()));

        Ok(())
    }

    // Rejecting a block on the pending chain unwinds it and every descendant built
    // on top of it, restoring the last accepted state.
    #[tokio::test]
    async fn test_reject_unwinds_descendants() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("aaa")?,
            chain_id,
        )?);
        let a = producer.build_block(&mut p_mempool).await?;
        producer.set_preferred_id(a.id()?);
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("bbb")?,
            chain_id,
        )?);
        let b = producer.build_block(&mut p_mempool).await?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let genesis_id = validator.last_accepted_block_id;
        let mut v_mempool = Mempool::new();
        validator.verify_block(&a, &mut v_mempool).await?;
        validator.verify_block(&b, &mut v_mempool).await?;
        assert_eq!(validator.pending_chain.len(), 2);

        // Rejecting A must also unwind B, which was built on top of it.
        validator.reject_block(&a.id()?, &mut v_mempool)?;
        assert!(validator.pending_chain.is_empty());
        assert_eq!(validator.last_accepted_block_id, genesis_id);

        let db = validator.database();
        assert!(!db.arena_account_exists(Name::from_str("aaa")?.as_u64()));
        assert!(!db.arena_account_exists(Name::from_str("bbb")?.as_u64()));

        Ok(())
    }

    // Same action, same start state, byte-identical result. `pg` is a test_api
    // routine that stores, iterates and reads a table with its own asserts, so a
    // divergence in the db host fns traps outright; we also compare receipts. The
    // two runs use separate databases but share the thread-local warm-store pool
    // and module cache, so this also checks a stale pooled store doesn't leak into
    // the next run.
    #[tokio::test]
    async fn contract_execution_is_reproducible() -> Result<(), ChainError> {
        async fn run_pg() -> Result<VecDeque<Digest>, ChainError> {
            let (mut controller, private_key, _cid, _temp) = init_test_controller()?;
            let ts = controller.last_accepted_block().timestamp().clone();
            let chain_id = controller.chain_id().clone();
            let st = BlockStatus::Building;
            controller.execute_transaction(
                &create_account(&private_key, Name::from_str("testapi")?, chain_id)?,
                &ts,
                &st,
            )?;
            let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap();
            let contract =
                fs::read(root.join(Path::new("reference_contracts/test_api_db.wasm"))).unwrap();
            controller.execute_transaction(
                &set_code(&private_key, Name::from_str("testapi")?, contract, chain_id)?,
                &ts,
                &st,
            )?;
            let res = controller.execute_transaction(
                &call_contract(
                    &private_key,
                    Name::from_str("testapi")?,
                    Name::from_str("pg")?,
                    &Vec::<u8>::new(),
                    chain_id,
                )?,
                &ts,
                &st,
            )?;
            Ok(res.action_receipt_digests)
        }

        let first = run_pg().await?;
        let second = run_pg().await?;
        assert_eq!(
            first, second,
            "identical execution must produce identical action receipts"
        );

        // first == second only proves same-machine reproducibility. CI runs this
        // on amd64 and arm64 (test.yml), and both check the constant below, so
        // matching it on each arch is the cross-arch gate for a full contract run.
        // A deliberate change to pg or the receipt moves it — recompute and commit.
        const PG_RECEIPT_GOLDEN: &str =
            "7938dab1f2e358201b653517c66d4f56d0d69fb57482d57a98fbb54de00b804c";
        let got: String = first
            .iter()
            .flat_map(|d| d.as_bytes().iter().map(|b| format!("{b:02x}")))
            .collect();
        assert_eq!(
            got, PG_RECEIPT_GOLDEN,
            "pg action-receipt digest drifted from the committed golden"
        );

        Ok(())
    }

    // The reject_nan_* tests pin the classifier; this pins the wiring — that
    // every idx_double / idx_long_double intrinsic taking a key from a contract
    // actually calls it. Each case is a tiny contract whose apply writes a NaN and
    // calls one intrinsic; the guard runs before any table work, so it traps on an
    // empty table and the transaction fails with the secondary-key message. Drop
    // the guard from one site and that case stops trapping.
    #[tokio::test]
    async fn nan_secondary_key_rejected_through_host_boundary() -> Result<(), ChainError> {
        // Minimal contract: import one host fn, export memory + apply, write a NaN
        // and call the fn. apply's three params are ignored — any action reaches it.
        fn contract(nan_writer: &str, import: &str, sig: &str, call: &str) -> Vec<u8> {
            let wat = format!(
                r#"
                (module
                  (import "env" "{import}" (func $f {sig}))
                  (memory (export "memory") 1)
                  (func (export "apply") (param i64 i64 i64)
                    {nan_writer}
                    {call}))
                "#
            );
            wat::parse_str(wat).unwrap()
        }

        // f64: one word. binary128: lo=0, hi = exponent-all-ones + mantissa MSB,
        // little-endian (lo at 0, hi at 8 — matches read_float128).
        let nan_f64 = "(i64.store (i32.const 0) (i64.const 0x7ff8000000000000))";
        let nan_f128 = "(i64.store (i32.const 0) (i64.const 0))\n\
                        (i64.store (i32.const 8) (i64.const 0x7fff800000000000))";

        // (label, import, signature, call). The secondary key is always at ptr 0
        // (where the NaN was written); other pointers/ids/iterators are dummies
        // the guard never reaches. `update` returns nothing; the rest return i32.
        let store_sig = "(param i64 i64 i64 i64 i32) (result i32)";
        let store_call = "(drop (call $f (i64.const 0) (i64.const 0) (i64.const 0) (i64.const 0) (i32.const 0)))";
        let update_sig = "(param i32 i64 i32)";
        let update_call = "(call $f (i32.const 0) (i64.const 0) (i32.const 0))";
        let bound_sig = "(param i64 i64 i64 i32 i32) (result i32)";
        let bound_call = "(drop (call $f (i64.const 0) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 16)))";

        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "db_idx_double_store",
                contract(nan_f64, "db_idx_double_store", store_sig, store_call),
            ),
            (
                "db_idx_double_update",
                contract(nan_f64, "db_idx_double_update", update_sig, update_call),
            ),
            (
                "db_idx_double_find_secondary",
                contract(
                    nan_f64,
                    "db_idx_double_find_secondary",
                    bound_sig,
                    bound_call,
                ),
            ),
            (
                "db_idx_double_lowerbound",
                contract(nan_f64, "db_idx_double_lowerbound", bound_sig, bound_call),
            ),
            (
                "db_idx_double_upperbound",
                contract(nan_f64, "db_idx_double_upperbound", bound_sig, bound_call),
            ),
            (
                "db_idx_long_double_store",
                contract(nan_f128, "db_idx_long_double_store", store_sig, store_call),
            ),
            (
                "db_idx_long_double_update",
                contract(
                    nan_f128,
                    "db_idx_long_double_update",
                    update_sig,
                    update_call,
                ),
            ),
            (
                "db_idx_long_double_find_secondary",
                contract(
                    nan_f128,
                    "db_idx_long_double_find_secondary",
                    bound_sig,
                    bound_call,
                ),
            ),
            (
                "db_idx_long_double_lowerbound",
                contract(
                    nan_f128,
                    "db_idx_long_double_lowerbound",
                    bound_sig,
                    bound_call,
                ),
            ),
            (
                "db_idx_long_double_upperbound",
                contract(
                    nan_f128,
                    "db_idx_long_double_upperbound",
                    bound_sig,
                    bound_call,
                ),
            ),
        ];

        for (label, wasm) in cases {
            let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
            let ts = controller.last_accepted_block().timestamp().clone();
            let chain_id = controller.chain_id().clone();
            let st = BlockStatus::Building;
            controller.execute_transaction(
                &create_account(&private_key, Name::from_str("testapi")?, chain_id)?,
                &ts,
                &st,
            )?;
            controller.execute_transaction(
                &set_code(&private_key, Name::from_str("testapi")?, wasm, chain_id)?,
                &ts,
                &st,
            )?;
            let res = controller.execute_transaction(
                &call_contract(
                    &private_key,
                    Name::from_str("testapi")?,
                    Name::from_str("run")?,
                    &Vec::<u8>::new(),
                    chain_id,
                )?,
                &ts,
                &st,
            );
            let err = match res {
                Ok(_) => panic!("{label} must reject a NaN secondary key"),
                Err(e) => e,
            };
            assert!(
                err.to_string()
                    .contains("not an allowed value for a secondary key"),
                "{label} failed for the wrong reason: {err}"
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn deferred_transaction_host_round_trip() -> Result<(), ChainError> {
        fn wat_bytes(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("\\{byte:02x}")).collect()
        }

        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let account = Name::from_str("testapi")?;
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let block_status = BlockStatus::Building;

        controller
            .execute_transaction(
                &create_account(&private_key, account, chain_id)?,
                &pending_block_timestamp,
                &block_status,
            )
            .map_err(|error| ChainError::InternalError(format!("create account: {error}")))?;

        // The deferred payload only needs to be a canonical transaction with an
        // action. It is not executed in this test; the scheduler stores the raw
        // transaction bytes and indexes them by (receiver, sender_id).
        let deferred = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                Name::from_str("noop")?,
                vec![],
                vec![PermissionLevel::new(account.as_u64(), CODE_NAME.as_u64())],
            )],
        )
        .pack()?;
        let deferred_len = deferred.len();
        let deferred_data = wat_bytes(&deferred);
        let payer = account.as_u64();
        let sender_id = 7u128;
        let send_contract = wat::parse_str(format!(
            r#"
            (module
              (import "env" "send_deferred"
                (func $send (param i32 i64 i32 i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 32) "{deferred_data}")
              (func (export "apply") (param i64 i64 i64)
                (i64.store (i32.const 0) (i64.const 7))
                (call $send (i32.const 0) (i64.const {payer})
                  (i32.const 32) (i32.const {deferred_len}) (i32.const 0))))
            "#
        ))
        .map_err(|error| ChainError::WasmRuntimeError(error.to_string()))?;
        controller
            .execute_transaction(
                &set_code(&private_key, account, send_contract, chain_id)?,
                &pending_block_timestamp,
                &block_status,
            )
            .map_err(|error| ChainError::InternalError(format!("set send code: {error}")))?;
        let ram_before_schedule = controller.db.get_account_ram_usage(payer)?;
        controller
            .execute_transaction(
                &call_contract(
                    &private_key,
                    account,
                    Name::from_str("run")?,
                    &Vec::<u8>::new(),
                    chain_id,
                )?,
                &pending_block_timestamp,
                &block_status,
            )
            .map_err(|error| ChainError::InternalError(format!("call send: {error}")))?;

        let scheduled = controller
            .db
            .arena_deferred_transaction_by_sender_id(account.as_u64(), sender_id)
            .expect("send_deferred must create a generated transaction row");
        assert_eq!(scheduled.sender, account.as_u64());
        assert_eq!(scheduled.sender_id, sender_id);
        assert_eq!(scheduled.payer, payer);
        assert_eq!(&scheduled.packed_trx[..], deferred.as_slice());
        let ram_after_schedule = controller.db.get_account_ram_usage(payer)?;
        assert_eq!(
            ram_after_schedule - ram_before_schedule,
            272 + deferred.len() as i64,
            "generated transaction RAM must include Leap's fixed object bill"
        );

        let cancel_contract = wat::parse_str(
            r#"
            (module
              (import "env" "cancel_deferred"
                (func $cancel (param i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (i64.store (i32.const 0) (i64.const 7))
                (drop (call $cancel (i32.const 0)))))
            "#,
        )
        .map_err(|error| ChainError::WasmRuntimeError(error.to_string()))?;
        controller
            .execute_transaction(
                &set_code(&private_key, account, cancel_contract, chain_id)?,
                &pending_block_timestamp,
                &block_status,
            )
            .map_err(|error| ChainError::InternalError(format!("set cancel code: {error}")))?;
        let ram_before_cancel = controller.db.get_account_ram_usage(payer)?;
        controller
            .execute_transaction(
                &call_contract(
                    &private_key,
                    account,
                    Name::from_str("cancel")?,
                    &Vec::<u8>::new(),
                    chain_id,
                )?,
                &pending_block_timestamp,
                &block_status,
            )
            .map_err(|error| ChainError::InternalError(format!("call cancel: {error}")))?;
        assert!(
            controller
                .db
                .arena_deferred_transaction_by_sender_id(account.as_u64(), sender_id)
                .is_none(),
            "cancel_deferred must remove the generated transaction row"
        );
        assert_eq!(
            controller.db.get_account_ram_usage(payer)?,
            ram_before_cancel - generated_transaction_billable_size(deferred.len())?,
            "cancel_deferred must refund the generated transaction RAM bill"
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_api_db() -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let block_status = BlockStatus::Building;
        controller.execute_transaction(
            &create_account(&private_key, Name::from_str("testapi")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &create_account(&private_key, Name::from_str("testapi2")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let contract =
            fs::read(root.join(Path::new("reference_contracts/test_api_db.wasm"))).unwrap();
        controller.execute_transaction(
            &set_code(
                &private_key,
                Name::from_str("testapi")?,
                contract.clone(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &set_code(
                &private_key,
                Name::from_str("testapi2")?,
                contract,
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("pg")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("pl")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("pu")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1g")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1l")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1u")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        // Access checks
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Read, Write, NumBytes)]
        struct TestInvalidAccess {
            code: Name,
            val: u64,
            index: u32,
            store: bool,
        }
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("tia")?,
                &TestInvalidAccess {
                    code: Name::from_str("testapi")?,
                    val: 10,
                    index: 0,
                    store: true,
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        let mut result = controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi2")?,
                Name::from_str("tia")?,
                &TestInvalidAccess {
                    code: Name::from_str("testapi")?,
                    val: 20,
                    index: 0,
                    store: true,
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        );

        assert!(result.is_err());

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("tia")?,
                &TestInvalidAccess {
                    code: Name::from_str("testapi")?,
                    val: 10,
                    index: 0,
                    store: false,
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("tia")?,
                &TestInvalidAccess {
                    code: Name::from_str("testapi")?,
                    val: 10,
                    index: 1,
                    store: true,
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        result = controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi2")?,
                Name::from_str("tia")?,
                &TestInvalidAccess {
                    code: Name::from_str("testapi")?,
                    val: 20,
                    index: 1,
                    store: true,
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        );

        assert!(result.is_err());

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("tia")?,
                &TestInvalidAccess {
                    code: Name::from_str("testapi")?,
                    val: 10,
                    index: 1,
                    store: false,
                },
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        Ok(())
    }

    #[test]
    fn test_multi_index() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let runtime = runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes = generate_genesis(&private_key);
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            temp_path.path().to_str().unwrap(),
        )?;
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let block_status = BlockStatus::Building;
        controller.execute_transaction(
            &create_account(&private_key, Name::from_str("testapi")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;
        controller.execute_transaction(
            &create_account(&private_key, Name::from_str("testapi2")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let contract =
            fs::read(root.join(Path::new("reference_contracts/test_api_multi_index.wasm")))
                .unwrap();
        controller.execute_transaction(
            &set_code(
                &private_key,
                Name::from_str("testapi")?,
                contract.clone(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1g")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1store")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1check")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s2g")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s2store")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s2check")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s2autoinc")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s2autoinc1")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s2autoinc2")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s3g")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("sdg")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("sldg")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        let check_failure = |controller: &mut Controller, action: &str, expected_error: &str| {
            let result = controller.execute_transaction(
                &call_contract(
                    &private_key,
                    Name::from_str("testapi").unwrap(),
                    Name::from_str(action).unwrap(),
                    &Vec::<u8>::new(),
                    chain_id,
                )
                .unwrap(),
                &pending_block_timestamp,
                &block_status,
            );

            assert!(result.is_err());
            assert_eq!(result.err().unwrap().to_string(), expected_error);
        };

        check_failure(
            &mut controller,
            "s1pkend",
            "apply error: eosio assert failed: cannot increment end iterator",
        );
        check_failure(
            &mut controller,
            "s1skend",
            "apply error: eosio assert failed: cannot increment end iterator",
        );
        check_failure(
            &mut controller,
            "s1pkbegin",
            "apply error: eosio assert failed: cannot decrement iterator at beginning of table",
        );
        check_failure(
            &mut controller,
            "s1skbegin",
            "apply error: eosio assert failed: cannot decrement iterator at beginning of index",
        );
        check_failure(
            &mut controller,
            "s1pkref",
            "apply error: eosio assert failed: object passed to iterator_to is not in multi_index",
        );
        check_failure(
            &mut controller,
            "s1skref",
            "apply error: eosio assert failed: object passed to iterator_to is not in multi_index",
        );
        check_failure(
            &mut controller,
            "s1pkitrto",
            "apply error: eosio assert failed: object passed to iterator_to is not in multi_index",
        );
        check_failure(
            &mut controller,
            "s1pkmodify",
            "apply error: eosio assert failed: cannot pass end iterator to modify",
        );
        check_failure(
            &mut controller,
            "s1pkerase",
            "apply error: eosio assert failed: cannot pass end iterator to erase",
        );
        check_failure(
            &mut controller,
            "s1skitrto",
            "apply error: eosio assert failed: object passed to iterator_to is not in multi_index",
        );
        check_failure(
            &mut controller,
            "s1skmodify",
            "apply error: eosio assert failed: cannot pass end iterator to modify",
        );
        check_failure(
            &mut controller,
            "s1skerase",
            "apply error: eosio assert failed: cannot pass end iterator to erase",
        );
        check_failure(
            &mut controller,
            "s1modpk",
            "apply error: eosio assert failed: updater cannot change primary key when modifying an object",
        );
        check_failure(
            &mut controller,
            "s1exhaustpk",
            "apply error: eosio assert failed: next primary key in table is at autoincrement limit",
        );
        check_failure(
            &mut controller,
            "s1findfail1",
            "apply error: eosio assert failed: unable to find key",
        );
        check_failure(
            &mut controller,
            "s1findfail2",
            "apply error: eosio assert failed: unable to find primary key in require_find",
        );
        check_failure(
            &mut controller,
            "s1findfail3",
            "apply error: eosio assert failed: unable to find secondary key",
        );
        check_failure(
            &mut controller,
            "s1findfail4",
            "apply error: eosio assert failed: unable to find sec key",
        );

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1skcache")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        controller.execute_transaction(
            &call_contract(
                &private_key,
                Name::from_str("testapi")?,
                Name::from_str("s1pkcache")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &pending_block_timestamp,
            &block_status,
        )?;

        Ok(())
    }

    #[tokio::test]
    async fn test_verify_block() -> Result<(), ChainError> {
        // Build a valid block (with correct merkle roots) on a producer.
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let block = producer.build_block(&mut p_mempool).await?;

        // A validator verifies it, accepts it, then a repeat verify short-circuits
        // because the block is now in the block log.
        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();

        validator.verify_block(&block, &mut v_mempool).await?;
        assert_eq!(validator.pending_chain.len(), 1);

        validator.accept_block(&block.id()?, &mut v_mempool)?;
        assert!(validator.pending_chain.is_empty());
        assert_eq!(validator.last_accepted_block_id, block.id()?);

        validator.verify_block(&block, &mut v_mempool).await?;

        Ok(())
    }

    #[tokio::test]
    async fn rejects_block_with_non_monotonic_timestamp() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;
        block.signed_block_header.header.timestamp = *producer.last_accepted_block().timestamp();
        let digest = block.signed_block_header.header.sig_digest()?;
        block.signed_block_header.signature = private_key.sign(&digest)?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        let error = validator
            .verify_block(&block, &mut v_mempool)
            .await
            .expect_err("a block timestamp equal to its parent must be rejected");
        assert!(error.to_string().contains("not after parent timestamp"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_block_timestamp_too_far_in_future() -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;
        let now: BlockTimestamp = TimePoint::now().into();
        block.signed_block_header.header.timestamp = BlockTimestamp::new(
            now.slot()
                .saturating_add(MAX_FUTURE_BLOCK_TIME_SLOTS)
                .saturating_add(100),
        );
        let digest = block.signed_block_header.header.sig_digest()?;
        block.signed_block_header.signature = private_key.sign(&digest)?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        let error = validator
            .verify_block(&block, &mut v_mempool)
            .await
            .expect_err("a block too far ahead of local time must be rejected");
        assert!(error.to_string().contains("too far in the future"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_block_with_wrong_signature() -> Result<(), ChainError> {
        // Build a valid block, then replace its signature with one made over a
        // different digest. It is still a well-formed signature, but recovers to
        // a key that isn't the producer's scheduled key, so verification must
        // reject it. This proves the signature check is enforced, not a no-op.
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;

        let wrong_digest = pulsevm_crypto::Digest([0u8; 32]);
        block.signed_block_header.signature = private_key.sign(&wrong_digest)?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        assert!(
            validator
                .verify_block(&block, &mut v_mempool)
                .await
                .is_err(),
            "block with a signature over the wrong digest must be rejected"
        );

        Ok(())
    }

    #[tokio::test]
    async fn rejects_block_whose_transaction_is_unsigned() -> Result<(), ChainError> {
        // The forged-block attack. A producer builds a well-formed block whose
        // transaction declares an authorization but carries *no signature at all*.
        // The block header itself is signed correctly, so the producer-schedule
        // check passes, and nothing downstream re-checks signatures --
        // `require_authorization` only scans the *declared* authorization list.
        // So if block verification skips the authority check, any producer can
        // forge a transaction from any account (transfers, updateauth, setcode)
        // and every validator accepts it after re-deriving matching merkle roots.
        //
        // This is the regression test for exactly that: the authority check used
        // to be keyed off `explicit_billed.is_none()`, and `execute_block` always
        // bills explicitly, so it was disabled on every block-application path.
        use crate::chain::transaction::{
            TransactionReceiptHeader,
            TransactionStatus,
        };

        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;

        // Strip the signatures, leaving the declared authorization untouched.
        let receipt = block
            .transactions
            .front()
            .expect("the built block must contain a transaction");
        let signed = receipt
            .packed_trx()
            .expect("the built receipt must contain a packed transaction")
            .get_signed_transaction();
        assert!(
            !signed.signatures().is_empty(),
            "the original transaction must be signed, or this test proves nothing"
        );
        let unsigned = PackedTransaction::from_signed_transaction(SignedTransaction::new(
            signed.transaction().clone(),
            Vec::new(),
            signed.context_free_data().clone(),
        ))?;
        let header = TransactionReceiptHeader::new(
            TransactionStatus::Executed,
            receipt.cpu_usage_us(),
            receipt.net_usage_words().into(),
        );
        block.transactions = VecDeque::from(vec![TransactionReceipt::new(header, unsigned)]);

        // Re-sign the header so the block clears the schedule check and the
        // authority check is what actually decides the outcome.
        let sig_digest = block.signed_block_header.header.sig_digest()?;
        block.signed_block_header.signature = private_key.sign(&sig_digest)?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        let error = validator
            .verify_block(&block, &mut v_mempool)
            .await
            .expect_err("a block containing an unsigned transaction must be rejected");
        assert!(
            error
                .to_string()
                .contains("does not have signatures for it"),
            "expected an authorization failure, got: {error}"
        );
        assert!(
            validator.pending_chain.is_empty(),
            "a rejected block must leave nothing on the pending chain"
        );

        Ok(())
    }

    #[tokio::test]
    async fn rejects_block_with_underreported_cpu_and_net() -> Result<(), ChainError> {
        use crate::chain::transaction::{
            TransactionReceiptHeader,
            TransactionStatus,
        };

        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;

        let receipt = block
            .transactions
            .front()
            .expect("the built block must contain a transaction");
        assert!(receipt.cpu_usage_us() > 0);
        assert!(receipt.net_usage_words() > 0);
        let transaction = receipt
            .packed_trx()
            .expect("the built receipt must contain a packed transaction")
            .clone();

        // A malicious producer commits a receipt that bills none of the work.
        // Recompute the merkle root and block signature exactly as an attacker
        // would, so neither integrity check masks the resource-validation bug.
        let forged_header =
            TransactionReceiptHeader::new(TransactionStatus::Executed, 0, 0u32.into());
        block.transactions =
            VecDeque::from(vec![TransactionReceipt::new(forged_header, transaction)]);
        block.signed_block_header.header.transaction_mroot =
            producer.calculate_trx_merkle(&block.transactions)?;
        let sig_digest = block.signed_block_header.header.sig_digest()?;
        block.signed_block_header.signature = private_key.sign(&sig_digest)?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        let error = validator
            .verify_block(&block, &mut v_mempool)
            .await
            .expect_err("underreported CPU/NET must invalidate the block");
        assert!(
            error.to_string().contains("resource receipt mismatch"),
            "expected resource receipt validation to reject the block, got: {error}"
        );
        assert!(
            validator.pending_chain.is_empty(),
            "a rejected block must leave nothing on the pending chain"
        );

        Ok(())
    }

    #[tokio::test]
    async fn trusted_receipt_replay_bills_usage_without_rechecking_payer_quota()
    -> Result<(), ChainError> {
        let (mut producer, private_key, chain_id, _producer_temp) = init_test_controller()?;
        let mut producer_mempool = Mempool::new();
        producer_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let block = producer.build_block(&mut producer_mempool).await?;
        let receipt_cpu = u64::from(block.transactions[0].cpu_usage_us());

        let exhaust_pulse_cpu = |controller: &mut Controller| -> Result<(), ChainError> {
            // A zero weight has no effect while total stake is zero, so add a
            // second weighted account to make pulse's zero CPU allowance
            // objective. The account is otherwise unrelated to block execution.
            let weighted = Name::from_str("resourcefund")?;
            controller.db.create_account(weighted.as_u64(), 0)?;
            controller
                .db
                .initialize_account_resource_limits(weighted.as_u64())?;
            controller
                .db
                .set_account_limits(weighted.as_u64(), -1, 1_000_000, 1_000_000)?;
            controller
                .db
                .set_account_limits(PULSE_NAME.as_u64(), -1, 1_000_000, 0)?;
            ResourceLimitsManager::process_account_limit_updates(&mut controller.db)
        };

        // First-time validation is still objective: an untrusted block cannot
        // spend CPU for a payer whose current allowance is zero.
        let (mut validator, _validator_key, _validator_chain_id, _validator_temp) =
            init_test_controller()?;
        exhaust_pulse_cpu(&mut validator)?;
        let mut validator_mempool = Mempool::new();
        validator.db.arena_start_undo_session();
        let validation = validator
            .execute_block(
                &block,
                &BlockStatus::Verifying,
                &mut validator_mempool,
                AuthorizationCheck::Required,
                BlockResourceMode::ValidateReceipts,
            )
            .map(|_| ());
        validator.db.arena_undo();
        let validation_error =
            validation.expect_err("first-time validation must retain objective resource limits");
        assert!(
            validation_error
                .to_string()
                .to_ascii_lowercase()
                .contains("cpu"),
            "expected an objective CPU failure, got: {validation_error}"
        );

        // The same receipt may be replayed only after this node has validated
        // it. Replay applies the committed bill even though the payer has no
        // quota left, and must still advance the payer's CPU accumulator.
        let (mut replayer, _replayer_key, _replayer_chain_id, _replayer_temp) =
            init_test_controller()?;
        exhaust_pulse_cpu(&mut replayer)?;
        let usage_before = replayer
            .db
            .arena_account_cpu_usage_value_ex(PULSE_NAME.as_u64())
            .expect("pulse must have a resource-usage row");
        let min_cpu = u64::from(replayer.db.chain_config()?.min_transaction_cpu_usage);
        let cpu_window = u128::from(replayer.db.get_account_cpu_usage_average_window()?);
        let value_ex_contribution = |units: u64| {
            u64::try_from((u128::from(units) * 1_000_000).div_ceil(cpu_window)).unwrap()
        };
        let mut replay_mempool = Mempool::new();
        replayer.db.arena_start_undo_session();
        replayer.execute_block(
            &block,
            &BlockStatus::Verifying,
            &mut replay_mempool,
            AuthorizationCheck::AlreadyValidated,
            BlockResourceMode::ReplayValidatedReceipts,
        )?;
        let usage_after = replayer
            .db
            .arena_account_cpu_usage_value_ex(PULSE_NAME.as_u64())
            .expect("pulse must retain its resource-usage row");
        assert_eq!(
            usage_after,
            usage_before + value_ex_contribution(min_cpu) + value_ex_contribution(receipt_cpu),
            "trusted replay must record both onblock and receipt CPU exactly"
        );
        replayer.db.arena_undo();

        Ok(())
    }

    #[tokio::test]
    async fn authorization_check_gate_is_load_bearing() -> Result<(), ChainError> {
        // Isolates the gate itself, with no merkle root in the way.
        //
        // The end-to-end test above mutates an already-built block, so the
        // recomputed transaction_mroot no longer matches the header and that
        // mismatch would reject the block even with the authority check disabled.
        // A real attacker does not have that problem: they *build* the block
        // around the forged transaction, so the roots they commit to are exactly
        // the ones every validator re-derives. The root check is therefore no
        // defence at all, and the authority check is the only thing standing
        // between a producer and an arbitrary action from any account.
        //
        // So drive `execute_block` directly, which returns the roots rather than
        // comparing them, and assert the outcome turns purely on the flag.
        use crate::chain::transaction::{
            TransactionReceiptHeader,
            TransactionStatus,
        };

        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;

        let receipt = block
            .transactions
            .front()
            .expect("the built block must contain a transaction");
        let signed = receipt
            .packed_trx()
            .expect("the built receipt must contain a packed transaction")
            .get_signed_transaction();
        let unsigned = PackedTransaction::from_signed_transaction(SignedTransaction::new(
            signed.transaction().clone(),
            Vec::new(),
            signed.context_free_data().clone(),
        ))?;
        let header = TransactionReceiptHeader::new(
            TransactionStatus::Executed,
            receipt.cpu_usage_us(),
            receipt.net_usage_words().into(),
        );
        block.transactions = VecDeque::from(vec![TransactionReceipt::new(header, unsigned)]);

        // Required: the unsigned transaction must be refused.
        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        validator.db.arena_start_undo_session();
        let refused = validator
            .execute_block(
                &block,
                &BlockStatus::Verifying,
                &mut v_mempool,
                AuthorizationCheck::Required,
                BlockResourceMode::ValidateReceipts,
            )
            .map(|_| ()); // TransactionTrace is not Debug
        validator.db.arena_undo();
        let error = refused.expect_err("an unsigned transaction must not execute");
        assert!(
            error
                .to_string()
                .contains("does not have signatures for it"),
            "expected an authorization failure, got: {error}"
        );

        // AlreadyValidated: the very same block executes. This is what the
        // vulnerable code did on every path, and it is why this variant must stay
        // restricted to blocks drawn from `verified_blocks`.
        let (mut replayer, _pk, _cid, _r_temp) = init_test_controller()?;
        let mut r_mempool = Mempool::new();
        replayer.db.arena_start_undo_session();
        let accepted = replayer
            .execute_block(
                &block,
                &BlockStatus::Verifying,
                &mut r_mempool,
                AuthorizationCheck::AlreadyValidated,
                BlockResourceMode::ReplayValidatedReceipts,
            )
            .map(|_| ()); // TransactionTrace is not Debug
        replayer.db.arena_undo();
        assert!(
            accepted.is_ok(),
            "skipping the check must be what changes the outcome, but got: {:?}",
            accepted.err()
        );

        Ok(())
    }

    #[tokio::test]
    async fn active_schedule_gates_block_verification() -> Result<(), ChainError> {
        // A block signed by the genesis key must be rejected once the schedule is
        // rotated to a different key, and accepted again when re-signed with the
        // new key — proving verification follows the active schedule, not a fixed
        // genesis key.
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let new_key = PrivateKey::random();
        validator.activate_producer_schedule(vec![ProducerKey {
            producer_name: Name::from_str("pulse")?,
            block_signing_key: new_key.get_public_key(),
        }])?;
        assert_eq!(validator.active_schedule.version, 1);

        // schedule_version names the schedule active for this block. The block
        // built under version 0 must therefore declare version 1 before it can
        // be checked against the test-rotated validator state.
        block.signed_block_header.header.schedule_version = 1;

        let mut v_mempool = Mempool::new();
        assert!(
            validator
                .verify_block(&block, &mut v_mempool)
                .await
                .is_err(),
            "genesis-key signature must be rejected under the rotated schedule"
        );

        let sig_digest = block.signed_block_header.header.sig_digest()?;
        block.signed_block_header.signature = new_key.sign(&sig_digest)?;
        validator.verify_block(&block, &mut v_mempool).await?;

        Ok(())
    }

    #[tokio::test]
    async fn state_sync_transfers_state_tip_and_schedule() -> Result<(), ChainError> {
        // End-to-end file-copy state sync, in process: a producer builds real
        // state and a rotated schedule, a fresh node adopts it from the summary,
        // and a restart of that node reconstructs the synced tip and schedule
        // from the re-based block log plus the persisted schedule — never the
        // stale genesis state it started from.
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let genesis_bytes = generate_genesis(&private_key);
        // A small arena keeps the snapshot copy cheap; the default is tens of GB.
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "db_size": 128u64 * 1024 * 1024,
        })
        .to_string()
        .into_bytes();
        let init = |dir: &str| -> Result<Controller, ChainError> {
            let mut c = Controller::new();
            c.initialize(&chain_id, &config_bytes, &genesis_bytes.to_vec(), dir)?;
            Ok(c)
        };

        let producer_temp = get_temp_dir();
        let mut producer = init(producer_temp.path().to_str().unwrap())?;
        let name = Name::from_str("glenn")?.as_u64();
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("glenn")?,
            chain_id,
        )?);
        let block = producer.build_block(&mut p_mempool).await?;
        producer.accept_block(&block.id()?, &mut p_mempool)?;
        producer.set_preferred_id(block.id()?);
        let producer_tip_id = producer.last_accepted_block().id()?;

        // Materialize a verified child without accepting it. A summary labelled
        // with the accepted block must unwind this speculative account before
        // copying the physical arena.
        let speculative_name = Name::from_str("pendingacct")?.as_u64();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("pendingacct")?,
            chain_id,
        )?);
        let _speculative_block = producer.build_block(&mut p_mempool).await?;
        assert!(
            producer
                .database()
                .arena_account_metadata(speculative_name)
                .is_some()
        );

        // Rotate the schedule so it differs from the genesis seed — this is what
        // the persisted-schedule path has to recover across a restart.
        let rotated_key = PrivateKey::random();
        producer.activate_producer_schedule(vec![ProducerKey {
            producer_name: Name::from_str("pulse")?,
            block_signing_key: rotated_key.get_public_key(),
        }])?;
        let producer_height = producer.last_accepted_block().block_num();
        let producer_schedule = producer.active_schedule.clone();
        assert_eq!(producer_schedule.version, 1);
        assert!(producer.database().arena_account_metadata(name).is_some());

        let summary_dir = get_temp_dir();
        let store =
            crate::chain::summary_store::SummaryStore::open(summary_dir.path().join("producer"))?;
        let summary = publish_summary(&mut producer, &store)?;
        assert_eq!(summary.height, producer_height as u64);
        assert!(producer.pending_chain.is_empty());
        assert!(
            producer
                .database()
                .arena_account_metadata(speculative_name)
                .is_none(),
            "summary production left speculative state materialized"
        );

        // Syncing node: fresh genesis, so it has neither glenn nor the schedule.
        let syncer_temp = get_temp_dir();
        let syncer_path = syncer_temp.path().to_str().unwrap().to_string();
        let mut syncer = init(&syncer_path)?;
        assert!(syncer.database().arena_account_metadata(name).is_none());

        // Parse agrees with produce on the commitment.
        let (parsed_id, parsed_height) = Controller::parse_state_summary(&summary.bytes)?;
        assert_eq!(parsed_id, summary.id);
        assert_ne!(
            summary.id, producer_tip_id,
            "summary id must not be only the block id"
        );
        assert_eq!(parsed_height, producer_height as u64);

        // Download the snapshot chunk by chunk from the producer, exactly as the
        // P2P driver does — here the fetch is a direct call, not an AppRequest.
        let target = Controller::sync_target_from_summary(&summary.bytes)?;
        syncer.validate_state_sync_target(&target)?;
        let (hash, height) = (target.hash, target.height);
        let envelope = crate::chain::state_sync::download_snapshot(&target, |off, len| {
            let chunk = store.read_chunk(height, &hash, off, len);
            async move { chunk }
        })
        .await?;

        // A malicious summary provider can reuse the canonical block, schedule,
        // protocol commitment and state root while advertising its own physical
        // snapshot hash. Build such a checksum-valid snapshot at the same
        // revision but with different state. It must be rejected by the logical
        // root check before it replaces the syncing node's live arena.
        let attacker_temp = get_temp_dir();
        let mut attacker = init(attacker_temp.path().to_str().unwrap())?;
        let mut attacker_mempool = Mempool::new();
        attacker_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("mallory")?,
            chain_id,
        )?);
        let attacker_block = attacker.build_block(&mut attacker_mempool).await?;
        attacker.accept_block(&attacker_block.id()?, &mut attacker_mempool)?;
        assert_eq!(attacker.database().revision(), producer_height as i64);
        let forged_envelope = attacker.database().snapshot_bytes()?;
        let syncer_root_before = syncer.database().arena_state_root();
        let error = syncer
            .apply_state_snapshot(
                target.block.clone(),
                target.schedule.clone(),
                target.protocol_commitment,
                target.state_root,
                &forged_envelope,
            )
            .expect_err("snapshot with forged logical state must be rejected");
        assert!(error.to_string().contains("state root"));
        assert_eq!(syncer.database().arena_state_root(), syncer_root_before);
        assert!(
            !syncer_temp
                .path()
                .join(STATE_SYNC_INSTALL_MARKER_FILE)
                .exists(),
            "safe rejection left a state-sync poison marker behind"
        );

        // Apply transfers state, tip, and schedule.
        syncer.apply_state_snapshot(
            target.block.clone(),
            target.schedule.clone(),
            target.protocol_commitment,
            target.state_root,
            &envelope,
        )?;
        assert!(
            !syncer_temp
                .path()
                .join(STATE_SYNC_INSTALL_MARKER_FILE)
                .exists(),
            "successful state sync left its fail-closed marker behind"
        );
        assert!(
            syncer.database().arena_account_metadata(name).is_some(),
            "state not transferred"
        );
        assert_eq!(syncer.last_accepted_block().block_num(), producer_height);
        assert_eq!(syncer.last_accepted_block().id()?, producer_tip_id);
        assert_eq!(
            syncer.database().arena_state_root(),
            Some(target.state_root)
        );
        assert_eq!(syncer.database().revision(), producer_height as i64);
        assert_eq!(syncer.active_schedule, producer_schedule);
        assert!(
            syncer
                .database()
                .arena_account_metadata(speculative_name)
                .is_none(),
            "state sync included a verified-but-unaccepted account"
        );
        assert!(syncer.database().activated_protocol_features()?.is_empty());

        // Restart the synced node from its data directory.
        syncer.shutdown()?;
        let mut restarted = init(&syncer_path)?;
        assert!(
            restarted.database().arena_account_metadata(name).is_some(),
            "synced state lost across restart"
        );
        assert_eq!(restarted.last_accepted_block().block_num(), producer_height);
        assert_eq!(restarted.last_accepted_block().id()?, producer_tip_id);
        assert_eq!(
            restarted.active_schedule, producer_schedule,
            "synced schedule lost across restart"
        );
        assert!(
            restarted
                .database()
                .activated_protocol_features()?
                .is_empty()
        );

        // A re-based log cannot reconstruct the producer schedule from missing
        // pre-sync blocks. Missing or corrupt sidecar data must fail closed,
        // never silently fall back to the genesis signer set.
        restarted.shutdown()?;
        let schedule_path = syncer_temp.path().join(SYNCED_SCHEDULE_FILE);
        fs::remove_file(&schedule_path).unwrap();
        let missing = match init(&syncer_path) {
            Ok(_) => panic!("restart unexpectedly accepted a missing synced schedule"),
            Err(error) => error,
        };
        assert!(missing.to_string().contains("is missing"));

        fs::write(&schedule_path, b"corrupt schedule").unwrap();
        let corrupt = match init(&syncer_path) {
            Ok(_) => panic!("restart unexpectedly accepted a corrupt synced schedule"),
            Err(error) => error,
        };
        assert!(corrupt.to_string().contains("invalid header"));

        Ok(())
    }

    /// End-to-end state sync over REAL testnet blocks. Replays blocks fetched by
    /// scripts/fetch-blocks.sh into a producer, then has a fresh node sync the
    /// resulting state by downloading the snapshot chunk by chunk (the exact
    /// driver the P2P AppRequest path uses) and applying it — then restarts the
    /// synced node to prove the re-based log persists. Ignored by default; run:
    ///   PULSEVM_RPC_BLOCKS_DIR=/tmp/rpcblocks cargo test -p pulsevm_core \
    ///     state_sync_real_testnet_blocks -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn state_sync_real_testnet_blocks() -> Result<(), ChainError> {
        let Ok(dir) = std::env::var("PULSEVM_RPC_BLOCKS_DIR") else {
            eprintln!("set PULSEVM_RPC_BLOCKS_DIR (see scripts/fetch-blocks.sh) to run");
            return Ok(());
        };
        let chain_id =
            Id::from_str("531a7002b4a4b67987f8706c01b965c76ffc3ad301608ac61a1f738cba6c3a9a")
                .unwrap();
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();

        // Collect the block fixtures in order.
        let mut files: Vec<_> = fs::read_dir(&dir)
            .expect("blocks dir")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .collect();
        files.sort();

        // Patch genesis so our block 1 matches the testnet's: the real initial
        // timestamp (block 1's) and the real system-account key (recovered from
        // the first signed transaction). Same procedure as replay_testnet_blocks.
        let b1: serde_json::Value =
            serde_json::from_slice(&fs::read(files.first().expect("no block fixtures")).unwrap())
                .unwrap();
        assert_eq!(b1["result"]["block_num"].as_u64(), Some(1));
        let ts = b1["result"]["timestamp"]
            .as_str()
            .unwrap()
            .trim_end_matches(".000");
        let mut g: serde_json::Value =
            serde_json::from_slice(&fs::read(repo_root.join("genesis.json")).unwrap()).unwrap();
        g["initial_timestamp"] = json!(ts);
        for f in &files {
            let v: serde_json::Value = serde_json::from_slice(&fs::read(f).unwrap()).unwrap();
            let r = &v["result"];
            if r["transactions"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false)
            {
                let b = reconstruct_block(r)?;
                let keys = b.transactions[0]
                    .packed_trx()
                    .expect("fixture contains a packed transaction")
                    .get_signed_transaction()
                    .recovered_keys(&chain_id)?;
                if let Some(k) = keys.iter().next() {
                    g["initial_key"] = json!(k.to_string());
                }
                break;
            }
        }
        // Some early system transactions are billed far above the default 150ms
        // per-transaction cap (privileged eosio actions bypass CPU limits on the
        // real chain; our VM still enforces them), so raise the limits for replay
        // — we only need these blocks to execute and build state.
        if let Some(cfg) = g.get_mut("initial_configuration") {
            cfg["max_transaction_cpu_usage"] = json!(4_000_000_000u64);
            cfg["max_block_cpu_usage"] = json!(4_000_000_000u64);
        }
        let genesis_bytes = serde_json::to_vec(&g).unwrap();
        // A small arena keeps the snapshot copy cheap; the default is tens of GB.
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
            "db_size": 512u64 * 1024 * 1024,
        })
        .to_string()
        .into_bytes();
        let init = |dir: &str| -> Result<Controller, ChainError> {
            let mut c = Controller::new();
            c.initialize(&chain_id, &config_bytes, &genesis_bytes, dir)?;
            Ok(c)
        };

        // ---- Producer: replay the real blocks to build authentic state. ----
        let producer_temp = get_temp_dir();
        let mut producer = init(producer_temp.path().to_str().unwrap())?;
        assert_eq!(
            producer.last_accepted_block().id()?.to_string(),
            b1["result"]["id"].as_str().unwrap(),
            "our genesis block id != testnet block 1 — genesis mismatch"
        );

        // getBlock omits the producer signature, so re-sign each block with a key
        // we hold and seed the schedule with it (as replay_testnet_blocks does).
        let block_signer =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        producer.active_schedule = ProducerSchedule {
            version: 0,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("pulse")?,
                block_signing_key: block_signer.get_public_key(),
            }],
        };

        let start = producer.last_accepted_block().block_num() + 1;
        let mut mempool = Mempool::new();
        let mut replayed = 0u32;
        for f in &files {
            // Skip any fixture that didn't fetch cleanly (a transient RPC error
            // can leave a non-JSON file).
            let Ok(bytes) = fs::read(f) else { continue };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                continue;
            };
            if v.get("result").and_then(|r| r.get("block_num")).is_none() {
                continue;
            }
            let r = &v["result"];
            let n = r["block_num"].as_u64().unwrap_or(0) as u32;
            if n < start {
                continue;
            }
            let mut block = reconstruct_block(r)?;
            let sig_digest = block.signed_block_header.header.sig_digest()?;
            block.signed_block_header.signature = block_signer.sign(&sig_digest)?;
            // This foreign fixture predates onblock, so its canonical merkle roots
            // won't match a chain that runs onblock every block — replay stops at
            // the first block whose roots we (correctly) re-derive differently.
            // The self-contained state-sync coverage lives in
            // state_sync_transfers_state_tip_and_schedule, which builds its state
            // from our own onblock-running blocks.
            if let Err(e) = producer.verify_block(&block, &mut mempool).await {
                eprintln!("replay stalled at block {n}: {e:?}");
                break;
            }
            producer.accept_block(&block.id()?, &mut mempool)?;
            producer.set_preferred_id(block.id()?);
            replayed += 1;
        }
        let height = producer.last_accepted_block().block_num();
        assert!(
            replayed >= 50,
            "replayed only {replayed} blocks — too few for a meaningful sync test"
        );
        eprintln!("replayed {replayed} real blocks, tip at height {height}");
        // The system account exists in the real chain's state.
        let pulse = Name::from_str("pulse")?.as_u64();
        assert!(producer.database().arena_account_exists(pulse));

        // ---- Sync: a fresh node downloads and applies the snapshot. ----
        let summary_dir = get_temp_dir();
        let store =
            crate::chain::summary_store::SummaryStore::open(summary_dir.path().join("producer"))?;
        let summary = publish_summary(&mut producer, &store)?;
        let producer_tip_id = producer.last_accepted_block().id()?;

        let syncer_temp = get_temp_dir();
        let syncer_path = syncer_temp.path().to_str().unwrap().to_string();
        let mut syncer = init(&syncer_path)?;
        assert!(
            !syncer.database().arena_account_exists(pulse)
                || syncer.last_accepted_block().block_num() == 1,
            "syncer should start from genesis, not the producer's height"
        );

        let target = Controller::sync_target_from_summary(&summary.bytes)?;
        assert_eq!(target.height, height as u64);
        let (hash, th) = (target.hash, target.height);
        let envelope = crate::chain::state_sync::download_snapshot(&target, |off, len| {
            let chunk = store.read_chunk(th, &hash, off, len);
            async move { chunk }
        })
        .await?;
        eprintln!(
            "downloaded {} snapshot bytes in {}-byte chunks",
            envelope.len(),
            crate::chain::state_sync::SNAPSHOT_CHUNK_LEN
        );

        syncer.apply_state_snapshot(
            target.block.clone(),
            target.schedule.clone(),
            target.protocol_commitment,
            target.state_root,
            &envelope,
        )?;

        // The synced node now holds the producer's tip, revision and state.
        assert_eq!(syncer.last_accepted_block().block_num(), height);
        assert_eq!(syncer.last_accepted_block().id()?, producer_tip_id);
        assert_eq!(syncer.database().revision(), height as i64);
        assert!(
            syncer.database().arena_account_exists(pulse),
            "system account missing after sync"
        );
        // Faithfulness: re-snapshotting the synced arena reproduces the exact
        // payload hash the producer advertised — the transfer was lossless.
        let resync_store =
            crate::chain::summary_store::SummaryStore::open(summary_dir.path().join("syncer"))?;
        let re = publish_summary(&mut syncer, &resync_store)?;
        let re_target = Controller::sync_target_from_summary(&re.bytes)?;
        assert_eq!(re.id, summary.id, "logical summary id changed after sync");
        assert_eq!(
            re_target.hash, target.hash,
            "re-snapshot of synced state does not match the producer's snapshot"
        );

        // A restart reconstructs the synced tip from the re-based block log.
        syncer.shutdown()?;
        let restarted = init(&syncer_path)?;
        assert_eq!(restarted.last_accepted_block().block_num(), height);
        assert_eq!(restarted.last_accepted_block().id()?, producer_tip_id);
        assert!(restarted.database().arena_account_exists(pulse));
        eprintln!("synced node restarted cleanly at height {height}");

        Ok(())
    }

    #[test]
    fn initialize_restores_migration_checkpoint_without_reauthoring_genesis()
    -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        // The restore requires the cutover pair even for synthetic
        // fixtures: single-member roster signed by the genesis key. Built
        // early so the checkpoint can stage the producers table row the
        // roster cross-check binds against.
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(&private_key.to_string())
            .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        let temp = get_temp_dir();
        let checkpoint_dir = temp.path().join("checkpoint-source");
        let checkpoint_path = temp.path().join("migration.snapshot");
        let mut checkpoint_db = Database::new(checkpoint_dir.to_str().unwrap(), 1024 * 1024)
            .map_err(ChainError::InternalError)?;
        checkpoint_db.add_indices()?;
        let migrated = Name::from_str("migrated")?;
        checkpoint_db.create_account(PULSE_NAME.as_u64(), 7)?;
        checkpoint_db.create_account(migrated.as_u64(), 42)?;
        checkpoint_db.record_transaction(&[0x77; 32], 1_700_003_600)?;
        // Real XPR checkpoints always carry the producers table; the
        // restore fails closed without it, so the fixture stages the row
        // for the pair's single member.
        seed_producers_table(&mut checkpoint_db, &[("pulse", &pair_key)])?;
        // H and its committee are fixed before the checkpoint is hashed: the
        // schedule rides inside the checkpoint, exactly as the converter
        // writes it from the Leap snapshot.
        let (source_block, source_block_id) = fixture_source_block()?;
        seed_source_schedule(
            &checkpoint_db,
            &[("pulse", &pair_key)],
            &source_block,
            &source_block_id,
        )?;
        checkpoint_db.set_revision(42)?;
        let checkpoint = checkpoint_db.snapshot_bytes()?;
        fs::write(&checkpoint_path, &checkpoint).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration checkpoint {}: {e}",
                checkpoint_path.display()
            ))
        })?;
        let manifest_path = temp.path().join("migration.manifest.json");
        let mut manifest = MigrationManifest::new(
            b"controller migration test source",
            source_block_id.0.0,
            &checkpoint,
            42,
            pulsevm_database::ImportSummary {
                input_transactions: 1,
                ..Default::default()
            },
        );
        manifest.source_block = Some(hex::encode(source_block.pack()?));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration manifest {}: {e}",
                manifest_path.display()
            ))
        })?;

        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "migration_checkpoint": checkpoint_path,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint_path),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let mut migration_genesis: serde_json::Value =
            serde_json::from_slice(&generate_genesis(&private_key)).unwrap();
        migration_genesis["chain_id"] = json!("66".repeat(32));
        migration_genesis["migration_checkpoint_sha256"] = json!(manifest.checkpoint_sha256);
        let mut migration_genesis = serde_json::to_vec(&migration_genesis).unwrap();
        // The pair key was built up front so the checkpoint could stage
        // the producers table row it binds against.
        attach_halt_pair(
            manifest_path.to_str().unwrap(),
            &mut migration_genesis,
            &chain_id.0.0,
            source_block.block_num(),
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &migration_genesis,
            target_path.to_str().unwrap(),
        )?;

        assert_eq!(controller.database().revision(), 42);
        assert_eq!(controller.last_accepted_block().block_num(), 42);
        assert_eq!(controller.last_accepted_block().id()?, source_block_id);
        assert!(
            controller
                .database()
                .arena_account_exists(migrated.as_u64())
        );
        assert!(
            controller
                .database()
                .arena_account_exists(PULSE_NAME.as_u64())
        );
        controller.shutdown()?;
        drop(controller);

        let mut restarted = Controller::new();
        restarted.initialize(
            &chain_id,
            &config_bytes,
            &migration_genesis,
            target_path.to_str().unwrap(),
        )?;
        assert_eq!(restarted.database().revision(), 42);
        assert_eq!(restarted.last_accepted_block().id()?, source_block_id);
        restarted.shutdown()?;

        // Mutate the file in place so the attached pair survives: only the
        // dedupe count diverges, and the restore must fail on that.
        let manifest_bytes = fs::read(&manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to re-read manifest: {e}")))?;
        let mut mismatched: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        mismatched["import_summary"]["input_transactions"] = json!(2);
        fs::write(&manifest_path, serde_json::to_vec(&mismatched).unwrap()).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write mismatched migration manifest {}: {e}",
                manifest_path.display()
            ))
        })?;
        let rejected_path = temp.path().join("rejected-target");
        let error = Controller::new()
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                rejected_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("input-transaction dedupe rows but manifest commits")
        );

        // The confirmation binds the configured platform id (fixed above),
        // not the derived genesis id: booting the same manifest under a
        // different platform id fails closed instead of verifying wallets
        // under an id the ceremony never committed to.
        let foreign_platform = Id::new([0x99; 32]);
        let foreign_path = temp.path().join("foreign-platform-target");
        let platform_error = Controller::new()
            .initialize(
                &foreign_platform,
                &config_bytes,
                &migration_genesis,
                foreign_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            platform_error.to_string().contains("platform chain id"),
            "unexpected error: {platform_error}"
        );
        Ok(())
    }

    // A checkpoint without the XPR producers table still boots: the table
    // carries every active row while the schedule names only the
    // committee, so it is not a membership source. The pair itself
    // verifies — the committee is pinned by the snapshot-bound schedule.
    #[tokio::test]
    async fn migration_restore_boots_checkpoint_without_producers_table() -> Result<(), ChainError>
    {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(&private_key.to_string())
            .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        let temp = get_temp_dir();
        let checkpoint_dir = temp.path().join("table-less-source");
        let checkpoint_path = temp.path().join("table-less.snapshot");
        let mut checkpoint_db = Database::new(checkpoint_dir.to_str().unwrap(), 1024 * 1024)
            .map_err(ChainError::InternalError)?;
        checkpoint_db.add_indices()?;
        checkpoint_db.create_account(PULSE_NAME.as_u64(), 7)?;
        checkpoint_db.record_transaction(&[0x77; 32], 1_700_003_600)?;
        // Deliberately no producers table: the table carries every active
        // row while the schedule names only the committee, so it is not a
        // membership source and the restore must not need it.
        // H and its committee are fixed before the checkpoint is hashed: the
        // schedule rides inside the checkpoint, exactly as the converter
        // writes it from the Leap snapshot.
        let (source_block, source_block_id) = fixture_source_block()?;
        seed_source_schedule(
            &checkpoint_db,
            &[("pulse", &pair_key)],
            &source_block,
            &source_block_id,
        )?;
        checkpoint_db.set_revision(42)?;
        let checkpoint = checkpoint_db.snapshot_bytes()?;
        fs::write(&checkpoint_path, &checkpoint).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration checkpoint {}: {e}",
                checkpoint_path.display()
            ))
        })?;
        let manifest_path = temp.path().join("table-less.manifest.json");
        let mut manifest = MigrationManifest::new(
            b"controller table-less migration test",
            source_block_id.0.0,
            &checkpoint,
            42,
            pulsevm_database::ImportSummary {
                input_transactions: 1,
                ..Default::default()
            },
        );
        manifest.source_block = Some(hex::encode(source_block.pack()?));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration manifest {}: {e}",
                manifest_path.display()
            ))
        })?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "migration_checkpoint": checkpoint_path,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint_path),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let mut migration_genesis: serde_json::Value =
            serde_json::from_slice(&generate_genesis(&private_key)).unwrap();
        migration_genesis["chain_id"] = json!("66".repeat(32));
        migration_genesis["migration_checkpoint_sha256"] = json!(manifest.checkpoint_sha256);
        let mut migration_genesis = serde_json::to_vec(&migration_genesis).unwrap();
        attach_halt_pair(
            manifest_path.to_str().unwrap(),
            &mut migration_genesis,
            &chain_id.0.0,
            source_block.block_num(),
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        let target_path = temp.path().join("table-less-target");
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &migration_genesis,
            target_path.to_str().unwrap(),
        )?;
        assert_eq!(controller.database().revision(), 42);
        assert_eq!(controller.last_accepted_block().id()?, source_block_id);
        controller.shutdown()?;
        Ok(())
    }

    #[tokio::test]
    async fn migration_restore_refuses_fictional_memo_accounts() -> Result<(), ChainError> {
        // Names that decode but name no checkpoint account fail the
        // inclusion proof at restore: a bare asserted inclusion height
        // can never boot.
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(&private_key.to_string())
            .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        let temp = get_temp_dir();
        let checkpoint_dir = temp.path().join("fictional-memo-source");
        let checkpoint_path = temp.path().join("fictional-memo.snapshot");
        let mut checkpoint_db = Database::new(checkpoint_dir.to_str().unwrap(), 1024 * 1024)
            .map_err(ChainError::InternalError)?;
        checkpoint_db.add_indices()?;
        checkpoint_db.create_account(PULSE_NAME.as_u64(), 7)?;
        checkpoint_db.record_transaction(&[0x77; 32], 1_700_003_600)?;
        // H and its committee are fixed before the checkpoint is hashed: the
        // schedule rides inside the checkpoint, exactly as the converter
        // writes it from the Leap snapshot.
        let (source_block, source_block_id) = fixture_source_block()?;
        seed_source_schedule(
            &checkpoint_db,
            &[("pulse", &pair_key)],
            &source_block,
            &source_block_id,
        )?;
        checkpoint_db.set_revision(42)?;
        let checkpoint = checkpoint_db.snapshot_bytes()?;
        fs::write(&checkpoint_path, &checkpoint).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration checkpoint {}: {e}",
                checkpoint_path.display()
            ))
        })?;
        let manifest_path = temp.path().join("fictional-memo.manifest.json");
        let mut manifest = MigrationManifest::new(
            b"controller fictional memo migration test",
            source_block_id.0.0,
            &checkpoint,
            42,
            pulsevm_database::ImportSummary {
                input_transactions: 1,
                ..Default::default()
            },
        );
        manifest.source_block = Some(hex::encode(source_block.pack()?));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration manifest {}: {e}",
                manifest_path.display()
            ))
        })?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "migration_checkpoint": checkpoint_path,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint_path),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let mut migration_genesis: serde_json::Value =
            serde_json::from_slice(&generate_genesis(&private_key)).unwrap();
        migration_genesis["chain_id"] = json!("66".repeat(32));
        migration_genesis["migration_checkpoint_sha256"] = json!(manifest.checkpoint_sha256);
        let mut migration_genesis = serde_json::to_vec(&migration_genesis).unwrap();
        attach_halt_pair(
            manifest_path.to_str().unwrap(),
            &mut migration_genesis,
            &chain_id.0.0,
            source_block.block_num(),
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        // Names that decode to the recorded declaration digest but name no
        // checkpoint account: the pair verify passes the re-decode and the
        // restore must fail at the existence binding.
        let manifest_bytes = fs::read(&manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        let declaration: pulsevm_database::HaltDeclaration =
            serde_json::from_value(manifest["halt_declaration"].clone()).map_err(|e| {
                ChainError::InternalError(format!("fixture declaration unreadable: {e}"))
            })?;
        let digest_hex = hex::encode(declaration.digest().map_err(|e| {
            ChainError::InternalError(format!("fixture declaration digest failed: {e:?}"))
        })?);
        let letters: String = digest_hex
            .bytes()
            .map(|b| {
                let nibble = if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
                (b'a' + nibble) as char
            })
            .collect();
        let names: Vec<String> = letters
            .chars()
            .collect::<Vec<_>>()
            .chunks(10)
            .map(|chunk| format!("ha{}", chunk.iter().collect::<String>()))
            .collect();
        manifest["halt_memo_accounts"] = serde_json::Value::Array(
            names
                .iter()
                .map(|name| serde_json::json!({"name": name, "created_slot": 1u32}))
                .collect(),
        );
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest).map_err(|e| {
                ChainError::InternalError(format!("failed to encode manifest: {e}"))
            })?,
        )
        .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
        let target_path = temp.path().join("fictional-memo-target");
        let error = Controller::new()
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not exist in checkpoint state"),
            "a fictional memo account must fail closed, got: {error}"
        );
        Ok(())
    }

    // A migration restore starts a new producer schedule seeded from the
    // migration genesis initial key (the source schedule is deliberately not
    // carried over). The producing node must hold that key: with a foreign
    // key every build fails closed at the signing gate instead of emitting
    // an unverifiable block. These tests pin both sides with a
    // self-contained checkpoint.
    /// Seed the XPR `eosio/producers` schedule table into a fixture
    /// database so synthetic fixtures look like real XPR checkpoints
    /// (which always carry this table): every member is written active
    /// with exactly the schedule key the declaration names. The table is
    /// not a membership source — the recorded schedule is — so the restore
    /// no longer reads it; it stays staged here for fixture realism.
    /// Canonical fixture schedule order: names sorted, then the producer that
    /// authored H swapped into the position Antelope's slot rule assigns to
    /// H's timestamp (`(slot % (n * 12)) / 12`). The checkpoint's source
    /// schedule and the manifest's recorded schedule are both built from this
    /// one function, so the gate's slot checks and the checkpoint binding
    /// agree by construction.
    fn fixture_schedule_order(
        names: &[&str],
        halt_slot: u32,
        halt_producer: u64,
    ) -> Result<Vec<String>, ChainError> {
        let mut ordered: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        ordered.sort();
        let members = ordered.len().max(1) as u64;
        let position = ((u64::from(halt_slot) % (members * 12)) / 12) as usize;
        let halt_member = ordered
            .iter()
            .position(|name| {
                Name::from_str(name)
                    .map(|parsed| parsed.as_u64() == halt_producer)
                    .unwrap_or(false)
            })
            .ok_or_else(|| {
                ChainError::InternalError("fixture H producer is not a schedule member".into())
            })?;
        ordered.swap(position, halt_member);
        Ok(ordered)
    }

    /// The synthetic source block H the inline migration fixtures share.
    fn fixture_source_block() -> Result<(SignedBlock, Id), ChainError> {
        let mut previous = [0u8; 32];
        previous[..4].copy_from_slice(&41u32.to_be_bytes());
        let source_block = SignedBlock::new(
            Id::new(previous),
            BlockTimestamp::new(1_700_000_000),
            PULSE_NAME,
            VecDeque::new(),
            Digest::default(),
            Digest::default(),
        );
        let source_block_id = source_block.id()?;
        Ok((source_block, source_block_id))
    }

    /// Write H's committee into the checkpoint the way the converter does
    /// from the Leap snapshot: for exactly H, at H's schedule version,
    /// nothing pending, in slot-consistent schedule order.
    fn seed_source_schedule(
        db: &Database,
        members: &[(&str, &pulsevm_crypto::k1::K1PrivateKey)],
        source_block: &SignedBlock,
        source_block_id: &Id,
    ) -> Result<(), ChainError> {
        let names: Vec<&str> = members.iter().map(|(name, _)| *name).collect();
        let header = &source_block.signed_block_header.header;
        let order =
            fixture_schedule_order(&names, header.timestamp.slot(), header.producer.as_u64())?;
        let mut producers = Vec::with_capacity(order.len());
        for name in &order {
            let (_, key) = members
                .iter()
                .find(|(member, _)| member == name)
                .ok_or_else(|| ChainError::InternalError("fixture member lost".into()))?;
            producers.push(pulsevm_database::SourceScheduleMember {
                producer: Name::from_str(name)?.as_u64(),
                key: key.public_key().compressed(),
            });
        }
        pulsevm_database::write_source_schedule(
            db,
            &pulsevm_database::SourceSchedule {
                head_block_id: source_block_id.0.0,
                head_block_num: source_block.block_num(),
                schedule_version: header.schedule_version,
                pending_schedule_staged: false,
                producers,
            },
        )
        .map_err(ChainError::InternalError)
    }

    fn seed_producers_table(
        db: &mut Database,
        members: &[(&str, &pulsevm_crypto::k1::K1PrivateKey)],
    ) -> Result<(), ChainError> {
        use pulsevm_database::{
            StateHistoryEntry,
            TableDelta,
            TableDeltaRow,
        };
        fn varuint(mut value: u64, out: &mut Vec<u8>) {
            loop {
                let mut byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if value == 0 {
                    break;
                }
            }
        }
        // Head-only mainnet shape: owner, total_votes (ignored by the
        // gate), K1 key-type varuint, 33-byte compressed schedule key,
        // is_active, url, unpaid_blocks, last_claim_time, location.
        fn producer_row(owner: u64, key: &[u8; 33]) -> Vec<u8> {
            let mut row = Vec::new();
            row.extend_from_slice(&owner.to_le_bytes());
            row.extend_from_slice(&1.0f64.to_le_bytes());
            varuint(0, &mut row);
            row.extend_from_slice(key);
            row.push(1);
            varuint(3, &mut row);
            row.extend_from_slice(b"url");
            row.extend_from_slice(&0u32.to_le_bytes());
            row.extend_from_slice(&0i64.to_le_bytes());
            row.extend_from_slice(&0u16.to_le_bytes());
            row
        }
        let system = Name::from_str("eosio")
            .map_err(|e| ChainError::InternalError(format!("bad system name: {e}")))?
            .as_u64();
        let producers = Name::from_str("producers")
            .map_err(|e| ChainError::InternalError(format!("bad table name: {e}")))?
            .as_u64();
        let payer = 55u64;
        let mut table_row = vec![0u8];
        for value in [system, system, producers, payer] {
            table_row.extend_from_slice(&value.to_le_bytes());
        }
        let mut deltas = vec![TableDelta {
            name: "contract_table".into(),
            rows: vec![TableDeltaRow {
                present: true,
                data: table_row,
            }],
        }];
        for (producer, key) in members {
            let owner = Name::from_str(producer)
                .map_err(|e| ChainError::InternalError(format!("bad producer name: {e}")))?
                .as_u64();
            let mut kv_row = vec![0u8];
            for value in [system, system, producers, owner, payer] {
                kv_row.extend_from_slice(&value.to_le_bytes());
            }
            let value = producer_row(owner, &key.public_key().compressed());
            assert!(value.len() < 128);
            kv_row.push(value.len() as u8);
            kv_row.extend_from_slice(&value);
            deltas.push(TableDelta {
                name: "contract_row".into(),
                rows: vec![TableDeltaRow {
                    present: true,
                    data: kv_row,
                }],
            });
        }
        let entry = StateHistoryEntry {
            magic: 0,
            block_id: [0; 32],
            deltas,
        };
        pulsevm_database::hydrate_full_state(db, &entry)
            .map_err(|e| ChainError::InternalError(format!("seed producers table: {e}")))?;
        Ok(())
    }

    /// The hash an operator would derive independently: here, the hash of
    /// the checkpoint file the fixture just built.
    fn local_checkpoint_sha256(path: impl AsRef<std::path::Path>) -> String {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(
            std::fs::read(path).expect("fixture checkpoint readable"),
        ))
    }

    // Build a real source chain so the checkpoint carries complete state
    // (accounts, permissions, resources, chain config): fresh genesis,
    // one accepted block, then a portable snapshot of that state.
    // `extra_producers` stages additional XPR schedule-table rows next to
    // the genesis producer so multi-member declarations bind against
    // checkpoint state.
    async fn migration_checkpoint_with_schedule_key(
        temp: &TempDir,
        schedule_key: &PrivateKey,
        extra_producers: &[(&str, &pulsevm_crypto::k1::K1PrivateKey)],
    ) -> Result<(String, String, Vec<u8>, Id, Id, u32, i64, [u8; 32]), ChainError> {
        migration_checkpoint_with_options(temp, schedule_key, extra_producers, true).await
    }

    #[test]
    fn missing_migration_checkpoint_is_reported_before_quarantining_node_data() {
        let mut chain = CrashChain::new(json!({})).unwrap();
        let missing_checkpoint = Path::new(chain.path()).join("missing-migration.snapshot");
        let missing_manifest = Path::new(chain.path()).join("missing-migration.manifest.json");
        chain.config = json!({
            "producer_name": "pulse",
            "producer_key": chain.private_key.to_string(),
            "migration_checkpoint": missing_checkpoint,
            "migration_manifest": missing_manifest,
        })
        .to_string()
        .into_bytes();
        let marker = Path::new(chain.path()).join(STATE_SYNC_INSTALL_MARKER_FILE);
        fs::write(&marker, b"incomplete install").unwrap();

        let mut controller = Controller::new();
        let error = controller
            .initialize(&chain.chain_id, &chain.config, &chain.genesis, chain.path())
            .unwrap_err();
        assert!(error.to_string().contains("migration checkpoint"));
        assert!(
            error
                .to_string()
                .contains("before moving existing node data")
        );
        assert!(marker.exists(), "existing data must not be moved aside");
        assert!(
            !Path::new(chain.path())
                .join("state_sync_abandoned")
                .exists()
        );
    }

    /// As above, with control over whether the checkpoint carries the source
    /// schedule the converter writes from the Leap snapshot (`false` models a
    /// checkpoint converted without `--leap-snapshot`).
    async fn migration_checkpoint_with_options(
        temp: &TempDir,
        schedule_key: &PrivateKey,
        extra_producers: &[(&str, &pulsevm_crypto::k1::K1PrivateKey)],
        carry_source_schedule: bool,
    ) -> Result<(String, String, Vec<u8>, Id, Id, u32, i64, [u8; 32]), ChainError> {
        // Build a real source chain so the checkpoint carries complete state
        // (accounts, permissions, resources, chain config): fresh genesis,
        // one accepted block, then a portable snapshot of that state.
        let genesis_bytes = generate_genesis(schedule_key);
        let source_chain_id =
            Id::new(pulsevm_database::GenesisState::from_bytes(&genesis_bytes)?.compute_chain_id());
        let source_config = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
        })
        .to_string()
        .into_bytes();
        let source_path = temp.path().join("source");
        let mut source = Controller::new();
        source.initialize(
            &source_chain_id,
            &source_config,
            &genesis_bytes,
            source_path.to_str().unwrap(),
        )?;
        let now = TimePointSec::now().sec_since_epoch();
        let mut source_mempool = Mempool::new();
        source_mempool.add_transaction(create_account_with_expiration(
            schedule_key,
            Name::from_str("alice")?,
            source_chain_id,
            TimePointSec::new(now + 1800),
        )?);
        let first = source.build_block(&mut source_mempool).await?;
        source.accept_block(&first.id()?, &mut source_mempool)?;
        let source_block = source.last_accepted_block().clone();
        let source_block_id = source_block.id()?;
        let source_revision = source.database().revision();
        let imported_transactions = source.database().arena_transaction_count() as u64;
        // Stage the XPR schedule table the restore binds the transported
        // roster against: the genesis producer plus any extra pair members
        // the caller stages. A checkpoint without this table fails closed
        // at restore, so fixtures carry it like real XPR state does.
        let schedule_k1 = pulsevm_crypto::k1::K1PrivateKey::from_string(&schedule_key.to_string())
            .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        let mut members: Vec<(&str, &pulsevm_crypto::k1::K1PrivateKey)> =
            Vec::with_capacity(extra_producers.len() + 1);
        members.push(("pulse", &schedule_k1));
        members.extend_from_slice(extra_producers);
        let mut seed_db = source.database();
        seed_producers_table(&mut seed_db, &members)?;
        if carry_source_schedule {
            seed_source_schedule(&seed_db, &members, &source_block, &source_block_id)?;
        }
        let checkpoint = seed_db.snapshot_bytes()?;
        source.shutdown()?;
        drop(source);
        let checkpoint_path = temp.path().join("migration.snapshot");
        fs::write(&checkpoint_path, &checkpoint).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration checkpoint {}: {e}",
                checkpoint_path.display()
            ))
        })?;
        let manifest_path = temp.path().join("migration.manifest.json");
        let mut manifest = MigrationManifest::new(
            b"controller migration schedule test source",
            source_block_id.0.0,
            &checkpoint,
            source_revision,
            pulsevm_database::ImportSummary {
                input_transactions: imported_transactions,
                ..Default::default()
            },
        );
        manifest.source_block = Some(hex::encode(source_block.pack()?));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).map_err(|e| {
            ChainError::InternalError(format!(
                "failed to write migration manifest {}: {e}",
                manifest_path.display()
            ))
        })?;
        let mut migration_genesis: serde_json::Value =
            serde_json::from_slice(&genesis_bytes).unwrap();
        migration_genesis["migration_checkpoint_sha256"] = json!(manifest.checkpoint_sha256);
        let migration_genesis = serde_json::to_vec(&migration_genesis).unwrap();
        let genesis_state = pulsevm_database::GenesisState::from_bytes(&migration_genesis)?;
        let chain_id = Id::new(genesis_state.compute_chain_id());
        Ok((
            checkpoint_path.to_str().unwrap().to_string(),
            manifest_path.to_str().unwrap().to_string(),
            migration_genesis,
            chain_id,
            source_block_id,
            source_block.block_num(),
            source_revision,
            source_chain_id.0.0,
        ))
    }

    // Attaches a valid two-step cutover pair plus the mandatory on-chain
    // ceremony evidence, matching the roster shape the ceremony exporter
    // produces: members carry (producer, schedule key, weight) and only
    // `sign_subset` indices sign, so the declared set, the transport
    // roster, and the recomputed tally agree. Votes and finalization land
    // in the block before H; no freshness window is claimed. The attested
    // schedule version and every vote version come from H's actual packed
    // header via the same prefix parser the offline verifier uses, so the
    // controller tests pin the parser offset against the decoded block the
    // restore gate reads. The platform binding commits the configured
    // platform id, exactly as production does (the rehearsal configures
    // the derived id as the platform; other tests pass a foreign id to
    // prove the binding is checked, not assumed).
    /// Pack one synthetic post-H empty block: `pulsevm_core::block` wire
    /// layout, signed by the schedule key over the header digest. Mirrors
    /// the handover's real post-H headers; the restore gate walks it.
    fn pack_post_block(
        previous: &[u8; 32],
        slot: u32,
        producer: u64,
        signing: &pulsevm_crypto::K1PrivateKey,
        schedule_version: u32,
        root: [u8; 32],
        schedule_hash: [u8; 32],
    ) -> Result<(String, [u8; 32]), ChainError> {
        let mut header = Vec::new();
        header.extend_from_slice(&slot.to_le_bytes());
        header.extend_from_slice(&producer.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(previous);
        header.extend_from_slice(&[0u8; 32]);
        header.extend_from_slice(&[0u8; 32]);
        header.extend_from_slice(&schedule_version.to_le_bytes());
        header.push(0); // no schedule change
        header.push(0); // no header extensions
        let header_digest = pulsevm_crypto::Digest::hash(&header).0;
        // Leap's producer signature digest over the recorded root and
        // schedule hash, exactly as the restore gate recomputes it.
        let mut digest_and_root = Vec::with_capacity(64);
        digest_and_root.extend_from_slice(&header_digest);
        digest_and_root.extend_from_slice(&root);
        let bound = pulsevm_crypto::Digest::hash(&digest_and_root).0;
        let mut bound_and_schedule = Vec::with_capacity(64);
        bound_and_schedule.extend_from_slice(&bound);
        bound_and_schedule.extend_from_slice(&schedule_hash);
        let digest = pulsevm_crypto::Digest::hash(&bound_and_schedule).0;
        let mut packed = Vec::with_capacity(64 + header.len() + 99);
        packed.extend_from_slice(&root);
        packed.extend_from_slice(&schedule_hash);
        packed.extend_from_slice(&header);
        packed.push(0); // K1 tag
        packed.extend_from_slice(&signing.sign(&digest).compact65());
        packed.push(0); // no transactions
        packed.push(0); // no block extensions
        let num =
            u32::from_be_bytes(previous[0..4].try_into().map_err(|_| {
                ChainError::InternalError("fixture post-H parent id malformed".into())
            })?) + 1;
        let mut id = header_digest;
        id[0..4].copy_from_slice(&num.to_be_bytes());
        // The entry carries the header-derived block id, which the gate
        // recomputes from the packed header and requires to match exactly.
        packed.extend_from_slice(&id);
        Ok((hex::encode(&packed), id))
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_halt_pair(
        manifest_path: &str,
        migration_genesis: &mut Vec<u8>,
        source_chain_id: &[u8; 32],
        source_block_num: u32,
        source_block_id: &Id,
        keys: &[pulsevm_crypto::K1PrivateKey],
        producers: &[&str],
        sign_subset: &[usize],
        platform_chain_id: &[u8; 32],
    ) -> Result<(), ChainError> {
        let manifest_bytes = fs::read(manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        let checkpoint_hex = manifest["checkpoint_sha256"]
            .as_str()
            .ok_or_else(|| ChainError::InternalError("manifest has no checkpoint hash".into()))?
            .to_string();
        // H's real schedule version, read from the attached packed header
        // with the same prefix parser the offline verifier uses: the
        // attested version and every vote pin to exactly this, which also
        // golden-tests the parser offset against the decoded block below.
        let packed = manifest["source_block"].as_str().ok_or_else(|| {
            ChainError::InternalError("manifest has no attached source block".into())
        })?;
        let header_schedule_version =
            pulsevm_database::packed_source_block_schedule_version(packed).map_err(|error| {
                ChainError::InternalError(format!(
                    "manifest source block schedule version unreadable: {error}"
                ))
            })?;
        // The ceremony roster is the frozen schedule: one member, one vote.
        let mut members = Vec::with_capacity(producers.len());
        for (producer, key) in producers.iter().zip(keys.iter()) {
            members.push(pulsevm_database::HaltDeclarationMember {
                producer: producer.to_string(),
                key: key.public_key().to_string(),
                weight: pulsevm_chain_types::HaltWeight::MEMBER,
            });
        }
        pulsevm_database::HaltDeclaration::sort_members(&mut members);
        let unsigned = pulsevm_database::HaltDeclaration {
            version: pulsevm_database::HaltDeclaration::VERSION,
            source_chain_id: hex::encode(source_chain_id),
            last_height: source_block_num,
            validator_set: members,
            // The fixture pair carries the on-chain ceremony (contract
            // "cutover"), so the declaration binds that account.
            ceremony_contract: Some("cutover".to_string()),
            signatures: Vec::new(),
        };
        let decl_digest = unsigned.digest()?;
        let mut signatures = Vec::with_capacity(sign_subset.len());
        for &index in sign_subset {
            signatures.push(pulsevm_database::HaltSignature {
                producer: producers[index].to_string(),
                key: keys[index].public_key().to_string(),
                signature: keys[index].sign(&decl_digest).to_string(),
            });
        }
        let declaration = pulsevm_database::HaltDeclaration {
            signatures: signatures.clone(),
            ..unsigned
        };
        // Slot-derived production: in Antelope's DPoS schedule the producer
        // for a slot is `recorded[(slot % (n * 12)) / 12]`, and the gate checks
        // exactly that for H and every post-H block. The recorded schedule is
        // the declared set (unit weights) ordered so H's own producer holds
        // the slot H was produced in; the post-H producers then fall out of
        // the same rule.
        let source_bytes = hex::decode(manifest["source_block"].as_str().ok_or_else(|| {
            ChainError::InternalError("manifest has no attached source block".into())
        })?)
        .map_err(|e| {
            ChainError::InternalError(format!("fixture source block is not hexadecimal: {e}"))
        })?;
        let halt_slot = u32::from_le_bytes(source_bytes[0..4].try_into().map_err(|_| {
            ChainError::InternalError("fixture source block shorter than its timestamp slot".into())
        })?);
        let halt_producer = u64::from_le_bytes(source_bytes[4..12].try_into().map_err(|_| {
            ChainError::InternalError("fixture source block shorter than its producer".into())
        })?);
        let members = producers.len().max(1);
        let slot_position = |slot: u32| ((u64::from(slot) % (members as u64 * 12)) / 12) as usize;
        // The same canonical order the checkpoint's source schedule carries.
        let order_names = fixture_schedule_order(producers, halt_slot, halt_producer)?;
        let order: Vec<usize> = order_names
            .iter()
            .map(|name| {
                producers
                    .iter()
                    .position(|producer| producer == name)
                    .ok_or_else(|| ChainError::InternalError("fixture member lost".into()))
            })
            .collect::<Result<_, _>>()?;
        manifest["halt_schedule"] = json!(
            order
                .iter()
                .map(|&member| {
                    json!({
                        "producer": producers[member],
                        "key": keys[member].public_key().to_string(),
                        "weight": "1",
                    })
                })
                .collect::<Vec<_>>()
        );
        // The published schedule hash pinned in the genesis: the recorded
        // committee in schedule order. The genesis (and with it the ceremony
        // chain id the confirmation binds) is updated here, before the
        // confirmation is built.
        let pin_members = order
            .iter()
            .map(|&member| {
                let name = crate::chain::name::Name::from_str(producers[member])
                    .map(|name| name.as_u64())
                    .map_err(|e| ChainError::InternalError(format!("bad fixture producer: {e}")))?;
                Ok((name, keys[member].public_key().compressed()))
            })
            .collect::<Result<Vec<_>, ChainError>>()?;
        let schedule_pin =
            pulsevm_database::pack_schedule_hash(header_schedule_version, &pin_members);
        let mut genesis_json: serde_json::Value = serde_json::from_slice(migration_genesis)
            .map_err(|e| ChainError::InternalError(format!("fixture genesis unreadable: {e}")))?;
        genesis_json["migration_schedule_sha256"] = json!(hex::encode(schedule_pin));
        *migration_genesis = serde_json::to_vec(&genesis_json).unwrap();
        let new_chain_id = pulsevm_database::GenesisState::from_bytes(migration_genesis)?
            .compute_ceremony_chain_id();
        // Post-H emptiness window: two signed empty blocks hash-linked from
        // H (pause head P = H + 2 in the fixture), proving nothing landed
        // after the freeze. Slots advance past H's slot so the staged window
        // is time-ordered like a real freeze (the restore gate derives the
        // deferred inventory bounds from these slots).
        let post_producer = |index: usize| {
            crate::chain::name::Name::from_str(producers[index])
                .map(|name| name.as_u64())
                .map_err(|e| ChainError::InternalError(format!("bad fixture producer: {e}")))
        };
        // The staged headers name a fixed schedule hash: the gate binds
        // the exact (root, hash) pair through the producer signature, so
        // any consistent value exercises the real check.
        // For a changed schedule it is the hash of the recorded set (H's
        // signature commits to it, and the gate requires it).
        let fixture_sched_hash = pulsevm_database::pack_schedule_hash(
            header_schedule_version,
            &order
                .iter()
                .map(|&member| {
                    Ok((
                        post_producer(member)?,
                        keys[member].public_key().compressed(),
                    ))
                })
                .collect::<Result<Vec<_>, ChainError>>()?,
        );
        let first = order[slot_position(halt_slot + 1)];
        let (post_next, next_id) = pack_post_block(
            &source_block_id.0.0,
            halt_slot + 1,
            post_producer(first)?,
            &keys[first],
            header_schedule_version,
            [0xA1; 32],
            fixture_sched_hash,
        )?;
        let second = order[slot_position(halt_slot + 2)];
        let (post_last, pause_block_id) = pack_post_block(
            &next_id,
            halt_slot + 2,
            post_producer(second)?,
            &keys[second],
            header_schedule_version,
            [0xB2; 32],
            fixture_sched_hash,
        )?;
        manifest["halt_post_blocks"] = json!([post_next, post_last]);
        let template = pulsevm_database::HaltConfirmation {
            version: pulsevm_database::HaltConfirmation::VERSION,
            declaration_digest: hex::encode(declaration.digest()?),
            halt_height: source_block_num,
            // The pair stages two post-H headers below (H+1, H+2), so the
            // attested pause head is exactly H+2.
            pause_height: source_block_num
                .checked_add(2)
                .ok_or_else(|| ChainError::InternalError("fixture pause head overflows".into()))?,
            pause_block_id: hex::encode(pause_block_id),
            halt_block_id: hex::encode(source_block_id.as_bytes()),
            checkpoint_sha256: checkpoint_hex.to_string(),
            new_chain_id: hex::encode(new_chain_id),
            platform_chain_id: hex::encode(platform_chain_id),
            signatures: Vec::new(),
        };
        let conf_digest = template.digest()?;
        let mut confirmations = Vec::with_capacity(sign_subset.len());
        for &index in sign_subset {
            confirmations.push(pulsevm_database::HaltSignature {
                producer: producers[index].to_string(),
                key: keys[index].public_key().to_string(),
                signature: keys[index].sign(&conf_digest).to_string(),
            });
        }
        let confirmation = pulsevm_database::HaltConfirmation {
            signatures: confirmations,
            ..template
        };
        let prior = source_block_num.saturating_sub(1);
        let mut votes = Vec::with_capacity(sign_subset.len());
        for (position, &index) in sign_subset.iter().enumerate() {
            votes.push(pulsevm_database::HaltContractVote {
                producer: producers[index].to_string(),
                block: prior,
                schedule_version: header_schedule_version,
                key: keys[index].public_key().to_string(),
                signature: signatures[position].signature.clone(),
            });
        }
        // Count quorum over the frozen schedule: each member weighs 1, so
        // the totals are member counts, not vote weights.
        let ceremony = pulsevm_database::HaltContractCeremony {
            contract: "cutover".to_string(),
            declaration_digest: hex::encode(decl_digest),
            total_weight: pulsevm_chain_types::HaltWeight(producers.len() as u128),
            voted_weight: pulsevm_chain_types::HaltWeight(sign_subset.len() as u128),
            finalized: true,
            finalized_block: prior,
            init_time: 0,
            votes,
        };
        manifest["halt_declaration"] = serde_json::to_value(&declaration)
            .map_err(|e| ChainError::InternalError(format!("failed to encode declaration: {e}")))?;
        manifest["halt_confirmation"] = serde_json::to_value(&confirmation).map_err(|e| {
            ChainError::InternalError(format!("failed to encode confirmation: {e}"))
        })?;
        manifest["halt_contract_ceremony"] = serde_json::to_value(&ceremony)
            .map_err(|e| ChainError::InternalError(format!("failed to encode ceremony: {e}")))?;
        manifest["halt_schedule_version"] = json!(header_schedule_version);
        // The fixture checkpoint carries no proposed schedule (synthetic
        // state never stages one): attest the absence the gate requires.
        manifest["halt_proposed_schedule"] = json!(false);
        // The cutover block entry: H's real header bytes (decoded from the
        // staged source block), signed over Leap's true digest with H's own
        // header-state inputs by the schedule key for H's producer. The
        // gate re-derives the H id from this entry and requires it to
        // equal the terminal block the confirmation binds.
        const FIXTURE_H_ROOT: [u8; 32] = [0xC1; 32];
        let mut position = 0;
        let decoded = SignedBlock::read(&source_bytes, &mut position).map_err(|error| {
            ChainError::InternalError(format!("fixture source block cannot be decoded: {error}"))
        })?;
        if position != source_bytes.len() {
            return Err(ChainError::InternalError(
                "fixture source block has trailing bytes".into(),
            ));
        }
        let halt_header = decoded.signed_block_header.header;
        let halt_header_bytes = halt_header.pack().map_err(|error| {
            ChainError::InternalError(format!("fixture H header cannot be packed: {error}"))
        })?;
        let halt_header_digest = pulsevm_crypto::Digest::hash(&halt_header_bytes).0;
        let halt_bound = {
            let mut digest_and_root = Vec::with_capacity(64);
            digest_and_root.extend_from_slice(&halt_header_digest);
            digest_and_root.extend_from_slice(&FIXTURE_H_ROOT);
            pulsevm_crypto::Digest::hash(&digest_and_root).0
        };
        let mut bound_and_schedule = Vec::with_capacity(64);
        bound_and_schedule.extend_from_slice(&halt_bound);
        bound_and_schedule.extend_from_slice(&fixture_sched_hash);
        let halt_digest = pulsevm_crypto::Digest::hash(&bound_and_schedule).0;
        let halt_producer = halt_header.producer.to_string();
        let halt_key_index = producers
            .iter()
            .position(|name| *name == halt_producer.as_str())
            .ok_or_else(|| {
                ChainError::InternalError(format!(
                    "fixture H producer {halt_producer} is not in the recorded schedule"
                ))
            })?;
        // No counts: the staged source block may carry traffic, which the
        // H entry does not stage — it proves the anchor, not emptiness.
        let mut halt_entry = Vec::with_capacity(64 + halt_header_bytes.len() + 98);
        halt_entry.extend_from_slice(&FIXTURE_H_ROOT);
        halt_entry.extend_from_slice(&fixture_sched_hash);
        halt_entry.extend_from_slice(&halt_header_bytes);
        halt_entry.push(0); // K1 tag
        halt_entry.extend_from_slice(&keys[halt_key_index].sign(&halt_digest).compact65());
        halt_entry.extend_from_slice(&source_block_id.0.0);
        manifest["halt_h_block"] = json!(hex::encode(&halt_entry));
        fs::write(manifest_path, serde_json::to_vec(&manifest).unwrap())
            .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
        Ok(())
    }

    // Signs the old network's halt commitment over a migration source block
    // with the schedule key, as the halt ceremony does. When tamper is set
    // the signature is corrupted to prove the restore fails closed.
    fn attach_halt_commitment(
        manifest_path: &str,
        source_block_num: u32,
        source_block_id: &Id,
        schedule_key_wif: &str,
        tamper: bool,
    ) -> Result<(), ChainError> {
        let signing_key = pulsevm_crypto::K1PrivateKey::from_string(schedule_key_wif)
            .map_err(|e| ChainError::InternalError(format!("bad schedule key: {e:?}")))?;
        let producer_key = signing_key.public_key().to_string();
        let digest =
            pulsevm_database::HaltCommitment::digest(source_block_num, &source_block_id.0.0);
        let mut signature = signing_key.sign(&digest).to_string();
        if tamper {
            signature = with_last_character_changed(&signature);
        }
        let manifest_bytes = fs::read(manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        manifest["halt_commitment"] = json!({
            "version": 1,
            "halt_height": source_block_num,
            "halt_block_id": hex::encode(source_block_id.as_bytes()),
            "producer_keys": [producer_key.clone()],
            "signatures": [{
                "producer": "pulse",
                "key": producer_key,
                "signature": signature,
            }],
        });
        fs::write(manifest_path, serde_json::to_vec(&manifest).unwrap())
            .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
        Ok(())
    }

    #[test]
    fn history_provider_refuses_settings_that_discard_or_disable_history() {
        let key = PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
            .unwrap();
        for (sync, production, history) in [
            (true, false, true),
            (false, true, true),
            (false, false, false),
        ] {
            let temp = get_temp_dir();
            let config = json!({"producer_name":"pulse", "history_provider":true,
                "state_sync_enabled":sync, "block_production_enabled":production,
                "state_history_enabled":history})
            .to_string()
            .into_bytes();
            let error = Controller::new()
                .initialize(
                    &Id::default(),
                    &config,
                    &generate_genesis(&key),
                    temp.path().to_str().unwrap(),
                )
                .unwrap_err();
            assert!(
                error.to_string().contains("history_provider requires"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn migration_refuses_source_id_even_with_a_valid_signed_confirmation()
    -> Result<(), ChainError> {
        let key = PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (checkpoint, manifest, mut genesis, platform, source_block, height, _, source_id) =
            migration_checkpoint_with_schedule_key(&temp, &key, &[]).await?;
        let mut value: serde_json::Value = serde_json::from_slice(&genesis).unwrap();
        value["chain_id"] = json!(hex::encode(source_id));
        genesis = serde_json::to_vec(&value).unwrap();
        let signer = pulsevm_crypto::K1PrivateKey::from_string(&key.to_string()).unwrap();
        // Sign the unsafe identity correctly: refusal must come from domain
        // separation, rather than a stale confirmation or bad signature.
        attach_halt_pair(
            &manifest,
            &mut genesis,
            &source_id,
            height,
            &source_block,
            &[signer],
            &["pulse"],
            &[0],
            &platform.0.0,
        )?;
        let config = json!({
            "producer_name":"pulse", "producer_key":key.to_string(),
            "migration_checkpoint":checkpoint,
            "migration_manifest":manifest,
            "migration_local_checkpoint_sha256":local_checkpoint_sha256(&checkpoint),
        })
        .to_string()
        .into_bytes();
        let target = temp.path().join("unsafe-target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(&platform, &config, &genesis, target.to_str().unwrap())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must differ from the source chain id"),
            "{error}"
        );
        assert!(
            !controller.db.arena_account_exists(PULSE_NAME.as_u64()),
            "unsafe checkpoint must not be installed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn migration_restore_builds_with_matching_schedule_key() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &migration_genesis,
            target_path.to_str().unwrap(),
        )?;
        assert_eq!(controller.database().revision(), source_revision);
        assert_eq!(controller.last_accepted_block().id()?, source_block_id);
        // A realistic head-relative expiry: TimePointSec::maximum() exceeds
        // the deployment max_transaction_lifetime and is dropped at build.
        let now = TimePointSec::now().sec_since_epoch();
        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account_with_expiration(
            &schedule_key,
            Name::from_str("bob")?,
            chain_id,
            TimePointSec::new(now + 1800),
        )?);
        let block = controller.build_block(&mut mempool).await?;
        assert_eq!(block.block_num(), source_block_num + 1);
        assert_eq!(*block.previous_id(), source_block_id);
        Ok(())
    }

    /// A chain restored from a migration checkpoint, ready to open with
    /// whatever protocol upgrade bytes a test wants.
    struct RestoredChain {
        temp: TempDir,
        schedule_key: PrivateKey,
        config: Vec<u8>,
        genesis: Vec<u8>,
        chain_id: Id,
        source_block_num: u32,
    }

    impl RestoredChain {
        async fn new() -> Result<Self, ChainError> {
            let schedule_key =
                PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
            let temp = get_temp_dir();
            let (
                checkpoint,
                manifest_path,
                mut genesis,
                chain_id,
                source_block_id,
                source_block_num,
                _revision,
                source_chain_id,
            ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
            let pair_key = pulsevm_crypto::K1PrivateKey::from_string(&schedule_key.to_string())
                .map_err(|e| {
                    ChainError::InternalError(format!("bad fixture schedule key: {e:?}"))
                })?;
            attach_halt_pair(
                &manifest_path,
                &mut genesis,
                &source_chain_id,
                source_block_num,
                &source_block_id,
                &[pair_key],
                &["pulse"],
                &[0],
                &chain_id.0.0,
            )?;
            let config = json!({
                "producer_name": "pulse",
                "producer_key": schedule_key.to_string(),
                "migration_checkpoint": checkpoint,
                "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
                "migration_manifest": manifest_path,
            })
            .to_string()
            .into_bytes();
            Ok(Self {
                temp,
                schedule_key,
                config,
                genesis,
                chain_id,
                source_block_num,
            })
        }

        fn path(&self) -> String {
            self.dir("target")
        }

        fn dir(&self, name: &str) -> String {
            self.temp.path().join(name).to_str().unwrap().to_string()
        }

        fn open(&self, upgrades: &[u8]) -> Result<Controller, ChainError> {
            self.open_in("target", upgrades)
        }

        /// A second node over the same checkpoint, genesis and source block, in
        /// its own data directory. Two fixtures built separately each stamp
        /// their source block with the current second, and agree only if both
        /// happen to land in the same one.
        fn open_in(&self, name: &str, upgrades: &[u8]) -> Result<Controller, ChainError> {
            let mut controller = Controller::new();
            controller.initialize_with_protocol_upgrades(
                &self.chain_id,
                &self.config,
                &self.genesis,
                upgrades,
                &self.dir(name),
            )?;
            Ok(controller)
        }

        async fn accept_account(
            &self,
            controller: &mut Controller,
            name: &str,
            max_cpu_usage_ms: u8,
        ) -> Result<usize, ChainError> {
            let now = TimePointSec::now().sec_since_epoch();
            let mut mempool = Mempool::new();
            mempool.add_transaction(create_account_with_cpu_cap(
                &self.schedule_key,
                Name::from_str(name)?,
                self.chain_id,
                TimePointSec::new(now + 1800),
                max_cpu_usage_ms,
            )?);
            let block = controller.build_block(&mut mempool).await?;
            let included = block.transactions.len();
            controller.accept_block(&block.id()?, &mut mempool)?;
            Ok(included)
        }
    }

    // Paul killed a target node twelve minutes after the cut and it refused to
    // start: the arena on disk was still at the restore revision while the
    // block log had moved on. This is that sequence on a restored chain.
    #[tokio::test]
    async fn a_killed_node_on_a_restored_chain_restarts_where_it_stopped() -> Result<(), ChainError>
    {
        let chain = RestoredChain::new().await?;
        let h = chain.source_block_num;
        let mut controller = chain.open(&[])?;
        assert_eq!(controller.database().revision(), i64::from(h));
        chain.accept_account(&mut controller, "afterone", 0).await?;
        chain.accept_account(&mut controller, "aftertwo", 0).await?;
        let root = controller.database().arena_state_root();
        // kill -9: no shutdown, no close.
        drop(controller);

        let mut reopened = chain.open(&[])?;
        assert_eq!(reopened.last_accepted_block().block_num(), h + 2);
        assert_eq!(reopened.database().revision(), i64::from(h) + 2);
        assert_eq!(reopened.database().arena_state_root(), root);
        for name in ["afterone", "aftertwo"] {
            assert!(
                reopened
                    .database()
                    .arena_account_exists(Name::from_str(name)?.as_u64())
            );
        }
        chain.accept_account(&mut reopened, "afterkill", 0).await?;
        assert_eq!(reopened.last_accepted_block().block_num(), h + 3);
        Ok(())
    }

    /// Seed a pending deferred transaction on a restored chain, the way the
    /// importer leaves an XPR one (multisig proposals carry a header cap).
    /// A signature with its last character changed, so it no longer verifies.
    /// Swapping the last character for a fixed one ('1') does nothing when the
    /// signature already ends in it, and two tests that expected a refusal were
    /// then handed a valid signature about one run in fifty (found as an
    /// intermittent failure of `migration_restore_rejects_tampered_halt_commitment`).
    fn with_last_character_changed(signature: &str) -> String {
        let mut changed = signature.to_string();
        let last = changed.pop().expect("a signature is not empty");
        changed.push(if last == '1' { '2' } else { '1' });
        assert_ne!(changed, signature, "the signature really changed");
        changed
    }

    #[test]
    fn changing_the_last_character_always_changes_it() {
        for ending in ['1', '2', 'a', 'Z', '9'] {
            let original = format!("SIG_K1_abcdef{ending}");
            let changed = with_last_character_changed(&original);
            assert_ne!(changed, original, "ending in {ending}");
            assert_eq!(changed.len(), original.len());
            assert_eq!(changed[..changed.len() - 1], original[..original.len() - 1]);
        }
    }

    fn seed_deferred_account(
        controller: &mut Controller,
        chain: &RestoredChain,
        name: &str,
        max_cpu_usage_ms: u8,
    ) -> Result<(), ChainError> {
        seed_deferred_account_at(
            controller,
            chain,
            name,
            max_cpu_usage_ms,
            TimePointSec::now().sec_since_epoch(),
        )
    }

    /// The seeded transaction's expiration is part of its id. Two controllers that
    /// must hold the same deferred row have to be seeded with the same `now`, or
    /// seeds that straddle a second boundary give them different ids (a slow
    /// runner makes that likely, and the validator then reports an unknown
    /// generated transaction).
    fn seed_deferred_account_at(
        controller: &mut Controller,
        chain: &RestoredChain,
        name: &str,
        max_cpu_usage_ms: u8,
        now: u32,
    ) -> Result<(), ChainError> {
        let scheduled = create_account_with_cpu_cap(
            &chain.schedule_key,
            Name::from_str(name)?,
            chain.chain_id,
            TimePointSec::new(now + 1800),
            max_cpu_usage_ms,
        )?;
        let trx_id: [u8; 32] = scheduled.id().as_bytes().try_into().unwrap();
        controller.db.xpr_import_deferred_transaction(
            PULSE_NAME.as_u64(),
            7,
            PULSE_NAME.as_u64(),
            trx_id,
            0,
            i64::MAX,
            0,
            scheduled.packed_trx_bytes(),
        )?;
        ResourceLimitsManager::add_pending_ram_usage(
            &mut controller.db,
            &PULSE_NAME,
            generated_transaction_billable_size(scheduled.packed_trx_bytes().len())?,
        )?;
        Ok(())
    }

    // An XPR deferred transaction that states a CPU cap in its header was
    // scheduled under Leap's units. Under version 1 the cap reads as a point
    // count and the transaction can never run; it must execute once the chain
    // reaches the activation height. This carries one across the migration.
    #[tokio::test]
    async fn an_imported_deferred_transaction_with_a_header_cap_cannot_run_under_version_one()
    -> Result<(), ChainError> {
        let chain = RestoredChain::new().await?;
        let mut controller = chain.open(&[])?;
        seed_deferred_account(&mut controller, &chain, "deferredcap", 30)?;
        let mut mempool = Mempool::new();
        // The block is built, and carries the transaction as a hard failure: it
        // asked for a cap that reads as 30 points, so it could not pay for itself.
        let block = controller.build_block(&mut mempool).await?;
        assert_eq!(block.transactions.len(), 1);
        assert!(
            matches!(
                block.transactions[0].status(),
                crate::chain::transaction::TransactionStatus::HardFail
            ),
            "retired as a failure, not executed and not silently skipped"
        );
        controller.accept_block(&block.id()?, &mut mempool)?;
        assert!(
            !controller
                .db
                .is_account(Name::from_str("deferredcap")?.as_u64())?,
            "the capped deferred transaction must not have executed under version 1"
        );
        assert_eq!(
            controller.db.deferred_transaction_count(),
            0,
            "and it is retired, not left to fail again every block"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_imported_deferred_transaction_with_a_header_cap_runs_at_the_activation_height()
    -> Result<(), ChainError> {
        let chain = RestoredChain::new().await?;
        let h = chain.source_block_num;
        let upgrades = format!(
            r#"{{"protocol_upgrades":[{{"protocol_version":3,"activation_height":{}}}]}}"#,
            h + 1
        )
        .into_bytes();
        let mut controller = chain.open(&upgrades)?;
        // One timestamp for both controllers: it is part of the transaction's id.
        let stamp = TimePointSec::now().sec_since_epoch();
        seed_deferred_account_at(&mut controller, &chain, "deferredcap", 30, stamp)?;
        let mut mempool = Mempool::new();
        let block = controller.build_block(&mut mempool).await?;
        assert_eq!(
            block.block_num(),
            h + 1,
            "the first block is the activation"
        );
        assert_eq!(block.transactions.len(), 1);
        controller.accept_block(&block.id()?, &mut mempool)?;
        assert!(
            controller
                .db
                .is_account(Name::from_str("deferredcap")?.as_u64())?
        );
        assert_eq!(controller.db.deferred_transaction_count(), 0);
        // And a validator that did not build it agrees: same block, same state.
        let mut validator = chain.open_in("validator", &upgrades)?;
        seed_deferred_account_at(&mut validator, &chain, "deferredcap", 30, stamp)?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;
        assert_eq!(
            validator.database().arena_state_root(),
            controller.database().arena_state_root()
        );
        Ok(())
    }

    // On an accepted block the state change is made durable first and the
    // activation record is written after. A kill between them at the activation
    // block leaves version 3 executed and in the state, with no record of it, and
    // the boot check then refused to start. The first block of a cutover chain is
    // that block. Recording it on start is safe only for the last block this node
    // itself executed; anything older is the stale-schedule case and stays refused.

    #[tokio::test]
    async fn a_kill_before_the_activation_record_is_written_does_not_stop_the_node()
    -> Result<(), ChainError> {
        let chain = RestoredChain::new().await?;
        let h = chain.source_block_num;
        let upgrades = format!(
            r#"{{"protocol_upgrades":[{{"protocol_version":3,"activation_height":{}}}]}}"#,
            h + 1
        )
        .into_bytes();
        let mut controller = chain.open(&upgrades)?;
        chain
            .accept_account(&mut controller, "atactivation", 30)
            .await?;
        assert_eq!(controller.last_accepted_block().block_num(), h + 1);
        drop(controller);
        // The kill landed after the state was flushed and before the record.
        let records = std::path::Path::new(&chain.path()).join("protocol_records.json");
        assert!(records.exists(), "the activation was recorded");
        std::fs::remove_file(&records).unwrap();

        let mut reopened = chain.open(&upgrades)?;
        assert_eq!(reopened.last_accepted_block().block_num(), h + 1);
        assert_eq!(reopened.protocol_version(h + 1), 3);
        assert!(records.exists(), "the record is written back");
        chain.accept_account(&mut reopened, "afteract", 30).await?;
        assert_eq!(reopened.last_accepted_block().block_num(), h + 2);
        Ok(())
    }

    // Under version 1 the header byte is a point count, so a transaction that
    // asks for any cap at all can never pay its minimum bill and is dropped.
    #[tokio::test]
    async fn a_header_cpu_cap_drops_the_transaction_under_protocol_version_one()
    -> Result<(), ChainError> {
        let chain = RestoredChain::new().await?;
        let mut controller = chain.open(&[])?;
        // The capped transaction is rejected, but the producer still builds
        // and accepts an empty block so it cannot freeze block production.
        assert_eq!(
            chain.accept_account(&mut controller, "capped", 30).await?,
            0
        );
        assert_eq!(
            chain.accept_account(&mut controller, "uncapped", 0).await?,
            1
        );
        Ok(())
    }

    // Paul's finding: activation_height 2 refuses to boot a restored chain. It
    // is correct to refuse (the chain never ran version 3 below H) but the
    // message must say what to do, and H+1 must boot, switch at the right
    // block, run a header-capped transaction, and survive a kill.

    #[tokio::test]
    async fn a_restored_chain_activates_version_three_at_h_plus_one_not_before()
    -> Result<(), ChainError> {
        let chain = RestoredChain::new().await?;
        let h = chain.source_block_num;
        let upgrades = |n: u32| {
            format!(r#"{{"protocol_upgrades":[{{"protocol_version":3,"activation_height":{n}}}]}}"#)
                .into_bytes()
        };

        // N = 2 is at or below H.
        let error = chain
            .open(&upgrades(2))
            .err()
            .expect("an upgrade at or below H cannot boot")
            .to_string();
        assert!(
            error.contains("does not match") && error.contains("activation_height H+1"),
            "the refusal must tell the operator to use H+1: {error}"
        );

        // A refused start must not have touched the chain: the same directory
        // boots with the right schedule.
        let activation = h + 1;
        let mut controller = chain.open(&upgrades(activation))?;
        assert_eq!(controller.protocol_version(h), 1);
        assert_eq!(controller.protocol_version(activation), 3);
        let next = controller.next_protocol_upgrade(h).expect("scheduled");
        assert_eq!(next.activation_height, activation);

        // The first block under version 3 carries a transaction that sets the
        // header cap. Under version 1 this transaction is dropped.
        assert_eq!(
            chain.accept_account(&mut controller, "capped", 30).await?,
            1
        );
        assert_eq!(controller.last_accepted_block().block_num(), activation);
        chain.accept_account(&mut controller, "tight", 1).await?;
        drop(controller);

        // Killed after activation: restarts at the same height with the same
        // schedule and still reports version 3.
        let mut reopened = chain.open(&upgrades(activation))?;
        assert_eq!(reopened.last_accepted_block().block_num(), activation + 1);
        assert_eq!(reopened.protocol_version(activation + 1), 3);
        for name in ["capped", "tight"] {
            assert!(
                reopened
                    .database()
                    .arena_account_exists(Name::from_str(name)?.as_u64())
            );
        }
        chain.accept_account(&mut reopened, "later", 255).await?;

        // And a validator whose bytes disagree is refused, not silently run
        // under version 1 rules.
        drop(reopened);
        assert!(
            chain.open(&[]).is_err(),
            "empty bytes must not run version 1 rules"
        );
        Ok(())
    }

    #[tokio::test]
    async fn migration_restore_refuses_to_produce_with_foreign_schedule_key()
    -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let foreign_key = PrivateKey::random();
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": foreign_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &migration_genesis,
            target_path.to_str().unwrap(),
        )?;
        assert_eq!(controller.database().revision(), source_revision);
        let now = TimePointSec::now().sec_since_epoch();
        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account_with_expiration(
            &schedule_key,
            Name::from_str("bob")?,
            chain_id,
            TimePointSec::new(now + 1800),
        )?);
        let error = controller.build_block(&mut mempool).await.unwrap_err();
        assert!(
            error.to_string().contains("refusing to produce"),
            "a node without the schedule key must fail closed, got: {error}"
        );
        Ok(())
    }

    // The two-step pair is mandatory: a manifest carrying only a legacy
    // halt commitment, and no declaration, refuses to restore.
    #[tokio::test]
    async fn migration_restore_rejects_manifest_without_halt_pair() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            _source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        attach_halt_commitment(
            &manifest_path,
            source_block_num,
            &source_block_id,
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
            false,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("two-step cutover pair"),
            "a manifest without the pair must fail closed, got: {error}"
        );
        Ok(())
    }

    // A corrupted halt commitment fails the restore closed even when the
    // pair verifies: no signature, no promotion.
    #[tokio::test]
    async fn migration_restore_rejects_tampered_halt_commitment() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
        let pair_keys = [pulse_k1];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &pair_keys,
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        attach_halt_commitment_v2(
            &manifest_path,
            source_block_num,
            &source_block_id,
            &pair_keys,
            &["pulse"],
            &[0],
            false,
        )?;
        // Corrupt one commitment signature in place; the rostered quorum no
        // longer verifies.
        let manifest_bytes = fs::read(&manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        let signature = manifest["halt_commitment"]["signatures"][0]["signature"]
            .as_str()
            .ok_or_else(|| ChainError::InternalError("commitment has no signature".into()))?;
        let tampered = with_last_character_changed(signature);
        manifest["halt_commitment"]["signatures"][0]["signature"] = json!(tampered);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap())
            .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("halt commitment"),
            "a tampered commitment must fail closed, got: {error}"
        );
        Ok(())
    }

    // Attaches a version 2 checkpoint-bound halt commitment plus a weighted
    // roster, as the on-chain ceremony exporter does. Only `sign_subset`
    // indices sign; when `tamper_checkpoint` is set the binding points at a
    // different checkpoint so the restore must fail closed.
    #[allow(clippy::too_many_arguments)]
    fn attach_halt_commitment_v2(
        manifest_path: &str,
        source_block_num: u32,
        source_block_id: &Id,
        keys: &[pulsevm_crypto::K1PrivateKey],
        producers: &[&str],
        sign_subset: &[usize],
        tamper_checkpoint: bool,
    ) -> Result<(), ChainError> {
        let manifest_bytes = fs::read(manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        let checkpoint_hex = manifest["checkpoint_sha256"]
            .as_str()
            .ok_or_else(|| ChainError::InternalError("manifest has no checkpoint hash".into()))?;
        let mut checkpoint = hex::decode(checkpoint_hex)
            .map_err(|e| ChainError::InternalError(format!("bad checkpoint hash: {e}")))?;
        if tamper_checkpoint {
            checkpoint[0] ^= 0xff;
        }
        let checkpoint_arr: [u8; 32] = checkpoint
            .clone()
            .try_into()
            .map_err(|_| ChainError::InternalError("bad checkpoint hash length".into()))?;
        let digest = pulsevm_database::HaltCommitment::digest_v2(
            source_block_num,
            &source_block_id.0.0,
            &checkpoint_arr,
        );
        let mut signatures = Vec::new();
        for &index in sign_subset {
            signatures.push(json!({
                "producer": producers[index],
                "key": keys[index].public_key().to_string(),
                "signature": keys[index].sign(&digest).to_string(),
            }));
        }
        // Unit schedule weights: the legacy commitment vehicle tallies the
        // same count quorum as the pair. Sorted by producer, mirroring the
        // declaration's member order, so the transport roster matches the
        // declared set entry-wise regardless of caller order.
        let mut roster: Vec<serde_json::Value> = keys
            .iter()
            .zip(producers.iter())
            .map(|(key, producer)| {
                json!({
                    "producer": producer,
                    "key": key.public_key().to_string(),
                    "weight": "1",
                })
            })
            .collect();
        roster.sort_by(|a, b| {
            a["producer"]
                .as_str()
                .cmp(&b["producer"].as_str())
                .then_with(|| a["key"].as_str().cmp(&b["key"].as_str()))
        });
        manifest["halt_roster"] = json!(roster);
        manifest["halt_commitment"] = json!({
            "version": 2,
            "halt_height": source_block_num,
            "halt_block_id": hex::encode(source_block_id.as_bytes()),
            "checkpoint_sha256": hex::encode(&checkpoint),
            "producer_keys": [],
            "signatures": signatures,
        });
        manifest["version"] = json!(2);
        fs::write(manifest_path, serde_json::to_vec(&manifest).unwrap())
            .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
        Ok(())
    }

    fn halt_v2_keys() -> Result<Vec<pulsevm_crypto::K1PrivateKey>, ChainError> {
        ["halt-restore-1", "halt-restore-2"]
            .iter()
            .map(|seed| {
                pulsevm_crypto::K1PrivateKey::from_seed_string(seed)
                    .map_err(|e| ChainError::InternalError(format!("bad test key: {e:?}")))
            })
            .collect()
    }

    // A version 2 checkpoint-bound commitment with a weighted roster quorum
    // restores and builds: the ceremony path, not just the v1 single key.
    #[tokio::test]
    async fn migration_restore_accepts_v2_weighted_quorum() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let keys = halt_v2_keys()?;
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(
            &temp,
            &schedule_key,
            &[("prod.a", &keys[0]), ("prod.b", &keys[1])],
        )
        .await?;
        // The declared set must equal the full checkpoint schedule, both
        // ways: pulse produced H, so it is a member of the frozen set.
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
        let all_keys = [pulse_k1, keys[0].clone(), keys[1].clone()];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )?;
        attach_halt_commitment_v2(
            &manifest_path,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            false,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &migration_genesis,
            target_path.to_str().unwrap(),
        )?;
        assert_eq!(controller.database().revision(), source_revision);
        assert_eq!(controller.last_accepted_block().id()?, source_block_id);
        Ok(())
    }

    // Paul's attack on the committee: the exporter records and declares a set
    // it controls (H's real producer plus two outsiders), the outsiders sign
    // three of three, and the staged window is a plausible empty chain. Every
    // link the pair verifier walks is internally consistent. The checkpoint,
    // though, carries the real committee the Leap snapshot stated for H, and
    // the checkpoint hash is what the fleet agreed on, so the recorded set is
    // refused at restore.
    #[tokio::test]
    async fn migration_restore_refuses_a_forged_committee_the_checkpoint_does_not_carry()
    -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let real = halt_v2_keys()?;
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(
            &temp,
            &schedule_key,
            &[("prod.a", &real[0]), ("prod.b", &real[1])],
        )
        .await?;
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
        let forged = [
            pulse_k1,
            pulsevm_crypto::K1PrivateKey::random(),
            pulsevm_crypto::K1PrivateKey::random(),
        ];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &forged,
            &["pulse", "mal.a", "mal.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("forged-target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .expect_err("a committee the checkpoint does not carry must not boot");
        assert!(
            error.to_string().contains("not bound by the checkpoint"),
            "expected the checkpoint binding to refuse the forged committee, got: {error}"
        );
        let _ = source_revision;
        Ok(())
    }

    /// Boot a fully valid migration with the locally derived hash replaced by
    /// `edit`, returning the refusal.
    async fn migration_boot_refusal(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        migration_boot_refusal_with(edit, |_| {}).await
    }

    /// As [`migration_boot_refusal`], also editing the migration genesis.
    async fn migration_boot_refusal_with(
        edit: impl FnOnce(&mut serde_json::Value),
        edit_genesis: impl FnOnce(&mut serde_json::Value),
    ) -> String {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
                .unwrap();
        let temp = get_temp_dir();
        let keys = halt_v2_keys().unwrap();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_options(
            &temp,
            &schedule_key,
            &[("prod.a", &keys[0]), ("prod.b", &keys[1])],
            true,
        )
        .await
        .unwrap();
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .unwrap();
        let all_keys = [pulse_k1, keys[0].clone(), keys[1].clone()];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )
        .unwrap();
        let mut config = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        });
        edit(&mut config);
        let mut genesis_json: serde_json::Value =
            serde_json::from_slice(&migration_genesis).unwrap();
        edit_genesis(&mut genesis_json);
        let migration_genesis = serde_json::to_vec(&genesis_json).unwrap();
        let target_path = temp.path().join("self-derivation-target");
        let mut controller = Controller::new();
        controller
            .initialize(
                &chain_id,
                &config.to_string().into_bytes(),
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .expect_err("the boot must be refused")
            .to_string()
    }

    // A node restarted before it built its first block finds an arena exactly
    // at the checkpoint revision; it is reused only after re-deriving the
    // checkpoint hash from it, and a legitimate restart must pass that.
    #[tokio::test]
    async fn migration_restart_at_the_checkpoint_revision_reuses_the_verified_arena() {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
                .unwrap();
        let temp = get_temp_dir();
        let keys = halt_v2_keys().unwrap();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_options(
            &temp,
            &schedule_key,
            &[("prod.a", &keys[0]), ("prod.b", &keys[1])],
            true,
        )
        .await
        .unwrap();
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .unwrap();
        let all_keys = [pulse_k1, keys[0].clone(), keys[1].clone()];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )
        .unwrap();
        let config = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("restart-target");
        let mut first = Controller::new();
        first
            .initialize(
                &chain_id,
                &config,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .expect("first boot restores the checkpoint");
        assert_eq!(first.database().revision(), source_revision);
        drop(first);
        let mut again = Controller::new();
        again
            .initialize(
                &chain_id,
                &config,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .expect("a restart at the checkpoint revision reuses the verified arena");
        assert_eq!(again.database().revision(), source_revision);
    }

    // A boot that restored the checkpoint but never finished verifying it (a
    // crash) must not leave a database the next start reuses: with no
    // verified-restore marker the arena is discarded and the next start
    // restores and verifies from the checkpoint again.
    #[tokio::test]
    async fn migration_crash_before_the_restore_is_verified_forces_a_fresh_restore() {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")
                .unwrap();
        let temp = get_temp_dir();
        let keys = halt_v2_keys().unwrap();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_options(
            &temp,
            &schedule_key,
            &[("prod.a", &keys[0]), ("prod.b", &keys[1])],
            true,
        )
        .await
        .unwrap();
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .unwrap();
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &[pulse_k1, keys[0].clone(), keys[1].clone()],
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )
        .unwrap();
        let config = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("crash-target");
        let boot = |controller: &mut Controller| {
            controller.initialize(
                &chain_id,
                &config,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
        };
        let mut first = Controller::new();
        boot(&mut first).expect("first boot restores and verifies");
        drop(first);
        let marker = target_path.join(RESTORE_VERIFIED_MARKER);
        assert!(marker.exists(), "a verified restore leaves its marker");
        // Simulate the crash: the arena is on disk, the marker never landed.
        std::fs::remove_file(&marker).unwrap();
        let mut second = Controller::new();
        let error = boot(&mut second).expect_err("an unverified arena must not be reused");
        assert!(
            error.to_string().contains("did not finish"),
            "unexpected refusal: {error}"
        );
        assert!(
            !Database::arena_state_file(&target_path).exists(),
            "the unverified arena was not discarded"
        );
        // MetalGo may call Shutdown after a failed Initialize: closing the
        // database must not write the discarded arena back to disk.
        second.shutdown().expect("shutdown after a refused boot");
        assert!(
            !Database::arena_state_file(&target_path).exists(),
            "shutdown re-persisted the arena a refused boot had discarded"
        );
        // The next start restores from the checkpoint and verifies it fully.
        let mut third = Controller::new();
        boot(&mut third).expect("the restart restores the checkpoint again");
        assert_eq!(third.database().revision(), source_revision);
        assert!(marker.exists());
    }

    // Self-derivation: a delivered checkpoint is only restored when this
    // operator's own derived hash is configured and equal.
    #[tokio::test]
    async fn migration_restore_requires_the_operators_own_checkpoint_hash() {
        let error = migration_boot_refusal(|config| {
            config
                .as_object_mut()
                .unwrap()
                .remove("migration_local_checkpoint_sha256");
        })
        .await;
        assert!(
            error.contains("requires migration_local_checkpoint_sha256"),
            "expected the missing-local-hash refusal, got: {error}"
        );
    }

    // The committee is pinned by a published schedule hash in the genesis: a
    // genesis without it, or with another, is refused before anything heavy.
    #[tokio::test]
    async fn migration_restore_requires_the_published_schedule_pin() {
        let missing = migration_boot_refusal_with(
            |_| {},
            |genesis| {
                genesis
                    .as_object_mut()
                    .unwrap()
                    .remove("migration_schedule_sha256");
            },
        )
        .await;
        assert!(
            missing.contains("carries no migration_schedule_sha256"),
            "expected the missing-pin refusal, got: {missing}"
        );
        let wrong = migration_boot_refusal_with(
            |_| {},
            |genesis| {
                genesis["migration_schedule_sha256"] = json!("cd".repeat(32));
            },
        )
        .await;
        assert!(
            wrong.contains("not the published schedule"),
            "expected the wrong-pin refusal, got: {wrong}"
        );
    }

    #[tokio::test]
    async fn migration_restore_refuses_a_checkpoint_the_operator_did_not_derive() {
        let error = migration_boot_refusal(|config| {
            config["migration_local_checkpoint_sha256"] = json!("ab".repeat(32));
        })
        .await;
        assert!(
            error.contains("did not derive"),
            "expected the mismatch refusal, got: {error}"
        );
    }

    // A checkpoint converted without the Leap snapshot carries no committee, so
    // there is nothing for the recorded schedule to be bound to: it refuses.
    #[tokio::test]
    async fn migration_restore_refuses_a_checkpoint_without_the_source_schedule()
    -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let keys = halt_v2_keys()?;
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_options(
            &temp,
            &schedule_key,
            &[("prod.a", &keys[0]), ("prod.b", &keys[1])],
            false,
        )
        .await?;
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
        let all_keys = [pulse_k1, keys[0].clone(), keys[1].clone()];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("unbound-target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .expect_err("a checkpoint with no source schedule must not boot");
        assert!(
            error.to_string().contains("no source schedule"),
            "expected the missing-schedule refusal, got: {error}"
        );
        // The refused boot must not leave the restored state behind, or the
        // next start would reuse it and skip the checks that just failed.
        assert!(
            !Database::arena_state_file(&target_path).exists(),
            "a refused migration boot left restored state on disk"
        );
        let mut restarted = Controller::new();
        let again = restarted
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .expect_err("a restart must be refused the same way");
        assert!(
            again.to_string().contains("no source schedule"),
            "restart took a different path: {again}"
        );
        Ok(())
    }

    // Quorum shortfall on the weighted path refuses promotion: one of three
    // weight units cannot carry a two-thirds quorum.
    #[tokio::test]
    async fn migration_restore_rejects_v2_quorum_shortfall() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let keys = halt_v2_keys()?;
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(
            &temp,
            &schedule_key,
            &[("prod.a", &keys[0]), ("prod.b", &keys[1])],
        )
        .await?;
        // One of three weight units cannot carry a two-thirds quorum: the
        // pair itself carries 3/3 (so the failure under test is the
        // commitment's), while the commitment signs with one member.
        let all_keys = [pulse_k1, keys[0].clone(), keys[1].clone()];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[0, 1, 2],
            &chain_id.0.0,
        )?;
        attach_halt_commitment_v2(
            &manifest_path,
            source_block_num,
            &source_block_id,
            &all_keys,
            &["pulse", "prod.a", "prod.b"],
            &[2],
            false,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("halt commitment"),
            "a quorum shortfall must fail closed, got: {error}"
        );
        Ok(())
    }

    // A version 2 commitment bound to a different checkpoint cannot promote
    // this checkpoint: the binding is cryptographic, not advisory.
    #[tokio::test]
    async fn migration_restore_rejects_v2_checkpoint_mismatch() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
        let pair_keys = [pulse_k1];
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &pair_keys,
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        attach_halt_commitment_v2(
            &manifest_path,
            source_block_num,
            &source_block_id,
            &pair_keys,
            &["pulse"],
            &[0],
            true,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("halt commitment"),
            "a checkpoint mismatch must fail closed, got: {error}"
        );
        Ok(())
    }

    // An unsupported manifest version fails closed before any checkpoint is
    // trusted, even when every other field is well-formed.
    #[tokio::test]
    async fn migration_restore_rejects_unsupported_manifest_version() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            migration_genesis,
            chain_id,
            _source_block_id,
            _source_block_num,
            _source_revision,
            _source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let manifest_bytes = fs::read(&manifest_path)
            .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
        manifest["version"] = json!(99);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap())
            .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let target_path = temp.path().join("target");
        let mut controller = Controller::new();
        let error = controller
            .initialize(
                &chain_id,
                &config_bytes,
                &migration_genesis,
                target_path.to_str().unwrap(),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("migration manifest"),
            "an unsupported manifest version must fail closed, got: {error}"
        );
        Ok(())
    }

    // The offline verifier is the go/no-go gate's second pair of eyes. It printed
    // PASS for a bundle whose attached source block was a different block from the
    // one the manifest names, which the node then refused. It now runs the node's
    // own check.
    #[tokio::test]
    async fn the_source_block_check_rejects_a_bundle_the_node_would_refuse()
    -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            _genesis,
            _chain_id,
            _source_block_id,
            _source_block_num,
            _source_revision,
            _source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let bytes = fs::read(&manifest_path)
            .map_err(|e| ChainError::InternalError(format!("read manifest: {e}")))?;
        let mut json: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| ChainError::InternalError(format!("parse manifest: {e}")))?;
        let manifest = |json: &serde_json::Value| -> MigrationManifest {
            serde_json::from_value(json.clone()).unwrap()
        };
        assert!(
            verify_migration_source_block(&manifest(&json)).is_ok(),
            "the real bundle passes: {checkpoint}"
        );

        // The manifest names a different block than the one attached.
        let mut other = json.clone();
        let mut id = hex::decode(other["source_block_id"].as_str().unwrap()).unwrap();
        id[31] ^= 1;
        other["source_block_id"] = json!(hex::encode(id));
        let error = verify_migration_source_block(&manifest(&other)).unwrap_err();
        assert!(error.contains("does not match manifest"), "{error}");

        // A height that is not the checkpoint's revision.
        let mut other = json.clone();
        other["checkpoint_revision"] = json!(other["checkpoint_revision"].as_i64().unwrap() + 1);
        let error = verify_migration_source_block(&manifest(&other)).unwrap_err();
        assert!(
            error.contains("does not match checkpoint revision"),
            "{error}"
        );

        // Trailing bytes after the block.
        let packed = json["source_block"].as_str().unwrap().to_owned();
        json["source_block"] = json!(format!("{packed}00"));
        let error = verify_migration_source_block(&manifest(&json)).unwrap_err();
        assert!(error.contains("trailing"), "{error}");
        Ok(())
    }

    // A validator reads the deferred-transaction mode from the manifest, so the
    // node refuses a manifest that does not record one (a deleted field is how an
    // edited manifest would look) or records one it does not understand.
    #[tokio::test]
    async fn migration_restore_requires_the_manifest_to_record_the_deferred_mode()
    -> Result<(), ChainError> {
        for edit in ["remove", "bogus"] {
            let schedule_key =
                PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
            let temp = get_temp_dir();
            let (
                checkpoint,
                manifest_path,
                mut migration_genesis,
                chain_id,
                source_block_id,
                source_block_num,
                _source_revision,
                source_chain_id,
            ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
            // A complete, signed pair: the gate under test is the deferred-mode
            // one, so everything before it must pass.
            let pulse_k1 = pulsevm_crypto::K1PrivateKey::from_string(
                "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
            )
            .map_err(|e| ChainError::InternalError(format!("bad pulse fixture key: {e:?}")))?;
            attach_halt_pair(
                &manifest_path,
                &mut migration_genesis,
                &source_chain_id,
                source_block_num,
                &source_block_id,
                &[pulse_k1],
                &["pulse"],
                &[0],
                &chain_id.0.0,
            )?;
            attach_halt_commitment_v2(
                &manifest_path,
                source_block_num,
                &source_block_id,
                &[pulsevm_crypto::K1PrivateKey::from_string(
                    "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
                )
                .map_err(|e| ChainError::InternalError(format!("{e:?}")))?],
                &["pulse"],
                &[0],
                false,
            )?;
            let manifest_bytes = fs::read(&manifest_path)
                .map_err(|e| ChainError::InternalError(format!("failed to read manifest: {e}")))?;
            let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
                .map_err(|e| ChainError::InternalError(format!("failed to parse manifest: {e}")))?;
            assert!(
                manifest.get("deferred_policy").is_some(),
                "the converter records the mode"
            );
            match edit {
                "remove" => {
                    manifest.as_object_mut().unwrap().remove("deferred_policy");
                }
                _ => manifest["deferred_policy"] = json!("bogus"),
            }
            fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap())
                .map_err(|e| ChainError::InternalError(format!("failed to write manifest: {e}")))?;
            let config_bytes = json!({
                "producer_name": "pulse",
                "producer_key": schedule_key.to_string(),
                "migration_checkpoint": checkpoint,
                "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
                "migration_manifest": manifest_path,
            })
            .to_string()
            .into_bytes();
            let target_path = temp.path().join("target");
            let mut controller = Controller::new();
            let error = controller
                .initialize(
                    &chain_id,
                    &config_bytes,
                    &migration_genesis,
                    target_path.to_str().unwrap(),
                )
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("deferred"),
                "{edit}: expected the deferred-mode refusal, got: {error}"
            );
        }
        Ok(())
    }

    // The bullish rehearsal rotates an account's authority before the halt
    // and re-checks it after promotion: pin updateauth execution, the path
    // that pre-halt traffic relies on.
    #[tokio::test]
    async fn updateauth_rotates_active_authority() -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let genesis_bytes = generate_genesis(&schedule_key);
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
        })
        .to_string()
        .into_bytes();
        let temp = get_temp_dir();
        let mut controller = Controller::new();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            temp.path().to_str().unwrap(),
        )?;
        let now = TimePointSec::now().sec_since_epoch();
        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account_with_expiration(
            &schedule_key,
            Name::from_str("alice")?,
            chain_id,
            TimePointSec::new(now + 1800),
        )?);
        let first = controller.build_block(&mut mempool).await?;
        controller.accept_block(&first.id()?, &mut mempool)?;

        let rotated_key = PrivateKey::random();
        let rotation = Authority::new(
            1,
            vec![KeyWeight::new(rotated_key.get_public_key().into_k1(), 1)],
            vec![],
            vec![],
        );
        let alice = Name::from_str("alice")?;
        let rotate = Transaction::new(
            TransactionHeader::new(
                TimePointSec::new(now + 1800),
                0,
                0,
                0u32.into(),
                0,
                0u32.into(),
            ),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                UPDATEAUTH_NAME,
                UpdateAuth {
                    account: alice,
                    permission: ACTIVE_NAME,
                    parent: Name::from_str("owner")?,
                    auth: rotation.clone(),
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
            )],
        )
        .sign(&schedule_key, &chain_id)?;
        mempool.add_transaction(PackedTransaction::from_signed_transaction(rotate)?);
        let second = controller.build_block(&mut mempool).await?;
        controller.accept_block(&second.id()?, &mut mempool)?;
        assert_eq!(
            controller
                .database()
                .arena_permission_authority(alice.as_u64(), ACTIVE_NAME.as_u64()),
            Some(rotation)
        );
        Ok(())
    }

    #[tokio::test]
    async fn producer_schedule_reconstructed_from_block_log() -> Result<(), ChainError> {
        // A schedule change rides in the signed block header, so it is recovered
        // from the block log on restart — there is no out-of-band file to lose,
        // and a chain that changed producers never silently reverts to genesis.
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let genesis_bytes = generate_genesis(&private_key);
        // The blocks are appended to the block log directly, with no history
        // logs behind them, so this fixture runs with state history off.
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
            "state_history_enabled": false,
        })
        .to_string()
        .into_bytes();
        let temp = get_temp_dir();
        let path = temp.path().to_str().unwrap().to_string();
        let new_key = PrivateKey::random();
        let new_schedule = ProducerSchedule {
            version: 1,
            producers: vec![ProducerKey {
                producer_name: Name::from_str("pulse")?,
                block_signing_key: new_key.get_public_key(),
            }],
        };

        {
            let mut controller = Controller::new();
            controller.initialize(&chain_id, &config_bytes, &genesis_bytes.to_vec(), &path)?;

            // Append the canonical pending->active header sequence. This test
            // only exercises restart reconstruction; on-chain proposal matching
            // is covered by the end-to-end proposal lifecycle test below.
            let mut previous = controller.last_accepted_block_id;
            for (height, (schedule_version, pending)) in
                [(2, (0, Some(new_schedule.clone()))), (3, (1, None))]
            {
                let block = SignedBlock::new(
                    previous,
                    BlockTimestamp::new(height),
                    PULSE_NAME,
                    VecDeque::new(),
                    Digest::default(),
                    Digest::default(),
                );
                let mut block = block;
                block.signed_block_header.header.schedule_version = schedule_version;
                block.signed_block_header.header.new_producers = pending;
                let block_id = block.id()?;
                let packed = block
                    .pack()
                    .map_err(|e| ChainError::SerializationError(e.to_string()))?;
                controller
                    .block_log
                    .as_ref()
                    .unwrap()
                    .append(block_id, &packed)
                    .map_err(|e| ChainError::InternalError(e.to_string()))?;
                previous = block_id;
            }
            controller.last_accepted_block_id = previous;
            controller.db.set_revision(3)?;
            controller.shutdown()?;
        }

        let mut reopened = Controller::new();
        reopened.initialize(&chain_id, &config_bytes, &genesis_bytes.to_vec(), &path)?;
        assert_eq!(
            reopened.active_schedule, new_schedule,
            "schedule must be reconstructed from the block log header, not a side file"
        );

        Ok(())
    }

    #[tokio::test]
    async fn onblock_schedule_proposal_reaches_header_and_activates() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let mut mempool = Mempool::new();
        let alice = Name::from_str("alice")?;
        let proposed = vec![
            ProducerKey {
                producer_name: PULSE_NAME,
                block_signing_key: private_key.get_public_key(),
            },
            ProducerKey {
                producer_name: alice,
                block_signing_key: PrivateKey::random().get_public_key(),
            },
        ];
        let packed = proposed.pack()?;
        let data: String = packed
            .iter()
            .map(|byte| format!("\\{:02x}", byte))
            .collect();
        let proposer = format!(
            r#"
            (module
              (import "env" "set_proposed_producers" (func $set (param i32 i32) (result i64)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{data}")
              (func (export "apply") (param i64 i64 i64)
                (if (i64.eq (local.get 2) (i64.const {onblock}))
                  (then (drop (call $set (i32.const 0) (i32.const {length})))))))
            "#,
            onblock = ONBLOCK_NAME.as_u64() as i64,
            length = packed.len(),
        );

        // The deployment block creates the proposed producer account. Its
        // onblock runs before setcode, so no schedule is proposed yet.
        mempool.add_transaction(create_account(&private_key, alice, chain_id)?);
        mempool.add_transaction(set_code(
            &private_key,
            PULSE_NAME,
            wat::parse_str(proposer).expect("valid proposer contract"),
            chain_id,
        )?);
        let deployment = controller.build_block(&mut mempool).await?;
        assert!(
            deployment
                .signed_block_header
                .header
                .new_schedule()?
                .is_none()
        );
        controller.accept_block(&deployment.id()?, &mut mempool)?;
        controller.set_preferred_id(deployment.id()?);

        // The proposal written by onblock belongs to the election block's state,
        // not its header. It can only enter a later header after that block is
        // irreversible; this one-producer test advances it on the next block.
        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("bob")?,
            chain_id,
        )?);
        let election = controller.build_block(&mut mempool).await?;
        assert!(
            election
                .signed_block_header
                .header
                .new_schedule()?
                .is_none()
        );
        controller.accept_block(&election.id()?, &mut mempool)?;
        controller.set_preferred_id(election.id()?);

        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("carol")?,
            chain_id,
        )?);
        let pending = controller.build_block(&mut mempool).await?;
        let header_schedule = election.signed_block_header.header.new_schedule()?;
        assert!(header_schedule.is_none());
        let header_schedule = pending
            .signed_block_header
            .header
            .new_schedule()?
            .expect("onblock proposal must be committed to the header");
        assert_eq!(header_schedule.version, 1);
        assert_eq!(header_schedule.producers, proposed);
        assert!(
            controller.db.proposed_schedule().is_none(),
            "onblock must not re-propose the schedule that just became pending"
        );

        controller.accept_block(&pending.id()?, &mut mempool)?;
        controller.set_preferred_id(pending.id()?);
        assert_eq!(controller.active_schedule.version, 0);
        assert_eq!(controller.pending_schedule, Some(header_schedule.clone()));

        // Once the pending schedule becomes irreversible, the next header names
        // it as active. The pulse entry deliberately keeps the same key, so the
        // locally produced block remains authorized after promotion.
        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("dave")?,
            chain_id,
        )?);
        let activation = controller.build_block(&mut mempool).await?;
        assert_eq!(activation.signed_block_header.header.schedule_version, 1);

        // Verify the exact same block sequence on an independent validator and
        // confirm the builder's retained state root matches the verifier's
        // state root when the producer schedule promotes (`update_producers_authority`).
        let (mut validator, _, _, _validator_temp) = init_test_controller()?;
        let mut validator_mempool = Mempool::new();
        for blk in [&deployment, &election, &pending, &activation] {
            validator.verify_block(blk, &mut validator_mempool).await?;
            validator.accept_block(&blk.id()?, &mut validator_mempool)?;
            validator.set_preferred_id(blk.id()?);
        }
        controller.accept_block(&activation.id()?, &mut mempool)?;
        assert_eq!(
            controller.database().arena_state_root(),
            validator.database().arena_state_root(),
            "builder and verifier state roots must match across schedule promotion"
        );
        assert_eq!(controller.active_schedule, header_schedule.clone());
        assert!(controller.pending_schedule.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn schedule_change_updates_producers_authority() -> Result<(), ChainError> {
        // When a new producer schedule takes effect, the pulse.prods permissions
        // must be rewritten to require >2/3 (active), >1/2 (prod.major) and >1/3
        // (prod.minor) of the scheduled producers, each counted through their
        // active permission — so producer-gated authority follows the schedule
        // instead of staying delegated to the genesis producer.
        let (mut controller, _private_key, _chain_id, _temp) = init_test_controller()?;

        let producers: Vec<ProducerKey> = ["alice", "bob", "carol", "dave", "erin"]
            .iter()
            .map(|producer| {
                Ok(ProducerKey {
                    producer_name: Name::from_str(producer)?,
                    block_signing_key: PrivateKey::random().get_public_key(),
                })
            })
            .collect::<Result<_, ChainError>>()?;
        let expected_accounts: Vec<PermissionLevelWeight> = producers
            .iter()
            .map(|producer| {
                PermissionLevelWeight::new(
                    PermissionLevel::new(producer.producer_name.into(), ACTIVE_NAME.into()),
                    1,
                )
            })
            .collect();

        controller.activate_producer_schedule(producers.clone())?;
        let producer_permissions = [
            ACTIVE_NAME,
            MAJORITY_PRODUCERS_PERMISSION_NAME,
            MINORITY_PRODUCERS_PERMISSION_NAME,
        ];
        let timestamps_before: Vec<i64> = producer_permissions
            .iter()
            .map(|permission| {
                controller
                    .db
                    .arena_permission_last_updated(PRODS_NAME.into(), (*permission).into())
                    .expect("producer permission must have a timestamp")
            })
            .collect();
        controller.update_producers_authority(&producers)?;

        // With 5 producers the thresholds are all distinct: more than 2/3 → 4,
        // more than 1/2 → 3, more than 1/3 → 2.
        let expectations = [
            (ACTIVE_NAME, 4u32),
            (MAJORITY_PRODUCERS_PERMISSION_NAME, 3u32),
            (MINORITY_PRODUCERS_PERMISSION_NAME, 2u32),
        ];
        let db = controller.db.read()?;
        for (permission_name, threshold) in expectations {
            // Confirm the permission exists, then read its authority by name
            // (owned, arena-served) rather than off a chainbase object.
            AuthorizationManager::get_permission(&db, PRODS_NAME.into(), permission_name.into())?;
            let authority = db
                .permission_authority(PRODS_NAME.into(), permission_name.into())?
                .expect("pulse.prods permission must have an authority");
            assert_eq!(
                authority,
                Authority::new(threshold, vec![], expected_accounts.clone(), vec![]),
                "pulse.prods@{} must require {} of the 5 scheduled producers",
                permission_name,
                threshold
            );
        }
        let timestamps_after: Vec<i64> = producer_permissions
            .iter()
            .map(|permission| {
                controller
                    .db
                    .arena_permission_last_updated(PRODS_NAME.into(), (*permission).into())
                    .expect("producer permission must have a timestamp")
            })
            .collect();
        assert_eq!(
            timestamps_after, timestamps_before,
            "schedule maintenance must preserve producer permission timestamps"
        );

        Ok(())
    }

    #[tokio::test]
    async fn rejects_header_schedule_change_that_execution_did_not_make() -> Result<(), ChainError>
    {
        // A header may only claim a schedule change its transactions actually
        // made. A block whose header advertises a schedule version with no
        // new_producers is self-inconsistent and must be rejected outright — even
        // with a valid signature — so a producer can't smuggle in a schedule the
        // chain never voted for.
        let (mut producer, private_key, chain_id, _p_temp) = init_test_controller()?;
        let mut p_mempool = Mempool::new();
        p_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let mut block = producer.build_block(&mut p_mempool).await?;

        // Forge a non-zero schedule version with no matching new_producers, then
        // re-sign so this is a validity failure, not a signature failure.
        block.signed_block_header.header.schedule_version = 5;
        let sig_digest = block.signed_block_header.header.sig_digest()?;
        block.signed_block_header.signature = private_key.sign(&sig_digest)?;

        let (mut validator, _pk, _cid, _v_temp) = init_test_controller()?;
        let mut v_mempool = Mempool::new();
        assert!(
            validator
                .verify_block(&block, &mut v_mempool)
                .await
                .is_err(),
            "a header schedule version with no new_producers must be rejected"
        );

        Ok(())
    }

    #[tokio::test]
    async fn refuses_to_produce_with_unscheduled_key() -> Result<(), ChainError> {
        // After the schedule rotates to a key this node does not hold, building a
        // block would produce something no one (including this node) could verify,
        // so build_block must fail closed rather than emit it.
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let other = PrivateKey::random();
        controller.activate_producer_schedule(vec![ProducerKey {
            producer_name: Name::from_str("pulse")?,
            block_signing_key: other.get_public_key(),
        }])?;

        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        assert!(
            controller.build_block(&mut mempool).await.is_err(),
            "node must refuse to produce a block it cannot validly sign"
        );

        Ok(())
    }

    #[tokio::test]
    async fn pending_upgrade_activation_does_not_reject_child_block() -> Result<(), ChainError> {
        let upgrades = json!({
            "protocol_upgrades": [{
                "protocol_version": 2,
                "activation_height": 2,
            }],
        })
        .to_string();
        let (mut producer, private_key, chain_id, _producer_temp) =
            init_test_controller_with_protocol_upgrades(upgrades.as_bytes())?;
        let mut producer_mempool = Mempool::new();

        // The first produced block is the activation block at height 2. The
        // producer accepts it before building its child, so its durable history
        // already contains that activation when it builds height 3.
        producer_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("upgradeone")?,
            chain_id,
        )?);
        let activation = producer.build_block(&mut producer_mempool).await?;
        assert_eq!(activation.block_num(), 2);
        producer.accept_block(&activation.id()?, &mut producer_mempool)?;
        producer.set_preferred_id(activation.id()?);

        producer_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("upgradetwo")?,
            chain_id,
        )?);
        let activation_child = producer.build_block(&mut producer_mempool).await?;
        producer.accept_block(&activation_child.id()?, &mut producer_mempool)?;
        producer.set_preferred_id(activation_child.id()?);
        assert_eq!(producer.db.activated_protocol_features()?.len(), 1);

        producer_mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("upgradethree")?,
            chain_id,
        )?);
        let child = producer.build_block(&mut producer_mempool).await?;
        assert_eq!(child.block_num(), 4);

        // A peer may receive and verify the activation block and its child
        // before consensus accepts either. The child must still verify against
        // the same configured schedule, even though the durable record is not
        // written until the activation block is accepted.
        let (mut validator, _validator_key, _validator_chain_id, _validator_temp) =
            init_test_controller_with_protocol_upgrades(upgrades.as_bytes())?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&activation, &mut validator_mempool)
            .await?;
        validator
            .verify_block(&activation_child, &mut validator_mempool)
            .await?;
        assert!(validator.db.activated_protocol_features()?.is_empty());
        validator
            .verify_block(&child, &mut validator_mempool)
            .await?;

        // Once the common prefix is accepted, the durable record is appended at
        // the activation height and descendants remain valid.
        validator.accept_block(&activation.id()?, &mut validator_mempool)?;
        validator.accept_block(&activation_child.id()?, &mut validator_mempool)?;
        assert_eq!(validator.db.activated_protocol_features()?.len(), 1);
        validator.accept_block(&child.id()?, &mut validator_mempool)?;
        assert_eq!(validator.last_accepted_block().block_num(), 4);
        Ok(())
    }

    #[tokio::test]
    async fn quiet_chain_heartbeat_refreshes_head_and_validates_on_peer() -> Result<(), ChainError>
    {
        let (mut producer, _, _, _producer_temp) = init_test_controller()?;
        let mut pool = Mempool::new();
        let block = producer.build_block(&mut pool).await?;
        assert!(block.transactions.is_empty());
        let (mut peer, _, _, _peer_temp) = init_test_controller()?;
        peer.verify_block(&block, &mut pool).await?;
        peer.accept_block(&block.id()?, &mut pool)?;
        producer.accept_block(&block.id()?, &mut pool)?;
        assert_eq!(peer.db.arena_state_root(), producer.db.arena_state_root());
        Ok(())
    }

    #[tokio::test]
    async fn empty_block_after_rejected_batch_is_validated_and_accepted_by_peer()
    -> Result<(), ChainError> {
        let (mut producer, producer_key, chain_id, _producer_temp) = init_test_controller()?;
        let mut producer_mempool = Mempool::new();
        producer_mempool.add_transaction(create_account(&producer_key, PULSE_NAME, chain_id)?);

        let block = producer.build_block(&mut producer_mempool).await?;
        assert!(block.transactions.is_empty());

        // Validate on an independent controller so the fast path for blocks
        // already built locally cannot hide a peer verification failure.
        let (mut validator, _validator_key, _validator_chain_id, _validator_temp) =
            init_test_controller()?;
        let mut validator_mempool = Mempool::new();
        validator
            .verify_block(&block, &mut validator_mempool)
            .await?;
        validator.accept_block(&block.id()?, &mut validator_mempool)?;

        assert_eq!(validator.last_accepted_block().id()?, block.id()?);
        assert_eq!(validator.last_accepted_block().block_num(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn unscheduled_node_refuses_before_executing_the_mempool() -> Result<(), ChainError> {
        // Every node wakes the block builder when a gossiped transaction lands in
        // its mempool, scheduled producer or not. A node whose key is not the
        // active schedule key must refuse before it executes anything: running the
        // whole mempool under the controller write lock only to discard the result
        // stalls the block_verify / block_accept that the real producer's block is
        // waiting on. Executing pops the transaction, so an untouched mempool is
        // the proof that nothing ran.
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let other = PrivateKey::random();
        controller.activate_producer_schedule(vec![ProducerKey {
            producer_name: Name::from_str("pulse")?,
            block_signing_key: other.get_public_key(),
        }])?;

        let transaction = create_account(&private_key, Name::from_str("testapi")?, chain_id)?;
        let transaction_id = *transaction.id();
        let mut mempool = Mempool::new();
        mempool.add_transaction(transaction);

        let error = controller
            .build_block(&mut mempool)
            .await
            .expect_err("an unscheduled node must not build");
        assert!(
            error.to_string().contains("refusing to produce"),
            "unexpected refusal: {error}"
        );
        assert!(
            mempool.contains(&transaction_id),
            "the refusal must come before any mempool transaction is executed"
        );

        Ok(())
    }

    #[tokio::test]
    async fn onblock_runs_at_head_of_every_block() -> Result<(), ChainError> {
        // onblock is an implicit action received by the system account. A block
        // carrying a single newaccount transaction (also received by pulse) must
        // advance pulse's received-action sequence by two — once for onblock,
        // once for newaccount. Drop onblock from the block and the delta is one,
        // so this pins the invocation, not just the build/verify merkle agreement.
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let mut mempool = Mempool::new();

        let before = controller
            .database()
            .arena_account_metadata(PULSE_NAME.as_u64())
            .unwrap()
            .recv_sequence;

        mempool.add_transaction(create_account(
            &private_key,
            Name::from_str("testapi")?,
            chain_id,
        )?);
        let block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;

        let after = controller
            .database()
            .arena_account_metadata(PULSE_NAME.as_u64())
            .unwrap()
            .recv_sequence;

        assert_eq!(
            after - before,
            2,
            "expected onblock + newaccount to each advance pulse's recv sequence"
        );

        Ok(())
    }

    // onblock executes in microseconds but is billed the configured CPU floor:
    // init_for_implicit_trx pins its explicit bill to min_transaction_cpu_usage,
    // and finalize charges that against the block's pending CPU usage. The block
    // CPU budget must drop by exactly that amount, and the net budget not at all.
    #[tokio::test]
    async fn onblock_consumes_min_transaction_cpu_usage() -> Result<(), ChainError> {
        let (mut controller, _private_key, _chain_id, _temp) = init_test_controller()?;

        let db = controller.database();
        let min_cpu_us = db.chain_config()?.min_transaction_cpu_usage as u64;
        assert!(min_cpu_us > 0, "genesis must set a non-zero CPU floor");

        let cpu_before = db.get_block_cpu_limit()?;
        let net_before = db.get_block_net_limit()?;

        let timestamp: BlockTimestamp = TimePoint::now().into();
        let previous = controller.preferred_id;
        let protocol_context = controller
            .ensure_protocol_version_supported(BlockHeader::num_from_id(&previous) + 1)?;
        let (digests, _, _) = controller.run_onblock(
            protocol_context,
            &timestamp,
            previous,
            &BlockStatus::Building,
            false,
        )?;
        assert!(
            !digests.is_empty(),
            "onblock must have executed rather than been skipped"
        );

        assert_eq!(
            db.get_block_cpu_limit()?,
            cpu_before - min_cpu_us,
            "onblock must consume exactly min_transaction_cpu_usage from the block CPU budget"
        );
        assert_eq!(
            db.get_block_net_limit()?,
            net_before,
            "onblock must not consume any block net"
        );

        Ok(())
    }

    // The implicit onblock transaction runs on behalf of the privileged pulse
    // account with no CPU ceiling: init_for_implicit_trx pins cpu_limit to -1,
    // which wasm_runtime::run treats as an unlimited metering budget. Pin that
    // end to end by deploying a contract on pulse whose apply burns far more
    // metering points than max_transaction_cpu_usage allows: a regular input
    // transaction invoking it must exhaust its finite CPU limit, while onblock
    // must run the very same code to completion — which can only happen if the
    // wasm runtime received -1.
    #[tokio::test]
    async fn onblock_passes_unlimited_cpu_limit_to_wasm() -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let ts = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let status = BlockStatus::Building;

        // Burns well over the per-transaction CPU limit of the test genesis
        // (~1e9 points), far below the unlimited budget. The loop body is packed
        // with f64.sqrt (a metered ~110 points each) so it overshoots the limit in
        // a few hundred thousand iterations rather than a billion cheap spins, which
        // keeps the onblock path (which runs it to completion) fast. Only the
        // onblock and burn actions loop — the setcode action deploying this very
        // contract also reaches apply (the receiver's code hash is read through a
        // live reference after the native handler ran) and must not burn.
        let onblock = ONBLOCK_NAME.as_u64() as i64;
        let burn = Name::from_str("burn")?.as_u64() as i64;
        let sqrts =
            "(local.set $acc (f64.sqrt (f64.add (local.get $acc) (f64.const 1))))\n".repeat(32);
        let wasm = wat::parse_str(&format!(
            r#"
            (module
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (local $i i32) (local $acc f64)
                (block $skip
                  (br_if $skip
                    (i32.and
                      (i64.ne (local.get 2) (i64.const {onblock}))
                      (i64.ne (local.get 2) (i64.const {burn}))))
                  (local.set $acc (f64.const 3.14159265358979))
                  (local.set $i (i32.const 400000))
                  (block $exit
                    (loop $spin
                      (br_if $exit (i32.eqz (local.get $i)))
                      {sqrts}
                      (local.set $i (i32.sub (local.get $i) (i32.const 1)))
                      (br $spin))))))
            "#,
        ))
        .unwrap();
        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &ts,
            &status,
        )?;

        // Sanity: under an input transaction the same code must blow through
        // the finite limit, proving the burn is heavy enough that onblock
        // below can only succeed on the unlimited budget.
        let res = controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("burn")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &ts,
            &status,
        );
        let err = match res {
            Ok(_) => panic!("an input transaction must not get an unlimited CPU budget"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("exhausted"),
            "input transaction failed for the wrong reason: {err}"
        );

        // onblock is received by pulse, so it now runs the same contract —
        // with the implicit transaction's unlimited CPU budget. A finite
        // budget would trap, onblock would be skipped, and no digests would
        // come back.
        let timestamp: BlockTimestamp = TimePoint::now().into();
        let previous = controller.preferred_id;
        let protocol_context = controller
            .ensure_protocol_version_supported(BlockHeader::num_from_id(&previous) + 1)?;
        let (digests, _, _) = controller.run_onblock(
            protocol_context,
            &timestamp,
            previous,
            &BlockStatus::Building,
            false,
        )?;
        assert!(
            !digests.is_empty(),
            "onblock must run the pulse contract to completion under a CPU limit of -1"
        );

        Ok(())
    }

    // A system contract that does not implement onblock (its dispatcher asserts
    // "unknown action" on the implicit call, as the reference chain's does) must
    // not break block production: run_onblock has to swallow the contract-level
    // rejection, undo the child session, and return no digests — leaving pulse's
    // receive sequence and the block CPU budget exactly where they were, so the
    // block still forms with only its real transactions. This pins the harden-only
    // invoke path: onblock is invoked every block but its absence is a clean no-op.
    #[tokio::test]
    async fn onblock_skipped_cleanly_when_contract_rejects_it() -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let ts = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let status = BlockStatus::Building;

        // A contract that rejects only the onblock action (so deploying it — a
        // setcode action that also reaches apply — and any other action still
        // succeed). This is exactly the shape of a system contract with no onblock
        // handler: the dispatcher asserts "unknown action".
        let onblock = ONBLOCK_NAME.as_u64() as i64;
        let wasm = wat::parse_str(&format!(
            r#"
            (module
              (import "env" "eosio_assert" (func $assert (param i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 8) "unknown action\00")
              (func (export "apply") (param i64 i64 i64)
                (block $skip
                  (br_if $skip (i64.ne (local.get 2) (i64.const {onblock})))
                  (call $assert (i32.const 0) (i32.const 8)))))
            "#,
        ))
        .unwrap();
        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &ts,
            &status,
        )?;

        let db = controller.database();
        let recv_before = db
            .arena_account_metadata(PULSE_NAME.as_u64())
            .unwrap()
            .recv_sequence;
        let cpu_before = db.get_block_cpu_limit()?;

        // onblock is received by pulse, whose contract now asserts on it. The call
        // must fail internally but run_onblock must return Ok with no digests.
        let timestamp: BlockTimestamp = TimePoint::now().into();
        let previous = controller.preferred_id;
        let (digests, _, _) = controller.run_onblock(
            controller.ensure_protocol_version_supported(2)?,
            &timestamp,
            previous,
            &BlockStatus::Building,
            false,
        )?;
        assert!(
            digests.is_empty(),
            "a rejected onblock must yield no action-receipt digests"
        );

        // The undone child session leaves no trace: no receipt was minted (recv
        // sequence unchanged) and nothing was billed to the block CPU budget.
        assert_eq!(
            db.arena_account_metadata(PULSE_NAME.as_u64())
                .unwrap()
                .recv_sequence,
            recv_before,
            "a skipped onblock must not advance pulse's receive sequence"
        );
        assert_eq!(
            db.get_block_cpu_limit()?,
            cpu_before,
            "a skipped onblock must not consume block CPU"
        );

        Ok(())
    }

    // set_resource_limits lowering an account's RAM allowance below what it is
    // already using must fail the transaction: the host has to schedule a RAM
    // re-check when the limit shrank, exactly as add_ram_usage does on a growth.
    // A privileged contract on pulse drives set_resource_limits against a victim
    // account with a real, non-trivial RAM footprint (created via newaccount).
    // Dropping its limit to 1 byte must be rejected with "insufficient ram";
    // raising it well above usage — which is still a decrease from the genesis
    // unlimited (-1) default, so it runs the same check — must be accepted.
    #[tokio::test]
    async fn set_resource_limits_below_usage_is_rejected() -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let ts = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let status = BlockStatus::Building;

        let victim = Name::from_str("victim")?;
        controller.execute_transaction(
            &create_account(&private_key, victim, chain_id)?,
            &ts,
            &status,
        )?;

        // A freshly created account already carries hundreds of bytes of account
        // and permission state, so a 1-byte limit is unambiguously below usage.
        let usage = controller
            .database()
            .get_account_ram_usage(victim.as_u64())?;
        assert!(usage > 1, "expected the new account to be using RAM");

        let shrink = Name::from_str("shrink")?.as_u64() as i64;
        let grow = Name::from_str("grow")?.as_u64() as i64;
        let victim_id = victim.as_u64() as i64;
        let wasm = wat::parse_str(&format!(
            r#"
            (module
              (import "env" "set_resource_limits"
                (func $set (param i64 i64 i64 i64)))
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (block $done
                  (block $grow
                    (br_if $grow (i64.eq (local.get 2) (i64.const {grow})))
                    (br_if $done (i64.ne (local.get 2) (i64.const {shrink})))
                    (call $set (i64.const {victim_id}) (i64.const 1)
                              (i64.const -1) (i64.const -1))
                    (br $done))
                  (call $set (i64.const {victim_id}) (i64.const 100000000)
                            (i64.const -1) (i64.const -1)))))
            "#,
        ))
        .unwrap();
        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &ts,
            &status,
        )?;

        let res = controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("shrink")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &ts,
            &status,
        );
        let err = match res {
            Ok(_) => panic!("lowering the RAM limit below usage must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("insufficient ram"),
            "rejected for the wrong reason: {err}"
        );

        // The rejected transaction rolled back, so the limit is still unlimited.
        controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("grow")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &ts,
            &status,
        )?;
        let (mut ram, mut net, mut cpu) = (0i64, 0i64, 0i64);
        controller
            .database()
            .get_account_limits(victim.as_u64(), &mut ram, &mut net, &mut cpu)?;
        assert_eq!(
            ram, 100_000_000,
            "the accepted limit change did not persist"
        );

        Ok(())
    }

    #[tokio::test]
    async fn eosio_exit_ends_action_successfully() -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let chain_id = *controller.chain_id();
        let status = BlockStatus::Building;
        let wasm = wat::parse_str(
            r#"
            (module
              (import "env" "eosio_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (call $exit (i32.const 0))))
            "#,
        )
        .expect("valid exit contract");

        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &status,
        )?;
        controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("run")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &timestamp,
            &status,
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn get_code_hash_returns_nodeos_compatible_metadata() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        activate_test_features(
            &controller,
            &[
                crate::chain::webassembly::GET_CODE_HASH_FEATURE_DIGEST,
                ACTION_RETURN_VALUE_FEATURE_DIGEST,
            ],
        )?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let status = BlockStatus::Building;
        let short = Name::from_str("short")?;
        let sentinel = "\\aa".repeat(42);
        let wasm = wat::parse_str(&format!(
            r#"
            (module
              (import "env" "get_code_hash"
                (func $get (param i64 i32 i32 i32) (result i32)))
              (import "env" "__fixunstfdi"
                (func $fix (param i64 i64) (result i64)))
              (import "env" "set_action_return_value"
                (func $return (param i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 128) "{sentinel}")
              (func (export "apply") (param i64 i64 i64)
                (if (i64.eq (local.get 2) (i64.const {short}))
                  (then
                    (drop (call $get (i64.const {account}) (i32.const 99) (i32.const 128) (i32.const 42)))
                    (call $return (i32.const 128) (i32.const 42)))
                  (else
                    (i64.store (i32.const 0)
                      (call $fix (i64.const 0) (i64.const 4611404543450677248)))
                    (drop (call $get (i64.const 0) (i32.const 65536) (i32.const 0) (i32.const 0)))
                    (drop (call $get (i64.const {account}) (i32.const 99) (i32.const 0) (i32.const 43)))
                    (call $return (i32.const 0) (i32.const 43))))))
            "#,
            account = PULSE_NAME.as_u64(),
            short = short.as_u64(),
            sentinel = sentinel,
        ))
        .expect("valid code-hash contract");
        let expected_hash = pulsevm_crypto::Digest::hash(&wasm).0;

        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &status,
        )?;
        let result = controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("read")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &timestamp,
            &status,
        )?;

        let returned = &result.trace.action_traces()[0].return_value;
        assert_eq!(returned.len(), 43);
        assert_eq!(returned[0], 0, "struct version must be version 0");
        assert_eq!(u64::from_le_bytes(returned[1..9].try_into().unwrap()), 1);
        assert_eq!(&returned[9..41], expected_hash.as_slice());
        assert_eq!(returned[41], 0, "vm type must be wasm version 0");
        assert_eq!(returned[42], 0, "vm version must be wasm version 0");

        let short_result = controller.execute_transaction(
            &call_contract(&private_key, PULSE_NAME, short, &Vec::<u8>::new(), chain_id)?,
            &timestamp,
            &status,
        )?;
        assert_eq!(
            short_result.trace.action_traces()[0]
                .return_value
                .as_slice(),
            vec![0xaa; 42]
        );

        let wasm_v2 = wat::parse_str(&format!(
            r#"
            (module
              (import "env" "get_code_hash"
                (func $get (param i64 i32 i32 i32) (result i32)))
              (import "env" "set_action_return_value"
                (func $return (param i32 i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (drop (call $get (i64.const {}) (i32.const 99) (i32.const 0) (i32.const 43)))
                (call $return (i32.const 0) (i32.const 43))))
            "#,
            PULSE_NAME.as_u64(),
        ))
        .expect("valid second code version");
        let expected_hash_v2 = pulsevm_crypto::Digest::hash(&wasm_v2).0;
        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm_v2, chain_id)?,
            &timestamp,
            &status,
        )?;
        let updated = controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("read2")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &timestamp,
            &status,
        )?;
        let updated_return = &updated.trace.action_traces()[0].return_value;
        assert_eq!(
            u64::from_le_bytes(updated_return[1..9].try_into().unwrap()),
            2
        );
        assert_eq!(&updated_return[9..41], expected_hash_v2.as_slice());

        Ok(())
    }

    #[tokio::test]
    async fn get_sender_returns_creator_receiver_for_inline_actions() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        activate_test_features(
            &controller,
            &[
                crate::chain::webassembly::GET_SENDER_FEATURE_DIGEST,
                ACTION_RETURN_VALUE_FEATURE_DIGEST,
            ],
        )?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let status = BlockStatus::Building;
        let child = Name::from_str("child")?;
        let child_action = Action::new(PULSE_NAME, child, Vec::new(), Vec::new()).pack()?;
        let child_data: String = child_action
            .iter()
            .map(|byte| format!("\\{:02x}", byte))
            .collect();
        let wasm = wat::parse_str(&format!(
            r#"
            (module
              (import "env" "get_sender" (func $sender (result i64)))
              (import "env" "send_inline" (func $inline (param i32 i32)))
              (import "env" "set_action_return_value" (func $return (param i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 64) "{child_data}")
              (func (export "apply") (param i64 i64 i64)
                (if (i64.eq (local.get 2) (i64.const {child}))
                  (then
                    (i64.store (i32.const 0) (call $sender))
                    (call $return (i32.const 0) (i32.const 8)))
                  (else
                    (i64.store (i32.const 0) (call $sender))
                    (call $return (i32.const 0) (i32.const 8))
                    (call $inline (i32.const 64) (i32.const {child_len}))))))
            "#,
            child = child.as_u64(),
            child_data = child_data,
            child_len = child_action.len(),
        ))
        .expect("valid get-sender contract");

        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &status,
        )?;
        let result = controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("root")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &timestamp,
            &status,
        )?;

        let traces = result.trace.action_traces();
        assert_eq!(traces.len(), 2, "root action must execute its inline child");
        assert_eq!(
            u64::from_le_bytes(traces[0].return_value[..8].try_into().unwrap()),
            0,
            "top-level action has no sender"
        );
        assert_eq!(
            u64::from_le_bytes(traces[1].return_value[..8].try_into().unwrap()),
            PULSE_NAME.as_u64(),
            "inline sender is the parent receiver"
        );

        Ok(())
    }

    #[tokio::test]
    async fn fixunstfdi_is_registered_and_returns_value() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        activate_test_features(&controller, &[ACTION_RETURN_VALUE_FEATURE_DIGEST])?;
        let timestamp = *controller.last_accepted_block().timestamp();
        let status = BlockStatus::Building;
        let wasm = wat::parse_str(
            r#"
            (module
              (import "env" "__fixunstfdi"
                (func $fix (param i64 i64) (result i64)))
              (import "env" "set_action_return_value"
                (func $return (param i32 i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (i64.store (i32.const 0)
                  (call $fix (i64.const 0) (i64.const 4611404543450677248)))
                (call $return (i32.const 0) (i32.const 8))))
            "#,
        )
        .expect("valid softfloat contract");

        controller.execute_transaction(
            &set_code(&private_key, PULSE_NAME, wasm, chain_id)?,
            &timestamp,
            &status,
        )?;
        let result = controller.execute_transaction(
            &call_contract(
                &private_key,
                PULSE_NAME,
                Name::from_str("soft")?,
                &Vec::<u8>::new(),
                chain_id,
            )?,
            &timestamp,
            &status,
        )?;

        assert_eq!(
            u64::from_le_bytes(
                result.trace.action_traces()[0].return_value[..8]
                    .try_into()
                    .unwrap()
            ),
            1,
            "__fixunstfdi(1.0) must return 1"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_transaction_subjectively_bills_first_authorizer() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let alice = Name::from_str("alice")?;

        let mut mempool = Mempool::new();
        mempool.add_transaction(create_account(&private_key, alice, chain_id)?);
        let account_block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&account_block.id()?, &mut mempool)?;

        let usage_before = controller
            .database()
            .arena_account_cpu_usage_value_ex(alice.as_u64())
            .unwrap();
        let parent_slot = controller.last_accepted_block().timestamp().slot();

        // Execute enough cheap actions to exceed the minimum CPU floor, then
        // make the native newaccount handler fail while decoding an empty
        // payload. This proves already-consumed work survives the failure; the
        // final receiver is pulse, but Alice is the first authorizer and must
        // own the local charge.
        let authorization = vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())];
        let mut actions = vec![
            Action::new(
                alice,
                Name::from_str("noop")?,
                vec![],
                authorization.clone(),
            );
            1_001
        ];
        actions.push(Action::new(
            PULSE_NAME,
            NEWACCOUNT_NAME,
            vec![],
            authorization,
        ));
        let failed = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            actions,
        )
        .sign(&private_key, &chain_id)?;
        mempool.add_transaction(PackedTransaction::from_signed_transaction(failed)?);
        let rejected_batch_block = controller.build_block(&mut mempool).await?;
        assert!(
            rejected_batch_block.transactions.is_empty(),
            "a block containing only a failed transaction must have no receipts"
        );
        controller.reject_block(&rejected_batch_block.id()?, &mut mempool)?;

        // Consensus state still rolls back completely.
        assert_eq!(
            controller
                .database()
                .arena_account_cpu_usage_value_ex(alice.as_u64()),
            Some(usage_before)
        );

        let now: BlockTimestamp = TimePoint::now().into();
        let query_slot = now.slot().max(parent_slot.saturating_add(1));
        let cpu_window = controller
            .database()
            .get_account_cpu_usage_average_window()?;
        let net_window = controller
            .database()
            .get_account_net_usage_average_window()?;
        let alice_bill = controller.subjective_billing.get_bill(
            alice.as_u64(),
            query_slot,
            cpu_window,
            net_window,
        );
        let pulse_bill = controller.subjective_billing.get_bill(
            PULSE_NAME.as_u64(),
            query_slot,
            cpu_window,
            net_window,
        );

        let min_cpu = controller
            .database()
            .chain_config()?
            .min_transaction_cpu_usage as u64;
        assert!(
            alice_bill.cpu > min_cpu,
            "failed work must retain actual CPU consumed above the billing floor"
        );
        assert!(alice_bill.net > 0, "failed input must retain a NET bill");
        assert_eq!(
            pulse_bill,
            SubjectiveBill::default(),
            "the receiver must not be charged instead of the first authorizer"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_push_transaction() -> Result<(), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes = generate_genesis(&private_key);
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            temp_path.path().to_str().unwrap(),
        )?;
        assert_eq!(controller.last_accepted_block().block_num(), 1);
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();
        let block_status = BlockStatus::Building;
        let result = controller.push_transaction(
            &create_account(&private_key, Name::from_str("testapi")?, chain_id)?,
            &pending_block_timestamp,
            &block_status,
        )?;
        assert_eq!(
            result.trace.receipt.status,
            crate::transaction::TransactionStatus::Executed
        );
        let found = controller
            .database()
            .is_known_unexpired_transaction(&result.trace.id.0.0)?;
        assert!(!found);

        Ok(())
    }

    // Push preflight executes the action speculatively, rolls back all state
    // and does not retain a subjective bill, whether it succeeds or fails.
    #[tokio::test]
    async fn preflight_transaction_rolls_back_and_does_not_bill() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let timestamp = controller.last_accepted_block().timestamp().clone();
        let pending_slot = timestamp.slot().saturating_add(1);

        let good = create_account(&private_key, Name::from_str("preflight")?, chain_id.clone())?;
        controller.preflight_transaction_for_mempool(&good, &timestamp, &[])?;
        assert!(
            !controller
                .database()
                .arena_account_exists(Name::from_str("preflight")?.as_u64())
        );
        assert!(
            !controller
                .database()
                .is_known_unexpired_transaction(&good.id().0.0)?
        );

        let failing = create_account(&private_key, Name::from_str("pulse")?, chain_id)?;
        let error = controller
            .preflight_transaction_for_mempool(&failing, &timestamp, &[])
            .expect_err("creating the existing pulse account must fail execution");
        assert!(error.to_string().contains("already taken"), "{error}");

        let cpu_window = controller
            .database()
            .get_account_cpu_usage_average_window()?;
        let net_window = controller
            .database()
            .get_account_net_usage_average_window()?;
        assert_eq!(
            controller.subjective_billing.get_bill(
                PULSE_NAME.as_u64(),
                pending_slot,
                cpu_window,
                net_window,
            ),
            SubjectiveBill::default(),
            "a refused push must not leave a node-local bill"
        );
        Ok(())
    }

    // Paul, 2026-12-16: a client that sends two dependent transactions back to
    // back works on Leap and lost the second one here, because the preflight
    // ran against committed state and could not see the first. Replaying the
    // pooled transactions ahead of the new one closes the same-node case.
    #[tokio::test]
    async fn preflight_sees_a_pooled_transaction_the_new_one_depends_on() -> Result<(), ChainError>
    {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let timestamp = controller.last_accepted_block().timestamp().clone();

        // The first transaction creates `alice`; the second rotates alice's
        // active permission, which cannot succeed until alice exists.
        let create = create_account(&private_key, Name::from_str("alice")?, chain_id.clone())?;
        let alice = Name::from_str("alice")?;
        let rotated = Authority::new(
            1,
            vec![KeyWeight::new(private_key.get_public_key().into_k1(), 1)],
            vec![],
            vec![],
        );
        let rotate = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                UPDATEAUTH_NAME,
                UpdateAuth {
                    account: alice,
                    permission: ACTIVE_NAME,
                    parent: Name::from_str("owner")?,
                    auth: rotated,
                }
                .pack()
                .unwrap(),
                vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
            )],
        )
        .sign(&private_key, &chain_id)?;
        let rotate = PackedTransaction::from_signed_transaction(rotate)?;

        // Against committed state alone the dependent transaction fails: alice
        // does not exist yet.
        let error = controller
            .preflight_transaction_for_mempool(&rotate, &timestamp, &[])
            .expect_err("the dependent transaction cannot succeed before its predecessor");
        assert!(
            error.to_string().contains("alice") || error.to_string().contains("does not exist"),
            "unexpected error: {error}"
        );

        // With the predecessor pooled ahead of it, the same transaction passes.
        controller.preflight_transaction_for_mempool(&rotate, &timestamp, &[create])?;

        // And the replay left no trace: alice still does not exist.
        assert!(!controller.database().arena_account_exists(alice.as_u64()));
        Ok(())
    }

    #[tokio::test]
    async fn simulate_transaction_honors_the_explicit_cpu_budget() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let block_status = BlockStatus::Building;
        let packed = create_account(&private_key, Name::from_str("budgeted")?, chain_id)?;
        // A 1-point budget cannot cover even the cheapest execution.
        let error = match controller.simulate_transaction(
            &packed,
            &pending_block_timestamp,
            &block_status,
            1,
        ) {
            Ok(_) => panic!("tiny budget must fail"),
            Err(error) => error,
        };
        let message = format!("{error}");
        assert!(
            message.contains("exhausted")
                || message.contains("exceeded")
                || message.contains("too high"),
            "unexpected error: {message}"
        );
        // No trace of the failed run may persist.
        assert!(
            !controller
                .database()
                .is_known_unexpired_transaction(&packed.id().0.0)?
        );
        Ok(())
    }

    #[tokio::test]
    async fn simulate_transaction_executes_under_a_scaled_budget() -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let block_status = BlockStatus::Building;
        let packed = create_account(&private_key, Name::from_str("simulated")?, chain_id)?;
        // Generous point budget: executes fully and reports the measured cost.
        let first = controller.simulate_transaction(
            &packed,
            &pending_block_timestamp,
            &block_status,
            1_000_000_000,
        )?;
        assert_eq!(
            first.trace.receipt.status,
            crate::transaction::TransactionStatus::Executed
        );
        assert!(first.billed_cpu_time_us > 0);
        // Repeat runs are deterministic.
        let second = controller.simulate_transaction(
            &packed,
            &pending_block_timestamp,
            &block_status,
            1_000_000_000,
        )?;
        assert_eq!(first.billed_cpu_time_us, second.billed_cpu_time_us);
        // Admission without an override behaves exactly as before.
        let admitted =
            controller.push_transaction(&packed, &pending_block_timestamp, &block_status)?;
        assert_eq!(admitted.trace.receipt.status, first.trace.receipt.status);
        // None of the three advisory runs may persist.
        assert!(
            !controller
                .database()
                .is_known_unexpired_transaction(&packed.id().0.0)?
        );
        Ok(())
    }

    /// Genesis identical to [`generate_genesis`] except for the transaction
    /// CPU cap and floor, so tests can model row budgets far below the
    /// point-denominated metering (as seen with microsecond-denominated
    /// imported mainnet state).
    fn generate_genesis_with_tx_cpu_limits(
        private_key: &PrivateKey,
        max_transaction_cpu_usage: u64,
        min_transaction_cpu_usage: u64,
    ) -> Vec<u8> {
        let mut genesis: serde_json::Value = serde_json::from_slice(&generate_genesis(private_key))
            .expect("test genesis must parse");
        genesis["initial_configuration"]["max_transaction_cpu_usage"] =
            serde_json::json!(max_transaction_cpu_usage);
        genesis["initial_configuration"]["min_transaction_cpu_usage"] =
            serde_json::json!(min_transaction_cpu_usage);
        genesis.to_string().into_bytes()
    }

    fn init_controller_with_tx_cpu_limits(
        max_transaction_cpu_usage: u64,
        min_transaction_cpu_usage: u64,
    ) -> Result<(Controller, PrivateKey, TempDir), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes = generate_genesis_with_tx_cpu_limits(
            &private_key,
            max_transaction_cpu_usage,
            min_transaction_cpu_usage,
        );
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes.to_vec(),
            temp_path.path().to_str().unwrap(),
        )?;
        Ok((controller, private_key, temp_path))
    }

    /// Genesis identical to [`generate_genesis`] except for the block CPU
    /// budget, so a test can make one block run out of CPU with ordinary
    /// transactions while the payer's own allowance stays ample.
    fn generate_genesis_with_block_cpu_limit(
        private_key: &PrivateKey,
        max_block_cpu_usage: u64,
    ) -> Vec<u8> {
        let mut genesis: serde_json::Value = serde_json::from_slice(&generate_genesis(private_key))
            .expect("test genesis must parse");
        genesis["initial_configuration"]["max_block_cpu_usage"] =
            serde_json::json!(max_block_cpu_usage);
        genesis.to_string().into_bytes()
    }

    fn init_controller_with_block_cpu_limit(
        max_block_cpu_usage: u64,
    ) -> Result<(Controller, PrivateKey, Id, TempDir), ChainError> {
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let private_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let mut controller = Controller::new();
        let genesis_bytes =
            generate_genesis_with_block_cpu_limit(&private_key, max_block_cpu_usage);
        let temp_path = get_temp_dir();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": private_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes,
            temp_path.path().to_str().unwrap(),
        )?;
        Ok((controller, private_key, chain_id, temp_path))
    }

    #[tokio::test]
    async fn simulate_transaction_reconciles_row_scale_budgets() -> Result<(), ChainError> {
        // A plain account creation measured in points with a negligible
        // floor, so the row cap below is provably smaller than its true cost
        // no matter how pricing evolves.
        let (mut standard, private_key, _temp) =
            init_controller_with_tx_cpu_limits(1_000_000_000, 1)?;
        let standard_ts = standard.last_accepted_block().timestamp().clone();
        let status = BlockStatus::Building;
        let chain_id = standard.chain_id().clone();
        let packed = create_account(&private_key, Name::from_str("scaled")?, chain_id)?;
        let measured = standard
            .simulate_transaction(&packed, &standard_ts, &status, u64::MAX)?
            .billed_cpu_time_us as u64;
        assert!(measured > 0, "execution must report a cost");
        // Rows cap the same transfer below its measured cost: the
        // row-derived path must reject it while the scaled simulation
        // admits it. This is the imported-mainnet unit gap in miniature
        // (there, microsecond rows meet point metering at ~38000x).
        let row_cap = measured / 2;
        assert!(row_cap > 0, "fixture must cost more than 1 point");
        let (mut controller, private_key, _temp) = init_controller_with_tx_cpu_limits(row_cap, 1)?;
        let pending_block_timestamp = controller.last_accepted_block().timestamp().clone();
        let packed = create_account(
            &private_key,
            Name::from_str("scaled")?,
            controller.chain_id().clone(),
        )?;
        match controller.push_transaction(&packed, &pending_block_timestamp, &status) {
            Ok(_) => panic!("row-scale budget must reject the transfer"),
            Err(_) => {}
        }
        let scaled_budget = row_cap * crate::config::POINTS_PER_US;
        let result = controller.simulate_transaction(
            &packed,
            &pending_block_timestamp,
            &status,
            scaled_budget,
        )?;
        assert_eq!(
            result.trace.receipt.status,
            crate::transaction::TransactionStatus::Executed
        );
        assert_eq!(result.billed_cpu_time_us as u64, measured);
        assert!(
            (result.billed_cpu_time_us as u64) < scaled_budget,
            "measured cost must fit the scaled budget"
        );
        assert!(
            !controller
                .database()
                .is_known_unexpired_transaction(&packed.id().0.0)?
        );
        Ok(())
    }

    /// `getAccount` shows the bill through `Controller::subjective_cpu_bill`,
    /// which reads at the current time like any later transaction would.
    #[tokio::test]
    async fn the_rpc_accessor_reports_the_live_subjective_cpu_bill() -> Result<(), ChainError> {
        let (controller, _private_key, _chain_id, _temp) = init_test_controller()?;
        let alice = Name::from_str("alice")?;
        assert_eq!(
            controller.subjective_cpu_bill(&alice)?,
            0,
            "no failures, no bill"
        );

        let db = controller.database();
        let now: BlockTimestamp = TimePoint::now().into();
        controller.subjective_billing.bill_failure(
            alice.as_u64(),
            5_000_000,
            0,
            now.slot(),
            db.get_account_cpu_usage_average_window()?,
            db.get_account_net_usage_average_window()?,
        );
        let shown = controller.subjective_cpu_bill(&alice)?;
        assert!(
            (4_900_000..=5_000_100).contains(&shown),
            "the bill is shown, give or take decay and the ledger's round-up"
        );
        assert_eq!(
            controller.subjective_cpu_bill(&Name::from_str("bob")?)?,
            0,
            "another account carries nothing"
        );
        Ok(())
    }

    /// Execution subtracts a node-local bill (left by the payer's earlier failed
    /// transactions) from the payer's available CPU, so a payer whose bill
    /// exceeds its allowance runs with a limit of 0 and everything it sends is
    /// dropped at block build. Admission has to apply the same bill, or it
    /// admits the transaction every time and the payer is never told why.
    #[tokio::test]
    async fn mempool_admission_applies_the_payers_subjective_bill() -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let ts = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();

        let alice = Name::from_str("alice")?;
        let bob = Name::from_str("bob")?;
        for name in [alice, bob] {
            controller.execute_transaction(
                &create_account(&private_key, name, chain_id)?,
                &ts,
                &BlockStatus::Building,
            )?;
        }
        // Finite stakes for both, so alice's allowance is a real number.
        {
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)?;
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1_000_000)?;
            ResourceLimitsManager::process_account_limit_updates(&mut db)?;
        }
        let trx = call_contract_as(
            &private_key,
            PULSE_NAME,
            Name::from_str("nop")?,
            &Vec::<u8>::new(),
            alice,
            chain_id,
        )?;
        controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect("a payer that can afford the transaction is admitted");

        let db = controller.database();
        let (available, _) = ResourceLimitsManager::get_account_cpu_limit(
            &db,
            &alice,
            Some(MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
        )?;
        let available = available as u64;
        let min_cpu = db.chain_config()?.min_transaction_cpu_usage as u64;
        assert!(
            available > min_cpu,
            "the fixture must start with room to spare"
        );
        let cpu_window = db.get_account_cpu_usage_average_window()?;
        let net_window = db.get_account_net_usage_average_window()?;
        let slot = ts.slot();

        // A bill that leaves a little more than the minimum: still affordable.
        // (The ledger rounds up, so test with a margin rather than the exact edge.)
        controller.subjective_billing.bill_failure(
            alice.as_u64(),
            available - min_cpu - 10,
            0,
            slot,
            cpu_window,
            net_window,
        );
        controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect("available CPU just above the minimum is still admitted");

        // A little more and execution would run with less than the minimum.
        controller.subjective_billing.bill_failure(
            alice.as_u64(),
            20,
            0,
            slot,
            cpu_window,
            net_window,
        );
        let error = controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect_err("a payer whose bill leaves under the minimum must be refused");
        let message = error.to_string();
        assert!(
            message.contains("payer alice cannot afford") && message.contains("node-local bill"),
            "the refusal must say the bill is the reason: {message}"
        );
        // Read at the slot the bill was written (the ledger decays and prunes
        // by the ordinal it is read at, so a wall-clock read years after this
        // test chain's genesis would find it fully decayed).
        let carried = controller
            .subjective_billing
            .get_bill(alice.as_u64(), slot, cpu_window, net_window)
            .cpu;
        assert!(
            carried > available - min_cpu,
            "the ledger carries the bill that explains the refusal"
        );

        // The bill is per payer: bob is unaffected.
        let bob_trx = call_contract_as(
            &private_key,
            PULSE_NAME,
            Name::from_str("nop")?,
            &Vec::<u8>::new(),
            bob,
            chain_id,
        )?;
        controller
            .validate_transaction_for_mempool(&bob_trx, &ts)
            .expect("another payer is not charged for alice's failures");

        // Clearing the ledger (as a restart or reset does) lifts the refusal.
        controller.subjective_billing.clear();
        assert_eq!(controller.subjective_cpu_bill(&alice)?, 0);
        controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect("admitted again once the bill is gone");
        Ok(())
    }

    #[tokio::test]
    async fn mempool_admission_refuses_a_payer_that_cannot_afford_the_transaction()
    -> Result<(), ChainError> {
        let (mut controller, private_key, _chain_id, _temp) = init_test_controller()?;
        let ts = controller.last_accepted_block().timestamp().clone();
        let chain_id = controller.chain_id().clone();

        // alice is created unlimited (-1) like every native newaccount; the
        // transaction below is valid in every other respect and signed with her
        // active key, so admission today accepts it regardless of her resources.
        let alice = Name::from_str("alice")?;
        controller.execute_transaction(
            &create_account(&private_key, alice, chain_id)?,
            &ts,
            &BlockStatus::Building,
        )?;
        let trx = call_contract_as(
            &private_key,
            PULSE_NAME,
            Name::from_str("nop")?,
            &Vec::<u8>::new(),
            alice,
            chain_id,
        )?;
        controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect("an unlimited payer is admitted");

        // Limits only bite once the chain has staked weight at all: like
        // EOSIO, an account is unlimited while the total weight is zero. Give
        // bob a stake so alice's own weight decides her window.
        let bob = Name::from_str("bob")?;
        controller.execute_transaction(
            &create_account(&private_key, bob, chain_id)?,
            &ts,
            &BlockStatus::Building,
        )?;
        {
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)?;
            ResourceLimitsManager::process_account_limit_updates(&mut db)?;
        }

        // Zero CPU weight: execution would run to her (empty) budget and fail
        // the objective limit; admission now refuses it up front, by name.
        {
            let mut db = controller.database();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 0)?;
            ResourceLimitsManager::process_account_limit_updates(&mut db)?;
        }
        let error = controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect_err("a payer with no CPU must be refused at admission");
        assert!(
            error.to_string().contains("payer alice cannot afford")
                && error.to_string().contains("CPU"),
            "unexpected error: {error}"
        );

        // Zero NET weight, plenty of CPU: refused for NET.
        {
            let mut db = controller.database();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 0, 1_000_000)?;
            ResourceLimitsManager::process_account_limit_updates(&mut db)?;
        }
        let error = controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect_err("a payer with no NET must be refused at admission");
        assert!(
            error.to_string().contains("NET"),
            "unexpected error: {error}"
        );

        // Funded again: admitted again.
        {
            let mut db = controller.database();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1_000_000)?;
            ResourceLimitsManager::process_account_limit_updates(&mut db)?;
        }
        controller
            .validate_transaction_for_mempool(&trx, &ts)
            .expect("a funded payer is admitted");
        Ok(())
    }

    #[test]
    fn startup_producer_key_mismatch_reports_producer_and_key_error() -> Result<(), ChainError> {
        let (matching, private_key, _chain_id, _temp) = init_test_controller()?;
        assert_eq!(matching.configured_producer_key_mismatch(), None);

        let wrong_key = PrivateKey::random();
        let chain_id =
            Id::from_str("c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6")
                .unwrap();
        let genesis_bytes = generate_genesis(&private_key);
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": wrong_key.to_string(),
        })
        .to_string()
        .into_bytes();
        let temp = get_temp_dir();
        let mut mismatch = Controller::new();
        mismatch.initialize(
            &chain_id,
            &config_bytes,
            &genesis_bytes,
            temp.path().to_str().unwrap(),
        )?;
        let message = mismatch
            .configured_producer_key_mismatch()
            .expect("wrong producer_key must be detected immediately at startup");
        assert!(message.contains("pulse"), "{message}");
        assert!(
            message.contains("does not match active schedule key"),
            "{message}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn multi_action_tx_enforces_remaining_cpu_limit_across_actions() -> Result<(), ChainError>
    {
        let (mut controller, private_key, _temp) =
            init_controller_with_tx_cpu_limits(4_000_000, 100)?;
        let chain_id = controller.chain_id().clone();
        let ts = controller.last_accepted_block().timestamp().clone();

        let contract = Name::from_str("cpuburn")?;
        controller.execute_transaction(
            &create_account(&private_key, contract, chain_id)?,
            &ts,
            &BlockStatus::Building,
        )?;

        // Action burns ~800_000 metering points per invocation (100_000 loop iterations).
        // With `max_transaction_cpu_usage = 4_000_000`, 1 action fits, whereas
        // 6 actions in one transaction must exhaust mid-execution rather than
        // giving every action its own 4_000_000 cap.
        let wat = r#"(module
            (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
                (local $i i32)
                (loop $l
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 100000)))
                )
            )
        )"#;
        let wasm = wat::parse_str(wat).expect("valid wat");
        let setcode = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode")?,
                    crate::pulse_contract::SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: Arc::new(wasm.into()),
                    }
                    .pack()?,
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&private_key, &chain_id)?;
        controller.execute_transaction(
            &PackedTransaction::from_signed_transaction(setcode)?,
            &ts,
            &BlockStatus::Building,
        )?;

        let make_burn_tx = |count: usize| -> Result<PackedTransaction, ChainError> {
            let act = Action::new(
                contract,
                Name::from_str("burn")?,
                vec![],
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            );
            let signed = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::maximum(),
                        0,
                        0,
                        0u32.into(),
                        0,
                        0u32.into(),
                    ),
                    vec![],
                    vec![act; count],
                ),
                vec![],
                vec![],
            )
            .sign(&private_key, &chain_id)?;
            PackedTransaction::from_signed_transaction(signed)
        };

        let one = make_burn_tx(1)?;
        controller.execute_transaction(&one, &ts, &BlockStatus::Building)?;

        let six = make_burn_tx(6)?;
        let Err(err) = controller.execute_transaction(&six, &ts, &BlockStatus::Building) else {
            panic!("cumulative multi-action CPU must exhaust remaining budget mid-tx");
        };
        assert!(
            matches!(err, ChainError::TxCpuUsageExceeded(_)),
            "expected TxCpuUsageExceeded, got {err:?}"
        );
        // The budget reported by WASM exhaustion must be smaller than the
        // initial 4_000_000 cap, proving prior actions deducted from the budget.
        let msg = err.to_string();
        assert!(
            msg.contains("CPU limit of ") && !msg.contains("CPU limit of 4000000 "),
            "expected reduced remaining budget in error message, got: {msg}"
        );
        Ok(())
    }

    // Paul, 2026-12-26: confirm a multi-action transaction with
    // `max_cpu_usage_ms = 1` enforces the converted 1 ms cumulative cap across
    // all actions rather than letting each action burn 1 ms or more.
    #[tokio::test]
    async fn multi_action_tx_with_header_one_ms_cap_enforces_cumulative_points_limit()
    -> Result<(), ChainError> {
        let chain = RestoredChain::new().await?;
        let upgrades = br#"{"protocol_upgrades":[{"protocol_version":3,"activation_height":3}]}"#;
        let mut controller = chain.open(upgrades)?;
        let next_height = controller.last_accepted_block().block_num() + 1;
        assert!(controller.protocol_version(next_height) >= 3);

        let contract = Name::from_str("onemscpu")?;
        let ts = controller.last_accepted_block().timestamp().clone();
        controller.execute_transaction(
            &create_account(&chain.schedule_key, contract, chain.chain_id)?,
            &ts,
            &BlockStatus::Building,
        )?;

        // ~3_000_000 points per invocation (~12x smaller than 1 ms = 38_000_000):
        // 1 action easily passes under `max_cpu_usage_ms = 1`, whereas 20
        // actions (~60_000_000 points) exceed the single 1 ms header budget.
        let wat = r#"(module
            (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
                (local $i i32)
                (loop $l
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 375000)))
                )
            )
        )"#;
        let wasm = wat::parse_str(wat).expect("valid wat");
        let setcode = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode")?,
                    crate::pulse_contract::SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: Arc::new(wasm.into()),
                    }
                    .pack()?,
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&chain.schedule_key, &chain.chain_id)?;
        controller.execute_transaction(
            &PackedTransaction::from_signed_transaction(setcode)?,
            &ts,
            &BlockStatus::Building,
        )?;

        let make_tx = |count: usize| -> Result<PackedTransaction, ChainError> {
            let act = Action::new(
                contract,
                Name::from_str("burn")?,
                vec![],
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            );
            let signed = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::maximum(),
                        0,
                        0,
                        0u32.into(),
                        1,
                        0u32.into(),
                    ),
                    vec![],
                    vec![act; count],
                ),
                vec![],
                vec![],
            )
            .sign(&chain.schedule_key, &chain.chain_id)?;
            PackedTransaction::from_signed_transaction(signed)
        };

        let one = make_tx(1)?;
        controller.preflight_direct_for_mempool(&one, &ts)?;

        let twenty = make_tx(20)?;
        let err = controller
            .preflight_direct_for_mempool(&twenty, &ts)
            .expect_err("20 actions with max_cpu_usage_ms=1 must fail 1 ms cumulative cap");
        assert!(
            matches!(err, ChainError::TxCpuUsageExceeded(_)),
            "expected TxCpuUsageExceeded, got {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn discard_unpublished_built_block_restores_txs_and_preflight_sees_unpreferred()
    -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let alice_key = PrivateKey::random();
        let alice_auth = Authority::new(
            1,
            vec![KeyWeight::new(alice_key.get_public_key().into_k1(), 1)],
            vec![],
            vec![],
        );
        let alice_create = PackedTransaction::from_signed_transaction(
            SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::maximum(),
                        0,
                        0,
                        0u32.into(),
                        0,
                        0u32.into(),
                    ),
                    vec![],
                    vec![Action::new(
                        PULSE_NAME,
                        NEWACCOUNT_NAME,
                        NewAccount {
                            creator: PULSE_NAME,
                            name: Name::from_str("alice")?,
                            owner: alice_auth.clone(),
                            active: alice_auth,
                        }
                        .pack()
                        .unwrap(),
                        vec![PermissionLevel::new(
                            PULSE_NAME.as_u64(),
                            ACTIVE_NAME.as_u64(),
                        )],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&private_key, &chain_id)?,
        )?;
        let mut mempool = Mempool::new();
        assert!(mempool.add_transaction(alice_create.clone()));

        // Build block B2 containing `alice_create`, leaving `preferred_id` at B1.
        let b2 = controller.build_block(&mut mempool).await?;
        let b2_id = b2.id()?;
        assert_eq!(b2.transactions.len(), 1);
        assert!(!mempool.contains(alice_create.id()));
        assert_ne!(controller.preferred_id, b2_id);

        // Even while B2 is built-but-unpreferred, preflight for a dependent
        // transaction by `alice` sees `alice_create` inside `verified_blocks`.
        let alice_follow = call_contract_as(
            &alice_key,
            PULSE_NAME,
            Name::from_str("nop")?,
            &Vec::<u8>::new(),
            Name::from_str("alice")?,
            chain_id,
        )?;
        let ts = BlockTimestamp::new(b2.timestamp().slot() + 1);
        controller.preflight_direct_for_mempool(&alice_follow, &ts)?;

        // Discarding the unpublished built block unwinds it and restores `alice_create`.
        assert!(controller.discard_unpublished_built_block(&b2_id, &mut mempool));
        assert!(mempool.contains(alice_create.id()));
        assert!(!controller.verified_blocks.contains_key(&b2_id));
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_transaction_in_build_block_is_dropped_without_deferral()
    -> Result<(), ChainError> {
        let (mut controller, private_key, chain_id, _temp) = init_test_controller()?;
        let dup_tx = create_account(&private_key, Name::from_str("dupbuild")?, chain_id)?;
        let dup_id = *dup_tx.id();

        let mut mempool = Mempool::new();
        assert!(mempool.add_transaction(dup_tx.clone()));
        let block = controller.build_block(&mut mempool).await?;
        controller.accept_block(&block.id()?, &mut mempool)?;

        // Simulate a stale re-admitted copy reaching `build_block_with_outcomes_sync`
        // alongside a valid transaction: the duplicate is dropped silently
        // without failing or deferring, and the valid transaction still lands.
        let valid_tx = create_account(&private_key, Name::from_str("dupvalid")?, chain_id)?;
        let valid_id = *valid_tx.id();
        assert!(mempool.add_transaction(dup_tx));
        assert!(mempool.add_transaction(valid_tx));
        let outcome = controller.build_block_with_outcomes_sync(&mut mempool)?;
        assert!(
            outcome.failed_transactions.is_empty(),
            "already-included duplicate must be dropped silently, not recorded as an execution failure"
        );
        assert!(
            !mempool.contains(&dup_id),
            "already-included duplicate must not be kept pooled or deferred for retry"
        );
        assert_eq!(
            outcome
                .block
                .transactions
                .iter()
                .map(|r| *r.transaction_id())
                .collect::<Vec<_>>(),
            vec![valid_id]
        );
        Ok(())
    }

    // #122: On an imported migration chain, in-VM DPoS schedule changes
    // (`set_proposed_producers` / `new_producers` / `schedule_version`) still
    // update `active_schedule` and `eosio.prods`, while block signing and
    // verification stay anchored to the Avalanche validator signing schedule so
    // an election removing every validator's producer never halts the chain.
    #[tokio::test]
    async fn migration_chain_keeps_producing_and_verifying_when_dpos_schedule_excludes_validator()
    -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let outsider_name = Name::from_str("outsider")?;
        let outsider_key = PrivateKey::random();

        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .map_err(|e| ChainError::InternalError(format!("bad fixture schedule key: {e:?}")))?;
        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "empty_block_interval_ms": 500,
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();

        let open_node = |dir: &str| -> Result<Controller, ChainError> {
            let mut c = Controller::new();
            c.initialize(&chain_id, &config_bytes, &migration_genesis, dir)?;
            Ok(c)
        };
        let mut producer = open_node(temp.path().join("prod").to_str().unwrap())?;
        let mut validator = open_node(temp.path().join("val").to_str().unwrap())?;
        let mut p_mempool = Mempool::new();
        let mut v_mempool = Mempool::new();

        // Install a contract on `pulse` whose `onblock` proposes a DPoS
        // schedule containing ONLY `outsider` (completely excluding `pulse`).
        let proposed = vec![ProducerKey {
            producer_name: outsider_name,
            block_signing_key: outsider_key.get_public_key(),
        }];
        let packed = proposed.pack()?;
        let data: String = packed
            .iter()
            .map(|byte| format!("\\{:02x}", byte))
            .collect();
        let proposer = format!(
            r#"
            (module
              (import "env" "set_proposed_producers" (func $set (param i32 i32) (result i64)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{data}")
              (func (export "apply") (param i64 i64 i64)
                (if (i64.eq (local.get 2) (i64.const {onblock}))
                  (then (drop (call $set (i32.const 0) (i32.const {length})))))))
            "#,
            onblock = ONBLOCK_NAME.as_u64() as i64,
            length = packed.len(),
        );
        let now = TimePointSec::now().sec_since_epoch();
        let exp = TimePointSec::new(now + 1800);
        p_mempool.add_transaction(create_account_with_expiration(
            &schedule_key,
            outsider_name,
            chain_id,
            exp,
        )?);
        p_mempool.add_transaction(set_code(
            &schedule_key,
            PULSE_NAME,
            wat::parse_str(proposer).expect("valid proposer wasm"),
            chain_id,
        )?);

        fn drive_block(producer: &mut Controller, mempool: &mut Mempool) -> SignedBlock {
            let blk = producer
                .build_block_with_outcomes_sync(mempool)
                .unwrap()
                .block;
            let id = blk.id().unwrap();
            producer.accept_block(&id, mempool).unwrap();
            producer.set_preferred_id(id);
            blk
        }

        // Block H+1: deploys `outsider` + proposer wasm (onblock runs before setcode).
        let b1 = drive_block(&mut producer, &mut p_mempool);
        // Block H+2: onblock calls set_proposed_producers([outsider]).
        let b2 = drive_block(&mut producer, &mut p_mempool);
        // Block H+3: carries `new_producers = [outsider]` (version 1) in header.
        let b3 = drive_block(&mut producer, &mut p_mempool);
        assert_eq!(
            b3.signed_block_header
                .header
                .new_schedule()?
                .expect("pending schedule emitted")
                .producers,
            proposed
        );
        // Block H+4: promotes DPoS schedule to version 1 (`[outsider]`), excluding `pulse`!
        // Previously this halted permanently because `pulse` was dropped from `block_schedule`.
        p_mempool.add_transaction(create_account_with_expiration(
            &schedule_key,
            Name::from_str("postelect")?,
            chain_id,
            exp,
        )?);
        let b4 = drive_block(&mut producer, &mut p_mempool);
        assert_eq!(b4.signed_block_header.header.schedule_version, 1);
        assert_eq!(producer.active_producer_schedule().version, 1);
        assert_eq!(producer.active_producer_schedule().producers, proposed);
        assert!(
            producer
                .database()
                .arena_account_exists(Name::from_str("postelect")?.as_u64())
        );

        // Block H+5: continues producing after the DPoS election removed `pulse`.
        p_mempool.add_transaction(create_account_with_expiration(
            &schedule_key,
            Name::from_str("stilllive")?,
            chain_id,
            exp,
        )?);
        let b5 = drive_block(&mut producer, &mut p_mempool);
        assert_eq!(b5.block_num(), source_block_num + 5);
        assert!(
            producer
                .database()
                .arena_account_exists(Name::from_str("stilllive")?.as_u64())
        );

        // Independent validator verifies and accepts every block identically,
        // and `pulse.prods@active` reflects the DPoS election (`[outsider]`).
        for blk in [&b1, &b2, &b3, &b4, &b5] {
            validator.verify_block(blk, &mut v_mempool).await?;
            validator.accept_block(&blk.id()?, &mut v_mempool)?;
            validator.set_preferred_id(blk.id()?);
        }
        assert_eq!(
            validator.database().arena_state_root(),
            producer.database().arena_state_root()
        );
        let prods_auth = validator
            .database()
            .read()?
            .permission_authority(PRODS_NAME.into(), ACTIVE_NAME.into())?
            .expect("pulse.prods@active must exist");
        assert_eq!(
            prods_auth.accounts,
            vec![PermissionLevelWeight::new(
                PermissionLevel::new(outsider_name.into(), ACTIVE_NAME.into()),
                1
            )]
        );
        Ok(())
    }

    // #113: When migration genesis configures `activation_signers` and
    // `activation_threshold`, the successor stays sealed at H (refuses H+1
    // build and peer H+1 blocks lacking a valid threshold COMMIT certificate)
    // until the certificate is supplied, and then unseals and builds H+1.
    #[tokio::test]
    async fn sealed_start_requires_threshold_commit_certificate_for_h_plus_one()
    -> Result<(), ChainError> {
        let schedule_key =
            PrivateKey::from_str("PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez")?;
        let s1 = pulsevm_crypto::K1PrivateKey::from_seed_string("sealed-s1").unwrap();
        let s2 = pulsevm_crypto::K1PrivateKey::from_seed_string("sealed-s2").unwrap();
        let s3 = pulsevm_crypto::K1PrivateKey::from_seed_string("sealed-s3").unwrap();

        let temp = get_temp_dir();
        let (
            checkpoint,
            manifest_path,
            mut migration_genesis,
            chain_id,
            source_block_id,
            source_block_num,
            _source_revision,
            source_chain_id,
        ) = migration_checkpoint_with_schedule_key(&temp, &schedule_key, &[]).await?;
        let pair_key = pulsevm_crypto::K1PrivateKey::from_string(
            "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez",
        )
        .unwrap();

        // Add 2-of-3 activation signers to migration genesis BEFORE building the
        // confirmation (since ceremony_chain_id commits to activation_signers).
        let mut g_json: serde_json::Value = serde_json::from_slice(&migration_genesis).unwrap();
        g_json["activation_signers"] = json!([
            s1.public_key().to_string(),
            s2.public_key().to_string(),
            s3.public_key().to_string(),
        ]);
        g_json["activation_threshold"] = json!(2);
        migration_genesis = serde_json::to_vec(&g_json).unwrap();

        attach_halt_pair(
            &manifest_path,
            &mut migration_genesis,
            &source_chain_id,
            source_block_num,
            &source_block_id,
            &[pair_key],
            &["pulse"],
            &[0],
            &chain_id.0.0,
        )?;

        let parsed_genesis = pulsevm_database::GenesisState::from_bytes(&migration_genesis)?;
        let ceremony_id = parsed_genesis.compute_ceremony_chain_id();
        let checkpoint_sha = parsed_genesis.migration_checkpoint_sha256.unwrap();

        // Boot sealed node without a certificate file.
        let cert_path = temp.path().join("activation-cert.json");
        let sealed_config = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
            "migration_activation_certificate": cert_path,
        })
        .to_string()
        .into_bytes();

        let mut sealed_producer = Controller::new();
        sealed_producer.initialize(
            &chain_id,
            &sealed_config,
            &migration_genesis,
            temp.path().join("sealed-prod").to_str().unwrap(),
        )?;
        assert!(sealed_producer.is_sealed_at_halt());

        // Mempool admission refuses while sealed at H.
        let now = TimePointSec::now().sec_since_epoch();
        let tx = create_account_with_expiration(
            &schedule_key,
            Name::from_str("aftercert")?,
            chain_id,
            TimePointSec::new(now + 1800),
        )?;
        let ts = *sealed_producer.last_accepted_block().timestamp();
        let admit_err = sealed_producer
            .validate_transaction_for_mempool(&tx, &ts)
            .unwrap_err();
        assert!(admit_err.to_string().contains("sealed"), "{admit_err}");

        // Building H+1 refuses while sealed.
        let mut pool = Mempool::new();
        let build_err = sealed_producer.build_block(&mut pool).await.unwrap_err();
        assert!(build_err.to_string().contains("sealed"), "{build_err}");

        // Even a rogue H+1 block signed by the producer key WITHOUT an
        // activation certificate is rejected by every validator!
        let mut rogue = SignedBlock::new(
            source_block_id,
            BlockTimestamp::new(ts.slot() + 1),
            PULSE_NAME,
            VecDeque::new(),
            Digest::default(),
            Digest::default(),
        );
        let sig_digest = rogue.signed_block_header.header.sig_digest()?;
        rogue.signed_block_header.signature = schedule_key.sign(&sig_digest)?;
        let mut v_pool = Mempool::new();
        let verify_err = sealed_producer
            .verify_block(&rogue, &mut v_pool)
            .await
            .unwrap_err();
        assert!(
            verify_err
                .to_string()
                .contains("migration activation COMMIT certificate"),
            "{verify_err}"
        );

        // Now mint an insufficient 1-of-3 cert -> still refused.
        let state_root = sealed_producer.database().arena_state_root().unwrap();
        let (template, digest) = pulsevm_chain_types::MigrationActivationCertificate::unsigned(
            &hex::encode(ceremony_id),
            source_block_num,
            &hex::encode(source_block_id.as_bytes()),
            &hex::encode(state_root),
            &hex::encode(checkpoint_sha),
        )?;
        let short_cert = pulsevm_chain_types::MigrationActivationCertificate {
            signatures: vec![pulsevm_database::HaltSignature {
                producer: "v0".into(),
                key: s1.public_key().to_string(),
                signature: s1.sign(&digest).to_string(),
            }],
            ..template.clone()
        };
        fs::write(&cert_path, serde_json::to_vec(&short_cert).unwrap()).unwrap();
        assert!(sealed_producer.is_sealed_at_halt());
        assert!(sealed_producer.build_block(&mut pool).await.is_err());

        // Mint valid 2-of-3 COMMIT cert -> unseals, admits, builds H+1 with cert,
        // and an independent validator verifies and accepts H+1 + H+2!
        let valid_cert = pulsevm_chain_types::MigrationActivationCertificate {
            signatures: vec![
                pulsevm_database::HaltSignature {
                    producer: "v0".into(),
                    key: s1.public_key().to_string(),
                    signature: s1.sign(&digest).to_string(),
                },
                pulsevm_database::HaltSignature {
                    producer: "v1".into(),
                    key: s2.public_key().to_string(),
                    signature: s2.sign(&digest).to_string(),
                },
            ],
            ..template
        };
        fs::write(&cert_path, serde_json::to_vec(&valid_cert).unwrap()).unwrap();
        assert!(!sealed_producer.is_sealed_at_halt());
        sealed_producer.validate_transaction_for_mempool(&tx, &ts)?;
        pool.add_transaction(tx);
        let h_plus_1 = sealed_producer.build_block(&mut pool).await?;
        assert_eq!(h_plus_1.block_num(), source_block_num + 1);
        assert!(
            h_plus_1
                .signed_block_header
                .header
                .activation_certificate()?
                .is_some()
        );
        sealed_producer.accept_block(&h_plus_1.id()?, &mut pool)?;
        sealed_producer.set_preferred_id(h_plus_1.id()?);

        // Validator without its own cert file still verifies H+1 from the
        // embedded header certificate!
        let val_config = json!({
            "producer_name": "pulse",
            "producer_key": schedule_key.to_string(),
            "migration_checkpoint": checkpoint,
            "migration_local_checkpoint_sha256": local_checkpoint_sha256(&checkpoint),
            "migration_manifest": manifest_path,
        })
        .to_string()
        .into_bytes();
        let mut validator = Controller::new();
        validator.initialize(
            &chain_id,
            &val_config,
            &migration_genesis,
            temp.path().join("sealed-val").to_str().unwrap(),
        )?;
        assert!(validator.is_sealed_at_halt());
        validator.verify_block(&h_plus_1, &mut v_pool).await?;
        validator.accept_block(&h_plus_1.id()?, &mut v_pool)?;
        assert!(!validator.is_sealed_at_halt());
        assert_eq!(
            validator.database().arena_state_root(),
            sealed_producer.database().arena_state_root()
        );

        // H+2 builds and verifies without needing the cert extension again.
        let tx2 = create_account_with_expiration(
            &schedule_key,
            Name::from_str("postunseal")?,
            chain_id,
            TimePointSec::new(now + 1800),
        )?;
        pool.add_transaction(tx2);
        let h_plus_2 = sealed_producer.build_block(&mut pool).await?;
        assert!(
            h_plus_2
                .signed_block_header
                .header
                .activation_certificate()?
                .is_none()
        );
        validator.verify_block(&h_plus_2, &mut v_pool).await?;
        validator.accept_block(&h_plus_2.id()?, &mut v_pool)?;
        assert_eq!(
            validator.database().arena_state_root(),
            sealed_producer.database().arena_state_root()
        );

        // If a node state-syncs past H and restarts without a certificate file
        // (its rebased block_log starts at S > H), the gate must stay unsealed
        // because H came from the manifest source_block (< S).
        let synced_dir = temp.path().join("sealed-synced-restart");
        let synced_snapshot = sealed_producer.database().snapshot_bytes()?;
        let synced_root = sealed_producer.database().arena_state_root().unwrap();
        let synced_schedule = sealed_producer.active_producer_schedule().clone();
        {
            let mut synced = Controller::new();
            synced.initialize(
                &chain_id,
                &val_config,
                &migration_genesis,
                synced_dir.to_str().unwrap(),
            )?;
            synced.apply_state_snapshot(
                h_plus_2.clone(),
                synced_schedule,
                Some(
                    synced
                        .protocol_upgrade_schedule
                        .commitment(h_plus_2.block_num()),
                ),
                synced_root,
                &synced_snapshot,
            )?;
            assert!(!synced.is_sealed_at_halt());
            synced.shutdown()?;
        }
        let mut reopened = Controller::new();
        reopened.initialize(
            &chain_id,
            &val_config,
            &migration_genesis,
            synced_dir.to_str().unwrap(),
        )?;
        assert!(
            !reopened.is_sealed_at_halt(),
            "node that state-synced past H must not re-seal at the rebased summary height on restart"
        );
        Ok(())
    }
}
