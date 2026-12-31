mod api;
mod chain;

use pulsevm_core::{
    ChainError,
    Name,
    config::{
        NodeConfig,
        PLUGIN_VERSION,
        VERSION,
    },
    controller::Controller,
    id::{
        Id,
        NodeId,
    },
    mempool::Mempool,
    state_history::StateHistoryServer,
    transaction::PackedTransaction,
};
use pulsevm_grpc::{
    http::{
        self,
        Element,
        http_server::{
            Http,
            HttpServer,
        },
    },
    prometheus::{
        Counter,
        Gauge,
        LabelPair,
        Metric,
        MetricFamily,
        MetricType,
    },
    vm::{
        self,
        Handler,
        ParseBlockResponse,
        runtime::{
            InitializeRequest,
            runtime_client::RuntimeClient,
        },
        vm_server::{
            Vm,
            VmServer,
        },
    },
};
use pulsevm_serialization::{
    Read,
    Write,
};
use spdlog::{
    debug,
    error,
    info,
    warn,
};
use std::{
    net::{
        SocketAddr,
        TcpListener,
    },
    sync::{
        Arc,
        atomic::AtomicBool,
    },
    time::{
        Duration,
        Instant,
    },
};
use tokio::{
    net::TcpListener as TokioTcpListener,
    signal::unix::{
        SignalKind,
        signal,
    },
    sync::RwLock,
};
use tokio_util::sync::CancellationToken;
use tonic::{
    Request,
    Response,
    Status,
    transport::{
        Server,
        server::TcpIncoming,
    },
};

use crate::chain::{
    BlockTimer,
    GossipType,
    Gossipable,
};

/// Default bind address for the state history WebSocket API. Used when WS_BIND
/// is unset, in which case a busy port is tolerated (see run_ws_server).
const DEFAULT_WS_BIND: &str = "0.0.0.0:9090";

/// Stop without running destructors when persistence reports that consensus
/// state may be only partly published. In particular, leaving chainbase dirty
/// makes a subsequent startup fail closed instead of silently using mismatched
/// arena and metadata files.
#[cold]
pub(crate) fn abort_on_fatal_consistency(operation: &str, error: &ChainError) -> ! {
    error!(
        "fatal consistency failure during {}: {}; aborting VM before it can resume consensus",
        operation, error
    );
    // `abort` skips logger teardown; write the same diagnostic directly so an
    // operator still has a recovery breadcrumb if the configured sink buffers.
    eprintln!(
        "FATAL: consistency failure during {operation}: {error}; aborting VM before it can resume consensus"
    );
    std::process::abort()
}

/// Whether a block is at or below the accepted head, so already decided.
fn block_is_decided_history(block_height: u32, accepted_height: u32) -> bool {
    block_height <= accepted_height
}

/// The log threshold for a `PULSEVM_LOG_LEVEL` value: info by default, and an
/// unrecognised value also means info rather than silencing or flooding the log.
fn log_level_filter(value: Option<&str>) -> spdlog::LevelFilter {
    use spdlog::{
        Level,
        LevelFilter,
    };
    match value
        .map(|text| text.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("trace") => LevelFilter::All,
        Some("debug") => LevelFilter::MoreSevereEqual(Level::Debug),
        Some("warn") | Some("warning") => LevelFilter::MoreSevereEqual(Level::Warn),
        Some("error") => LevelFilter::MoreSevereEqual(Level::Error),
        _ => LevelFilter::MoreSevereEqual(Level::Info),
    }
}

#[cfg(test)]
mod decided_history_tests {
    use super::block_is_decided_history;

    #[test]
    fn only_blocks_above_the_head_are_news() {
        assert!(block_is_decided_history(10, 10), "the head itself");
        assert!(block_is_decided_history(3, 10), "history");
        assert!(!block_is_decided_history(11, 10), "the next block");
        assert!(!block_is_decided_history(500, 10), "far ahead");
    }
}

/// Whether a state summary at `target_height` should be installed by a node at
/// `last_accepted`. A summary at or below the node's own height gains nothing, and
/// one within `min_blocks_behind` blocks is closer to a catch-up than a rebase.
fn state_sync_is_worth_it(target_height: u64, last_accepted: u64, min_blocks_behind: u64) -> bool {
    target_height > last_accepted.saturating_add(min_blocks_behind)
}

fn validate_dead_chain_shutdown_setting(config_bytes: &[u8]) -> Result<(), String> {
    let timeout = serde_json::from_slice::<serde_json::Value>(config_bytes)
        .ok()
        .and_then(|config| config.get("dead_chain_shutdown_after_secs")?.as_u64())
        .unwrap_or(0);
    if timeout == 0 {
        return Ok(());
    }
    Err("dead_chain_shutdown_after_secs is unsupported: the VM plugin cannot stop or unadvertise its MetalGo host; use a host-level health check and supervisor".into())
}

#[cfg(test)]
mod summary_format_warning_tests {
    use super::summary_format_mismatch_warning;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn an_old_format_summary_warns_once_naming_both_formats() {
        let latch = AtomicBool::new(false);
        let mut old = b"PVMSUM02".to_vec();
        old.extend_from_slice(&[1u8; 40]);
        let message = summary_format_mismatch_warning(&old, &latch).expect("first offer warns");
        assert!(
            message.contains("PVMSUM02") && message.contains("PVMSUM03"),
            "{message}"
        );
        assert!(message.contains("replaying blocks"));
        assert!(
            summary_format_mismatch_warning(&old, &latch).is_none(),
            "later offers are not repeated"
        );
    }

    #[test]
    fn a_current_or_unrelated_summary_does_not_warn() {
        let latch = AtomicBool::new(false);
        assert!(summary_format_mismatch_warning(b"PVMSUM03rest", &latch).is_none());
        assert!(summary_format_mismatch_warning(&[0u8; 32], &latch).is_none());
        assert!(
            !latch.load(std::sync::atomic::Ordering::Relaxed),
            "latch untouched"
        );
    }
}

#[cfg(test)]
mod dead_chain_setting_tests {
    use super::validate_dead_chain_shutdown_setting;

    #[test]
    fn refuses_the_unsafe_in_plugin_shutdown_setting() {
        assert!(
            validate_dead_chain_shutdown_setting(br#"{"dead_chain_shutdown_after_secs":0}"#)
                .is_ok()
        );
        let error =
            validate_dead_chain_shutdown_setting(br#"{"dead_chain_shutdown_after_secs":3600}"#)
                .unwrap_err();
        assert!(error.contains("cannot stop or unadvertise its MetalGo host"));
    }
}

#[cfg(test)]
mod state_sync_threshold_tests {
    use super::state_sync_is_worth_it;

    #[test]
    fn a_node_a_few_blocks_behind_catches_up_instead_of_syncing() {
        assert!(!state_sync_is_worth_it(100, 100, 1024), "already there");
        assert!(
            !state_sync_is_worth_it(95, 100, 1024),
            "ahead of the summary"
        );
        assert!(
            !state_sync_is_worth_it(105, 100, 1024),
            "five blocks behind"
        );
        assert!(
            !state_sync_is_worth_it(1124, 100, 1024),
            "exactly at the limit"
        );
        assert!(state_sync_is_worth_it(1125, 100, 1024), "one block past it");
        assert!(state_sync_is_worth_it(1_000_000, 0, 1024), "a fresh node");
    }

    #[test]
    fn a_zero_threshold_syncs_whenever_a_summary_is_ahead() {
        assert!(state_sync_is_worth_it(101, 100, 0));
        assert!(!state_sync_is_worth_it(100, 100, 0));
    }

    #[test]
    fn a_huge_threshold_cannot_overflow() {
        assert!(!state_sync_is_worth_it(u64::MAX, u64::MAX - 1, u64::MAX));
        assert!(!state_sync_is_worth_it(5, u64::MAX, 1024));
    }
}

#[cfg(test)]
mod engine_event_tests {
    use super::{
        next_engine_event,
        vm,
    };
    use std::{
        sync::{
            Arc,
            atomic::{
                AtomicBool,
                Ordering,
            },
        },
        time::Duration,
    };
    use tokio::sync::Notify;

    async fn ready_now() {}

    async fn never() {
        std::future::pending::<()>().await
    }

    // Paul's hang: transactions pending while the node state-syncs. The pool is
    // always ready, yet the engine must only ever be told the sync finished.
    #[tokio::test]
    async fn a_pending_transaction_does_not_end_a_state_sync_wait() {
        let syncing = AtomicBool::new(true);
        let done = Arc::new(Notify::new());
        let (idle, changed) = (AtomicBool::new(false), Notify::new());
        let wait = next_engine_event(&syncing, &idle, &changed, ready_now, &done);
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut wait)
                .await
                .is_err(),
            "reported an event while syncing without the sync having finished"
        );
        done.notify_one();
        assert_eq!(wait.await, vm::Message::StateSyncFinished);
    }

    #[tokio::test]
    async fn a_ready_pool_builds_when_the_engine_is_not_syncing() {
        let syncing = AtomicBool::new(false);
        let done = Notify::new();
        let (idle, changed) = (AtomicBool::new(false), Notify::new());
        assert_eq!(
            next_engine_event(&syncing, &idle, &changed, ready_now, &done).await,
            vm::Message::BuildBlock
        );
    }

    #[tokio::test]
    async fn the_end_of_a_sync_is_reported_when_not_syncing_too() {
        // A sync can finish after the host has already left the syncing state.
        let syncing = AtomicBool::new(false);
        let done = Notify::new();
        done.notify_one();
        let (idle, changed) = (AtomicBool::new(false), Notify::new());
        assert_eq!(
            next_engine_event(&syncing, &idle, &changed, never, &done).await,
            vm::Message::StateSyncFinished
        );
    }

    // The engine switches state while a wait is outstanding: a build signal that
    // arrives after that must be held back, not reported.
    #[tokio::test]
    async fn a_build_signal_that_races_the_switch_to_syncing_is_held_back() {
        let syncing = Arc::new(AtomicBool::new(false));
        let flag = syncing.clone();
        let done = Arc::new(Notify::new());
        let (idle, changed) = (AtomicBool::new(false), Notify::new());
        let build = move || {
            let flag = flag.clone();
            async move {
                flag.store(true, Ordering::Release);
            }
        };
        let wait = next_engine_event(&syncing, &idle, &changed, build, &done);
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut wait)
                .await
                .is_err()
        );
        done.notify_one();
        assert_eq!(wait.await, vm::Message::StateSyncFinished);
    }
    // The heartbeat keeps an idle chain building, so a node restarting into
    // bootstrap has a build signal ready the whole time. The bootstrapper refuses
    // it ("unexpected message from the VM"), so nothing may be reported until the
    // engine moves on.
    #[tokio::test]
    async fn a_ready_pool_is_not_reported_while_the_engine_bootstraps() {
        let syncing = AtomicBool::new(false);
        let bootstrapping = AtomicBool::new(true);
        let (changed, done) = (Notify::new(), Notify::new());
        let wait = next_engine_event(&syncing, &bootstrapping, &changed, ready_now, &done);
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut wait)
                .await
                .is_err(),
            "reported an event while the engine was bootstrapping"
        );
        // Leaving bootstrap wakes the wait, and the pending build goes out.
        bootstrapping.store(false, Ordering::Release);
        changed.notify_one();
        assert_eq!(wait.await, vm::Message::BuildBlock);
    }

    #[tokio::test]
    async fn a_build_signal_that_races_the_switch_to_bootstrapping_is_held_back() {
        let syncing = AtomicBool::new(false);
        let bootstrapping = Arc::new(AtomicBool::new(false));
        let flag = bootstrapping.clone();
        let (changed, done) = (Notify::new(), Notify::new());
        let build = move || {
            let flag = flag.clone();
            async move {
                flag.store(true, Ordering::Release);
            }
        };
        let wait = next_engine_event(&syncing, &bootstrapping, &changed, build, &done);
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut wait)
                .await
                .is_err()
        );
    }
}

/// The chain config's `log_level`, or none (so the default applies) when it is
/// not a level. Refusing to initialize instead would stall the chain under
/// MetalGo over a logging typo, so the bad value is logged loudly and ignored.
fn configured_log_level(node_config: &NodeConfig) -> Option<spdlog::LevelFilter> {
    node_config.log_level().unwrap_or_else(|error| {
        spdlog::error!("INVALID CHAIN CONFIG: {error}; ignoring it and using the default level. Fix the setting.");
        None
    })
}

/// The level to run at once the chain config is read: the config's `log_level`
/// when it sets one, else `PULSEVM_LOG_LEVEL`, else info.
fn resolve_log_level(
    configured: Option<spdlog::LevelFilter>,
    env: Option<&str>,
) -> spdlog::LevelFilter {
    configured.unwrap_or_else(|| log_level_filter(env))
}

#[cfg(test)]
mod log_level_tests {
    use super::{
        log_level_filter,
        resolve_log_level,
    };
    use spdlog::{
        Level,
        LevelFilter,
    };

    #[test]
    fn info_unless_asked_and_never_a_surprise() {
        assert_eq!(
            log_level_filter(None),
            LevelFilter::MoreSevereEqual(Level::Info)
        );
        assert_eq!(
            log_level_filter(Some("nonsense")),
            LevelFilter::MoreSevereEqual(Level::Info)
        );
        assert_eq!(
            log_level_filter(Some(" DEBUG ")),
            LevelFilter::MoreSevereEqual(Level::Debug)
        );
        assert_eq!(log_level_filter(Some("trace")), LevelFilter::All);
        assert_eq!(
            log_level_filter(Some("warn")),
            LevelFilter::MoreSevereEqual(Level::Warn)
        );
    }

    #[test]
    fn the_chain_config_beats_the_environment() {
        let warn = LevelFilter::MoreSevereEqual(Level::Warn);
        assert_eq!(resolve_log_level(Some(warn), Some("debug")), warn);
        assert_eq!(
            resolve_log_level(None, Some("debug")),
            LevelFilter::MoreSevereEqual(Level::Debug)
        );
        assert_eq!(
            resolve_log_level(None, None),
            LevelFilter::MoreSevereEqual(Level::Info)
        );
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 10)]
async fn main() {
    // Initialize logging. Debug is opt-in (`PULSEVM_LOG_LEVEL=debug` when the
    // binary is launched directly, `log_level` in the chain config under a host
    // such as MetalGo, which does not pass its environment to the plugin): at debug
    // the controller hashes the whole state after every block just to print it,
    // which a production node should not pay for on every block.
    spdlog::default_logger().set_level_filter(log_level_filter(
        std::env::var("PULSEVM_LOG_LEVEL").ok().as_deref(),
    ));

    {
        let build = crate::api::BuildInfo::current();
        spdlog::info!(
            "pulsevm build {} (write-ahead log {}, state hash {})",
            build.build_id,
            build.wal_format,
            build.state_hash_format
        );
    }

    let cancel = CancellationToken::new();
    let cancel_ws = cancel.clone();
    let cancel_runtime = cancel.clone();
    let avalanche_addr = std::env::var("AVALANCHE_VM_RUNTIME_ENGINE_ADDR").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind to address");
    listener
        .set_nonblocking(true)
        .expect("failed to set listener to non-blocking");
    let addr: std::net::SocketAddr = listener.local_addr().expect("failed to get local address");
    let tokio_listener =
        TokioTcpListener::from_std(listener).expect("failed to convert to tokio listener");
    let incoming = TcpIncoming::from(tokio_listener).with_nodelay(Some(true));
    // Main VM instance
    let vm = VirtualMachine::new(addr).unwrap();

    let runtime_vm = vm.clone();
    let runtime_handle = tokio::spawn(async move {
        let res = start_runtime_service(runtime_vm, incoming).await;
        // if this ends, trigger shutdown for the rest
        cancel_runtime.cancel();
        res
    });
    let mut client: RuntimeClient<tonic::transport::Channel> =
        RuntimeClient::connect(format!("http://{}", avalanche_addr))
            .await
            .expect("failed to connect to runtime engine");
    let request = Request::new(InitializeRequest {
        protocol_version: PLUGIN_VERSION,
        addr: addr.to_string(),
    });
    client
        .initialize(request)
        .await
        .expect("failed to initialize runtime engine");

    let state_history_service = StateHistoryServer::new(vm.controller.clone());
    // An explicit WS_BIND is honoured exactly; the default is allowed to move to
    // an ephemeral port so that co-located nodes do not contend for one port.
    let ws_bind_override = std::env::var("WS_BIND").ok();
    let allow_port_fallback = ws_bind_override.is_none();
    let ws_bind = ws_bind_override.unwrap_or_else(|| DEFAULT_WS_BIND.into());
    let ws_handle = tokio::spawn(async move {
        if let Err(e) = state_history_service
            .run_ws_server(&ws_bind, allow_port_fallback, cancel_ws)
            .await
        {
            spdlog::error!("WS server error: {:?}", e);
        }
    });

    // A window of refused blocks that ends with nothing more refused is still
    // reported, so a count is never left unwritten.
    {
        let refused = vm.refused_blocks.clone();
        let started = vm.started;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tick.tick().await;
                let summary = refused
                    .lock()
                    .ok()
                    .and_then(|mut log| log.flush_if_due(started.elapsed()));
                if let Some(summary) = summary {
                    spdlog::warn!("{summary}");
                }
            }
        });
    }

    // Keep listening
    let _ = runtime_handle.await;
    let _ = ws_handle.await;

    // The opt-in dead-chain watchdog shuts down the runtime server itself. Fold
    // the accepted log into the database just as the host's Shutdown RPC does.
    if let Err(error) = vm.shutdown_controller().await {
        error!("could not shut down controller: {error}");
    }

    // Gracefully shutdown
    info!("shutting down...");
}

async fn shutdown_signal(vm: VirtualMachine) {
    let mut sigterm_stream =
        signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");

    let terminate = async {
        loop {
            sigterm_stream.recv().await;

            let ready_to_terminate = vm.ready_to_terminate.clone();
            if ready_to_terminate.load(std::sync::atomic::Ordering::Relaxed) {
                info!("received SIGTERM, shutting down...");
                break;
            }

            info!("received SIGTERM, but not ready to terminate yet");
        }
    };

    let mut sigint_stream =
        signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");

    let sigint = async {
        loop {
            sigint_stream.recv().await; // We ignore SIGINT, this is in line with MetalGo's behavior
        }
    };

    tokio::select! {
        _ = terminate => {},
        _ = sigint => {},
    }
}

async fn start_runtime_service(
    vm: VirtualMachine,
    incoming: TcpIncoming,
) -> Result<(), tonic::transport::Error> {
    let shutdown_signal = shutdown_signal(vm.clone());
    Server::builder()
        .add_service(VmServer::new(vm.clone()))
        .add_service(HttpServer::new(vm.clone()))
        .serve_with_incoming_shutdown(incoming, shutdown_signal)
        .await
}

/// Recent `block_accept` durations, reported at info level so the cost of
/// accepting a block is visible under the default log config.
///
/// The debug start/end pair in `block_accept` cannot do this: debug also makes
/// the controller hash the whole arena on every accept (see
/// `Controller::accept_block`), which is the cost D24 measures the absence of
/// (#128 section 1). This ring only records an `Instant` difference already
/// bounded to the accept call; it never feeds back into execution, so it is
/// consensus-neutral.
///
/// Cadence: one info line per 20 accepted blocks, i.e. about one line per
/// 10 s at the usual 2 blocks/s, over the most recent 128 accepts.
const ACCEPT_TIMING_RING_LEN: usize = 128;
const ACCEPT_TIMING_REPORT_EVERY: u32 = 20;

struct AcceptTimingReport {
    count: usize,
    p50_us: u64,
    p99_us: u64,
    max_us: u64,
}

#[derive(Default)]
struct AcceptTimingRing {
    samples_us: std::collections::VecDeque<u64>,
    since_report: u32,
}

/// Nearest-rank percentile of an ascending slice: the smallest sample such
/// that at least `percent` percent of samples are at or below it.
fn accept_percentile_us(sorted_us: &[u64], percent: usize) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let rank = percent.saturating_mul(sorted_us.len()).saturating_add(99) / 100;
    sorted_us[rank.max(1).min(sorted_us.len()) - 1]
}

impl AcceptTimingRing {
    /// Records one accept; returns a report every `ACCEPT_TIMING_REPORT_EVERY`
    /// accepts and `None` otherwise.
    fn record(&mut self, duration: Duration) -> Option<AcceptTimingReport> {
        if self.samples_us.len() == ACCEPT_TIMING_RING_LEN {
            self.samples_us.pop_front();
        }
        self.samples_us
            .push_back(u64::try_from(duration.as_micros()).unwrap_or(u64::MAX));
        self.since_report = self.since_report.saturating_add(1);
        if self.since_report < ACCEPT_TIMING_REPORT_EVERY {
            return None;
        }
        self.since_report = 0;
        let mut sorted: Vec<u64> = self.samples_us.iter().copied().collect();
        sorted.sort_unstable();
        Some(AcceptTimingReport {
            count: sorted.len(),
            p50_us: accept_percentile_us(&sorted, 50),
            p99_us: accept_percentile_us(&sorted, 99),
            max_us: sorted.last().copied().unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod accept_timing_tests {
    use super::{
        ACCEPT_TIMING_REPORT_EVERY,
        ACCEPT_TIMING_RING_LEN,
        AcceptTimingRing,
        accept_percentile_us,
    };
    use std::time::Duration;

    #[test]
    fn percentiles_are_nearest_rank_on_exact_small_cases() {
        assert_eq!(accept_percentile_us(&[], 99), 0);
        assert_eq!(accept_percentile_us(&[7], 50), 7);
        assert_eq!(accept_percentile_us(&[7], 99), 7);
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(accept_percentile_us(&hundred, 50), 50);
        assert_eq!(accept_percentile_us(&hundred, 99), 99);
        assert_eq!(accept_percentile_us(&[10, 20], 50), 10);
        assert_eq!(accept_percentile_us(&[10, 20], 99), 20);
    }

    #[test]
    fn reports_only_on_the_cadence_and_the_ring_stays_bounded() {
        let mut ring = AcceptTimingRing::default();
        for i in 1..ACCEPT_TIMING_REPORT_EVERY {
            assert!(
                ring.record(Duration::from_micros(u64::from(i))).is_none(),
                "no report before accept {ACCEPT_TIMING_REPORT_EVERY}"
            );
        }
        let report = ring
            .record(Duration::from_micros(1_000))
            .expect("the cadence accept reports");
        assert_eq!(report.count, ACCEPT_TIMING_REPORT_EVERY as usize);
        assert_eq!(report.max_us, 1_000);
        assert!(report.p50_us <= report.p99_us && report.p99_us <= report.max_us);
        // Far more accepts than the ring holds: the oldest are evicted, so a
        // report never covers more than ACCEPT_TIMING_RING_LEN samples.
        let mut last = None;
        for _ in 0..(ACCEPT_TIMING_RING_LEN * 3) {
            if let Some(report) = ring.record(Duration::from_micros(5)) {
                last = Some(report);
            }
        }
        let last = last.expect("later cadences keep reporting");
        assert_eq!(last.count, ACCEPT_TIMING_RING_LEN);
        assert_eq!(last.p50_us, 5);
        assert_eq!(last.p99_us, 5);
        assert_eq!(last.max_us, 5, "the 1 ms outlier was evicted");
    }
}

#[derive(Clone)]
pub struct VirtualMachine {
    server_addr: SocketAddr,
    controller: Arc<RwLock<Controller>>,
    mempool: Arc<RwLock<Mempool>>,
    network_manager: Arc<RwLock<chain::NetworkManager>>,
    rpc_service: chain::RpcService,
    block_timer: Arc<RwLock<BlockTimer>>,
    ready_to_terminate: Arc<AtomicBool>,
    controller_shutdown: Arc<AtomicBool>,
    // Fired when a background state sync finishes applying, so `wait_for_event`
    // can report MESSAGE_STATE_SYNC_FINISHED to the engine.
    sync_finished: Arc<tokio::sync::Notify>,
    // True while the engine has put this VM in the state-syncing state. Read by
    // `wait_for_event`, which must report nothing but the end of the sync then.
    engine_state_syncing: Arc<AtomicBool>,
    engine_state_bootstrapping: Arc<AtomicBool>,
    engine_state_changed: Arc<tokio::sync::Notify>,
    started: std::time::Instant,
    // Refused blocks above the head, gathered into a summary per window.
    refused_blocks: Arc<std::sync::Mutex<chain::RefusedBlocks>>,
    // The state summaries this node offers, kept on disk (see chain::SummaryService).
    summaries: Arc<chain::SummaryService>,
    // Recent block_accept durations for the periodic info-level timing line.
    accept_timing: Arc<std::sync::Mutex<AcceptTimingRing>>,
}

/// What `wait_for_event` reports next.
///
/// The host takes one notification per subscription and then waits for its own
/// signal before subscribing again. A state syncer only accepts the end of the
/// sync, so a "build a block" sent while it runs is ignored by it and the end of
/// the sync is never subscribed to: the node stays in state sync until it is
/// restarted by hand. While the engine has this VM state-syncing, the only event
/// that may be reported is the sync finishing, whatever the mempool holds.
///
/// The bootstrapper refuses a "pending transactions" the same way (it logs an
/// unexpected message and takes the one notification the host allows). That never
/// showed while an idle chain had nothing to say, but the heartbeat builds empty
/// blocks on an idle chain, so a restarting node was told to build while it was
/// still bootstrapping. During bootstrap nothing is reported until the engine
/// leaves it; `state_changed` wakes the wait when it does.
async fn next_engine_event<Build, BuildFuture>(
    syncing: &AtomicBool,
    bootstrapping: &AtomicBool,
    state_changed: &tokio::sync::Notify,
    build_ready: Build,
    sync_finished: &tokio::sync::Notify,
) -> vm::Message
where
    Build: Fn() -> BuildFuture,
    BuildFuture: std::future::Future<Output = ()>,
{
    loop {
        if syncing.load(std::sync::atomic::Ordering::Acquire) {
            sync_finished.notified().await;
            return vm::Message::StateSyncFinished;
        }
        if bootstrapping.load(std::sync::atomic::Ordering::Acquire) {
            state_changed.notified().await;
            continue;
        }
        tokio::select! {
            _ = build_ready() => {
                // The state may have changed while waiting. The build signal is
                // dropped if so; the block timer raises it again on its next tick
                // once the sync is over and transactions are still pending.
                if syncing.load(std::sync::atomic::Ordering::Acquire)
                    || bootstrapping.load(std::sync::atomic::Ordering::Acquire)
                {
                    continue;
                }
                return vm::Message::BuildBlock;
            }
            _ = sync_finished.notified() => return vm::Message::StateSyncFinished,
        }
    }
}

impl VirtualMachine {
    pub fn new(server_addr: SocketAddr) -> Result<Self, Box<dyn std::error::Error>> {
        let controller = Arc::new(RwLock::new(Controller::new()));
        let mempool = Arc::new(RwLock::new(Mempool::new()));
        let network_manager = Arc::new(RwLock::new(chain::NetworkManager::new()));
        let rpc_service =
            chain::RpcService::new(mempool.clone(), controller.clone(), network_manager.clone());
        let block_timer = Arc::new(RwLock::new(BlockTimer::new(mempool.clone())));

        Ok(Self {
            server_addr,
            controller: controller,
            mempool: mempool,
            network_manager: network_manager,
            rpc_service: rpc_service,
            block_timer,
            ready_to_terminate: Arc::new(AtomicBool::new(false)),
            controller_shutdown: Arc::new(AtomicBool::new(false)),
            sync_finished: Arc::new(tokio::sync::Notify::new()),
            engine_state_syncing: Arc::new(AtomicBool::new(false)),
            engine_state_bootstrapping: Arc::new(AtomicBool::new(false)),
            engine_state_changed: Arc::new(tokio::sync::Notify::new()),
            started: std::time::Instant::now(),
            refused_blocks: Arc::new(std::sync::Mutex::new(chain::RefusedBlocks::default())),
            summaries: Arc::new(chain::SummaryService::new()),
            accept_timing: Arc::new(std::sync::Mutex::new(AcceptTimingRing::default())),
        })
    }

    async fn shutdown_controller(&self) -> Result<(), ChainError> {
        if self
            .controller_shutdown
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Ok(());
        }
        let result = self.controller.write().await.shutdown();
        if result.is_err() {
            self.controller_shutdown
                .store(false, std::sync::atomic::Ordering::Release);
        }
        result
    }
}

fn ram_usage_labels(key: pulsevm_core::RamUsageSeriesKey, overflow: bool) -> Vec<LabelPair> {
    let value = |name: &'static str, value: String| LabelPair {
        name: name.into(),
        value,
    };
    vec![
        value("code", Name::new(key.code).to_string()),
        value("scope", Name::new(key.scope).to_string()),
        value("table", Name::new(key.table).to_string()),
        value("payer", Name::new(key.payer).to_string()),
        value("overflow", overflow.to_string()),
    ]
}

fn gauge_metric(label: Vec<LabelPair>, value: f64) -> Metric {
    Metric {
        label,
        gauge: Some(Gauge { value }),
        ..Metric::default()
    }
}

fn counter_metric(label: Vec<LabelPair>, value: f64) -> Metric {
    Metric {
        label,
        counter: Some(Counter {
            value,
            ..Counter::default()
        }),
        ..Metric::default()
    }
}

fn metric_family(
    name: &'static str,
    help: &'static str,
    metric_type: MetricType,
    metric: Vec<Metric>,
) -> MetricFamily {
    MetricFamily {
        name: name.into(),
        help: help.into(),
        r#type: metric_type as i32,
        metric,
        ..MetricFamily::default()
    }
}

fn ram_usage_metric_families(snapshot: pulsevm_core::RamUsageMonitorSnapshot) -> Vec<MetricFamily> {
    let capacity = snapshot.series.len().saturating_add(1);
    let mut current = Vec::with_capacity(capacity);
    let mut allocated = Vec::with_capacity(capacity);
    let mut freed = Vec::with_capacity(capacity);
    let mut operations = Vec::with_capacity(capacity);
    for series in snapshot
        .series
        .iter()
        .map(|series| (series, false))
        .chain(std::iter::once((&snapshot.overflow, true)))
    {
        let (series, overflow) = series;
        current.push(gauge_metric(
            ram_usage_labels(series.key, overflow),
            series.current_bytes as f64,
        ));
        allocated.push(counter_metric(
            ram_usage_labels(series.key, overflow),
            series.allocated_bytes_total as f64,
        ));
        freed.push(counter_metric(
            ram_usage_labels(series.key, overflow),
            series.freed_bytes_total as f64,
        ));
        operations.push(counter_metric(
            ram_usage_labels(series.key, overflow),
            series.operations_total as f64,
        ));
    }

    vec![
        metric_family(
            "pulsevm_contract_ram_bytes",
            "Current accepted logical contract RAM usage.",
            MetricType::Gauge,
            current,
        ),
        metric_family(
            "pulsevm_contract_ram_allocated_bytes_total",
            "Logical contract RAM bytes allocated by accepted workload since startup.",
            MetricType::Counter,
            allocated,
        ),
        metric_family(
            "pulsevm_contract_ram_freed_bytes_total",
            "Logical contract RAM bytes freed by accepted workload since startup.",
            MetricType::Counter,
            freed,
        ),
        metric_family(
            "pulsevm_contract_ram_operations_total",
            "Accepted logical contract RAM allocation and refund operations since startup.",
            MetricType::Counter,
            operations,
        ),
        metric_family(
            "pulsevm_contract_ram_monitor_revision",
            "Latest Arena revision published by the RAM monitor.",
            MetricType::Gauge,
            vec![gauge_metric(Vec::new(), snapshot.revision as f64)],
        ),
        metric_family(
            "pulsevm_contract_ram_monitor_accepted_blocks_total",
            "Arena revisions published by the RAM monitor since startup.",
            MetricType::Counter,
            vec![counter_metric(
                Vec::new(),
                snapshot.accepted_blocks_total as f64,
            )],
        ),
        metric_family(
            "pulsevm_contract_ram_monitor_tracked_series",
            "Currently tracked labelled RAM series.",
            MetricType::Gauge,
            vec![gauge_metric(Vec::new(), snapshot.series.len() as f64)],
        ),
        metric_family(
            "pulsevm_contract_ram_monitor_max_series",
            "Configured maximum number of labelled RAM series.",
            MetricType::Gauge,
            vec![gauge_metric(Vec::new(), snapshot.max_series as f64)],
        ),
        metric_family(
            "pulsevm_contract_ram_monitor_overflow_events_total",
            "Accepted RAM events aggregated after the labelled-series limit was reached.",
            MetricType::Counter,
            vec![counter_metric(
                Vec::new(),
                snapshot.overflow_events_total as f64,
            )],
        ),
    ]
}

fn admission_metric_families(snapshot: chain::AdmissionMetricsSnapshot) -> Vec<MetricFamily> {
    vec![
        metric_family(
            "pulsevm_admission_state_preflights_total",
            "Mempool admissions preflighted against the lock-free state handle since startup.",
            MetricType::Counter,
            vec![counter_metric(Vec::new(), snapshot.state_preflights as f64)],
        ),
        metric_family(
            "pulsevm_admission_fallback_controller_preflights_total",
            "Mempool admissions that fell back to the controller read lock since startup.",
            MetricType::Counter,
            vec![counter_metric(
                Vec::new(),
                snapshot.fallback_controller_preflights as f64,
            )],
        ),
        metric_family(
            "pulsevm_admission_controller_lock_wait_nanoseconds_total",
            "Cumulative nanoseconds spent waiting on the fallback controller lock during admission.",
            MetricType::Counter,
            vec![counter_metric(
                Vec::new(),
                snapshot.controller_lock_wait_nanos as f64,
            )],
        ),
        metric_family(
            "pulsevm_admission_controller_lock_wait_max_nanoseconds",
            "Maximum nanoseconds spent waiting on the fallback controller lock during a single admission.",
            MetricType::Gauge,
            vec![gauge_metric(
                Vec::new(),
                snapshot.max_controller_lock_wait_nanos as f64,
            )],
        ),
        metric_family(
            "pulsevm_admission_mempool_lock_wait_nanoseconds_total",
            "Cumulative nanoseconds spent waiting on the mempool write lock during admission.",
            MetricType::Counter,
            vec![counter_metric(
                Vec::new(),
                snapshot.mempool_lock_wait_nanos as f64,
            )],
        ),
        metric_family(
            "pulsevm_admission_mempool_lock_wait_max_nanoseconds",
            "Maximum nanoseconds spent waiting on the mempool write lock during a single admission.",
            MetricType::Gauge,
            vec![gauge_metric(
                Vec::new(),
                snapshot.max_mempool_lock_wait_nanos as f64,
            )],
        ),
    ]
}

#[tonic::async_trait]
impl Vm for VirtualMachine {
    async fn initialize(
        &self,
        request: Request<vm::InitializeRequest>,
    ) -> Result<tonic::Response<vm::InitializeResponse>, Status> {
        let config_bytes = request.get_ref().config_bytes.clone();
        let genesis_bytes = request.get_ref().genesis_bytes.clone();
        let upgrade_bytes = request.get_ref().upgrade_bytes.clone();
        let db_path = request.get_ref().chain_data_dir.clone();
        let node_identity = request.get_ref().node_id.clone();
        let server_addr = request.get_ref().server_addr.clone();
        let chain_id: Id = request
            .get_ref()
            .chain_id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid chain id"))?;
        // MetalGo starts the plugin with a minimal environment, so the log level
        // an operator wants arrives in the chain config, not as a variable.
        let node_config = NodeConfig::from_bytes(&config_bytes)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        chain::fault_hooks::configure_from_chain_config(&config_bytes);
        spdlog::default_logger().set_level_filter(resolve_log_level(
            configured_log_level(&node_config),
            std::env::var("PULSEVM_LOG_LEVEL").ok().as_deref(),
        ));
        let summaries_dir = std::path::Path::new(&db_path).join("summaries");
        validate_dead_chain_shutdown_setting(&config_bytes).map_err(Status::invalid_argument)?;
        let controller = self.controller.clone();
        // Restoring a full Arena checkpoint is CPU- and I/O-bound. Keep it off
        // the Tokio worker while MetalGo's RPC transport remains responsive.
        tokio::task::spawn_blocking(move || {
            let mut controller = controller.blocking_write();
            controller.set_node_identity(&node_identity);
            if let Err(error) = controller.initialize_with_protocol_upgrades(
                &chain_id,
                &config_bytes,
                &genesis_bytes,
                &upgrade_bytes,
                db_path.as_str(),
            ) {
                if error.is_fatal_consistency() {
                    abort_on_fatal_consistency("controller initialization", &error);
                }
                // MetalGo gets this as a gRPC status and the plugin used to say
                // nothing of its own, so a node that could not start (a damaged
                // log, say) looked like a hang with an empty log. Say why here.
                spdlog::error!("controller initialization failed: {error}");
                return Err(Status::internal(format!(
                    "could not initialize controller: {error}"
                )));
            }
            Ok::<_, Status>(())
        })
        .await
        .map_err(|e| Status::internal(format!("controller initialization task failed: {e}")))??;
        let admission_state = {
            let controller = self.controller.clone();
            let mut controller = controller.write().await;
            let mempool = self.mempool.clone();
            let mut mempool = mempool.write().await;
            if let Err(error) = controller
                .recover_pending_accepted_block(&mut mempool)
                .await
            {
                if error.is_fatal_consistency() {
                    abort_on_fatal_consistency("accepted-block recovery", &error);
                }
                spdlog::error!("accepted-block recovery failed: {error}");
                return Err(Status::internal(format!(
                    "could not recover accepted block: {error}"
                )));
            }
            controller.mempool_admission_state()
        };
        self.rpc_service.set_admission_state(admission_state);
        {
            let controller = self.controller.read().await;
            self.rpc_service.seed_statuses_from_controller(&controller);
        }
        // A node that cannot keep summaries still runs; it just offers none.
        if let Err(error) = self.summaries.open(summaries_dir) {
            spdlog::warn!("this node will offer no state summaries: {error}");
        }
        let controller = self.controller.read().await;

        let network_manager = Arc::clone(&self.network_manager);
        let mut network_manager = network_manager.write().await;
        network_manager.set_server_address(server_addr.clone());

        let block_timer = self.block_timer.clone();
        let mut block_timer = block_timer.write().await;
        block_timer.production_enabled = controller.block_production_enabled();
        block_timer.heartbeat_interval = controller.empty_block_interval();
        // try_read, not read: this runs every slot and must not queue behind
        // a build or verify; a busy controller is simply asked next slot.
        let probed = self.controller.clone();
        block_timer.head_age = Some(Arc::new(move || {
            probed.try_read().ok()?.preferred_head_age()
        }));
        let height_probe = self.controller.clone();
        block_timer.next_block_height = Some(Arc::new(move || {
            height_probe.try_read().ok().map(|c| c.next_block_height())
        }));
        let sealed_gate = controller.sealed_start_gate_handle();
        block_timer.sealed_gate = Some(Arc::new(move || sealed_gate.is_sealed()));
        block_timer.start(server_addr.clone()).await;

        let last_accepted_block_id = controller.last_accepted_block().id().map_err(|e| {
            Status::internal(format!("could not get last accepted block id: {}", e))
        })?;

        return Ok(Response::new(vm::InitializeResponse {
            last_accepted_id: last_accepted_block_id.into(),
            last_accepted_parent_id: controller
                .last_accepted_block()
                .previous_id()
                .as_bytes()
                .to_vec(),
            height: controller.last_accepted_block().block_num() as u64,
            bytes: controller
                .last_accepted_block()
                .pack()
                .map_err(|e| Status::internal(format!("could not pack block: {}", e)))?,
            timestamp: Some(controller.last_accepted_block().timestamp().into()),
        }));
    }

    async fn set_state(
        &self,
        request: Request<vm::SetStateRequest>,
    ) -> Result<tonic::Response<vm::SetStateResponse>, Status> {
        let controller = self.controller.clone();
        let mut controller = controller.write().await;
        let last_accepted_block_id = controller.last_accepted_block().id().map_err(|e| {
            Status::internal(format!("could not get last accepted block id: {}", e))
        })?;

        // Update state in controller
        let new_state = vm::State::try_from(request.get_ref().state)
            .map_err(|_| Status::invalid_argument("invalid state"))?;
        self.engine_state_syncing.store(
            new_state == vm::State::StateSyncing,
            std::sync::atomic::Ordering::Release,
        );
        self.engine_state_bootstrapping.store(
            new_state == vm::State::Bootstrapping,
            std::sync::atomic::Ordering::Release,
        );
        // A wait outstanding in a state that reports nothing has to look again.
        self.engine_state_changed.notify_one();
        controller.set_state(new_state);

        return Ok(Response::new(vm::SetStateResponse {
            last_accepted_id: last_accepted_block_id.into(),
            last_accepted_parent_id: controller
                .last_accepted_block()
                .previous_id()
                .as_bytes()
                .to_vec(),
            height: controller.last_accepted_block().block_num() as u64,
            bytes: controller
                .last_accepted_block()
                .pack()
                .map_err(|e| Status::internal(format!("could not pack block: {}", e)))?,
            timestamp: Some(controller.last_accepted_block().timestamp().into()),
        }));
    }

    async fn new_http_handler(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::NewHttpHandlerResponse>, Status> {
        Ok(Response::new(vm::NewHttpHandlerResponse::default()))
    }

    async fn wait_for_event(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::WaitForEventResponse>, Status> {
        debug!("wait_for_event called, waiting for the next event...");
        let block_timer = self.block_timer.clone();
        let block_timer = block_timer.read().await;

        // Wake on whichever comes first: a block is ready to build, or a
        // background state sync just finished. While the engine has this VM
        // state-syncing only the second may be reported (see next_engine_event).
        let message = next_engine_event(
            &self.engine_state_syncing,
            &self.engine_state_bootstrapping,
            &self.engine_state_changed,
            || block_timer.wait_for_block_build(),
            &self.sync_finished,
        )
        .await;
        if message == vm::Message::StateSyncFinished {
            info!("state sync finished, notifying engine");
        }

        Ok(Response::new(vm::WaitForEventResponse {
            message: message.into(),
        }))
    }

    async fn shutdown(&self, _request: Request<()>) -> Result<tonic::Response<()>, Status> {
        let ready_to_terminate = self.ready_to_terminate.clone();
        ready_to_terminate.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Err(error) = self.shutdown_controller().await {
            if error.is_fatal_consistency() {
                abort_on_fatal_consistency("controller shutdown", &error);
            }
            return Err(Status::internal(format!(
                "could not shutdown controller: {error}"
            )));
        }
        Ok(Response::new(()))
    }

    async fn create_handlers(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::CreateHandlersResponse>, Status> {
        let mut handlers = vec![Handler {
            prefix: "/rpc".to_string(),
            server_addr: self.server_addr.to_string(),
        }];
        handlers.extend(
            crate::api::nodeos_compat::CHAIN_HANDLER_METHODS
                .iter()
                .map(|method| Handler {
                    prefix: format!("/v1/chain/{method}"),
                    server_addr: self.server_addr.to_string(),
                }),
        );
        handlers.extend(
            crate::api::nodeos_compat::NODE_HANDLER_METHODS
                .iter()
                .map(|method| Handler {
                    prefix: format!("/v1/node/{method}"),
                    server_addr: self.server_addr.to_string(),
                }),
        );
        Ok(Response::new(vm::CreateHandlersResponse { handlers }))
    }

    async fn connected(
        &self,
        request: Request<vm::ConnectedRequest>,
    ) -> Result<tonic::Response<()>, Status> {
        let network_manager = Arc::clone(&self.network_manager);
        let mut network_manager = network_manager.write().await;
        let node_id: NodeId = request
            .get_ref()
            .node_id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid node id"))?;
        network_manager.connected(node_id);
        Ok(Response::new(()))
    }

    async fn disconnected(
        &self,
        request: Request<vm::DisconnectedRequest>,
    ) -> Result<tonic::Response<()>, Status> {
        let network_manager = Arc::clone(&self.network_manager);
        let mut network_manager = network_manager.write().await;
        let node_id: NodeId = request
            .get_ref()
            .node_id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid node id"))?;
        network_manager.disconnected(node_id);
        Ok(Response::new(()))
    }

    async fn build_block(
        &self,
        _request: Request<vm::BuildBlockRequest>,
    ) -> Result<tonic::Response<vm::BuildBlockResponse>, Status> {
        debug!("build_block called, building block...");
        let block = match self.rpc_service.build_block().await {
            Ok(block) => block,
            Err(error) if error.is_fatal_consistency() => {
                abort_on_fatal_consistency("block building", &error)
            }
            Err(error) if error.is_empty_block_skipped() => {
                // Every producer that is not currently producing lands here on
                // each wake-up, so it is debug: the real failures below stay at
                // error level.
                debug!("no block built: {error}");
                return Err(Status::internal(format!("could not build block: {error}")));
            }
            Err(error) => {
                // A failed build is otherwise silent: MetalGo only retries on
                // new mempool activity, so log the cause where operators look.
                error!("could not build block: {error}");
                return Err(Status::internal(format!("could not build block: {error}")));
            }
        };
        let block_id = block
            .id()
            .map_err(|e| Status::internal(format!("could not get block id: {}", e)))?;
        debug!(
            "block built with id {}, returning from build_block",
            block_id
        );
        Ok(Response::new(vm::BuildBlockResponse {
            id: block_id.into(),
            parent_id: block.previous_id().as_bytes().to_vec(),
            height: block.block_num() as u64,
            bytes: block
                .pack()
                .map_err(|e| Status::internal(format!("could not pack block: {}", e)))?,
            timestamp: Some(block.timestamp().into()),
            verify_with_context: false,
        }))
    }

    async fn parse_block(
        &self,
        request: Request<vm::ParseBlockRequest>,
    ) -> Result<tonic::Response<vm::ParseBlockResponse>, Status> {
        debug!("parse_block called, parsing block...");
        let controller = self.controller.read().await;
        let block = controller
            .parse_block(&request.get_ref().bytes)
            .map_err(|_| Status::internal("could not parse block"))?;
        let block_id = block
            .id()
            .map_err(|e| Status::internal(format!("could not get block id: {}", e)))?;
        debug!(
            "block parsed with id {}, returning from parse_block",
            block_id
        );
        Ok(Response::new(vm::ParseBlockResponse {
            id: block_id.into(),
            parent_id: block.previous_id().as_bytes().to_vec(),
            height: block.block_num() as u64,
            timestamp: Some(block.timestamp().into()),
            verify_with_context: false,
        }))
    }

    async fn get_block(
        &self,
        request: Request<vm::GetBlockRequest>,
    ) -> Result<tonic::Response<vm::GetBlockResponse>, Status> {
        let controller = self.controller.read().await;
        let block_id: Id = request
            .get_ref()
            .id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid block id"))?;
        let block = controller
            .get_block(block_id)
            .map_err(|_| Status::internal("could not get block"))?;

        if let Some(block) = block {
            debug!("block found with id {}, returning from get_block", block_id);
            return Ok(Response::new(vm::GetBlockResponse {
                parent_id: block.previous_id().as_bytes().to_vec(),
                bytes: block
                    .pack()
                    .map_err(|e| Status::internal(format!("could not pack block: {}", e)))?,
                height: block.block_num() as u64,
                timestamp: Some(block.timestamp().into()),
                verify_with_context: false,
                err: 0,
            }));
        } else {
            warn!("block not found: {}", block_id);
        }

        return Ok(Response::new(vm::GetBlockResponse {
            parent_id: vec![],
            bytes: vec![],
            height: 0,
            timestamp: None,
            verify_with_context: false,
            err: vm::Error::NotFound as i32,
        }));
    }

    async fn block_verify(
        &self,
        request: Request<vm::BlockVerifyRequest>,
    ) -> Result<tonic::Response<vm::BlockVerifyResponse>, Status> {
        debug!("block_verify called, verifying block...");
        let block = match self
            .controller
            .read()
            .await
            .parse_block(&request.get_ref().bytes)
        {
            Ok(block) => block,
            Err(e) => {
                warn!("failed parsing block for verification: {}", e);

                return Err(Status::internal("could not parse block"));
            }
        };

        let verify_result = self.rpc_service.verify_block(&block).await;

        match verify_result {
            Ok(_) => {
                debug!(
                    "block verified with id {}, returning from block_verify",
                    block.id().unwrap_or_default()
                );
            }
            Err(e) => {
                if e.is_fatal_consistency() {
                    abort_on_fatal_consistency("block verification", &e);
                }
                // A block at or below the accepted head is decided history: a
                // peer's copy of a block this node already has, or a fork that
                // lost. Refusing it is right and is not news, and at about seven
                // a block it buried the warnings that are. A block above the head
                // whose parent is unknown is still a warning.
                let accepted = self
                    .controller
                    .read()
                    .await
                    .last_accepted_block()
                    .block_num();
                if block_is_decided_history(block.block_num(), accepted) {
                    debug!(
                        "refused block {} at height {} (accepted head {accepted}): {:?}",
                        block.id().unwrap_or_default(),
                        block.block_num(),
                        e
                    );
                } else {
                    // Above the head: a block this node cannot place yet, usually
                    // because it is behind. Logged in full once per window, counted
                    // after that, never hidden (see chain::RefusedBlocks).
                    let reason = format!("{e:?}");
                    let (decision, summary) = self
                        .refused_blocks
                        .lock()
                        .map(|mut log| log.note(self.started.elapsed(), block.block_num(), &reason))
                        .unwrap_or((chain::Refusal::LogInFull, None));
                    if let Some(summary) = summary {
                        warn!("{summary}");
                    }
                    if decision == chain::Refusal::LogInFull {
                        warn!(
                            "could not verify block with id {} and height {}: {:?}",
                            block.id().unwrap_or_default(),
                            block.block_num(),
                            e
                        );
                    }
                }

                return Err(Status::internal(format!(
                    "could not verify block with id {}: {}",
                    block.id().unwrap_or_default(),
                    e
                )));
            }
        }

        Ok(Response::new(vm::BlockVerifyResponse {
            timestamp: Some(block.timestamp().into()),
        }))
    }

    async fn block_accept(
        &self,
        request: Request<vm::BlockAcceptRequest>,
    ) -> Result<tonic::Response<()>, Status> {
        debug!("block_accept called, accepting block...");
        let accept_started = Instant::now();
        let block_id: Id = request
            .get_ref()
            .id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid block id"))?;
        let controller = self.controller.clone();
        let mempool = self.mempool.clone();
        let rpc_service = self.rpc_service.clone();
        let staged = tokio::task::spawn_blocking(
            move || -> Result<Option<pulsevm_core::controller::StagedSummary>, Status> {
                let mut controller = controller.blocking_write();
                let mut mempool = mempool.blocking_write();
                if let Err(e) = controller.accept_block(&block_id, &mut mempool) {
                    if e.is_fatal_consistency() {
                        abort_on_fatal_consistency("block acceptance", &e);
                    }
                    return Err(Status::internal(format!("could not accept block: {}", e)));
                }
                let accepted_block = controller.last_accepted_block().clone();
                // Publish inclusion status before releasing the controller lock. This
                // keeps RPC readers from observing accepted state while the transaction
                // status cache still says the now-removed transactions are unknown.
                rpc_service.note_accepted_block(&accepted_block);
                // At a summary height, copy the state out now, under the lock already held
                // (about a second at mainnet size, on every validator at the same block), and
                // build the summary after both locks are released.
                let staged = match controller.stage_summary_if_due() {
                    Ok(staged) => staged,
                    Err(error) => {
                        if error.is_fatal_consistency() {
                            abort_on_fatal_consistency("state-summary staging", &error);
                        }
                        warn!("could not stage a state summary: {error}");
                        None
                    }
                };
                Ok(staged)
            },
        )
        .await
        .map_err(|error| Status::internal(format!("block_accept task failed: {error}")))??;
        // Logging only, after both locks are released; a poisoned timing
        // mutex drops the sample rather than failing the accept.
        let timing = self
            .accept_timing
            .lock()
            .map(|mut ring| ring.record(accept_started.elapsed()))
            .unwrap_or(None);
        if let Some(report) = timing {
            info!(
                "block_accept timing: count={} p50_ms={:.3} p99_ms={:.3} max_ms={:.3}",
                report.count,
                report.p50_us as f64 / 1_000.0,
                report.p99_us as f64 / 1_000.0,
                report.max_us as f64 / 1_000.0,
            );
        }
        debug!(
            "block accepted with id {}, returning from block_accept",
            block_id
        );
        if let Some(staged) = staged {
            let summaries = self.summaries.clone();
            tokio::spawn(async move {
                let height = staged.height();
                match summaries.build_and_keep(staged).await {
                    Ok(height) => info!("kept the state summary for height {height}"),
                    Err(error) => {
                        warn!("could not build the state summary for height {height}: {error}")
                    }
                }
            });
        }

        Ok(Response::new(()))
    }

    async fn block_reject(
        &self,
        request: Request<vm::BlockRejectRequest>,
    ) -> Result<tonic::Response<()>, Status> {
        debug!("block_reject called, rejecting block...");
        let block_id: Id = request
            .get_ref()
            .id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid block id"))?;
        let controller = self.controller.clone();
        let mempool = self.mempool.clone();
        tokio::task::spawn_blocking(move || -> Result<(), Status> {
            let mut controller = controller.blocking_write();
            let mut mempool = mempool.blocking_write();
            if let Err(error) = controller.reject_block(&block_id, &mut mempool) {
                if error.is_fatal_consistency() {
                    abort_on_fatal_consistency("block rejection", &error);
                }
                return Err(Status::internal(format!("could not reject block: {error}")));
            }
            Ok(())
        })
        .await
        .map_err(|error| Status::internal(format!("block_reject task failed: {error}")))??;
        warn!("block rejected: {}", block_id);
        Ok(Response::new(()))
    }

    async fn set_preference(
        &self,
        request: Request<vm::SetPreferenceRequest>,
    ) -> Result<tonic::Response<()>, Status> {
        let controller = self.controller.clone();
        let mut controller = controller.write().await;
        let preferred_id: Id = request
            .get_ref()
            .id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid block id"))?;
        debug!(
            "set_preference called, setting preferred block to {}",
            preferred_id
        );
        controller.set_preferred_id(preferred_id);
        Ok(Response::new(()))
    }

    async fn health(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::HealthResponse>, Status> {
        Ok(Response::new(vm::HealthResponse::default()))
    }

    async fn version(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::VersionResponse>, Status> {
        let response = vm::VersionResponse {
            version: VERSION.to_string(),
        };
        Ok(Response::new(response))
    }

    async fn app_request(
        &self,
        request: Request<vm::AppRequestMsg>,
    ) -> Result<tonic::Response<()>, Status> {
        // A peer is syncing from us and asked for a snapshot chunk. Serve it from
        // the cached snapshot, or return an AppError so the peer retries.
        let msg = request.get_ref();
        let node_id: NodeId = match msg.node_id.clone().try_into() {
            Ok(id) => id,
            Err(_) => return Ok(Response::new(())),
        };
        let request_id = msg.request_id;
        let req = match pulsevm_core::state_sync::ChunkRequest::decode(&msg.request) {
            Ok(req) => req,
            Err(e) => {
                let network = self.network_manager.clone();
                let _ = chain::NetworkManager::send_app_error(
                    &network,
                    node_id,
                    request_id,
                    1,
                    format!("bad chunk request: {}", e),
                )
                .await;
                return Ok(Response::new(()));
            }
        };

        // Read from the kept snapshot's file; the controller is not involved.
        let served = self
            .summaries
            .read_chunk(req.height, req.hash, req.offset, req.len)
            .await;
        let network = self.network_manager.clone();
        match served {
            Ok(chunk) => {
                if let Err(e) =
                    chain::NetworkManager::send_app_response(&network, node_id, request_id, chunk)
                        .await
                {
                    warn!("failed to send snapshot chunk: {}", e);
                }
            }
            Err(e) => {
                let _ = chain::NetworkManager::send_app_error(
                    &network,
                    node_id,
                    request_id,
                    2,
                    format!("cannot serve chunk: {}", e),
                )
                .await;
            }
        }
        Ok(Response::new(()))
    }

    async fn app_request_failed(
        &self,
        request: Request<vm::AppRequestFailedMsg>,
    ) -> Result<tonic::Response<()>, Status> {
        let msg = request.get_ref();
        let network = self.network_manager.read().await;
        network.fail_request(
            msg.request_id,
            format!("peer error {}: {}", msg.error_code, msg.error_message),
        );
        Ok(Response::new(()))
    }

    async fn app_response(
        &self,
        request: Request<vm::AppResponseMsg>,
    ) -> Result<tonic::Response<()>, Status> {
        let msg = request.get_ref();
        let network = self.network_manager.read().await;
        network.resolve_response(msg.request_id, msg.response.clone());
        Ok(Response::new(()))
    }

    async fn app_gossip(
        &self,
        request: Request<vm::AppGossipMsg>,
    ) -> Result<tonic::Response<()>, Status> {
        let data = request.get_ref().msg.as_slice();
        let gossipable = match Gossipable::read(data, &mut 0) {
            Err(e) => {
                warn!("failed to read gossip: {}", e);
                return Ok(Response::new(()));
            }
            Ok(gossipable) => gossipable,
        };

        if gossipable.gossip_type == GossipType::Transaction {
            match gossipable.to_type::<PackedTransaction>() {
                Err(e) => {
                    warn!("failed to parse gossip as packed transaction: {}", e);
                    return Ok(Response::new(()));
                }
                Ok(tx) => {
                    // Validate before admitting: unlike the RPC path, a peer's
                    // gossip is untrusted, so run it through the same admission
                    // check rather than trusting the bytes into the mempool.
                    match self.rpc_service.admit_transaction(tx.clone()).await {
                        // Already known in mempool or already accepted in a block:
                        // don't relay again, or gossip would loop.
                        Err(ChainError::DuplicateTransaction(_)) | Ok(false) => {}
                        Err(e) => {
                            warn!("rejecting gossiped transaction: {}", e);
                        }
                        // New and valid: relay onward so it reaches beyond one hop.
                        Ok(true) => match Gossipable::new(GossipType::Transaction, tx) {
                            Ok(msg) => {
                                if let Err(e) =
                                    chain::NetworkManager::gossip(&self.network_manager, msg).await
                                {
                                    warn!("failed to relay gossiped transaction: {}", e);
                                }
                            }
                            Err(e) => {
                                warn!("failed to build relay gossip: {}", e);
                            }
                        },
                    }
                }
            }
        } else if gossipable.gossip_type == GossipType::TransactionExecutionFailures {
            // Peer failure notices are advisory: they may annotate an admitted
            // transaction's `last_error`, but never change its status and are
            // never relayed (an unauthenticated peer must not decide what an
            // exchange sees). Older peers may still send them.
            let notice = match gossipable.to_type::<chain::TransactionFailureNotice>() {
                Err(error) => {
                    warn!("failed to parse transaction failure gossip: {error}");
                    return Ok(Response::new(()));
                }
                Ok(notice) => notice,
            };
            self.rpc_service
                .note_peer_transaction_failures(&notice.transaction_ids);
        }

        Ok(Response::new(()))
    }

    async fn gather(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::GatherResponse>, Status> {
        let database = self.controller.read().await.database();
        let mut metric_families = database
            .ram_usage_monitor_snapshot()
            .map(ram_usage_metric_families)
            .unwrap_or_default();
        metric_families.extend(admission_metric_families(
            self.rpc_service.admission_metrics(),
        ));
        Ok(Response::new(vm::GatherResponse { metric_families }))
    }

    async fn get_ancestors(
        &self,
        request: Request<vm::GetAncestorsRequest>,
    ) -> Result<tonic::Response<vm::GetAncestorsResponse>, Status> {
        debug!("get_ancestors called, retrieving ancestors...");
        let controller = self.controller.clone();
        let controller = controller.read().await;
        let deadline = Instant::now()
            + Duration::from_nanos(request.get_ref().max_blocks_retrival_time as u64);
        let mut ancestors: Vec<Vec<u8>> = Vec::new();
        let mut total_size = 0usize;
        let mut current_id: Id = request
            .get_ref()
            .blk_id
            .clone()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid block id"))?;
        let max_blocks_size = request.get_ref().max_blocks_size as usize;

        while ancestors.len() < request.get_ref().max_blocks_num as usize {
            // If we are past the deadline, break out of the loop and return what we have so far
            if Instant::now() > deadline {
                break;
            }

            let blk = match controller.get_block(current_id) {
                Ok(Some(blk)) => blk,
                Ok(None) if !ancestors.is_empty() => break,
                Ok(None) => return Err(Status::not_found("block not found")),
                Err(e) => return Err(Status::internal(format!("could not get block: {}", e))),
            };

            let blk_bytes = blk
                .pack()
                .map_err(|e| Status::internal(format!("could not pack block: {}", e)))?;
            if total_size + blk_bytes.len() > max_blocks_size && !ancestors.is_empty() {
                break;
            }

            total_size += blk_bytes.len();
            let parent_id = blk.previous_id().clone();
            ancestors.push(blk_bytes);

            // Did we hit the genesis block? If so, break out of the loop
            if parent_id.is_empty() {
                break;
            }

            current_id = parent_id;
        }

        debug!(
            "retrieved {} ancestors with total size {}, returning from get_ancestors",
            ancestors.len(),
            total_size
        );

        Ok(Response::new(vm::GetAncestorsResponse {
            blks_bytes: ancestors,
        }))
    }

    async fn batched_parse_block(
        &self,
        request: Request<vm::BatchedParseBlockRequest>,
    ) -> Result<tonic::Response<vm::BatchedParseBlockResponse>, Status> {
        debug!("batched_parse_block called, parsing blocks...");
        let controller = self.controller.clone();
        let controller = controller.read().await;
        let mut parsed_blocks: Vec<ParseBlockResponse> = Vec::new();

        for block in request.get_ref().request.iter() {
            let block = controller
                .parse_block(&block)
                .map_err(|_| Status::internal("could not parse block"))?;
            let block_id = block
                .id()
                .map_err(|e| Status::internal(format!("could not get block id: {}", e)))?;
            parsed_blocks.push(ParseBlockResponse {
                id: block_id.into(),
                parent_id: block.previous_id().as_bytes().to_vec(),
                height: block.block_num() as u64,
                timestamp: Some(block.timestamp().into()),
                verify_with_context: false,
            });
        }

        debug!(
            "parsed {} blocks, returning from batched_parse_block",
            parsed_blocks.len()
        );

        Ok(Response::new(vm::BatchedParseBlockResponse {
            response: parsed_blocks,
        }))
    }

    async fn get_block_id_at_height(
        &self,
        request: Request<vm::GetBlockIdAtHeightRequest>,
    ) -> Result<tonic::Response<vm::GetBlockIdAtHeightResponse>, Status> {
        debug!(
            "get_block_id_at_height called, retrieving block id at height {}...",
            request.get_ref().height
        );
        let controller = self.controller.clone();
        let controller = controller.read().await;

        match controller.get_block_by_height(request.get_ref().height as u32) {
            Ok(Some(block)) => {
                let block_id = block
                    .id()
                    .map_err(|e| Status::internal(format!("could not get block id: {}", e)))?;

                return Ok(Response::new(vm::GetBlockIdAtHeightResponse {
                    blk_id: block_id.into(),
                    err: 0,
                }));
            }
            Ok(None) => {
                warn!("block not found at height: {}", request.get_ref().height);

                return Ok(Response::new(vm::GetBlockIdAtHeightResponse {
                    blk_id: vec![].into(),
                    err: vm::Error::NotFound as i32,
                }));
            }
            Err(_) => {
                warn!("block not found at height: {}", request.get_ref().height);

                return Ok(Response::new(vm::GetBlockIdAtHeightResponse {
                    blk_id: vec![].into(),
                    err: vm::Error::NotFound as i32,
                }));
            }
        }
    }

    async fn state_sync_enabled(
        &self,
        _request: Request<()>,
    ) -> Result<tonic::Response<vm::StateSyncEnabledResponse>, Status> {
        let enabled = self.controller.read().await.state_sync_enabled();
        Ok(Response::new(vm::StateSyncEnabledResponse {
            enabled,
            err: 0,
        }))
    }

    async fn get_ongoing_sync_state_summary(
        &self,
        request: Request<()>,
    ) -> Result<tonic::Response<vm::GetOngoingSyncStateSummaryResponse>, Status> {
        info!("received request: {:?}", request);
        // No sync is resumed across restarts: a summary is produced fresh from
        // the last accepted block on demand.
        Ok(Response::new(vm::GetOngoingSyncStateSummaryResponse {
            id: vec![],
            height: 0,
            bytes: vec![],
            err: vm::Error::NotFound as i32,
        }))
    }

    async fn get_last_state_summary(
        &self,
        request: Request<()>,
    ) -> Result<tonic::Response<vm::GetLastStateSummaryResponse>, Status> {
        info!("received request: {:?}", request);
        let (tip, min_age) = {
            let controller = self.controller.read().await;
            if !controller.state_sync_enabled() {
                return Ok(Response::new(vm::GetLastStateSummaryResponse {
                    id: vec![],
                    height: 0,
                    bytes: vec![],
                    err: vm::Error::NotFound as i32,
                }));
            }
            (
                u64::from(controller.last_accepted_block().block_num()),
                controller.state_summary_min_age(),
            )
        };
        // Whatever is kept and old enough. Nothing is built here: a summary is built
        // once, in the background, when a block at a summary height is accepted.
        Ok(Response::new(
            match self.summaries.offer_latest(tip, min_age) {
                Some(summary) => vm::GetLastStateSummaryResponse {
                    id: summary.id.into(),
                    height: summary.height,
                    bytes: summary.bytes,
                    err: 0,
                },
                None => vm::GetLastStateSummaryResponse {
                    id: vec![],
                    height: 0,
                    bytes: vec![],
                    err: vm::Error::NotFound as i32,
                },
            },
        ))
    }

    async fn parse_state_summary(
        &self,
        request: Request<vm::ParseStateSummaryRequest>,
    ) -> Result<tonic::Response<vm::ParseStateSummaryResponse>, Status> {
        if let Some(message) = summary_format_mismatch_warning(
            &request.get_ref().bytes,
            &SUMMARY_FORMAT_MISMATCH_WARNED,
        ) {
            warn!("{message}");
        }
        let (id, height) = Controller::parse_state_summary(&request.get_ref().bytes)
            .map_err(|e| Status::invalid_argument(format!("invalid state summary: {}", e)))?;
        let interval = self.controller.read().await.state_summary_interval();
        if summary_height_mismatches_interval(height, interval) {
            warn!(
                "received a state summary at height {height}, which is not a multiple of this node's configured state_summary_interval ({interval}): the offering peer may be configured with a different interval"
            );
        }
        Ok(Response::new(vm::ParseStateSummaryResponse {
            id: id.into(),
            height,
            err: 0,
        }))
    }

    async fn get_state_summary(
        &self,
        request: Request<vm::GetStateSummaryRequest>,
    ) -> Result<tonic::Response<vm::GetStateSummaryResponse>, Status> {
        info!("received request: {:?}", request);
        if !self.controller.read().await.state_sync_enabled() {
            return Ok(Response::new(vm::GetStateSummaryResponse {
                id: vec![],
                bytes: vec![],
                err: vm::Error::NotFound as i32,
            }));
        }
        // The host asks for the heights it chose when it voted; this node answers
        // for the fixed heights it keeps a summary for, and for no other.
        Ok(Response::new(
            match self.summaries.offer_at(request.get_ref().height) {
                Some(summary) => vm::GetStateSummaryResponse {
                    id: summary.id.into(),
                    bytes: summary.bytes,
                    err: 0,
                },
                None => vm::GetStateSummaryResponse {
                    id: vec![],
                    bytes: vec![],
                    err: vm::Error::NotFound as i32,
                },
            },
        ))
    }

    async fn state_summary_accept(
        &self,
        request: Request<vm::StateSummaryAcceptRequest>,
    ) -> Result<tonic::Response<vm::StateSummaryAcceptResponse>, Status> {
        info!("received state summary accept request");

        if !self.controller.read().await.state_sync_enabled() {
            return Ok(Response::new(vm::StateSummaryAcceptResponse {
                mode: vm::state_summary_accept_response::Mode::Skipped as i32,
                err: 0,
            }));
        }

        if let Some(message) = summary_format_mismatch_warning(
            &request.get_ref().bytes,
            &SUMMARY_FORMAT_MISMATCH_WARNED,
        ) {
            warn!("{message}");
        }
        // Parse the commitment up front so a malformed summary is rejected here,
        // before we commit to the asynchronous DYNAMIC mode.
        let target = Controller::sync_target_from_summary(&request.get_ref().bytes)
            .map_err(|e| Status::invalid_argument(format!("invalid state summary: {}", e)))?;

        // Only sync forward. A validator that already has the summary's height
        // gains nothing from applying it, and a single-node network is offered
        // its own tip as a summary during bootstrap: accepting it would fire a
        // stray StateSyncFinished after consensus has already started, wedging
        // the wait_for_event stream so no block ever builds. Skip instead.
        let (last_accepted, min_blocks_behind) = {
            let controller = self.controller.read().await;
            (
                controller.last_accepted_block().block_num() as u64,
                controller.state_sync_min_blocks_behind(),
            )
        };
        if !state_sync_is_worth_it(target.height, last_accepted, min_blocks_behind) {
            info!(
                "skipping state summary at height {} (this node is at {}, which is within {} blocks of it: fetching them is cheaper than a snapshot install)",
                target.height, last_accepted, min_blocks_behind
            );
            return Ok(Response::new(vm::StateSummaryAcceptResponse {
                mode: vm::state_summary_accept_response::Mode::Skipped as i32,
                err: 0,
            }));
        }

        // Refuse a schedule/version mismatch before downloading tens of MB or
        // entering asynchronous state-sync mode. Apply revalidates this again
        // immediately before the database swap.
        self.controller
            .read()
            .await
            .validate_state_sync_target(&target)
            .map_err(|e| Status::failed_precondition(format!("invalid state summary: {e}")))?;

        // The snapshot payload is downloaded out of band over AppRequest, so the
        // sync runs in the background and completes later. Report STATIC, not
        // DYNAMIC: DYNAMIC tells the engine to bootstrap the block chain forward
        // from its current last-accepted (genesis) while the VM syncs, which
        // assumes every block genesis..tip stays verifiable. A snapshot transfer
        // rebases the block log onto the synced tip and drops the earlier blocks,
        // so that walk can never resolve. STATIC instead makes the engine wait
        // for our done-signal, then bootstrap from the synced height with nothing
        // left to fetch. Signal `wait_for_event` when the background apply lands.
        // Fetch each chunk from peers, verify the payload against the summary
        // hash, then apply it.
        let controller = self.controller.clone();
        let network = self.network_manager.clone();
        let sync_finished = self.sync_finished.clone();
        let summaries = self.summaries.clone();
        let rpc_service = self.rpc_service.clone();
        tokio::spawn(async move {
            let height = target.height;
            let hash = target.hash;
            let peers = network.read().await.connected_node_ids();
            let net = network.clone();
            let download = pulsevm_core::state_sync::download_snapshot_from_peers(
                &target,
                &peers,
                move |peer, offset, len| {
                    let net = net.clone();
                    async move {
                        let req = pulsevm_core::state_sync::ChunkRequest {
                            height,
                            hash,
                            offset,
                            len,
                        };
                        chain::NetworkManager::request_chunk_from_peer(&net, peer, &req).await
                    }
                },
            )
            .await;
            if download.is_err() {
                // Every peer's copy failed. If this node keeps a summary with the
                // same hash, it may be the damaged one: check it, and stop
                // offering it if so, so the next node is not sent the same bad file.
                summaries.drop_if_damaged(height, hash).await;
            }

            match download {
                Ok(envelope) => {
                    let mut controller = controller.write().await;
                    match controller.apply_state_snapshot(
                        target.block.clone(),
                        target.schedule.clone(),
                        target.protocol_commitment,
                        target.state_root,
                        &envelope,
                    ) {
                        Ok(()) => {
                            info!("state sync applied at height {}", height);
                            drop(controller);
                            // The blocks the sync skipped were never accepted here, so
                            // the status store cannot know what they included.
                            rpc_service.note_state_synced(&target.block);
                            info!(
                                "authenticated state sync succeeded; prior quarantined data is retained for operator recovery or cleanup"
                            );
                        }
                        Err(e) if e.is_fatal_consistency() => {
                            // The arena or its companion metadata crossed a
                            // publication boundary. Never wake MetalGo to fall
                            // back on a view that may now be internally split.
                            abort_on_fatal_consistency("state-sync apply", &e)
                        }
                        Err(e) => error!("state sync apply failed: {}", e),
                    }
                }
                Err(e) => error!("state sync download failed: {}", e),
            }
            // Safe rejection/download failures fall back to normal
            // bootstrapping. Fatal consistency failures abort in the match above
            // and can never reach this notification.
            sync_finished.notify_one();
        });

        Ok(Response::new(vm::StateSummaryAcceptResponse {
            mode: vm::state_summary_accept_response::Mode::Static as i32,
            err: 0,
        }))
    }
}

static SUMMARY_FORMAT_MISMATCH_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// What to tell the operator, once per process, when a peer offers a summary in
/// a different format version than this build speaks. Without it the offer is
/// rejected as "invalid" and the node quietly replays blocks instead, which on a
/// long chain is hours and looks like a stuck sync. `already_warned` is the
/// once-per-process latch.
fn summary_format_mismatch_warning(
    bytes: &[u8],
    already_warned: &std::sync::atomic::AtomicBool,
) -> Option<String> {
    let other = pulsevm_core::state_sync::foreign_summary_format(bytes)?;
    if already_warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    Some(format!(
        "a peer offered a state summary in format {other}, but this node speaks {}: state sync from that peer is not possible, so this node will catch up by replaying blocks. The nodes are on different releases; upgrade them to the same one to use state sync",
        pulsevm_core::state_sync::summary_format()
    ))
}

/// A peer's offered summary height that is not a multiple of this node's own
/// `state_summary_interval` is the cheapest local signal of a fleet-wide
/// configuration mismatch: every node picks its own offer heights as
/// multiples of its interval, so a different interval anywhere shows up here
/// first. `0` (unset) never flags, since there is nothing to compare against.
fn summary_height_mismatches_interval(height: u64, interval: u64) -> bool {
    interval != 0 && height != 0 && height % interval != 0
}

#[tonic::async_trait]
impl Http for VirtualMachine {
    async fn handle(
        &self,
        _request: Request<http::HttpRequest>,
    ) -> Result<tonic::Response<http::HttpResponse>, Status> {
        Err(Status::unimplemented("not implemented"))
    }

    async fn handle_simple(
        &self,
        request: Request<http::HandleSimpleHttpRequest>,
    ) -> Result<tonic::Response<http::HandleSimpleHttpResponse>, Status> {
        let http_req = request.get_ref();
        let url = &http_req.url;
        if http_req.method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(Response::new(http::HandleSimpleHttpResponse {
                code: 204,
                headers: vec![
                    Element {
                        key: "Access-Control-Allow-Origin".to_string(),
                        values: vec!["*".to_string()],
                    },
                    Element {
                        key: "Access-Control-Allow-Methods".to_string(),
                        values: vec!["POST, OPTIONS".to_string()],
                    },
                    Element {
                        key: "Access-Control-Allow-Headers".to_string(),
                        values: vec!["Content-Type".to_string()],
                    },
                ],
                body: Vec::new(),
            }));
        }
        // Bound the body before parsing anything: the route decides the ceiling.
        let limit = api::nodeos_compat::max_body_bytes(url);
        if http_req.body.len() > limit {
            return Ok(api::nodeos_compat::body_too_large(limit));
        }
        let body = std::str::from_utf8(http_req.body.as_slice())
            .map_err(|_| Status::invalid_argument("invalid utf-8"))?;

        // Dispatch based on URL path
        if url.contains("/v1/chain/") || url.contains("/v1/node/") {
            // Handle nodeos compatibility API
            return api::nodeos_compat::handle_nodeos_request(&self.rpc_service, url, body).await;
        }

        // Default to JSON-RPC handler
        let resp = self
            .rpc_service
            .handle_api_request(&body)
            .await
            .map_err(|_| Status::internal("failed to handle API request"))?;
        Ok(Response::new(http::HandleSimpleHttpResponse {
            code: 200,
            headers: vec![
                Element {
                    key: "Content-Type".to_string(),
                    values: vec!["application/json".to_string()],
                },
                Element {
                    key: "Access-Control-Allow-Origin".to_string(),
                    values: vec!["*".to_string()],
                },
                Element {
                    key: "Access-Control-Allow-Methods".to_string(),
                    values: vec!["POST, OPTIONS".to_string()],
                },
                Element {
                    key: "Access-Control-Allow-Headers".to_string(),
                    values: vec!["Content-Type".to_string()],
                },
            ],
            body: resp.into_bytes(),
        }))
    }
}

// These tests read and set the process-wide default logger, so they must not
// overlap; the test runner starts them on parallel threads.
#[cfg(test)]
static DEFAULT_LOGGER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
#[tokio::test]
async fn initialize_applies_the_chain_config_log_level() -> Result<(), Box<dyn std::error::Error>> {
    let _logger = DEFAULT_LOGGER_LOCK.lock().await;
    let base_config = serde_json::json!({
        "producer_name": "pulse",
        "producer_key": pulsevm_core::crypto::PrivateKey::random().to_string(),
        "db_size": 64 * 1024 * 1024,
    });
    for level in [Some("debug"), None] {
        let mut config = base_config.clone();
        if let Some(value) = level {
            config["log_level"] = value.into();
        }
        let dir = tempfile::tempdir()?;
        let vm = VirtualMachine::new("127.0.0.1:1234".parse()?)?;
        vm.initialize(Request::new(vm::InitializeRequest {
            chain_id: vec![0; 32],
            chain_data_dir: dir.path().display().to_string(),
            config_bytes: serde_json::to_vec(&config)?,
            genesis_bytes: include_bytes!("../../../genesis.json").to_vec(),
            ..Default::default()
        }))
        .await?;
        let logger = spdlog::default_logger();
        assert_eq!(logger.should_log(spdlog::Level::Debug), level.is_some());
        assert!(logger.should_log(spdlog::Level::Info));
    }
    Ok(())
}

// A bad `log_level` or `empty_block_interval_ms` used to fail initialize, and a
// VM that will not initialize under a running MetalGo stalls the chain. Both
// now start the node at the default.
#[cfg(test)]
#[tokio::test]
async fn initialize_falls_back_to_defaults_for_invalid_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let _logger = DEFAULT_LOGGER_LOCK.lock().await;
    for (key, value) in [
        ("log_level", serde_json::json!("verbose")),
        ("log_level", serde_json::json!(7)),
        ("empty_block_interval_ms", serde_json::json!(0)),
        ("empty_block_interval_ms", serde_json::json!(3_600_000)),
        ("empty_block_interval_ms", serde_json::json!("fast")),
    ] {
        let mut config = serde_json::json!({
            "producer_name": "pulse",
            "producer_key": pulsevm_core::crypto::PrivateKey::random().to_string(),
            "db_size": 64 * 1024 * 1024,
        });
        config[key] = value.clone();
        let dir = tempfile::tempdir()?;
        let vm = VirtualMachine::new("127.0.0.1:1234".parse()?)?;
        vm.initialize(Request::new(vm::InitializeRequest {
            chain_id: vec![0; 32],
            chain_data_dir: dir.path().display().to_string(),
            config_bytes: serde_json::to_vec(&config)?,
            genesis_bytes: include_bytes!("../../../genesis.json").to_vec(),
            ..Default::default()
        }))
        .await
        .map_err(|status| format!("{key}={value} refused start: {status}"))?;
        let logger = spdlog::default_logger();
        assert!(logger.should_log(spdlog::Level::Info), "{key}={value}");
        assert!(!logger.should_log(spdlog::Level::Debug), "{key}={value}");
        assert_eq!(
            vm.block_timer.read().await.heartbeat_interval,
            std::time::Duration::from_secs(5),
            "{key}={value}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod ram_usage_metric_tests {
    use super::*;
    use pulsevm_core::{
        RamUsageMonitorSnapshot,
        RamUsageSeriesKey,
        RamUsageSeriesSnapshot,
    };
    use std::str::FromStr;

    #[test]
    fn exports_bounded_ram_series_and_monitor_health() {
        let families = ram_usage_metric_families(RamUsageMonitorSnapshot {
            revision: 42,
            max_series: 8,
            accepted_blocks_total: 3,
            series: vec![RamUsageSeriesSnapshot {
                key: RamUsageSeriesKey {
                    code: Name::from_str("token").unwrap().as_u64(),
                    scope: Name::from_str("alice").unwrap().as_u64(),
                    table: Name::from_str("accounts").unwrap().as_u64(),
                    payer: Name::from_str("alice").unwrap().as_u64(),
                },
                current_bytes: 128,
                allocated_bytes_total: 160,
                freed_bytes_total: 32,
                operations_total: 4,
            }],
            overflow: RamUsageSeriesSnapshot {
                current_bytes: 64,
                allocated_bytes_total: 64,
                operations_total: 1,
                ..RamUsageSeriesSnapshot::default()
            },
            overflow_events_total: 1,
        });

        assert_eq!(families.len(), 9);
        let current = families
            .iter()
            .find(|family| family.name == "pulsevm_contract_ram_bytes")
            .unwrap();
        assert_eq!(current.r#type, MetricType::Gauge as i32);
        assert_eq!(current.metric.len(), 2);
        assert_eq!(current.metric[0].gauge.as_ref().unwrap().value, 128.0);
        assert!(
            current.metric[0]
                .label
                .iter()
                .any(|label| label.name == "table" && label.value == "accounts")
        );
        assert!(
            current.metric[1]
                .label
                .iter()
                .any(|label| label.name == "overflow" && label.value == "true")
        );
    }

    #[test]
    fn exports_admission_metric_families_and_gather_includes_them() {
        let families = admission_metric_families(chain::AdmissionMetricsSnapshot {
            state_preflights: 17,
            fallback_controller_preflights: 2,
            controller_lock_wait_nanos: 1200,
            max_controller_lock_wait_nanos: 900,
            mempool_lock_wait_nanos: 3400,
            max_mempool_lock_wait_nanos: 1500,
            pool_replays: 0,
        });

        assert_eq!(families.len(), 6);
        let state_preflights = families
            .iter()
            .find(|family| family.name == "pulsevm_admission_state_preflights_total")
            .unwrap();
        assert_eq!(state_preflights.r#type, MetricType::Counter as i32);
        assert_eq!(
            state_preflights.metric[0].counter.as_ref().unwrap().value,
            17.0
        );

        let max_mempool = families
            .iter()
            .find(|family| family.name == "pulsevm_admission_mempool_lock_wait_max_nanoseconds")
            .unwrap();
        assert_eq!(max_mempool.r#type, MetricType::Gauge as i32);
        assert_eq!(max_mempool.metric[0].gauge.as_ref().unwrap().value, 1500.0);
    }

    #[tokio::test]
    async fn gather_includes_admission_metrics_after_initialize()
    -> Result<(), Box<dyn std::error::Error>> {
        let _logger = DEFAULT_LOGGER_LOCK.lock().await;
        let config = serde_json::json!({
            "producer_name": "pulse",
            "producer_key": pulsevm_core::crypto::PrivateKey::random().to_string(),
            "db_size": 64 * 1024 * 1024,
        });
        let dir = tempfile::tempdir()?;
        let vm = VirtualMachine::new("127.0.0.1:1234".parse()?)?;
        vm.initialize(Request::new(vm::InitializeRequest {
            chain_id: vec![0; 32],
            chain_data_dir: dir.path().display().to_string(),
            config_bytes: serde_json::to_vec(&config)?,
            genesis_bytes: include_bytes!("../../../genesis.json").to_vec(),
            ..Default::default()
        }))
        .await?;

        let response = vm.gather(Request::new(())).await?.into_inner();
        assert!(
            response
                .metric_families
                .iter()
                .any(|family| family.name == "pulsevm_admission_state_preflights_total"),
            "gather must export admission metrics"
        );
        Ok(())
    }

    #[tokio::test]
    async fn create_handlers_advertises_rpc_and_nodeos_endpoints() {
        let vm = VirtualMachine::new("127.0.0.1:1234".parse().unwrap()).unwrap();
        let response = vm.create_handlers(Request::new(())).await.unwrap();
        let handlers = response.into_inner().handlers;

        assert_eq!(
            handlers.len(),
            1 + crate::api::nodeos_compat::CHAIN_HANDLER_METHODS.len()
                + crate::api::nodeos_compat::NODE_HANDLER_METHODS.len()
        );
        assert_eq!(handlers[0].prefix, "/rpc");
        assert_eq!(handlers[1].prefix, "/v1/chain/get_info");
        assert!(
            handlers
                .iter()
                .any(|handler| handler.prefix == "/v1/chain/push_transaction")
        );
        assert!(
            handlers
                .iter()
                .all(|handler| handler.server_addr == "127.0.0.1:1234")
        );
    }

    #[tokio::test]
    async fn an_oversized_request_body_is_refused_before_it_is_parsed() {
        let vm = VirtualMachine::new("127.0.0.1:1234".parse().unwrap()).unwrap();
        let request = |url: &str, body: Vec<u8>| {
            Request::new(http::HandleSimpleHttpRequest {
                method: "POST".to_string(),
                url: url.to_string(),
                request_headers: vec![],
                body,
                response_headers: vec![],
            })
        };

        // A query route takes at most a small body. This one is not valid
        // UTF-8, so reaching the parser would have failed differently: the
        // 413 proves the size check ran first.
        let query_limit = api::nodeos_compat::MAX_QUERY_BODY_BYTES;
        let refused = vm
            .handle_simple(request(
                "/v1/chain/get_account",
                vec![0xff; query_limit + 1],
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(refused.code, 413);
        assert!(
            String::from_utf8(refused.body)
                .unwrap()
                .contains("payload_too_large")
        );

        // A body at the limit is still handed to the route (and rejected as
        // bad JSON, not as too large).
        let at_limit = vm
            .handle_simple(request("/v1/chain/get_account", vec![b' '; query_limit]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(at_limit.code, 400);

        // The JSON-RPC and submit routes keep the large ceiling.
        let submit_limit = api::nodeos_compat::MAX_SUBMIT_BODY_BYTES;
        let refused = vm
            .handle_simple(request("/rpc", vec![b' '; submit_limit + 1]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(refused.code, 413);
    }

    #[tokio::test]
    async fn simple_http_dispatches_nodeos_and_json_rpc_requests() {
        let vm = VirtualMachine::new("127.0.0.1:1234".parse().unwrap()).unwrap();

        let nodeos = vm
            .handle_simple(Request::new(http::HandleSimpleHttpRequest {
                method: "POST".to_string(),
                url: "/v1/chain/unknown".to_string(),
                request_headers: vec![],
                body: b"{}".to_vec(),
                response_headers: vec![],
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(nodeos.code, 404);
        assert!(nodeos.headers.iter().any(|header| {
            header.key == "Access-Control-Allow-Origin"
                && header.values.iter().any(|value| value == "*")
        }));
        assert!(
            String::from_utf8(nodeos.body)
                .unwrap()
                .contains("Unknown Endpoint")
        );

        let utf8_status = vm
            .handle_simple(Request::new(http::HandleSimpleHttpRequest {
                method: "POST".to_string(),
                url: "/rpc".to_string(),
                request_headers: vec![],
                body: vec![0xff],
                response_headers: vec![],
            }))
            .await
            .expect_err("invalid UTF-8 should be rejected");
        assert_eq!(utf8_status.code(), tonic::Code::InvalidArgument);

        let rpc_status = vm
            .handle_simple(Request::new(http::HandleSimpleHttpRequest {
                method: "POST".to_string(),
                url: "/rpc".to_string(),
                request_headers: vec![],
                body: b"not-json".to_vec(),
                response_headers: vec![],
            }))
            .await
            .expect_err("malformed JSON-RPC should be rejected");
        assert_eq!(rpc_status.code(), tonic::Code::Internal);
    }
}

#[cfg(test)]
mod state_summary_rpc_tests {
    use super::*;

    #[tokio::test]
    async fn summary_rpc_methods_only_serve_persisted_summaries() {
        let vm = VirtualMachine::new("127.0.0.1:0".parse().unwrap()).unwrap();

        let latest = vm
            .get_last_state_summary(Request::new(()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(latest.err, vm::Error::NotFound as i32);
        assert!(latest.bytes.is_empty());

        let requested = vm
            .get_state_summary(Request::new(vm::GetStateSummaryRequest { height: 4096 }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(requested.err, vm::Error::NotFound as i32);
        assert!(requested.bytes.is_empty());
    }

    // Paul's rehearsal report: "the summary interval shows in getInfo, but a
    // mismatch between nodes is still silent". A different interval across
    // the fleet first shows up here: every node offers only at multiples of
    // its own interval, so an accepted peer offer that isn't a multiple of
    // this node's own interval means the two nodes disagree about it.
    #[test]
    fn summary_height_mismatch_detects_a_different_configured_interval() {
        assert!(!summary_height_mismatches_interval(4096, 4096));
        assert!(!summary_height_mismatches_interval(8192, 4096));
        assert!(
            !summary_height_mismatches_interval(100, 0),
            "unset never flags"
        );
        assert!(
            !summary_height_mismatches_interval(0, 4096),
            "height 0 never flags"
        );
        assert!(summary_height_mismatches_interval(8192, 3000));
        assert!(summary_height_mismatches_interval(2048, 4096));
    }

    #[tokio::test]
    async fn requested_summary_rpc_serves_the_cached_height() {
        let vm = VirtualMachine::new("127.0.0.1:0".parse().unwrap()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        vm.summaries.open(dir.path().join("summaries")).unwrap();
        // A self-consistent summary: offering one re-checks it against its
        // own bytes, so made-up bytes are no longer served.
        let built = pulsevm_core::summary_store::fixture_summary(4096, vec![0x77u8; 300], 0x42);
        let expected_id_bytes = built.id.as_bytes().to_vec();
        let expected_bytes = built.bytes.clone();
        vm.summaries.register_built_for_test(built).unwrap();

        let response = vm
            .get_state_summary(Request::new(vm::GetStateSummaryRequest { height: 4096 }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.err, 0);
        assert_eq!(response.id, expected_id_bytes);
        assert_eq!(response.bytes, expected_bytes);
    }
}
