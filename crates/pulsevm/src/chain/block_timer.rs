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

use pulsevm_core::{
    mempool::Mempool,
    time::TimePoint,
};
use tokio::{
    sync::{
        Notify,
        RwLock,
    },
    task::JoinHandle,
    time::interval,
};

/// The `empty_block_interval_ms` default, for a timer nobody configured.
const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct BlockTimer {
    pub production_enabled: bool,
    pub mempool: Arc<RwLock<Mempool>>,
    pub notify_block_build: Arc<Notify>,
    // Set when the wake-up does not depend on the pool having transactions
    // (the quiet-chain heartbeat), so the waiter must not second-guess it.
    unconditional_build: Arc<AtomicBool>,
    pub server_address: Arc<RwLock<Option<String>>>,
    pub block_timer: Arc<RwLock<Option<JoinHandle<()>>>>,
    /// Period of the quiet-chain heartbeat. Set from `empty_block_interval_ms`
    /// before `start`: the builder refuses empty blocks sooner than that, so a
    /// fixed heartbeat either wastes builds or, for a short setting, leaves the
    /// chain idling far longer than the operator asked for.
    pub heartbeat_interval: Duration,
}

impl BlockTimer {
    pub fn new(mempool: Arc<RwLock<Mempool>>) -> Self {
        BlockTimer {
            production_enabled: true,
            mempool,
            notify_block_build: Arc::new(Notify::new()),
            unconditional_build: Arc::new(AtomicBool::new(false)),
            server_address: Arc::new(RwLock::new(None)),
            block_timer: Arc::new(RwLock::new(None)),
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
        }
    }

    pub async fn start(&mut self, address: String) {
        let mut server_address = self.server_address.write().await;
        *server_address = Some(address);

        let mut block_timer = self.block_timer.write().await;

        if block_timer.is_none() {
            *block_timer = Some(build_block_timer(self.clone()).await);
        }
    }

    /// Ask for a build that is wanted whether or not the pool has anything,
    /// such as the heartbeat that keeps head time moving on a quiet chain.
    pub async fn request_block_build(&self) {
        if self.production_enabled {
            self.unconditional_build.store(true, Ordering::SeqCst);
            self.notify_block_build.notify_one();
        }
    }

    async fn request_transaction_build(&self) {
        if self.production_enabled {
            self.notify_block_build.notify_one();
        }
    }

    pub async fn check_block_build(&self) {
        // Do not wake the block builder for a pool containing only expired
        // transactions. This also reclaims entries when no new gossip arrives.
        let now = TimePoint::now();
        let expires_present = {
            let mempool = self.mempool.read().await;
            mempool.has_expired(&now)
        };
        let has_transactions = if expires_present {
            let mut mempool = self.mempool.write().await;
            mempool.prune_expired(&now);
            mempool.has_transactions()
        } else {
            self.mempool.read().await.has_transactions()
        };

        if has_transactions {
            self.request_transaction_build().await;
        }
    }

    pub async fn wait_for_block_build(&self) {
        loop {
            self.notify_block_build.notified().await;
            if self.unconditional_build.swap(false, Ordering::SeqCst) {
                return;
            }
            // A wake-up stored while the pool still held transactions goes
            // stale once another producer's block takes them. Every scheduled
            // producer is woken for the same transactions, so the losers would
            // each ask the engine for a build that can only come back empty
            // (and refused). Keep waiting instead.
            if self.mempool.read().await.has_transactions() {
                return;
            }
        }
    }
}

async fn build_block_timer(timer: BlockTimer) -> JoinHandle<()> {
    return tokio::spawn(async move {
        let mut ticker = interval(Duration::from_millis(500));
        let mut heartbeat = interval(timer.heartbeat_interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => timer.check_block_build().await,
                // Refresh head time on quiet chains so head-relative client
                // expirations remain usable. The controller rate-limits empty
                // builds against the parent timestamp.
                _ = heartbeat.tick() => timer.request_block_build().await,
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn observers_do_not_request_heartbeat_or_transaction_builds() {
        let mut timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        timer.production_enabled = false;
        timer.request_block_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_none());
        timer.production_enabled = true;
        timer.request_block_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_some());
    }

    #[tokio::test]
    async fn stale_transaction_wake_is_dropped_once_the_pool_is_empty() {
        let timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        // A transaction-driven wake whose transactions another block already took.
        timer.request_transaction_build().await;
        assert!(
            timer.wait_for_block_build().now_or_never().is_none(),
            "a wake with nothing left to build must not reach the engine"
        );
    }

    #[tokio::test]
    async fn transaction_wake_reaches_the_engine_while_the_pool_has_transactions() {
        use pulsevm_core::{
            time::TimePointSec,
            transaction::{
                PackedTransaction,
                Transaction,
                TransactionCompression,
                TransactionHeader,
            },
        };
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            pulsevm_serialization::Write::pack(&trx).unwrap().into(),
        )
        .unwrap();
        let mempool = Arc::new(RwLock::new(Mempool::new()));
        mempool.write().await.add_transaction(packed);
        let timer = BlockTimer::new(mempool);
        timer.request_transaction_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_some());
    }

    // Paul set 500 ms on a node and still saw one empty block every five
    // seconds: the heartbeat ignored the setting.
    #[tokio::test(start_paused = true)]
    async fn the_heartbeat_runs_at_the_configured_interval() {
        for period in [Duration::from_millis(500), Duration::from_secs(5)] {
            let mut timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
            timer.heartbeat_interval = period;
            timer.start("127.0.0.1:0".into()).await;
            // The first tick of a tokio interval is immediate.
            timer.wait_for_block_build().await;
            for _ in 0..3 {
                let since = tokio::time::Instant::now();
                timer.wait_for_block_build().await;
                assert_eq!(since.elapsed(), period);
            }
            timer.block_timer.write().await.take().unwrap().abort();
        }
    }

    #[tokio::test]
    async fn heartbeat_wake_reaches_the_engine_with_an_empty_pool() {
        let timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        timer.request_block_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_some());
        // The flag is consumed: the next stale wake is dropped again.
        timer.request_transaction_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_none());
    }
}
