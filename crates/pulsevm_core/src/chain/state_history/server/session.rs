use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{
            AtomicI64,
            Ordering,
        },
    },
    time::Duration,
};

use crate::{
    controller::Controller,
    state_history::{
        SHIP_ABI,
        StateHistoryLog,
    },
    transaction::TransactionTrace,
};
use anyhow::{
    Result,
    anyhow,
};
use futures_util::{
    SinkExt,
    StreamExt,
};
use pulsevm_crypto::Bytes;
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
use tokio::{
    sync::{
        RwLock,
        mpsc,
        watch::{
            self,
            Sender,
        },
    },
    task::JoinHandle,
};
use tokio_tungstenite::accept_async_with_config;
use tungstenite::{
    Message,
    protocol::WebSocketConfig,
};

use super::{
    request::RequestType,
    types::{
        BlockPosition,
        GetBlocksAckRequestV0,
        GetBlocksRequestV0,
        GetBlocksResponseV0,
        GetStatusResult,
        TransactionTraceV0,
    },
};

/// Largest request a client may send. Requests are block-id lists and
/// acknowledgements; nothing legitimate approaches this.
const MAX_REQUEST_BYTES: usize = 1 << 20;

/// Time allowed for the WebSocket upgrade. A session slot is held from accept,
/// so an idle half-open connection must not keep one.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Session {
    peer: SocketAddr,
    controller: Arc<RwLock<Controller>>,
    current_request: Option<GetBlocksRequestV0>,
    to_send_block_num: u32,
    // streaming control
    stream_cancel: Option<Sender<()>>,
    stream_handle: Option<JoinHandle<()>>,
}

/// Convert the log's internal inclusive range into the SHiP protocol's
/// `[begin, end)` range. Disabled and empty logs advertise `(0, 0)`.
fn ship_log_range(log: Option<&StateHistoryLog>) -> (u32, u32) {
    log.and_then(StateHistoryLog::range)
        .map(|(first, last)| (first, last.saturating_add(1)))
        .unwrap_or((0, 0))
}

impl Session {
    pub fn new(peer: SocketAddr, controller: Arc<RwLock<Controller>>) -> Self {
        Self {
            peer,
            controller,
            current_request: None,
            to_send_block_num: 0,
            stream_cancel: None,
            stream_handle: None,
        }
    }

    pub async fn start(&mut self, stream: tokio::net::TcpStream) -> Result<()> {
        // A peer that connects and never completes the upgrade would hold a
        // session slot forever, and the slots are bounded. Requests are small
        // (block-id lists), so cap the message size well below the 64 MiB
        // default as well.
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(MAX_REQUEST_BYTES);
        config.max_frame_size = Some(MAX_REQUEST_BYTES);
        let ws = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            accept_async_with_config(stream, Some(config)),
        )
        .await
        .map_err(|_| anyhow!("websocket handshake from {} timed out", self.peer))??;

        // Split socket once; dedicate a writer task fed by mpsc
        let (mut sink, mut reader) = ws.split();
        let (tx_out, mut rx_out) = mpsc::channel::<Message>(128);

        let writer = tokio::spawn(async move {
            while let Some(msg) = rx_out.recv().await {
                if let Err(e) = sink.send(msg).await {
                    eprintln!("writer: send failed: {e}");
                    break;
                }
            }
            // Try to finish the close handshake gracefully
            let _ = sink.flush().await;
            let _ = sink.close().await;
        });

        // ABI must be the first frame sent
        tx_out.send(Message::Text(SHIP_ABI.to_string())).await.ok();

        // messages-in-flight budget (incremented by ACKs)
        let in_flight_budget = Arc::new(AtomicI64::new(0));

        while let Some(msg) = reader.next().await {
            let msg = msg?;
            match msg {
                Message::Binary(b) => {
                    let req_type = RequestType::read(&b, &mut 0)
                        .map_err(|e| anyhow!("failed to parse request type: {:?}", e))?;

                    match req_type {
                        RequestType::GetStatusRequestV0 => {
                            let result = self.get_status().await?;
                            let packed = result.pack()?;
                            let _ = tx_out.send(Message::Binary(packed)).await;
                        }
                        RequestType::GetBlocksRequestV0 => {
                            let mut request =
                                GetBlocksRequestV0::read(&b, &mut 1).map_err(|e| {
                                    anyhow!("failed to parse GetBlocksRequestV0: {:?}", e)
                                })?;
                            if let Err(error) = self.update_current_request(&mut request).await {
                                warn!("SHiP request rejected: {error}");
                                let _ = tx_out.send(Message::Close(Some(tungstenite::protocol::CloseFrame {
                                    code: tungstenite::protocol::frame::coding::CloseCode::Policy,
                                    reason: "requested history unavailable; inspect get_status ranges".into(),
                                }))).await;
                                break;
                            }

                            // Initialize window (fallback if zero)
                            let window = if request.max_messages_in_flight == 0 {
                                16
                            } else {
                                request.max_messages_in_flight as i64
                            };
                            in_flight_budget.store(window, Ordering::SeqCst);

                            // Cancel any previous stream
                            if let Some(tx) = &self.stream_cancel {
                                let _ = tx.send(());
                            }
                            if let Some(handle) = self.stream_handle.take() {
                                // Immediate stop; comment if you prefer graceful await
                                handle.abort();
                                let _ = handle.await;
                            }

                            // New cancel channel for this stream
                            let (stop_tx, stop_rx) = watch::channel(());
                            self.stream_cancel = Some(stop_tx);

                            // Spawn background producer
                            let ctrl = self.controller.clone();
                            let start_from = self.to_send_block_num;
                            let tx_clone = tx_out.clone();
                            let budget = in_flight_budget.clone();

                            self.stream_handle = Some(tokio::spawn(async move {
                                let mut next = start_from;

                                loop {
                                    // cooperative cancel
                                    if stop_rx.has_changed().unwrap_or(false) {
                                        break;
                                    }

                                    // backpressure window
                                    let current = budget.load(Ordering::SeqCst);
                                    if current <= 0 {
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                        continue;
                                    }
                                    if budget
                                        .compare_exchange(
                                            current,
                                            current - 1,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        )
                                        .is_err()
                                    {
                                        // lost the race for a slot; retry acquisition
                                        continue;
                                    }
                                    // slot acquired: fall through and stream this block

                                    match make_block_response_for(ctrl.clone(), &request, next)
                                        .await
                                    {
                                        Ok(Some(resp)) => {
                                            match resp.pack() {
                                                Ok(bytes) => {
                                                    if tx_clone
                                                        .send(Message::Binary(bytes))
                                                        .await
                                                        .is_err()
                                                    {
                                                        // writer/socket is gone, stop
                                                        break;
                                                    }
                                                    next = next.saturating_add(1);

                                                    if request.end_block_num > 0
                                                        && next > request.end_block_num
                                                    {
                                                        break;
                                                    }
                                                }
                                                Err(e) => {
                                                    error!(
                                                        "[ship] failed to pack block response for block {next}: {e}"
                                                    );
                                                    // give window slot back
                                                    budget.fetch_add(1, Ordering::SeqCst);
                                                    tokio::time::sleep(Duration::from_millis(5))
                                                        .await;
                                                }
                                            }
                                            continue;
                                        }
                                        Ok(None) => {
                                            debug!("[ship] block {next} not yet available");
                                        }
                                        Err(e) => {
                                            warn!(
                                                "[ship] make_block_response_for failed for block {next}: {e}"
                                            );
                                        }
                                    }

                                    // Nothing was sent. Restore the slot and retry the same height.
                                    budget.fetch_add(1, Ordering::SeqCst);
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                }
                            }));
                        }
                        RequestType::GetBlocksAckRequestV0 => {
                            let request = GetBlocksAckRequestV0::read(&b, &mut 1).map_err(|e| {
                                anyhow!("failed to parse GetBlocksAckRequestV0: {:?}", e)
                            })?;

                            in_flight_budget
                                .fetch_add(request.num_messages as i64, Ordering::SeqCst);
                        }
                    }
                }
                Message::Ping(p) => {
                    tx_out.send(Message::Pong(p)).await.ok();
                }
                Message::Close(cf) => {
                    let _ = tx_out.send(Message::Close(cf)).await;
                    break;
                }
                Message::Text(s) => {
                    // SHiP clients shouldn't send text after the ABI, but we won't crash.
                    eprintln!("{} unexpected text: {}", self.peer, s);
                }
                _ => {}
            }
        }

        // Shut down any active stream
        if let Some(tx) = &self.stream_cancel {
            let _ = tx.send(());
        }
        if let Some(h) = self.stream_handle.take() {
            h.abort();
            let _ = h.await;
        }

        // Drop the tx to end the writer; then await it
        drop(tx_out);
        let _ = writer.await;

        Ok(())
    }

    async fn get_status(&self) -> Result<GetStatusResult> {
        let controller = self.controller.read().await;
        let chain_id = controller.chain_id();
        let head_block = controller.last_accepted_block();
        let head_block_id = head_block.id()?;

        // Serveable end is bounded by what is actually appended to block_log on disk.
        // last_accepted can run ~1 block ahead; advertising it as the head/end makes the
        // reader request a block read_block cannot yet serve, stalling indexing.
        let serveable = controller.block_log().map(|l| l.last_block()).unwrap_or(0);
        let serveable_head_id = controller
            .get_block_id(serveable)
            .await?
            .unwrap_or(head_block_id);
        let (trace_begin_block, trace_end_block) = ship_log_range(controller.trace_log());
        let (chain_state_begin_block, chain_state_end_block) =
            ship_log_range(controller.chain_state_log());

        Ok(GetStatusResult {
            variant: 0,
            head: BlockPosition {
                block_num: serveable,
                block_id: serveable_head_id,
            },
            last_irreversible: BlockPosition {
                block_num: head_block.block_num(),
                block_id: head_block_id,
            },
            trace_begin_block,
            trace_end_block,
            chain_state_begin_block,
            chain_state_end_block,
            chain_id: chain_id.clone(),
        })
    }

    pub async fn update_current_request(&mut self, req: &mut GetBlocksRequestV0) -> Result<()> {
        let controller = self.controller.read().await;

        self.to_send_block_num = std::cmp::max(req.start_block_num, 1);

        for cp in req.have_positions.iter() {
            if req.start_block_num <= cp.block_num {
                continue;
            }

            let id = controller.get_block_id(cp.block_num).await?;

            match id {
                Some(block_id) => {
                    if block_id != cp.block_id {
                        req.start_block_num = std::cmp::min(req.start_block_num, cp.block_num);
                        self.to_send_block_num =
                            std::cmp::min(self.to_send_block_num, cp.block_num);
                        debug!(
                            "the id for block {} in block request have_positions does not match the existing",
                            cp.block_num
                        );
                    }
                }
                None => {
                    info!("block {} is not available", cp.block_num);
                    req.start_block_num = std::cmp::min(req.start_block_num, cp.block_num);
                    self.to_send_block_num = std::cmp::min(self.to_send_block_num, cp.block_num);
                }
            }
        }

        let requested = self.to_send_block_num;
        for (fetch, log, label) in [
            (req.fetch_traces, controller.trace_log(), "trace"),
            (
                req.fetch_deltas,
                controller.chain_state_log(),
                "chain-state",
            ),
        ] {
            if fetch {
                let (begin, _) = ship_log_range(log);
                if (begin == 0 && requested <= controller.last_accepted_block().block_num())
                    || (begin > 0 && requested < begin)
                {
                    return Err(anyhow!(
                        "requested {label} history at {requested} is unavailable (begin {begin})"
                    ));
                }
            }
        }
        self.current_request = Some(req.clone());

        Ok(())
    }
}

/// Returns `None` while the requested height is ahead of the on-disk block log.
async fn make_block_response_for(
    controller: Arc<RwLock<Controller>>,
    request: &GetBlocksRequestV0,
    block_num: u32,
) -> Result<Option<GetBlocksResponseV0>> {
    let controller = controller.read().await;
    let head = controller.last_accepted_block();

    // Serveability bound: only advertise/serve blocks actually appended to block_log.
    // last_accepted can run ~1 block ahead of what is on disk, and read_block would
    // then return NotFound, stalling the reader. Bound the head to the on-disk last block.
    let serveable = controller.block_log()?.last_block();

    if serveable < block_num {
        return Ok(None);
    }

    let head_block_id = head.id()?;
    let this_block_id = controller.get_block_id(block_num).await?.ok_or(anyhow!(
        "block {block_num} not found, may not be available yet",
    ))?;

    // Get the previous block if it exists
    let mut previous_block: Option<BlockPosition> = None;
    if block_num > 1 {
        if let Some(prev_id) = controller.get_block_id(block_num - 1).await? {
            previous_block = Some(BlockPosition {
                block_num: block_num - 1,
                block_id: prev_id,
            });
        }
    }

    let mut block: Option<Bytes> = None;
    if request.fetch_block {
        let signed_block = match controller
            .get_block_by_height(block_num)
            .map_err(|e| anyhow!("failed to get block {block_num} by id {this_block_id:?}: {e}"))?
        {
            Some(b) => b,
            None => {
                error!(
                    "[ship] get_block returned None for block {block_num} id {this_block_id:?} (read_block failed for synced block); aborting response build",
                );
                return Err(anyhow!(
                    "get_block returned None for block {block_num} id {this_block_id:?}",
                ));
            }
        };
        let signed_block_packed = signed_block.pack()?;
        block = Some(Bytes::new(signed_block_packed));
    }

    let mut traces: Option<Bytes> = None;
    if request.fetch_traces {
        let trace_log = controller.trace_log();

        if let Some(log) = trace_log {
            if let Ok(packed_traces) = log.read_block(block_num) {
                let transaction_traces: Vec<TransactionTrace> =
                    Vec::read(&packed_traces, &mut 0)
                        .map_err(|e| anyhow!("failed to read traces for block {block_num}: {e}"))?;
                let converted_traces = transaction_traces
                    .iter()
                    .map(|t| TransactionTraceV0::from(t))
                    .collect::<Vec<TransactionTraceV0>>();
                let packed_converted_traces = converted_traces.pack()?;
                traces = Some(Bytes::new(packed_converted_traces));
            }
        }
    }

    let mut deltas: Option<Bytes> = None;
    if request.fetch_deltas {
        let chain_state_log = controller.chain_state_log();

        if let Some(log) = chain_state_log {
            if let Ok(packed_deltas) = log.read_block(block_num) {
                deltas = Some(Bytes::new(packed_deltas));
            }
        }
    }

    let serveable_head_id = controller
        .get_block_id(serveable)
        .await?
        .unwrap_or(head_block_id);

    Ok(Some(GetBlocksResponseV0 {
        variant: 1,
        head: BlockPosition {
            block_num: serveable,
            block_id: serveable_head_id,
        },
        last_irreversible: BlockPosition {
            block_num: head.block_num(),
            block_id: head_block_id,
        },
        this_block: Some(BlockPosition {
            block_num,
            block_id: this_block_id,
        }),
        prev_block: previous_block,
        block: block,
        traces: traces,
        deltas: deltas,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Id;
    use std::str::FromStr;

    fn block_id(block_num: u32) -> Id {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&block_num.to_be_bytes());
        Id::new(bytes)
    }

    fn test_controller() -> (tempfile::TempDir, Controller) {
        let temp = tempfile::tempdir().unwrap();
        let config = br#"{
            "producer_name": "pulse",
            "producer_key": "PVT_K1_2pjSqJxTbRHq8h8aHHTux81Ypscb36Q2syB8UJbZcUmxbfZdnT"
        }"#
        .to_vec();
        let genesis = include_bytes!("../../../../../../genesis.json").to_vec();
        let chain_id =
            Id::from_str("0c880c391f7d695f3d64e57e1ee396c9b26b8e089f440d917493d83a2df9c306")
                .unwrap();
        let mut controller = Controller::new();
        controller
            .initialize(&chain_id, &config, &genesis, temp.path().to_str().unwrap())
            .unwrap();
        (temp, controller)
    }

    #[tokio::test]
    async fn block_response_waits_only_for_heights_beyond_the_log() -> Result<()> {
        let (_temp, controller) = test_controller();
        controller.block_log()?.reset_to(block_id(400), b"")?;
        let controller = Arc::new(RwLock::new(controller));
        let mut request = GetBlocksRequestV0 {
            start_block_num: 401,
            end_block_num: 0,
            max_messages_in_flight: 1,
            have_positions: vec![],
            irreversible_only: false,
            fetch_block: false,
            fetch_traces: false,
            fetch_deltas: false,
        };
        assert!(
            make_block_response_for(controller.clone(), &request, 401)
                .await?
                .is_none()
        );

        controller
            .read()
            .await
            .block_log()?
            .append(block_id(401), b"")?;
        let response = make_block_response_for(controller.clone(), &request, 401)
            .await?
            .expect("the appended block is available");
        assert_eq!(response.this_block.unwrap().block_id, block_id(401));

        // The log contains an ID but its empty payload cannot decode as a block.
        request.fetch_block = true;
        assert!(
            make_block_response_for(controller, &request, 401)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn status_reports_each_ship_logs_actual_exclusive_range() {
        let (_temp, controller) = test_controller();
        let block_400 = block_id(400);
        let block_401 = block_id(401);
        controller
            .block_log()
            .unwrap()
            .reset_to(block_400, b"snapshot block")
            .unwrap();
        controller
            .block_log()
            .unwrap()
            .append(block_401, b"next block")
            .unwrap();
        controller.trace_log().unwrap().clear().unwrap();
        controller.chain_state_log().unwrap().clear().unwrap();

        let controller = Arc::new(RwLock::new(controller));
        let session = Session::new("127.0.0.1:8080".parse().unwrap(), controller.clone());

        let empty = session.get_status().await.unwrap();
        assert_eq!((empty.trace_begin_block, empty.trace_end_block), (0, 0));
        assert_eq!(
            (empty.chain_state_begin_block, empty.chain_state_end_block),
            (0, 0)
        );

        {
            let controller = controller.read().await;
            controller
                .trace_log()
                .unwrap()
                .append(block_401, b"trace")
                .unwrap();
            controller
                .chain_state_log()
                .unwrap()
                .append(block_400, b"initial state")
                .unwrap();
            controller
                .chain_state_log()
                .unwrap()
                .append(block_401, b"state delta")
                .unwrap();
        }

        let status = session.get_status().await.unwrap();
        assert_eq!(status.head.block_num, 401);
        assert_eq!(
            (status.trace_begin_block, status.trace_end_block),
            (401, 402)
        );
        assert_eq!(
            (status.chain_state_begin_block, status.chain_state_end_block),
            (400, 402)
        );
        let mut session = session;
        let mut request = GetBlocksRequestV0 {
            start_block_num: 399,
            end_block_num: 0,
            max_messages_in_flight: 1,
            have_positions: vec![],
            irreversible_only: true,
            fetch_block: true,
            fetch_traces: true,
            fetch_deltas: true,
        };
        assert!(
            session
                .update_current_request(&mut request)
                .await
                .unwrap_err()
                .to_string()
                .contains("unavailable")
        );
        request.start_block_num = 401;
        session.update_current_request(&mut request).await.unwrap();
    }
}
