use std::{
    collections::HashMap,
    sync::{
        Arc,
        Mutex,
        atomic::{
            AtomicU32,
            Ordering,
        },
    },
    time::Duration,
};

use pulsevm_core::{
    ChainError,
    id::{
        Id,
        NodeId,
    },
    state_sync::ChunkRequest,
};
use pulsevm_crypto::Bytes;
use pulsevm_grpc::appsender::{
    SendAppErrorMsg,
    SendAppGossipMsg,
    SendAppRequestMsg,
    SendAppResponseMsg,
    app_sender_client::AppSenderClient,
};
use pulsevm_proc_macros::{
    NumBytes,
    Read,
    Write,
};
use pulsevm_serialization::{
    NumBytes,
    Read,
    VarUint32,
    Write,
};
use tokio::sync::{
    RwLock,
    oneshot,
};
use tonic::Request;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum GossipType {
    Transaction = 0,
    TransactionExecutionFailures = 1,
}

impl NumBytes for GossipType {
    fn num_bytes(&self) -> usize {
        2
    }
}

impl Read for GossipType {
    fn read(bytes: &[u8], pos: &mut usize) -> Result<Self, pulsevm_serialization::ReadError> {
        let value = u16::read(bytes, pos)?;
        match value {
            0 => Ok(GossipType::Transaction),
            1 => Ok(GossipType::TransactionExecutionFailures),
            _ => Err(pulsevm_serialization::ReadError::CustomError(format!(
                "invalid GossipType value: {}",
                value
            ))),
        }
    }
}

/// A bounded batch of node-local execution failures. These are status hints,
/// not block or consensus data. Receivers only apply them to transactions they
/// already admitted and let an accepted inclusion override the hint.
pub const MAX_TRANSACTION_FAILURE_GOSSIP_IDS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Write, NumBytes)]
pub struct TransactionFailureNotice {
    pub transaction_ids: Vec<Id>,
}

impl Read for TransactionFailureNotice {
    fn read(bytes: &[u8], pos: &mut usize) -> Result<Self, pulsevm_serialization::ReadError> {
        let count = VarUint32::read(bytes, pos)?.0 as usize;
        if count == 0 || count > MAX_TRANSACTION_FAILURE_GOSSIP_IDS {
            return Err(pulsevm_serialization::ReadError::CustomError(format!(
                "transaction failure notice count {count} is outside 1..={MAX_TRANSACTION_FAILURE_GOSSIP_IDS}"
            )));
        }
        let mut transaction_ids = Vec::with_capacity(count);
        for _ in 0..count {
            transaction_ids.push(Id::read(bytes, pos)?);
        }
        if *pos != bytes.len() {
            return Err(pulsevm_serialization::ReadError::CustomError(
                "trailing bytes in transaction failure notice".into(),
            ));
        }
        Ok(Self { transaction_ids })
    }
}

impl Write for GossipType {
    fn write(
        &self,
        bytes: &mut [u8],
        pos: &mut usize,
    ) -> Result<(), pulsevm_serialization::WriteError> {
        (*self as u16).write(bytes, pos)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Write, Read, NumBytes)]
pub struct Gossipable {
    pub gossip_type: GossipType,
    pub data: Bytes,
}

impl Gossipable {
    pub fn new<T>(gossip_type: GossipType, data: T) -> Result<Self, ChainError>
    where
        T: Write,
    {
        let data = data.pack().map_err(|e| {
            ChainError::NetworkError(format!("failed to serialize gossipable data: {}", e))
        })?;

        Ok(Gossipable {
            gossip_type,
            data: data.into(),
        })
    }

    pub fn to_type<T>(&self) -> Result<T, ChainError>
    where
        T: Read,
    {
        T::read(&self.data.as_ref(), &mut 0).map_err(|e| {
            ChainError::NetworkError(format!("failed to deserialize gossipable data: {}", e))
        })
    }
}

pub struct ConnectedNode {
    #[allow(dead_code)]
    pub id: NodeId,
}

/// Outstanding chunk requests, keyed by the request id sent to peers. The
/// AppResponse / AppRequestFailed handlers complete the matching sender, waking
/// the download loop. Held in an `Arc<Mutex<_>>` so those handlers only need a
/// read lock on the `NetworkManager`.
type PendingChunks = Arc<Mutex<HashMap<u32, oneshot::Sender<Result<Vec<u8>, String>>>>>;

pub struct NetworkManager {
    connected_nodes: HashMap<NodeId, ConnectedNode>,
    server_address: String,
    pending: PendingChunks,
    next_request_id: Arc<AtomicU32>,
}

impl NetworkManager {
    pub fn new() -> Self {
        Self {
            connected_nodes: HashMap::new(),
            server_address: String::new(),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_request_id: Arc::new(AtomicU32::new(1)),
        }
    }

    pub fn connected(&mut self, node_id: NodeId) {
        self.connected_nodes
            .insert(node_id, ConnectedNode { id: node_id });
    }

    pub fn disconnected(&mut self, node_id: NodeId) {
        self.connected_nodes.remove(&node_id);
    }

    pub fn set_server_address(&mut self, address: String) {
        self.server_address = address;
    }

    pub fn connected_node_ids(&self) -> Vec<NodeId> {
        self.connected_nodes.keys().copied().collect()
    }

    /// Complete the download-loop future waiting on `request_id` with a chunk.
    pub fn resolve_response(&self, request_id: u32, response: Vec<u8>) {
        if let Some(tx) = self.pending.lock().unwrap().remove(&request_id) {
            let _ = tx.send(Ok(response));
        }
    }

    /// Fail the download-loop future waiting on `request_id` so it retries.
    pub fn fail_request(&self, request_id: u32, error: String) {
        if let Some(tx) = self.pending.lock().unwrap().remove(&request_id) {
            let _ = tx.send(Err(error));
        }
    }

    pub async fn gossip(
        network: &Arc<RwLock<Self>>,
        gossipable: Gossipable,
    ) -> Result<(), ChainError> {
        Self::gossip_to(network, gossipable, 3, 0, 2).await
    }

    /// Broadcast status hints to validators and a sample of non-validator API
    /// nodes so a node that never builds blocks can still answer status reads.
    pub async fn gossip_transaction_failures(
        network: &Arc<RwLock<Self>>,
        gossipable: Gossipable,
    ) -> Result<(), ChainError> {
        Self::gossip_to(network, gossipable, 3, 3, 2).await
    }

    async fn gossip_to(
        network: &Arc<RwLock<Self>>,
        gossipable: Gossipable,
        validators: u64,
        non_validators: u64,
        peers: u64,
    ) -> Result<(), ChainError> {
        let server_address = network.read().await.server_address.clone();
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{server_address}"))
            .map_err(|e| ChainError::NetworkError(format!("bad appsender address: {}", e)))?
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5)) // applies to all requests on this channel
            .connect()
            .await
            .map_err(|e| {
                ChainError::NetworkError(format!("failed to connect to appsender: {}", e))
            })?;
        let mut client = AppSenderClient::new(channel);
        let msg = gossipable.pack().map_err(|e| {
            ChainError::NetworkError(format!("failed to serialize gossipable: {}", e))
        })?;

        let result = client
            .send_app_gossip(Request::new(SendAppGossipMsg {
                node_ids: vec![], // don't hand-pick; let the engine sample
                validators,
                non_validators,
                peers,
                msg: msg,
            }))
            .await;

        if result.is_err() {
            return Err(ChainError::NetworkError(format!(
                "failed to send gossip: {}",
                result.unwrap_err()
            )));
        }

        Ok(())
    }

    async fn connect_appsender(
        server: &str,
    ) -> Result<AppSenderClient<tonic::transport::Channel>, ChainError> {
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{}", server))
            .map_err(|e| ChainError::NetworkError(format!("bad appsender address: {}", e)))?
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .connect()
            .await
            .map_err(|e| {
                ChainError::NetworkError(format!("failed to connect to appsender: {}", e))
            })?;
        Ok(AppSenderClient::new(channel))
    }

    /// Request a snapshot chunk from exactly one peer. Callers that validate a
    /// whole snapshot can retry the complete transfer against a different peer
    /// if its final authenticated hash fails.
    pub async fn request_chunk_from_peer(
        net: &Arc<RwLock<Self>>,
        peer: NodeId,
        req: &ChunkRequest,
    ) -> Result<Vec<u8>, ChainError> {
        let (server, pending, next_id) = {
            let g = net.read().await;
            (
                g.server_address.clone(),
                g.pending.clone(),
                g.next_request_id.clone(),
            )
        };
        let request_id = next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        pending.lock().unwrap().insert(request_id, tx);
        let mut client = match Self::connect_appsender(&server).await {
            Ok(client) => client,
            Err(error) => {
                pending.lock().unwrap().remove(&request_id);
                return Err(error);
            }
        };
        if let Err(error) = client
            .send_app_request(Request::new(SendAppRequestMsg {
                node_ids: vec![peer.0.to_vec()],
                request_id,
                request: req.encode(),
            }))
            .await
        {
            pending.lock().unwrap().remove(&request_id);
            return Err(ChainError::NetworkError(format!(
                "state sync: sending chunk request to peer failed: {error}"
            )));
        }
        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(Ok(data))) => Ok(data),
            Ok(Ok(Err(error))) => Err(ChainError::NetworkError(error)),
            Ok(Err(_)) => {
                pending.lock().unwrap().remove(&request_id);
                Err(ChainError::NetworkError(
                    "state sync: peer response channel canceled".into(),
                ))
            }
            Err(_) => {
                pending.lock().unwrap().remove(&request_id);
                Err(ChainError::NetworkError(
                    "state sync: chunk request timed out".into(),
                ))
            }
        }
    }

    /// Answer a peer's AppRequest with the chunk bytes it asked for.
    pub async fn send_app_response(
        net: &Arc<RwLock<Self>>,
        node_id: NodeId,
        request_id: u32,
        response: Vec<u8>,
    ) -> Result<(), ChainError> {
        let server = net.read().await.server_address.clone();
        let mut client = Self::connect_appsender(&server).await?;
        client
            .send_app_response(Request::new(SendAppResponseMsg {
                node_id: node_id.0.to_vec(),
                request_id,
                response,
            }))
            .await
            .map_err(|e| ChainError::NetworkError(format!("send_app_response: {}", e)))?;
        Ok(())
    }

    /// Tell a peer we can't serve its AppRequest, so it retries elsewhere.
    pub async fn send_app_error(
        net: &Arc<RwLock<Self>>,
        node_id: NodeId,
        request_id: u32,
        code: i32,
        message: String,
    ) -> Result<(), ChainError> {
        let server = net.read().await.server_address.clone();
        let mut client = Self::connect_appsender(&server).await?;
        client
            .send_app_error(Request::new(SendAppErrorMsg {
                node_id: node_id.0.to_vec(),
                request_id,
                error_code: code,
                error_message: message,
            }))
            .await
            .map_err(|e| ChainError::NetworkError(format!("send_app_error: {}", e)))?;
        Ok(())
    }
}

#[cfg(test)]
mod transaction_failure_notice_tests {
    use super::*;

    #[test]
    fn failure_notice_round_trips_with_a_bounded_count() {
        let notice = TransactionFailureNotice {
            transaction_ids: vec![Id::new([1; 32]), Id::new([2; 32])],
        };
        let packed = notice.pack().unwrap();
        let decoded = TransactionFailureNotice::read(&packed, &mut 0).unwrap();
        assert_eq!(decoded, notice);
    }

    #[test]
    fn failure_notice_rejects_oversized_count_before_reading_ids() {
        let packed = VarUint32((MAX_TRANSACTION_FAILURE_GOSSIP_IDS + 1) as u32)
            .pack()
            .unwrap();
        assert!(TransactionFailureNotice::read(&packed, &mut 0).is_err());
    }

    #[test]
    fn failure_notice_rejects_trailing_bytes() {
        let mut packed = TransactionFailureNotice {
            transaction_ids: vec![Id::new([3; 32])],
        }
        .pack()
        .unwrap();
        packed.push(0);
        assert!(TransactionFailureNotice::read(&packed, &mut 0).is_err());
    }
}
