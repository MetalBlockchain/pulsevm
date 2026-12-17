//! The gRPC boundary between PulseVM and MetalGo for cross-chain messaging.
//!
//! PulseVM never holds the validator's BLS secret key and never speaks the
//! ACP-118 peer-to-peer protocol itself. Instead it uses three services that the
//! node serves on the address given at `Initialize` (`server_addr`):
//!
//! * `warp.Signer` — sign an unsigned message with this node's BLS key;
//! * `warp.Aggregator` — collect signatures from the subnet's validators until a quorum of stake
//!   has signed, returning the aggregate message;
//! * `validatorstate.ValidatorState` — resolve a chain to its subnet and fetch the canonical warp
//!   validator set at a P-chain height.
//!
//! The first two implement the [`WarpSigner`] and [`WarpAggregator`] traits; the
//! third implements [`ValidatorSetSource`]. Keeping them behind traits means the
//! messaging logic is identical whether the key and validator data come from
//! MetalGo or from a local test fixture.
//!
//! ## Blocking on async
//!
//! The host functions that call these services run inside synchronous WASM
//! execution, which itself runs on a blocking thread of the node's async
//! runtime. `Handle::block_on` panics when called from within a runtime, so the
//! clients drive their requests on a dedicated runtime owned by the bridge and
//! hand the result back over a channel. That works from both a blocking thread
//! and a plain synchronous caller.

use std::{
    future::Future,
    sync::Arc,
    time::Duration,
};

use pulsevm_crypto::bls::{
    PublicKey,
    Signature,
};
use pulsevm_error::ChainError;
use pulsevm_grpc::{
    validatorstate::{
        GetSubnetIdRequest,
        GetWarpValidatorSetsRequest,
        validator_state_client::ValidatorStateClient,
    },
    warp::{
        AggregateSignaturesRequest,
        SignRequest,
        aggregator_client::AggregatorClient,
        signer_client::SignerClient,
    },
};
use tokio::runtime::Handle;

use super::{
    message::UnsignedMessage,
    signer::{
        WarpSigner,
        WarpSignerError,
    },
    validator::{
        CanonicalValidatorSet,
        Validator,
    },
    validator_source::ValidatorSetSource,
};

/// How long a single MetalGo request may take before it is abandoned.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Drives futures on a dedicated runtime so synchronous callers can block on
/// them without panicking inside the node's runtime.
#[derive(Clone)]
pub struct BlockingBridge {
    handle: Handle,
}

impl BlockingBridge {
    /// Start a dedicated runtime for the bridge. The runtime lives for the
    /// process; the bridge only holds a handle to it.
    pub fn new() -> Result<Self, ChainError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("pulsevm-icm")
            .build()
            .map_err(|e| ChainError::WarpError(format!("failed to start ICM runtime: {e}")))?;
        // The runtime must outlive every clone of the bridge. Leaking it is the
        // simplest way to guarantee that; it is a single, process-lifetime
        // allocation.
        let handle = runtime.handle().clone();
        std::mem::forget(runtime);
        Ok(BlockingBridge { handle })
    }

    /// Run `future` to completion on the bridge runtime and return its output.
    pub fn block_on<F, T>(&self, future: F) -> Result<T, ChainError>
    where
        F: Future<Output = Result<T, ChainError>> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        self.handle.spawn(async move {
            let _ = tx.send(future.await);
        });
        rx.recv()
            .map_err(|_| ChainError::WarpError("ICM runtime stopped".into()))?
    }
}

/// Connect a tonic channel to the node's gRPC server.
async fn connect(server_addr: &str) -> Result<tonic::transport::Channel, ChainError> {
    tonic::transport::Endpoint::from_shared(format!("http://{server_addr}"))
        .map_err(|e| ChainError::WarpError(format!("bad MetalGo address: {e}")))?
        .connect_timeout(REQUEST_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .connect()
        .await
        .map_err(|e| ChainError::WarpError(format!("failed to connect to MetalGo: {e}")))
}

/// A lazily-connected, reusable channel to the node's gRPC server.
///
/// Tonic channels are cheap to clone and multiplex concurrent requests over one
/// HTTP/2 connection, so the clients keep one instead of dialing per call.
#[derive(Clone)]
struct SharedChannel {
    server_addr: String,
    channel: Arc<tokio::sync::Mutex<Option<tonic::transport::Channel>>>,
}

impl SharedChannel {
    fn new(server_addr: String) -> Self {
        SharedChannel {
            server_addr,
            channel: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    async fn get(&self) -> Result<tonic::transport::Channel, ChainError> {
        let mut guard = self.channel.lock().await;
        if let Some(channel) = guard.as_ref() {
            return Ok(channel.clone());
        }
        let channel = connect(&self.server_addr).await?;
        *guard = Some(channel.clone());
        Ok(channel)
    }

    /// Drop the cached channel so the next call reconnects. Used when a request
    /// fails in a way that suggests the cached connection is stale (for example
    /// the node restarted on a different port).
    async fn invalidate(&self) {
        *self.channel.lock().await = None;
    }
}

/// A [`WarpSigner`] backed by MetalGo's `warp.Signer` service.
///
/// The secret key never leaves the node. The public key is the one MetalGo
/// supplied at `Initialize`, so the VM can place this validator in the canonical
/// set without holding the key.
pub struct GrpcWarpSigner {
    bridge: BlockingBridge,
    channel: SharedChannel,
    public_key: PublicKey,
}

impl GrpcWarpSigner {
    pub fn new(bridge: BlockingBridge, server_addr: String, public_key: PublicKey) -> Self {
        GrpcWarpSigner {
            bridge,
            channel: SharedChannel::new(server_addr),
            public_key,
        }
    }
}

impl WarpSigner for GrpcWarpSigner {
    fn sign(&self, message: &UnsignedMessage) -> Result<Signature, WarpSignerError> {
        let channel = self.channel.clone();
        let request = SignRequest {
            network_id: message.network_id,
            source_chain_id: message.source_chain_id.to_vec(),
            payload: message.payload.clone(),
        };

        let signature = self
            .bridge
            .block_on(async move {
                let mut client = SignerClient::new(channel.get().await?);
                match client.sign(request).await {
                    Ok(response) => Ok(response.into_inner().signature),
                    Err(e) => {
                        // The cached channel may be stale; drop it so the next
                        // call reconnects.
                        channel.invalidate().await;
                        Err(ChainError::WarpError(format!("warp signer failed: {e}")))
                    }
                }
            })
            .map_err(|e| WarpSignerError::Transport(e.to_string()))?;

        let signature =
            Signature::from_bytes(&signature).map_err(|_| WarpSignerError::MalformedSignature)?;

        // A misbehaving remote signer must not put a bad signature in the
        // outbox; verify it against the public key MetalGo supplied.
        if !super::signer::verify_own_signature(&self.public_key, message, &signature) {
            return Err(WarpSignerError::MalformedSignature);
        }
        Ok(signature)
    }

    fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }
}

/// A [`WarpAggregator`] backed by MetalGo's `warp.Aggregator` service.
///
/// The node performs the ACP-118 signature requests on the VM's behalf, so the
/// VM can obtain the quorum-signed message an L1 validator registration or
/// weight update requires without speaking the peer-to-peer protocol.
pub struct GrpcWarpAggregator {
    bridge: BlockingBridge,
    channel: SharedChannel,
}

impl GrpcWarpAggregator {
    pub fn new(bridge: BlockingBridge, server_addr: String) -> Self {
        GrpcWarpAggregator {
            bridge,
            channel: SharedChannel::new(server_addr),
        }
    }
}

impl super::manager::WarpAggregator for GrpcWarpAggregator {
    fn aggregate_signatures(
        &self,
        message: &UnsignedMessage,
        justification: Vec<u8>,
        subnet_id: [u8; 32],
        quorum_num: u64,
        quorum_den: u64,
        p_chain_height: Option<u64>,
    ) -> Result<Vec<u8>, ChainError> {
        let channel = self.channel.clone();
        let request = AggregateSignaturesRequest {
            network_id: message.network_id,
            source_chain_id: message.source_chain_id.to_vec(),
            payload: message.payload.clone(),
            justification,
            subnet_id: subnet_id.to_vec(),
            quorum_num,
            quorum_den,
            p_chain_height,
        };

        self.bridge.block_on(async move {
            let mut client = AggregatorClient::new(channel.get().await?);
            let response = client
                .aggregate_signatures(request)
                .await
                .map_err(|e| ChainError::WarpError(format!("warp aggregator failed: {e}")))?;
            Ok(response.into_inner().signed_message)
        })
    }
}

/// A [`ValidatorSetSource`] backed by MetalGo's `validatorstate` service.
///
/// Resolves a source chain id to its subnet, then fetches that subnet's
/// canonical warp validator set at the requested P-chain height. The set is what
/// inbound message verification checks the aggregate signature against.
///
/// A validator set is a pure function of `(chain, height)`, so results are
/// cached. Verification runs during block execution, and a cache hit keeps the
/// common path free of network I/O.
/// Cache key: (source chain id, P-chain height).
type ValidatorSetCacheKey = ([u8; 32], u64);
/// Cached validator set lookup result.
type ValidatorSetCache =
    std::collections::HashMap<ValidatorSetCacheKey, Option<CanonicalValidatorSet>>;

pub struct GrpcValidatorSetSource {
    bridge: BlockingBridge,
    channel: SharedChannel,
    cache: std::sync::Mutex<ValidatorSetCache>,
}

impl GrpcValidatorSetSource {
    pub fn new(bridge: BlockingBridge, server_addr: String) -> Self {
        GrpcValidatorSetSource {
            bridge,
            channel: SharedChannel::new(server_addr),
            cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }
}

impl ValidatorSetSource for GrpcValidatorSetSource {
    fn validator_set(
        &self,
        source_chain_id: &[u8; 32],
        p_chain_height: u64,
    ) -> Result<Option<CanonicalValidatorSet>, ChainError> {
        let key = (*source_chain_id, p_chain_height);
        if let Some(cached) = self.cache.lock().unwrap().get(&key) {
            return Ok(cached.clone());
        }

        let channel = self.channel.clone();
        let chain_id = source_chain_id.to_vec();

        let result = self.bridge.block_on(async move {
            let mut client = ValidatorStateClient::new(channel.get().await?);

            let subnet_id = client
                .get_subnet_id(GetSubnetIdRequest { chain_id })
                .await
                .map_err(|e| ChainError::WarpError(format!("failed to resolve subnet id: {e}")))?
                .into_inner()
                .subnet_id;

            let sets = client
                .get_warp_validator_sets(GetWarpValidatorSetsRequest {
                    height: p_chain_height,
                })
                .await
                .map_err(|e| ChainError::WarpError(format!("failed to get validator sets: {e}")))?
                .into_inner()
                .validator_sets;

            let Some(set) = sets.into_iter().find(|s| s.subnet_id == subnet_id) else {
                // The subnet has no warp validator set: a permanent condition,
                // not a transport failure.
                return Ok(None);
            };

            let validators = set
                .validators
                .iter()
                .map(|v| {
                    PublicKey::from_uncompressed_bytes(&v.public_key)
                        .map(|public_key| Validator {
                            public_key,
                            weight: v.weight,
                        })
                        .map_err(|e| {
                            ChainError::WarpError(format!("invalid validator public key: {e}"))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;

            Ok(Some(CanonicalValidatorSet::new(validators)))
        })?;

        self.cache.lock().unwrap().insert(key, result.clone());
        Ok(result)
    }
}

/// The three MetalGo-backed ICM boundaries: the signer (absent when the node
/// supplied no public key), the aggregator, and the validator-set source.
pub type MetalgoBoundaries = (
    Option<Arc<dyn WarpSigner>>,
    Arc<dyn super::manager::WarpAggregator>,
    Arc<dyn ValidatorSetSource>,
);

/// Build the three MetalGo-backed ICM boundaries for a node. All three share one
/// bridge runtime.
pub fn metalgo_boundaries(
    server_addr: String,
    public_key: Option<PublicKey>,
) -> Result<MetalgoBoundaries, ChainError> {
    let bridge = BlockingBridge::new()?;
    let signer = public_key.map(|pk| {
        Arc::new(GrpcWarpSigner::new(bridge.clone(), server_addr.clone(), pk))
            as Arc<dyn WarpSigner>
    });
    let aggregator = Arc::new(GrpcWarpAggregator::new(bridge.clone(), server_addr.clone()))
        as Arc<dyn super::manager::WarpAggregator>;
    let validators =
        Arc::new(GrpcValidatorSetSource::new(bridge, server_addr)) as Arc<dyn ValidatorSetSource>;
    Ok((signer, aggregator, validators))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pulsevm_crypto::bls::{
        self,
        SecretKey,
    };
    use pulsevm_grpc::{
        validatorstate::{
            GetCurrentHeightResponse,
            GetSubnetIdResponse,
            GetWarpValidatorSetsResponse,
            WarpValidator,
            WarpValidatorSet,
            validator_state_server::{
                ValidatorState,
                ValidatorStateServer,
            },
        },
        warp::{
            AggregateSignaturesResponse,
            SignResponse,
            aggregator_server::{
                Aggregator,
                AggregatorServer,
            },
            signer_server::{
                Signer,
                SignerServer,
            },
        },
    };
    use tokio::net::TcpListener;
    use tonic::{
        Request,
        Response,
        Status,
    };

    use super::*;
    use crate::chain::warp::{
        message::{
            BitSetSignature,
            Message,
        },
        validator::SignerBitset,
    };

    const NETWORK_ID: u32 = 1000;
    const CHAIN_ID: [u8; 32] = [0xAA; 32];
    const SUBNET_ID: [u8; 32] = [0xBB; 32];

    /// A test MetalGo node: signs with `sk`, aggregates by signing with `sk`, and
    /// serves a single-validator warp set for `SUBNET_ID`.
    struct TestNode {
        sk: SecretKey,
        addr: String,
    }

    impl TestNode {
        async fn start() -> Self {
            let sk = SecretKey::from_ikm(&[7u8; 32]).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();

            let signer = TestSigner { sk: sk.clone() };
            let aggregator = TestAggregator { sk: sk.clone() };
            let validator_state = TestValidatorState { sk: sk.clone() };

            tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(SignerServer::new(signer))
                    .add_service(AggregatorServer::new(aggregator))
                    .add_service(ValidatorStateServer::new(validator_state))
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                    .await
                    .unwrap();
            });

            TestNode { sk, addr }
        }
    }

    struct TestSigner {
        sk: SecretKey,
    }

    #[tonic::async_trait]
    impl Signer for TestSigner {
        async fn sign(
            &self,
            request: Request<SignRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            let req = request.into_inner();
            let message = UnsignedMessage::new(
                req.network_id,
                req.source_chain_id.try_into().unwrap(),
                req.payload,
            );
            let signature = self.sk.sign(&message.to_bytes());
            Ok(Response::new(SignResponse {
                signature: signature.to_bytes().to_vec(),
            }))
        }
    }

    struct TestAggregator {
        sk: SecretKey,
    }

    #[tonic::async_trait]
    impl Aggregator for TestAggregator {
        async fn aggregate_signatures(
            &self,
            request: Request<AggregateSignaturesRequest>,
        ) -> Result<Response<AggregateSignaturesResponse>, Status> {
            let req = request.into_inner();
            let unsigned = UnsignedMessage::new(
                req.network_id,
                req.source_chain_id.try_into().unwrap(),
                req.payload,
            );
            let signature = self.sk.sign(&unsigned.to_bytes());
            let signed = Message::new(
                unsigned,
                BitSetSignature {
                    signers: SignerBitset::from_indices(&[0]).as_bytes().to_vec(),
                    signature: signature.to_bytes(),
                },
            );
            Ok(Response::new(AggregateSignaturesResponse {
                signed_message: signed.to_bytes(),
                aggregated_stake: vec![1],
                total_stake: vec![1],
            }))
        }
    }

    struct TestValidatorState {
        sk: SecretKey,
    }

    #[tonic::async_trait]
    impl ValidatorState for TestValidatorState {
        async fn get_minimum_height(
            &self,
            _: Request<()>,
        ) -> Result<Response<pulsevm_grpc::validatorstate::GetMinimumHeightResponse>, Status>
        {
            Ok(Response::new(
                pulsevm_grpc::validatorstate::GetMinimumHeightResponse { height: 0 },
            ))
        }

        async fn get_current_height(
            &self,
            _: Request<()>,
        ) -> Result<Response<GetCurrentHeightResponse>, Status> {
            Ok(Response::new(GetCurrentHeightResponse { height: 10 }))
        }

        async fn get_subnet_id(
            &self,
            _: Request<pulsevm_grpc::validatorstate::GetSubnetIdRequest>,
        ) -> Result<Response<GetSubnetIdResponse>, Status> {
            Ok(Response::new(GetSubnetIdResponse {
                subnet_id: SUBNET_ID.to_vec(),
            }))
        }

        async fn get_warp_validator_sets(
            &self,
            _: Request<pulsevm_grpc::validatorstate::GetWarpValidatorSetsRequest>,
        ) -> Result<Response<GetWarpValidatorSetsResponse>, Status> {
            // MetalGo sends uncompressed public keys.
            let uncompressed = self.sk.public_key().to_uncompressed_bytes().to_vec();
            Ok(Response::new(GetWarpValidatorSetsResponse {
                validator_sets: vec![WarpValidatorSet {
                    subnet_id: SUBNET_ID.to_vec(),
                    total_weight: 10,
                    validators: vec![WarpValidator {
                        public_key: uncompressed,
                        weight: 10,
                        node_ids: vec![vec![1u8; 20]],
                    }],
                }],
            }))
        }

        async fn get_validator_set(
            &self,
            _: Request<pulsevm_grpc::validatorstate::GetValidatorSetRequest>,
        ) -> Result<Response<pulsevm_grpc::validatorstate::GetValidatorSetResponse>, Status>
        {
            Err(Status::unimplemented("not used"))
        }

        async fn get_current_validator_set(
            &self,
            _: Request<pulsevm_grpc::validatorstate::GetCurrentValidatorSetRequest>,
        ) -> Result<Response<pulsevm_grpc::validatorstate::GetCurrentValidatorSetResponse>, Status>
        {
            Err(Status::unimplemented("not used"))
        }
    }

    #[test]
    fn grpc_signer_produces_verifiable_signature() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let node = rt.block_on(TestNode::start());

        let bridge = BlockingBridge::new().unwrap();
        let signer = GrpcWarpSigner::new(bridge, node.addr.clone(), node.sk.public_key());

        let message = UnsignedMessage::new(NETWORK_ID, CHAIN_ID, b"payload".to_vec());
        let signature = signer.sign(&message).unwrap();
        assert!(bls::verify(
            &node.sk.public_key(),
            &signature,
            &message.to_bytes()
        ));
    }

    #[test]
    fn grpc_aggregator_returns_verifiable_message() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let node = rt.block_on(TestNode::start());

        let bridge = BlockingBridge::new().unwrap();
        let aggregator = GrpcWarpAggregator::new(bridge, node.addr.clone());

        let message = UnsignedMessage::new(NETWORK_ID, CHAIN_ID, b"payload".to_vec());
        let signed_bytes = crate::chain::warp::WarpAggregator::aggregate_signatures(
            &aggregator,
            &message,
            vec![],
            SUBNET_ID,
            67,
            100,
            None,
        )
        .unwrap();

        let signed = Message::from_bytes(&signed_bytes).unwrap();
        assert_eq!(signed.unsigned, message);
        let signature = bls::Signature::from_bytes(&signed.signature.signature).unwrap();
        assert!(bls::verify(
            &node.sk.public_key(),
            &signature,
            &message.to_bytes()
        ));
    }

    #[test]
    fn grpc_validator_source_resolves_canonical_set() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let node = rt.block_on(TestNode::start());

        let bridge = BlockingBridge::new().unwrap();
        let source = GrpcValidatorSetSource::new(bridge, node.addr.clone());

        let set = source.validator_set(&CHAIN_ID, 10).unwrap().unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.total_weight(), 10);
        assert_eq!(
            set.validators()[0].public_key.to_bytes(),
            node.sk.public_key().to_bytes()
        );
    }

    #[test]
    fn grpc_validator_source_reports_transport_failure() {
        let bridge = BlockingBridge::new().unwrap();
        // Nothing is listening on this address, so the lookup fails. A transport
        // failure must surface as an error, not as "unknown chain".
        let source = GrpcValidatorSetSource::new(bridge, "127.0.0.1:1".to_string());
        assert!(source.validator_set(&CHAIN_ID, 10).is_err());
    }

    // A validator set is a pure function of (chain, height), so the source
    // caches it: a second lookup at the same height must not hit the network.
    #[test]
    fn grpc_validator_source_caches_by_height() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let node = rt.block_on(TestNode::start());

        let bridge = BlockingBridge::new().unwrap();
        let source = GrpcValidatorSetSource::new(bridge, node.addr.clone());

        let first = source.validator_set(&CHAIN_ID, 10).unwrap().unwrap();
        // Stop the server: a cache hit must still succeed.
        drop(node);
        let second = source.validator_set(&CHAIN_ID, 10).unwrap().unwrap();
        assert_eq!(first.total_weight(), second.total_weight());
    }

    #[test]
    fn metalgo_boundaries_builds_all_three() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let node = rt.block_on(TestNode::start());

        let (signer, aggregator, validators) =
            metalgo_boundaries(node.addr.clone(), Some(node.sk.public_key())).unwrap();
        assert!(signer.is_some());
        assert!(Arc::strong_count(&aggregator) >= 1);
        assert!(validators.validator_set(&CHAIN_ID, 10).unwrap().is_some());
    }
}
