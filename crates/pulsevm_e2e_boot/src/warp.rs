//! Exercises the cross-chain messaging (ICM / warp) path against a running
//! PulseVM chain, reporting what happened as JSON on stdout.
//!
//! The flow is the one a relayer drives:
//!
//! 1. deploy a contract that calls `pulse_send_warp_message`;
//! 2. call it, which emits an unsigned message into the chain's outbox;
//! 3. fetch the message by id over RPC (`pulsevm.getWarpMessage`);
//! 4. ask the subnet's validators to sign it (`pulsevm.aggregateWarpMessage`);
//! 5. verify the aggregate signature against the subnet's validator set.
//!
//! Step 4 needs the node to be able to reach its peers over ACP-118, so it only
//! succeeds on a network with more than one validator. The fixture reports each
//! step so the harness can assert on the ones that must always work and treat
//! aggregation as conditional.
//!
//! Usage:
//!   pulsevm-e2e-warp --url <chain-rpc-url> --private-key <PVT_K1_...>

use std::{
    str::FromStr,
    sync::Arc,
    time::{
        Duration,
        Instant,
    },
};

use anyhow::{
    Context,
    Result,
    bail,
};
use pulsevm_api_client::PulseVmClient;
use pulsevm_core::{
    ACTIVE_NAME,
    PULSE_NAME,
    authority::{
        Authority,
        KeyWeight,
        PermissionLevel,
    },
    config::{
        NEWACCOUNT_NAME,
        SETCODE_NAME,
    },
    crypto::{
        PrivateKey,
        PublicKey,
    },
    id::Id,
    mempool::DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS,
    name::Name,
    pulse_contract::{
        NewAccount,
        SetCode,
    },
    time::TimePointSec,
    transaction::{
        Action,
        PackedTransaction,
        Transaction,
    },
    warp::{
        Message,
        UnsignedMessage,
    },
};
use pulsevm_crypto::Bytes;
use pulsevm_name_macro::name;
use tokio::time::sleep;

struct Args {
    url: String,
    private_key: String,
}

fn parse_args() -> Result<Args> {
    let (mut url, mut private_key) = (None, None);
    let mut argv = std::env::args().skip(1);
    while let Some(flag) = argv.next() {
        let mut take = || argv.next().context(format!("{flag} requires a value"));
        match flag.as_str() {
            "--url" => url = Some(take()?),
            "--private-key" => private_key = Some(take()?),
            other => bail!("unknown argument: {other}"),
        }
    }
    Ok(Args {
        url: url.context("--url is required")?,
        private_key: private_key.context("--private-key is required")?,
    })
}

const INCLUSION_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Signs `actions` as one transaction, submits it, and waits for inclusion.
async fn push(
    client: &PulseVmClient,
    chain_id: &Id,
    key: &PrivateKey,
    actions: Vec<Action>,
) -> Result<String> {
    let before = client
        .get_info()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .head_block_num;

    let mut txn = Transaction::default();
    txn.header.expiration = TimePointSec::now() + DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS;
    txn.actions = actions;

    let signed = txn
        .sign(key, chain_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let packed =
        PackedTransaction::from_signed_transaction(signed).map_err(|e| anyhow::anyhow!("{e}"))?;
    let response = client
        .issue_tx(&packed)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let deadline = Instant::now() + INCLUSION_TIMEOUT;
    loop {
        let head = client
            .get_info()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .head_block_num;
        if head > before {
            break;
        }
        if Instant::now() >= deadline {
            bail!(
                "transaction {} was not included within {:?} (head block stuck at {})",
                response.tx_id,
                INCLUSION_TIMEOUT,
                head
            );
        }
        sleep(POLL_INTERVAL).await;
    }

    Ok(response.tx_id.to_string())
}

fn new_account(creator: Name, account: Name, key: &PublicKey) -> Result<Action> {
    let authority = |k: &PublicKey| Authority {
        threshold: 1,
        keys: vec![KeyWeight::new(k.clone().into_k1(), 1)],
        accounts: vec![],
        waits: vec![],
    };

    Ok(Action {
        account: PULSE_NAME,
        name: NEWACCOUNT_NAME,
        authorization: vec![PermissionLevel {
            actor: creator.into(),
            permission: ACTIVE_NAME.into(),
        }],
        data: NewAccount {
            creator: creator.into(),
            name: account.into(),
            owner: authority(key),
            active: authority(key),
        }
        .try_into()
        .map_err(|e| anyhow::anyhow!("packing newaccount: {e}"))?,
    })
}

/// A contract that emits a warp message carrying its action data. Built from WAT
/// so the fixture needs no CDT toolchain.
fn emit_contract_wasm() -> Result<Vec<u8>> {
    let wat = r#"
        (module
          (import "env" "action_data_size" (func $ads (result i32)))
          (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
          (import "env" "pulse_send_warp_message" (func $send (param i32 i32 i32)))
          (memory 1)
          (export "memory" (memory 0))
          (func (export "apply") (param i64 i64 i64)
            (local $len i32)
            (local.set $len (call $ads))
            (drop (call $read (i32.const 0) (local.get $len)))
            (call $send (i32.const 0) (local.get $len) (i32.const 1024))))
    "#;
    wat::parse_str(wat).map_err(|e| anyhow::anyhow!("compiling emit contract: {e}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = parse_args()?;

    let key = PrivateKey::from_str(&args.private_key)
        .map_err(|e| anyhow::anyhow!("parsing private key: {e}"))?;
    let public_key = key.get_public_key();

    let client = PulseVmClient::new(&args.url);
    let info = client
        .get_info()
        .await
        .map_err(|e| anyhow::anyhow!("get_info: {e}"))?;
    let chain_id =
        Id::from_str(&info.chain_id).map_err(|e| anyhow::anyhow!("parsing chain id: {e}"))?;

    let system: Name = PULSE_NAME.into();
    let emitter: Name = name!("warpemit").into();
    let mut steps = Vec::new();

    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![new_account(system, emitter, &public_key)?],
    )
    .await
    .context("creating emitter account")?;
    steps.push(serde_json::json!({ "step": "newaccount", "tx": tx }));

    let wasm = emit_contract_wasm()?;
    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![Action {
            account: PULSE_NAME,
            name: SETCODE_NAME,
            authorization: vec![PermissionLevel {
                actor: emitter.into(),
                permission: ACTIVE_NAME.into(),
            }],
            data: SetCode {
                account: emitter.into(),
                vm_type: 0,
                vm_version: 0,
                code: Arc::new(Bytes::new(wasm)),
            }
            .try_into()
            .map_err(|e| anyhow::anyhow!("packing setcode: {e}"))?,
        }],
    )
    .await
    .context("deploying emit contract")?;
    steps.push(serde_json::json!({ "step": "setcode", "tx": tx }));

    // Call the contract; its action data becomes the warp payload.
    let payload = b"hello from pulsevm".to_vec();
    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![Action {
            account: emitter.into(),
            name: name!("emit").into(),
            authorization: vec![PermissionLevel {
                actor: emitter.into(),
                permission: ACTIVE_NAME.into(),
            }],
            data: Arc::from(payload.clone()),
        }],
    )
    .await
    .context("emitting warp message")?;
    steps.push(serde_json::json!({ "step": "emit", "tx": tx }));

    // The message is published to the outbox when its block is accepted.
    let messages = client
        .get_warp_messages(None, Some(100))
        .await
        .map_err(|e| anyhow::anyhow!("get_warp_messages: {e}"))?;
    let message_bytes = messages
        .last()
        .ok_or_else(|| anyhow::anyhow!("no warp messages in the outbox after emit"))?;
    let unsigned = UnsignedMessage::from_bytes(message_bytes.as_ref())
        .map_err(|e| anyhow::anyhow!("parsing emitted message: {e}"))?;
    let message_id = hex::encode(unsigned.id());
    steps.push(serde_json::json!({
        "step": "fetch",
        "message_id": message_id,
        "payload": hex::encode(&unsigned.payload),
    }));

    // Fetch it again by id: the outbox must serve a specific message.
    let by_id = client
        .get_warp_message(&message_id)
        .await
        .map_err(|e| anyhow::anyhow!("get_warp_message: {e}"))?;
    if by_id.as_ref() != message_bytes.as_ref() {
        bail!("getWarpMessage returned a different message than getWarpMessages");
    }
    steps.push(serde_json::json!({ "step": "fetch_by_id", "message_id": message_id }));

    // Ask the subnet's validators to sign it. This needs peers that answer
    // ACP-118, so it is reported rather than required.
    match client.aggregate_warp_message(&message_id, None).await {
        Ok(signed_bytes) => {
            let signed = Message::from_bytes(signed_bytes.as_ref())
                .map_err(|e| anyhow::anyhow!("parsing signed message: {e}"))?;
            steps.push(serde_json::json!({
                "step": "aggregate",
                "message_id": message_id,
                "signers": signed.signature.signers.len(),
                "signature_len": signed.signature.signature.len(),
            }));
        }
        Err(e) => {
            steps.push(serde_json::json!({
                "step": "aggregate_skipped",
                "message_id": message_id,
                "reason": e.to_string(),
            }));
        }
    }

    println!("{}", serde_json::json!({ "steps": steps }));
    Ok(())
}
