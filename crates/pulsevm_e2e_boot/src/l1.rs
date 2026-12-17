//! Drives the PulseVM side of the ACP-77 L1 flow against a running chain.
//!
//! Deploys the Validator Manager contract, initializes it with the conversion
//! ID and subnet ID, registers a validator (which emits a `RegisterL1Validator`
//! warp message), and reports the message id and the signed message so the Go
//! test can submit the P-Chain transaction.
//!
//! Usage:
//!   pulsevm-e2e-l1 --url <chain-rpc-url> --private-key <PVT_K1_...> \
//!                  --conversion-id <hex32> --subnet-id <hex32> \
//!                  --node-id <hex20> --bls-public-key <hex48> \
//!                  --expiry <unix> --weight <u64>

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
        AddressedCall,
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
    conversion_id: String,
    subnet_id: String,
    node_id: String,
    bls_public_key: String,
    expiry: u64,
    weight: u64,
    wasm: String,
    attestation: String,
}

fn parse_args() -> Result<Args> {
    let mut url = None;
    let mut private_key = None;
    let mut conversion_id = None;
    let mut subnet_id = None;
    let mut node_id = None;
    let mut bls_public_key = None;
    let mut expiry = None;
    let mut weight = None;
    let mut wasm = None;
    let mut attestation = None;
    let mut argv = std::env::args().skip(1);
    while let Some(flag) = argv.next() {
        let mut take = || argv.next().context(format!("{flag} requires a value"));
        match flag.as_str() {
            "--url" => url = Some(take()?),
            "--private-key" => private_key = Some(take()?),
            "--conversion-id" => conversion_id = Some(take()?),
            "--subnet-id" => subnet_id = Some(take()?),
            "--node-id" => node_id = Some(take()?),
            "--bls-public-key" => bls_public_key = Some(take()?),
            "--expiry" => expiry = Some(take()?.parse::<u64>()?),
            "--weight" => weight = Some(take()?.parse::<u64>()?),
            "--wasm" => wasm = Some(take()?),
            "--attestation" => attestation = Some(take()?),
            other => bail!("unknown argument: {other}"),
        }
    }
    Ok(Args {
        url: url.context("--url is required")?,
        private_key: private_key.context("--private-key is required")?,
        conversion_id: conversion_id.context("--conversion-id is required")?,
        subnet_id: subnet_id.context("--subnet-id is required")?,
        node_id: node_id.context("--node-id is required")?,
        bls_public_key: bls_public_key.context("--bls-public-key is required")?,
        expiry: expiry.context("--expiry is required")?,
        weight: weight.context("--weight is required")?,
        wasm: wasm.context("--wasm is required")?,
        attestation: attestation.context("--attestation is required")?,
    })
}

const INCLUSION_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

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

fn raw_action(account: Name, action: Name, data: Vec<u8>) -> Action {
    Action {
        account,
        name: action,
        authorization: vec![PermissionLevel {
            actor: account.into(),
            permission: ACTIVE_NAME.into(),
        }],
        data: Arc::from(data),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| anyhow::anyhow!("decoding hex: {e}"))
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
    let manager: Name = name!("valmanager").into();
    let mut steps = Vec::new();

    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![new_account(system, manager, &public_key)?],
    )
    .await
    .context("creating manager account")?;
    steps.push(serde_json::json!({ "step": "newaccount", "tx": tx }));

    let wasm = std::fs::read(&args.wasm)
        .with_context(|| format!("reading validator manager wasm at {}", args.wasm))?;
    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![Action {
            account: PULSE_NAME,
            name: SETCODE_NAME,
            authorization: vec![PermissionLevel {
                actor: manager.into(),
                permission: ACTIVE_NAME.into(),
            }],
            data: SetCode {
                account: manager.into(),
                vm_type: 0,
                vm_version: 0,
                code: Arc::new(Bytes::new(wasm)),
            }
            .try_into()
            .map_err(|e| anyhow::anyhow!("packing setcode: {e}"))?,
        }],
    )
    .await
    .context("deploying validator manager")?;
    steps.push(serde_json::json!({ "step": "setcode", "tx": tx }));

    // init(conversion_id[32], subnet_id[32], attestation)
    let mut init_data = decode_hex(&args.conversion_id)?;
    init_data.extend_from_slice(&decode_hex(&args.subnet_id)?);
    init_data.extend_from_slice(&decode_hex(&args.attestation)?);
    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![raw_action(manager, Name::from(name!("init")), init_data)],
    )
    .await
    .context("initializing manager")?;
    steps.push(serde_json::json!({ "step": "init", "tx": tx }));

    // register(node_id[20], bls_public_key[48], expiry u64, weight u64)
    let mut register_data = decode_hex(&args.node_id)?;
    register_data.extend_from_slice(&decode_hex(&args.bls_public_key)?);
    register_data.extend_from_slice(&args.expiry.to_be_bytes());
    register_data.extend_from_slice(&args.weight.to_be_bytes());
    // remaining_balance_owner and disable_owner: threshold 0, no addresses.
    register_data.extend_from_slice(&0u32.to_be_bytes());
    register_data.extend_from_slice(&0u32.to_be_bytes());
    register_data.extend_from_slice(&0u32.to_be_bytes());
    register_data.extend_from_slice(&0u32.to_be_bytes());
    let tx = push(
        &client,
        &chain_id,
        &key,
        vec![raw_action(
            manager,
            Name::from(name!("register")),
            register_data,
        )],
    )
    .await
    .context("registering validator")?;
    steps.push(serde_json::json!({ "step": "register", "tx": tx }));

    // Fetch the emitted RegisterL1Validator message.
    let messages = client
        .get_warp_messages(None, Some(100))
        .await
        .map_err(|e| anyhow::anyhow!("get_warp_messages: {e}"))?;
    let message_bytes = messages
        .last()
        .ok_or_else(|| anyhow::anyhow!("no warp messages in the outbox after register"))?;
    let unsigned = UnsignedMessage::from_bytes(message_bytes.as_ref())
        .map_err(|e| anyhow::anyhow!("parsing emitted message: {e}"))?;
    let call = AddressedCall::from_bytes(&unsigned.payload)
        .map_err(|e| anyhow::anyhow!("parsing addressed call: {e}"))?;
    let message_id = hex::encode(unsigned.id());
    steps.push(serde_json::json!({
        "step": "fetch",
        "message_id": message_id,
        "payload": hex::encode(&call.payload),
    }));

    // Aggregate a quorum signature.
    match client.aggregate_warp_message(&message_id, None).await {
        Ok(signed_bytes) => {
            let signed = Message::from_bytes(signed_bytes.as_ref())
                .map_err(|e| anyhow::anyhow!("parsing signed message: {e}"))?;
            steps.push(serde_json::json!({
                "step": "aggregate",
                "message_id": message_id,
                "signed_message": hex::encode(signed.to_bytes()),
                "signers": signed.signature.signers.len(),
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
