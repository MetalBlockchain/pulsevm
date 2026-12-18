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
use pulsevm_api_types::TransactionStatus;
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
    /// If set, after registering, emit a weight update to this weight.
    set_weight: Option<u64>,
    /// If set, after registering, emit a removal.
    remove: bool,
    /// Skip account creation, deployment, init, and registration. Used to run
    /// only the follow-up actions against an already-initialized manager.
    skip_setup: bool,
    /// The validation ID to act on in skip-setup mode.
    validation_id: Option<String>,
    /// A signed P-Chain `L1ValidatorRegistration` attestation to relay through
    /// `confirm` before any follow-up action.
    confirm_attestation: Option<String>,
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
    let mut set_weight = None;
    let mut remove = false;
    let mut skip_setup = false;
    let mut validation_id = None;
    let mut confirm_attestation = None;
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
            "--set-weight" => set_weight = Some(take()?.parse::<u64>()?),
            "--remove" => remove = true,
            "--confirm-attestation" => confirm_attestation = Some(take()?),
            "--skip-setup" => skip_setup = true,
            "--validation-id" => validation_id = Some(take()?),
            other => bail!("unknown argument: {other}"),
        }
    }
    let skip_setup = skip_setup;
    let require = |value: Option<String>, flag: &str| -> Result<String> {
        if skip_setup {
            Ok(value.unwrap_or_default())
        } else {
            value.with_context(|| format!("{flag} is required"))
        }
    };
    Ok(Args {
        url: url.context("--url is required")?,
        private_key: private_key.context("--private-key is required")?,
        conversion_id: require(conversion_id, "--conversion-id")?,
        subnet_id: require(subnet_id, "--subnet-id")?,
        node_id: require(node_id, "--node-id")?,
        bls_public_key: require(bls_public_key, "--bls-public-key")?,
        expiry: expiry.unwrap_or(0),
        weight: weight.unwrap_or(0),
        wasm: require(wasm, "--wasm")?,
        attestation: require(attestation, "--attestation")?,
        set_weight,
        remove,
        skip_setup,
        validation_id,
        confirm_attestation,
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

    // A transaction that fails execution is dropped from the block rather than
    // included, so waiting on the head block alone would report a timeout
    // instead of the contract's assertion message. Poll the transaction's own
    // status until it is either included or rejected.
    let deadline = Instant::now() + INCLUSION_TIMEOUT;
    loop {
        let status = client
            .get_transaction_status(&response.tx_id)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        match status.status {
            TransactionStatus::Included => return Ok(response.tx_id.to_string()),
            TransactionStatus::ExecutionFailed => bail!(
                "transaction {} failed execution: {}",
                response.tx_id,
                status.error.unwrap_or_else(|| "no error reported".into())
            ),
            TransactionStatus::Unknown | TransactionStatus::Admitted => {}
        }

        let head = client
            .get_info()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .head_block_num;
        if Instant::now() >= deadline {
            bail!(
                "transaction {} was not included within {:?} (head block {} -> {})",
                response.tx_id,
                INCLUSION_TIMEOUT,
                before,
                head
            );
        }
        sleep(POLL_INTERVAL).await;
    }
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

/// Snapshot the ids currently in the warp outbox.
///
/// The outbox is ordered by message id, not by emission time, so the message an
/// action produced cannot be identified by position. Callers snapshot before and
/// after an action and take the difference.
async fn warp_outbox_ids(client: &PulseVmClient) -> Result<Vec<String>> {
    let messages = client
        .get_warp_messages(None, Some(100))
        .await
        .map_err(|e| anyhow::anyhow!("get_warp_messages: {e}"))?;
    messages
        .iter()
        .map(|bytes| {
            UnsignedMessage::from_bytes(bytes.as_ref())
                .map(|m| hex::encode(m.id()))
                .map_err(|e| anyhow::anyhow!("parsing emitted message: {e}"))
        })
        .collect()
}

/// Return the single message id that appeared in the outbox since [before].
fn new_warp_message_id(before: &[String], after: &[String]) -> Result<String> {
    let added: Vec<&String> = after.iter().filter(|id| !before.contains(id)).collect();
    match added.as_slice() {
        [id] => Ok((*id).clone()),
        [] => Err(anyhow::anyhow!("action emitted no warp message")),
        _ => Err(anyhow::anyhow!(
            "action emitted {} warp messages, expected one",
            added.len()
        )),
    }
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

    let validation_id = if args.skip_setup {
        let id = args
            .validation_id
            .as_deref()
            .context("--validation-id is required with --skip-setup")?;
        let bytes = decode_hex(id)?;
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes);
        id
    } else {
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

        // init(conversion_id[32], subnet_id[32], admin u64, attestation)
        let mut init_data = decode_hex(&args.conversion_id)?;
        init_data.extend_from_slice(&decode_hex(&args.subnet_id)?);
        init_data.extend_from_slice(&manager.as_u64().to_be_bytes());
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
        // The validator's manager account.
        register_data.extend_from_slice(&manager.as_u64().to_be_bytes());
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

        // The validation ID is sha256(RegisterL1Validator payload).
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&call.payload);
        let digest = hasher.finalize();
        let mut id = [0u8; 32];
        id.copy_from_slice(&digest);
        id
    };

    // Optional follow-up actions, driven by the test after the P-Chain has
    // registered the validator.
    if let Some(attestation) = &args.confirm_attestation {
        // `confirm` is permissionless: the P-Chain's signature is the authority,
        // so any account may relay the attestation.
        let tx = push(
            &client,
            &chain_id,
            &key,
            vec![raw_action(
                manager,
                Name::from(name!("confirm")),
                decode_hex(attestation)?,
            )],
        )
        .await
        .context("confirming validator registration")?;
        steps.push(serde_json::json!({ "step": "confirm", "tx": tx }));
    }

    if let Some(weight) = args.set_weight {
        // The P-Chain requires nonce + 1 == MinNonce. A freshly registered
        // validator has MinNonce 0, so the first weight update uses nonce 0.
        let mut data = validation_id.to_vec();
        data.extend_from_slice(&0u64.to_be_bytes());
        data.extend_from_slice(&weight.to_be_bytes());
        let before = warp_outbox_ids(&client).await?;
        let tx = push(
            &client,
            &chain_id,
            &key,
            vec![raw_action(manager, Name::from(name!("setweight")), data)],
        )
        .await
        .context("setting validator weight")?;
        // Report the message the action emitted so the caller does not have to
        // guess which outbox entry is the weight update.
        let message_id = new_warp_message_id(&before, &warp_outbox_ids(&client).await?)?;
        steps.push(serde_json::json!({
            "step": "setweight",
            "tx": tx,
            "message_id": message_id,
        }));
    }

    if args.remove {
        let before = warp_outbox_ids(&client).await?;
        let tx = push(
            &client,
            &chain_id,
            &key,
            vec![raw_action(
                manager,
                Name::from(name!("remove")),
                validation_id.to_vec(),
            )],
        )
        .await
        .context("removing validator")?;
        let message_id = new_warp_message_id(&before, &warp_outbox_ids(&client).await?)?;
        steps.push(serde_json::json!({
            "step": "remove",
            "tx": tx,
            "message_id": message_id,
        }));
    }

    println!("{}", serde_json::json!({ "steps": steps }));
    Ok(())
}
