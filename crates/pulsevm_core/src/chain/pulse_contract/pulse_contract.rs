use crate::{
    ACTIVE_NAME,
    ANY_NAME,
    OWNER_NAME,
    chain::{
        apply_context::ApplyContext,
        authority::{
            Authority,
            PermissionLevel,
        },
        authorization_manager::AuthorizationManager,
        protocol_features::ProtocolFeature,
        pulse_contract::pulse_contract_types::{
            DeleteAuth,
            LinkAuth,
            NewAccount,
            SetAbi,
            SetCode,
            UnlinkAuth,
            UpdateAuth,
        },
        resource_limits::ResourceLimitsManager,
        utils::pulse_assert,
    },
    transaction::Action,
};
use pulsevm_billable_size::billable_size_v;
use pulsevm_constants::{
    OVERHEAD_PER_ACCOUNT_RAM_BYTES,
    SETCODE_RAM_BYTES_MULTIPLIER,
};
use pulsevm_database::{
    Database,
    PermissionObject,
};
use pulsevm_error::ChainError;

const ONLY_LINK_TO_EXISTING_PERMISSION_FEATURE_DIGEST: [u8; 32] = [
    0x1a, 0x99, 0xa5, 0x9d, 0x87, 0xe0, 0x6e, 0x09, 0xec, 0x5b, 0x02, 0x8a, 0x9c, 0xbb, 0x77, 0x49,
    0xb4, 0xa5, 0xad, 0x88, 0x19, 0x00, 0x43, 0x65, 0xd0, 0x2d, 0xc4, 0x37, 0x9a, 0x8b, 0x72, 0x41,
];

/// `CONFIGURABLE_WASM_LIMITS2`, which switches validation from Leap's legacy
/// parser cap to the active `wasm_config` limits.
const CONFIGURABLE_WASM_LIMITS2_FEATURE_DIGEST: [u8; 32] = [
    0xd5, 0x28, 0xb9, 0xf6, 0xe9, 0x69, 0x3f, 0x45, 0xed, 0x27, 0x7a, 0xf9, 0x34, 0x74, 0xfd, 0x47,
    0x3c, 0xe7, 0xd8, 0x31, 0xda, 0xe2, 0x18, 0x0c, 0xca, 0x35, 0xd9, 0x07, 0xbd, 0x10, 0xcb, 0x40,
];

pub fn newaccount(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let create = act
        .data_as::<NewAccount>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    context.require_authorization(&create.creator, None)?;
    pulse_assert(
        create.owner.validate(),
        ChainError::TransactionError("invalid owner authority".to_string()),
    )?;
    pulse_assert(
        create.active.validate(),
        ChainError::TransactionError("invalid active authority".to_string()),
    )?;
    validate_ml_dsa_authority(context, &create.owner)?;
    validate_ml_dsa_authority(context, &create.active)?;
    let name_str = create.name.to_string();
    pulse_assert(
        !create.name.empty(),
        ChainError::TransactionError("account name cannot be empty".to_string()),
    )?;
    pulse_assert(
        name_str.len() <= 12,
        ChainError::TransactionError("account names can only be 12 chars long".to_string()),
    )?;

    // Check if the creator is privileged
    if !db.is_account_privileged(create.creator.as_u64())? {
        pulse_assert(
            !name_str.starts_with(&format!("{}.", context.system_accounts().system)),
            ChainError::TransactionError(format!(
                "only privileged accounts can have names that start with '{}.'",
                context.system_accounts().system
            )),
        )?;
    }

    pulse_assert(
        !db.is_account(create.name.as_u64())?,
        ChainError::AccountNameExists(format!(
            "cannot create account named {}, as that name is already taken",
            create.name
        )),
    )?;

    db.create_account(
        create.name.as_u64(),
        context.pending_block_timestamp().slot(),
    )?;
    db.create_account_metadata(create.name.as_u64(), false)?;

    // Releases before the v4 rule accepted WebAuthn keys here without the
    // WEBAUTHN_KEY feature, so blocks below the activation height must keep
    // doing so or a replaying node would reject history those nodes built.
    let enforce_webauthn_feature =
        context.protocol_feature_enabled(ProtocolFeature::WebAuthnAuthorityKeys);
    validate_authority_precondition(db, &create.owner, enforce_webauthn_feature)?;
    validate_authority_precondition(db, &create.active, enforce_webauthn_feature)?;

    AuthorizationManager::create_permission(
        db,
        &create.name,
        &OWNER_NAME.into(),
        0,
        &create.owner.into(),
        &context.pending_block_timestamp().into(),
    )?;
    // Re-read the created permission's id and authority billable size rather than
    // holding the creation pointer across the next create. Both are served from
    // the arena.
    let (owner_id, owner_size) = {
        let r = db.read()?;
        let name = create.name.as_u64();
        let owner_id = r
            .permission_id(name, OWNER_NAME.as_u64())?
            .ok_or_else(|| ChainError::TransactionError("owner permission missing".to_string()))?;
        let owner_size = r
            .permission_authority_billable_size(name, OWNER_NAME.as_u64())?
            .ok_or_else(|| ChainError::TransactionError("owner permission missing".to_string()))?;
        (owner_id, owner_size)
    };

    AuthorizationManager::create_permission(
        db,
        &create.name,
        &ACTIVE_NAME.into(),
        owner_id as u64,
        &create.active.into(),
        &context.pending_block_timestamp().into(),
    )?;
    let active_size = {
        let r = db.read()?;
        r.permission_authority_billable_size(create.name.as_u64(), ACTIVE_NAME.as_u64())?
            .ok_or_else(|| ChainError::TransactionError("active permission missing".to_string()))?
    };

    ResourceLimitsManager::initialize_account(db, &create.name)?;

    let mut ram_delta: i64 = OVERHEAD_PER_ACCOUNT_RAM_BYTES as i64;
    ram_delta += 2 * billable_size_v::<PermissionObject>() as i64;
    ram_delta += owner_size;
    ram_delta += active_size;

    context.add_ram_usage(&create.name, ram_delta)?;

    Ok(())
}

/// Whether `setcode` accepts a module with a WASM start section at this block.
///
/// The protocol schedule, rather than the node's replay mode, controls this
/// rule for ordinary deployments. XPR native replay keeps its dedicated
/// validator below.
pub(crate) fn start_sections_allowed(context: &ApplyContext) -> Result<bool, ChainError> {
    Ok(context.protocol_feature_enabled(ProtocolFeature::WasmStartSection))
}

pub fn setcode(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let act = act
        .data_as::<SetCode>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    context.require_authorization(&act.account, None)?;

    pulse_assert(
        act.vm_type == 0,
        ChainError::TransactionError(format!("code should be 0")),
    )?;
    pulse_assert(
        act.vm_version == 0,
        ChainError::TransactionError(format!("version should be 0")),
    )?;

    let code_size = act.code.len() as u64;
    let code_hash: [u8; 32] = if code_size > 0 {
        // XPR's source validator accepts standard start sections, and Mainnet
        // contains historical AssemblyScript contracts that use one. Ordinary
        // deployments adopt that rule only after the scheduled protocol
        // feature activates; historical XPR replay retains its own validator.
        let validation = if db.xpr_native_replay_enabled() {
            let maximum_section_elements =
                if db.protocol_feature_activated(CONFIGURABLE_WASM_LIMITS2_FEATURE_DIGEST) {
                    pulsevm_wasm_validation::constraints::DEFAULT_MAXIMUM_SECTION_ELEMENTS
                } else {
                    pulsevm_wasm_validation::constraints::MAXIMUM_SECTION_ELEMENTS
                };
            pulsevm_wasm_validation::validate_xpr_replay_wasm(
                act.code.as_slice(),
                maximum_section_elements,
            )
        } else if start_sections_allowed(context)? {
            pulsevm_wasm_validation::validate_wasm_with_start_section(act.code.as_slice())
        } else {
            pulsevm_wasm_validation::validate_wasm(act.code.as_slice())
        };
        validation.map_err(|e| {
            ChainError::TransactionError(format!("contract code failed validation: {}", e))
        })?;
        pulsevm_crypto::Digest::hash(act.code.as_slice()).0
    } else {
        [0u8; 32]
    };

    let (cur_code_hash, cur_vm_type, cur_vm_version) =
        db.account_code_hash_vm(act.account.as_u64())?;
    let existing_code = cur_code_hash != [0u8; 32];

    pulse_assert(
        code_size > 0 || existing_code,
        ChainError::TransactionError(format!("contract is already cleared")),
    )?;

    let mut old_size = 0i64;
    let new_size: i64 = code_size as i64 * SETCODE_RAM_BYTES_MULTIPLIER as i64;

    if existing_code {
        pulse_assert(
            cur_code_hash != code_hash,
            ChainError::TransactionError(format!(
                "contract is already running this version of code"
            )),
        )?;

        let old_code = db.get_code_bytes_by_hash(&cur_code_hash, cur_vm_type, cur_vm_version)?;
        old_size = old_code.len() as i64 * SETCODE_RAM_BYTES_MULTIPLIER as i64;

        db.unlink_account_code(&cur_code_hash, cur_vm_type, cur_vm_version)?;
    }

    db.update_account_code(
        act.account.as_u64(),
        act.code.as_slice(),
        context.get_head_block_num() + 1,
        &context.get_pending_block_time().into(),
        &code_hash,
        act.vm_type,
        act.vm_version,
    )?;

    // Historical replay often has time between deployment and first use. Let
    // opt-in compiler workers spend that time preparing the content-addressed
    // module; ordinary nodes have no workers and this is a no-op.
    if code_size > 0 {
        context.schedule_wasm_precompile(code_hash, act.code.as_slice().to_vec());
    }

    if new_size != old_size {
        context.add_ram_usage(&act.account, new_size - old_size)?;
    }

    Ok(())
}

pub fn setabi(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let act = act
        .data_as::<SetAbi>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    context.require_authorization(&act.account, None)?;

    // XPR's native `apply_eosio_setabi` stores this blob opaquely. ABI decoding
    // belongs to API/contract tooling; making it an admission condition here
    // rejects historical blocks that nodeos accepted.

    let old_size: i64 = db.account_abi_size(act.account.as_u64())? as i64;
    let new_size: i64 = act.abi.len() as i64;

    db.update_account_abi(act.account.as_u64(), act.abi.as_slice())?;

    if new_size != old_size {
        context.add_ram_usage(&act.account, new_size - old_size)?;
    }

    Ok(())
}

pub fn updateauth(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let update = act
        .data_as::<UpdateAuth>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    context.require_authorization(&update.account, None)?;

    pulse_assert(
        !update.permission.empty(),
        ChainError::ActionValidationError(format!("cannot create authority with empty name")),
    )?;
    pulse_assert(
        !update
            .permission
            .to_string()
            .starts_with(&format!("{}.", context.system_accounts().system)),
        ChainError::ActionValidationError(format!(
            "permission names that start with '{}.' are reserved",
            context.system_accounts().system
        )),
    )?;
    pulse_assert(
        update.permission != update.parent,
        ChainError::ActionValidationError(format!("cannot set an authority as its own parent")),
    )?;

    pulse_assert(
        db.is_account(update.account.as_u64())?,
        ChainError::TransactionError(format!("failed to find account {}", update.account)),
    )?;

    pulse_assert(
        update.auth.validate(),
        ChainError::TransactionError(format!("invalid authority: {}", update.auth)),
    )?;

    if update.permission == ACTIVE_NAME {
        pulse_assert(
            update.parent == OWNER_NAME,
            ChainError::TransactionError(format!(
                "cannot change active authority's parent from owner"
            )),
        )?;
    } else if update.permission == OWNER_NAME {
        pulse_assert(
            update.parent.empty(),
            ChainError::TransactionError(format!("cannot change owner authority's parent")),
        )?;
    } else {
        pulse_assert(
            !update.permission.empty(),
            ChainError::TransactionError(format!("only owner permission can have empty parent")),
        )?;
    }

    // The previous release never checked authority keys here either (the check
    // arrived in the same change as the newaccount one), so below the v4
    // activation height a block that updates an authority with a WebAuthn key
    // must still be accepted by a node replaying it.
    let enforce_webauthn_feature =
        context.protocol_feature_enabled(ProtocolFeature::WebAuthnAuthorityKeys);
    validate_ml_dsa_authority(context, &update.auth)?;
    validate_authority_precondition(db, &update.auth, enforce_webauthn_feature)?;

    let requested = PermissionLevel::new(update.account.as_u64(), update.permission.as_u64());

    // Resolve the parent id and the existing permission's size in a read scope
    // that closes before the mutation below, so nothing borrows the DB across it.
    let (exists, parent_id, old_size) = {
        let r = db.read()?;
        let mut parent_id = 0i64;
        if update.permission != OWNER_NAME {
            parent_id = AuthorizationManager::get_permission(
                &r,
                update.account.as_u64(),
                update.parent.as_u64(),
            )?
            .get_id();
        }
        match AuthorizationManager::find_permission(&r, &requested)? {
            Some(permission) => {
                pulse_assert(
                    parent_id == permission.get_parent_id(),
                    ChainError::ActionValidationError(format!(
                        "changing parent authority is not currently supported"
                    )),
                )?;
                let old_size = billable_size_v::<PermissionObject>() as i64
                    + permission.authority_billable_size();
                (true, parent_id, old_size)
            }
            None => (false, parent_id, 0i64),
        }
    };

    if exists {
        AuthorizationManager::modify_permission(
            db,
            update.account.as_u64(),
            update.permission.as_u64(),
            &update.auth,
            &context.get_pending_block_time().to_time_point(),
        )?;
        // Re-read the modified permission's size rather than reading it through
        // a reference held across the mutation.
        let new_size = {
            let r = db.read()?;
            let permission = AuthorizationManager::get_permission(
                &r,
                update.account.as_u64(),
                update.permission.as_u64(),
            )?;
            billable_size_v::<PermissionObject>() as i64 + permission.authority_billable_size()
        };

        context.add_ram_usage(&update.account, new_size - old_size)?;
    } else {
        AuthorizationManager::create_permission(
            db,
            &update.account,
            &update.permission,
            parent_id as u64,
            &update.auth.into(),
            &context.pending_block_timestamp().into(),
        )?;

        let new_size = {
            let r = db.read()?;
            let permission = AuthorizationManager::get_permission(
                &r,
                update.account.as_u64(),
                update.permission.as_u64(),
            )?;
            billable_size_v::<PermissionObject>() as i64 + permission.authority_billable_size()
        };

        context.add_ram_usage(&update.account, new_size)?;
    }

    Ok(())
}

pub fn deleteauth(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let remove = act
        .data_as::<DeleteAuth>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    context.require_authorization(&remove.account, None)?;

    pulse_assert(
        remove.permission != ACTIVE_NAME,
        ChainError::ActionValidationError(format!("cannot delete active authority")),
    )?;
    pulse_assert(
        remove.permission != OWNER_NAME,
        ChainError::ActionValidationError(format!("cannot delete owner authority")),
    )?;

    let old_size = db.delete_auth(remove.account.as_u64(), remove.permission.as_u64())?;
    context.add_ram_usage(&remove.account, -old_size)?;

    Ok(())
}

pub fn linkauth(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let requirement = act
        .data_as::<LinkAuth>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    pulse_assert(
        !requirement.requirement.empty(),
        ChainError::TransactionError(format!("required permission cannot be empty")),
    )?;
    context.require_authorization(&requirement.account, None)?;

    // Both targets must exist (apply_pulse_linkauth). Without these a link can
    // be created to a permission that was never defined, and afterwards
    // `lookup_minimum_permission` resolves to that name while `get_permission`
    // errors -- so every action of `code` from this account fails, and
    // `unlinkauth` cannot undo it because it resolves the same dangling name
    // first. The pair is permanently unusable.
    pulse_assert(
        db.is_account(requirement.code.as_u64())?,
        ChainError::TransactionError(format!(
            "failed to retrieve code for account: {}",
            requirement.code
        )),
    )?;
    // `pulse.any` is virtual -- it never has a permission object -- so it is
    // exempt, matching the `eosio.any` carve-out upstream. The check is against
    // `(account, requirement)` rather than the permission name alone, which is
    // the behaviour Leap moved to under `only_link_to_existing_permission`.
    if db.protocol_feature_activated(ONLY_LINK_TO_EXISTING_PERMISSION_FEATURE_DIGEST)
        && requirement.requirement != ANY_NAME
    {
        let exists = db
            .read()?
            .permission_id(
                requirement.account.as_u64(),
                requirement.requirement.as_u64(),
            )?
            .is_some();
        pulse_assert(
            exists,
            ChainError::TransactionError(format!(
                "failed to retrieve permission: {}",
                requirement.requirement
            )),
        )?;
    }

    let delta = db.link_auth(
        requirement.account.as_u64(),
        requirement.code.as_u64(),
        requirement.requirement.as_u64(),
        requirement.message_type.as_u64(),
    )?;

    if delta != 0 {
        context.add_ram_usage(&requirement.account, delta)?;
    }

    Ok(())
}

pub fn unlinkauth(
    context: &mut ApplyContext,
    db: &mut Database,
    act: &Action,
) -> Result<(), ChainError> {
    let unlink = act
        .data_as::<UnlinkAuth>()
        .map_err(|e| ChainError::TransactionError(format!("failed to deserialize data: {}", e)))?;
    context.require_authorization(&unlink.account, None)?;

    let delta = db.unlink_auth(
        unlink.account.as_u64(),
        unlink.code.as_u64(),
        unlink.message_type.as_u64(),
    )?;

    if delta != 0 {
        context.add_ram_usage(&unlink.account, delta)?;
    }

    Ok(())
}

fn validate_ml_dsa_authority(context: &ApplyContext, auth: &Authority) -> Result<(), ChainError> {
    if !context.protocol_feature_enabled(ProtocolFeature::MlDsa)
        && auth
            .keys
            .iter()
            .any(|weight| matches!(weight.key, pulsevm_crypto::AuthorityPublicKey::MlDsa(_)))
    {
        return Err(ChainError::ActionValidationError(
            "ML-DSA account keys require protocol version 5".into(),
        ));
    }
    Ok(())
}

fn validate_authority_precondition(
    db: &mut Database,
    auth: &Authority,
    enforce_webauthn_feature: bool,
) -> Result<(), ChainError> {
    if enforce_webauthn_feature {
        crate::chain::authorization_manager::validate_protocol_key_features(
            db,
            &auth.keys().iter().map(|key| key.key.clone()).collect(),
        )?;
    }
    for a in auth.accounts() {
        // C++ does a throwing `get<account_object>` purely to assert existence;
        // is_account is the same predicate and is served off the arena.
        if !db.is_account(a.permission.actor)? {
            return Err(ChainError::TransactionError(format!(
                "account {} does not exist",
                a.permission.actor
            )));
        }

        if a.permission.permission == OWNER_NAME || a.permission.permission == ACTIVE_NAME {
            continue; // account was already checked to exist, so its owner and active permissions should exist
        }

        if a.permission.permission == db.system_accounts().code {
            continue; // virtual system.code permission does not really exist but is allowed
        }

        AuthorizationManager::get_permission(
            &db.read()?,
            a.permission.actor,
            a.permission.permission,
        )
        .map_err(|_| {
            ChainError::TransactionError(format!(
                "permission {}@{} does not exist",
                a.permission.actor, a.permission.permission
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod authority_feature_tests {
    use super::*;

    #[test]
    fn account_authority_cannot_install_webauthn_before_activation() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut db = Database::new(dir.path().to_str().unwrap(), 64 * 1024 * 1024).unwrap();
        let authority = Authority::new(
            1,
            vec![crate::authority::KeyWeight::new(
                pulsevm_crypto::AuthorityPublicKey::WebAuthn {
                    point: [2; 33],
                    user_presence: 1,
                    rpid: "example.com".into(),
                },
                1,
            )],
            vec![],
            vec![],
        );
        let error = validate_authority_precondition(&mut db, &authority, true).unwrap_err();
        assert!(error.to_string().contains("WEBAUTHN_KEY"));
    }
}
