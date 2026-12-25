use pulsevm_database::{
    Database,
    ElasticLimitParameters,
};
use pulsevm_error::ChainError;

use crate::name::Name;

fn preserve_resource_error(context: &str, error: ChainError) -> ChainError {
    match error {
        ChainError::RamUsageExceeded(_)
        | ChainError::TxCpuUsageExceeded(_)
        | ChainError::TxNetUsageExceeded(_)
        | ChainError::BlockResourceExhausted(_) => error,
        other => ChainError::DatabaseError(format!("{context}: {other}")),
    }
}

pub struct ResourceLimitsManager;

impl ResourceLimitsManager {
    pub fn initialize_database(_db: &mut Database) -> Result<(), ChainError> {
        // The arena seeds the resource-limits state directly during genesis
        // (`initialize_genesis_arena`), so there is nothing to do here.
        Ok(())
    }

    pub fn initialize_account(db: &mut Database, account: &Name) -> Result<(), ChainError> {
        db.initialize_account_resource_limits(account.as_u64())
            .map_err(|e| {
                ChainError::DatabaseError(format!(
                    "failed to initialize resource limits for account {}: {}",
                    account, e
                ))
            })?;
        Ok(())
    }

    pub fn update_account_usage(
        db: &mut Database,
        account: &Name,
        time_slot: u32,
    ) -> Result<(), ChainError> {
        db.update_account_usage(account, time_slot).map_err(|e| {
            preserve_resource_error(
                &format!("failed to update account usage for account {}", account),
                e,
            )
        })?;
        Ok(())
    }

    pub fn add_transaction_usage(
        db: &mut Database,
        account: &Name,
        cpu_usage: u64,
        net_usage: u64,
        time_slot: u32,
        validate: bool,
    ) -> Result<(), ChainError> {
        db.add_transaction_usage(account, cpu_usage, net_usage, time_slot, validate)
            .map_err(|e| {
                preserve_resource_error(
                    &format!("failed to add transaction usage for account {}", account),
                    e,
                )
            })?;
        Ok(())
    }

    pub fn add_pending_ram_usage(
        db: &mut Database,
        account: &Name,
        ram_delta: i64,
    ) -> Result<(), ChainError> {
        db.add_pending_ram_usage(account.as_u64(), ram_delta)
            .map_err(|e| {
                preserve_resource_error(
                    &format!("failed to add pending ram usage for account {}", account),
                    e,
                )
            })?;
        Ok(())
    }

    pub fn verify_account_ram_usage(
        db: &mut Database,
        account_name: &Name,
    ) -> Result<(), ChainError> {
        db.verify_account_ram_usage(account_name.as_u64())
            .map_err(|e| {
                preserve_resource_error(
                    &format!("failed to verify ram usage for account {}", account_name),
                    e,
                )
            })?;
        Ok(())
    }

    pub fn get_account_ram_usage(db: &Database, account: &Name) -> Result<i64, ChainError> {
        match db.get_account_ram_usage(account.as_u64()) {
            Ok(usage) => Ok(usage),
            Err(e) => Err(ChainError::DatabaseError(format!(
                "failed to get ram usage for account {}: {}",
                account, e
            ))),
        }
    }

    pub fn set_account_limits(
        db: &mut Database,
        account: &Name,
        net_weight: i64,
        cpu_weight: i64,
        ram_bytes: i64,
    ) -> Result<bool, ChainError> {
        match db.set_account_limits(account.as_u64(), ram_bytes, net_weight, cpu_weight) {
            Ok(decreased) => Ok(decreased),
            Err(e) => Err(ChainError::DatabaseError(format!(
                "failed to set resource limits for account {}: {}",
                account, e
            ))),
        }
    }

    pub fn get_account_limits(
        db: &Database,
        account: &Name,
        ram_bytes: &mut i64,
        net_weight: &mut i64,
        cpu_weight: &mut i64,
    ) -> Result<(), ChainError> {
        db.get_account_limits(account.as_u64(), ram_bytes, net_weight, cpu_weight)
            .map_err(|e| {
                ChainError::DatabaseError(format!(
                    "failed to get resource limits for account {}: {}",
                    account, e
                ))
            })?;

        Ok(())
    }

    pub fn get_account_net_limit(
        db: &Database,
        account: &Name,
        greylist_limit: Option<u32>,
    ) -> Result<(i64, bool), ChainError> {
        let res = db
            .get_account_net_limit(
                account.as_u64(),
                greylist_limit.unwrap_or(crate::config::GREYLIST_LIMIT),
            )
            .map_err(|e| {
                ChainError::DatabaseError(format!(
                    "failed to get net limit for account {}: {}",
                    account, e
                ))
            })?;

        Ok((res.limit, res.greylisted))
    }

    pub fn get_account_cpu_limit(
        db: &Database,
        account: &Name,
        greylist_limit: Option<u32>,
    ) -> Result<(i64, bool), ChainError> {
        let res = db
            .get_account_cpu_limit(
                account.as_u64(),
                greylist_limit.unwrap_or(crate::config::GREYLIST_LIMIT),
            )
            .map_err(|e| {
                ChainError::DatabaseError(format!(
                    "failed to get cpu limit for account {}: {}",
                    account, e
                ))
            })?;

        Ok((res.limit, res.greylisted))
    }

    pub fn process_account_limit_updates(db: &mut Database) -> Result<(), ChainError> {
        db.process_account_limit_updates().map_err(|e| {
            ChainError::DatabaseError(format!("failed to process account limit updates: {}", e))
        })?;
        Ok(())
    }

    pub fn get_total_cpu_weight(db: &Database) -> Result<u64, ChainError> {
        match db.get_total_cpu_weight() {
            Ok(weight) => Ok(weight),
            Err(e) => Err(ChainError::DatabaseError(format!(
                "failed to get total cpu weight: {}",
                e
            ))),
        }
    }

    pub fn get_total_net_weight(db: &Database) -> Result<u64, ChainError> {
        match db.get_total_net_weight() {
            Ok(weight) => Ok(weight),
            Err(e) => Err(ChainError::DatabaseError(format!(
                "failed to get total net weight: {}",
                e
            ))),
        }
    }

    pub fn set_block_parameters(
        db: &mut Database,
        cpu_limit_parameters: &ElasticLimitParameters,
        net_limit_parameters: &ElasticLimitParameters,
    ) -> Result<(), ChainError> {
        cpu_limit_parameters.validate()?;
        net_limit_parameters.validate()?;

        db.set_block_parameters(cpu_limit_parameters, net_limit_parameters)
            .map_err(|e| {
                ChainError::DatabaseError(format!("failed to set block parameters: {}", e))
            })?;
        Ok(())
    }

    pub fn process_block_usage(db: &mut Database, block_num: u32) -> Result<(), ChainError> {
        db.process_block_usage(block_num)
    }
}
