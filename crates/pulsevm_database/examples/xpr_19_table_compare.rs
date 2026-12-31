//! Compare the complete 19-table SHiP snapshot and two sidecar-only chainbase
//! tables with Arena's re-serialized state. This compares logical row multisets:
//! chainbase object ids determine nodeos's row order but are not present in the
//! SHiP payload, so a different internal Arena allocation order is immaterial.
//! It does not compare Rust's internal table bytes or rely on the importer summary.
//!
//! Usage:
//! xpr_19_table_compare <nodeos-chain-state-history.log> <arena-checkpoint>
//!     <arena-directory> <source-chain-id-hex> <chainbase-sidecar.json> [report.json]

use std::{
    collections::BTreeMap,
    env,
    fs,
    path::Path,
    process::ExitCode,
};

use pulsevm_database::{
    Database,
    DeferredTransactionSidecar,
    parse_initial_state_history_log,
};
use sha2::{
    Digest,
    Sha256,
};

const TABLES: [&str; 19] = [
    "account",
    "account_metadata",
    "code",
    "contract_table",
    "contract_row",
    "contract_index64",
    "contract_index128",
    "contract_index256",
    "contract_index_double",
    "contract_index_long_double",
    "global_property",
    "generated_transaction",
    "protocol_state",
    "permission",
    "permission_link",
    "resource_limits",
    "resource_usage",
    "resource_limits_state",
    "resource_limits_config",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct TableReport {
    rows: usize,
    sha256: String,
}

#[derive(Debug, serde::Serialize)]
struct Report {
    passed: bool,
    source_block_id: String,
    source_chain_id: String,
    tables: BTreeMap<String, TableReport>,
}

type TableRows = BTreeMap<String, Vec<(bool, Vec<u8>)>>;

/// The converter writes the source chain's producer schedule into every
/// migration checkpoint as ordinary contract rows under code `eosio`, scope
/// `eosio`, table `migsrcsched` (`pulsevm_database::source_schedule`). They
/// are not part of the source chain's state, so the comparison against the
/// nodeos snapshot excludes exactly those rows (one `contract_table` row and
/// the `contract_row` rows) and nothing else.
///
/// Returns how many `contract_table` and `contract_row` rows it removed, so the
/// caller can check the count against the schedule the checkpoint carries: a
/// silent, unbounded exclusion could hide real divergence.
fn exclude_migration_schedule_rows(tables: &mut TableRows) -> (usize, usize) {
    use std::str::FromStr;
    let value = |text: &str| pulsevm_name::Name::from_str(text).map(|name| name.as_u64());
    let (Ok(code), Ok(scope), Ok(table)) = (value("eosio"), value("eosio"), value("migsrcsched"))
    else {
        return (0, 0);
    };
    let word = |bytes: &[u8], index: usize| -> Option<u64> {
        bytes
            .get(1 + index * 8..9 + index * 8)
            .and_then(|slice| slice.try_into().ok())
            .map(u64::from_le_bytes)
    };
    let mut removed = [0usize; 2];
    for (slot, name) in ["contract_table", "contract_row"].into_iter().enumerate() {
        if let Some(rows) = tables.get_mut(name) {
            let before = rows.len();
            rows.retain(|(_, data)| {
                !(data.first() == Some(&0)
                    && word(data, 0) == Some(code)
                    && word(data, 1) == Some(scope)
                    && word(data, 2) == Some(table))
            });
            removed[slot] = before - rows.len();
        }
    }
    (removed[0], removed[1])
}

/// The exclusion must remove exactly what the converter wrote: one
/// `contract_table` row, plus the header row and one row per producer. Any
/// other count means rows were dropped (or left behind) that the comparison
/// should have seen.
fn check_excluded_counts(
    removed: (usize, usize),
    schedule_producers: Option<usize>,
) -> Result<String, String> {
    let expected = match schedule_producers {
        Some(producers) => (1, producers + 1),
        None => (0, 0),
    };
    if removed == expected {
        Ok(format!(
            "excluded {} contract_table and {} contract_row migration schedule rows (expected {} and {})",
            removed.0, removed.1, expected.0, expected.1
        ))
    } else {
        Err(format!(
            "excluded {} contract_table and {} contract_row rows but the checkpoint's schedule accounts for {} and {}: refusing to compare",
            removed.0, removed.1, expected.0, expected.1
        ))
    }
}

fn usage() {
    eprintln!(
        "Usage: xpr_19_table_compare <nodeos-log> <checkpoint> <arena-dir> <source-chain-id-hex> <chainbase-sidecar.json> [report.json]"
    );
}

fn read_uvar(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *bytes
            .get(*pos)
            .ok_or_else(|| "truncated SHiP varuint".to_owned())?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err("SHiP varuint overflows u64".into());
        }
    }
}

fn hash_rows(rows: &[(bool, Vec<u8>)]) -> TableReport {
    let mut hasher = Sha256::new();
    let mut rows = rows.iter().collect::<Vec<_>>();
    rows.sort_unstable();
    let row_count = rows.len();
    for (present, payload) in rows {
        hasher.update([u8::from(*present)]);
        let mut len = payload.len() as u64;
        loop {
            let mut byte = (len as u8) & 0x7f;
            len >>= 7;
            if len != 0 {
                byte |= 0x80;
            }
            hasher.update([byte]);
            if len == 0 {
                break;
            }
        }
        hasher.update(payload);
    }
    TableReport {
        rows: row_count,
        sha256: hex::encode(hasher.finalize()),
    }
}

fn parse_framed_tables(bytes: &[u8]) -> Result<TableRows, String> {
    let mut pos = 0;
    let count = read_uvar(bytes, &mut pos)? as usize;
    let mut result = BTreeMap::new();
    for _ in 0..count {
        let version = read_uvar(bytes, &mut pos)?;
        if version != 0 {
            return Err(format!("unsupported table_delta version {version}"));
        }
        let name_len = read_uvar(bytes, &mut pos)? as usize;
        let end = pos
            .checked_add(name_len)
            .ok_or_else(|| "table name length overflows".to_owned())?;
        let name = std::str::from_utf8(
            bytes
                .get(pos..end)
                .ok_or_else(|| "truncated table name".to_owned())?,
        )
        .map_err(|_| "table name is not UTF-8".to_owned())?
        .to_owned();
        pos = end;
        let row_count = read_uvar(bytes, &mut pos)? as usize;
        let mut rows = Vec::with_capacity(row_count);
        for _ in 0..row_count {
            let present = *bytes
                .get(pos)
                .ok_or_else(|| "truncated row presence flag".to_owned())?
                != 0;
            pos += 1;
            let row_len = read_uvar(bytes, &mut pos)? as usize;
            let end = pos
                .checked_add(row_len)
                .ok_or_else(|| "row length overflows".to_owned())?;
            rows.push((
                present,
                bytes
                    .get(pos..end)
                    .ok_or_else(|| "truncated row payload".to_owned())?
                    .to_vec(),
            ));
            pos = end;
        }
        if result.insert(name.clone(), rows).is_some() {
            return Err(format!("duplicate table {name:?}"));
        }
    }
    if pos != bytes.len() {
        return Err("trailing bytes after SHiP tables".into());
    }
    Ok(result)
}

fn source_tables(entry: &pulsevm_database::StateHistoryEntry) -> Result<TableRows, String> {
    let mut tables = BTreeMap::new();
    for delta in &entry.deltas {
        let rows = delta
            .rows
            .iter()
            .map(|row| (row.present, row.data.clone()))
            .collect::<Vec<_>>();
        if tables.insert(delta.name.clone(), rows).is_some() {
            return Err(format!("duplicate nodeos table {:?}", delta.name));
        }
    }
    Ok(tables)
}

fn sidecar_tables(sidecar: &DeferredTransactionSidecar) -> Result<TableRows, String> {
    let mut tables = BTreeMap::new();
    let mut transactions = Vec::with_capacity(sidecar.input_transactions.len());
    for row in &sidecar.input_transactions {
        let trx_id = hex::decode(&row.trx_id)
            .map_err(|error| format!("invalid input transaction id: {error}"))?;
        if trx_id.len() != 32 {
            return Err("input transaction id must contain exactly 32 bytes".into());
        }
        let mut bytes = trx_id;
        bytes.extend_from_slice(&row.expiration.to_le_bytes());
        transactions.push((true, bytes));
    }
    tables.insert("transaction".into(), transactions);
    tables.insert(
        "dynamic_global_property".into(),
        vec![(true, sidecar.global_action_sequence.to_le_bytes().to_vec())],
    );
    Ok(tables)
}

fn arena_sidecar_tables(database: &Database) -> Result<TableRows, String> {
    const TRANSACTION_ROW_BYTES: usize = 32 + 4;
    let bytes = database
        .arena_transaction_state_bytes()
        .ok_or_else(|| "Arena transaction table is unavailable".to_owned())?;
    let (rows, remainder) = bytes.as_chunks::<TRANSACTION_ROW_BYTES>();
    if !remainder.is_empty() {
        return Err("Arena transaction table has a partial canonical row".into());
    }
    let transactions = rows.iter().map(|row| (true, row.to_vec())).collect();
    let global_sequence = database
        .arena_global_action_sequence()
        .ok_or_else(|| "Arena dynamic global property row is unavailable".to_owned())?;
    Ok(BTreeMap::from([
        ("transaction".into(), transactions),
        (
            "dynamic_global_property".into(),
            vec![(true, global_sequence.to_le_bytes().to_vec())],
        ),
    ]))
}

fn row_key(table: &str, row: &[u8]) -> String {
    let fields = match table {
        "contract_row"
        | "contract_index64"
        | "contract_index128"
        | "contract_index256"
        | "contract_index_double"
        | "contract_index_long_double" => 5,
        "permission" => 3,
        _ => 0,
    };
    let mut pos = 0;
    if fields == 0 || read_uvar(row, &mut pos).is_err() {
        return String::new();
    }
    let mut values = Vec::with_capacity(fields);
    for _ in 0..fields {
        let Some(bytes) = row.get(pos..pos + 8) else {
            return String::new();
        };
        values.push(u64::from_le_bytes(bytes.try_into().unwrap()));
        pos += 8;
    }
    format!(" key={values:?}")
}

fn row_preview(row: &(bool, Vec<u8>)) -> String {
    const PREVIEW_BYTES: usize = 96;
    let shown = row.1.len().min(PREVIEW_BYTES);
    let suffix = if shown < row.1.len() { "..." } else { "" };
    format!(
        "present={} bytes={} hex={}{}",
        row.0,
        row.1.len(),
        hex::encode(&row.1[..shown]),
        suffix
    )
}

fn diagnose_rows(table: &str, nodeos: &[(bool, Vec<u8>)], arena: &[(bool, Vec<u8>)]) {
    let mut nodeos = nodeos.iter().collect::<Vec<_>>();
    let mut arena = arena.iter().collect::<Vec<_>>();
    nodeos.sort_unstable();
    arena.sort_unstable();
    let mut shown = 0;
    for index in 0..nodeos.len().max(arena.len()) {
        let left = nodeos.get(index);
        let right = arena.get(index);
        if left == right {
            continue;
        }
        eprintln!("table {table}: first differing row index {index}");
        if let Some(row) = left {
            eprintln!("  nodeos{} {}", row_key(table, &row.1), row_preview(row));
        } else {
            eprintln!("  nodeos=<missing>");
        }
        if let Some(row) = right {
            eprintln!("  arena{} {}", row_key(table, &row.1), row_preview(row));
        } else {
            eprintln!("  arena=<missing>");
        }
        shown += 1;
        if shown == 3 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TableRows,
        check_excluded_counts,
        exclude_migration_schedule_rows,
    };
    use pulsevm_database::{
        Database,
        DeferredTransactionSidecar,
        InputTransactionSidecarRow,
    };
    use tempfile::TempDir;

    use super::{
        arena_sidecar_tables,
        hash_rows,
        sidecar_tables,
    };

    #[test]
    fn logical_row_hash_ignores_allocation_order() {
        let first = vec![(true, vec![1, 2]), (true, vec![3]), (false, vec![4])];
        let reordered = vec![(false, vec![4]), (true, vec![1, 2]), (true, vec![3])];
        assert_eq!(hash_rows(&first), hash_rows(&reordered));
    }

    #[test]
    fn logical_row_hash_commits_presence_and_payload() {
        let row = vec![(true, vec![1, 2])];
        assert_ne!(hash_rows(&row), hash_rows(&[(false, vec![1, 2])]));
        assert_ne!(hash_rows(&row), hash_rows(&[(true, vec![1, 3])]));
    }

    #[test]
    fn migration_schedule_rows_are_excluded_and_nothing_else() {
        use std::str::FromStr;
        let name = |text: &str| pulsevm_name::Name::from_str(text).unwrap().as_u64();
        let row = |code: &str, scope: &str, table: &str, extra: u64| {
            let mut data = vec![0u8];
            for value in [name(code), name(scope), name(table), extra] {
                data.extend_from_slice(&value.to_le_bytes());
            }
            (true, data)
        };
        let mut tables = TableRows::new();
        tables.insert(
            "contract_table".to_owned(),
            vec![
                row("eosio", "eosio", "migsrcsched", 1),
                row("eosio", "eosio", "producers", 2),
                row("token", "eosio", "migsrcsched", 3),
            ],
        );
        tables.insert(
            "contract_row".to_owned(),
            vec![
                row("eosio", "eosio", "migsrcsched", 4),
                row("eosio", "eosio", "migsrcsched", 5),
                row("eosio", "user", "migsrcsched", 6),
            ],
        );
        tables.insert(
            "account".to_owned(),
            vec![row("eosio", "eosio", "migsrcsched", 7)],
        );
        let removed = exclude_migration_schedule_rows(&mut tables);
        assert_eq!(removed, (1, 2));
        assert_eq!(tables["contract_table"].len(), 2);
        assert_eq!(tables["contract_row"].len(), 1);
        // Other tables are never touched, whatever their bytes look like.
        assert_eq!(tables["account"].len(), 1);
    }

    #[test]
    fn the_excluded_count_must_match_the_checkpoint_schedule() {
        // One table row, plus the header and one row per producer.
        assert!(check_excluded_counts((1, 22), Some(21)).is_ok());
        // Too many rows removed, too few, no table row, or any exclusion at
        // all for a checkpoint that carries no schedule: all refuse.
        assert!(check_excluded_counts((1, 23), Some(21)).is_err());
        assert!(check_excluded_counts((1, 21), Some(21)).is_err());
        assert!(check_excluded_counts((0, 22), Some(21)).is_err());
        assert!(check_excluded_counts((1, 1), None).is_err());
        assert!(check_excluded_counts((0, 0), None).is_ok());
    }

    #[test]
    fn sidecar_only_tables_match_imported_arena_state() {
        let trx_id = [0x5a; 32];
        let sidecar = DeferredTransactionSidecar {
            version: DeferredTransactionSidecar::VERSION,
            source_block_id: hex::encode([1; 32]),
            source_chain_id: Some(hex::encode([2; 32])),
            account_metadata: vec![],
            code: vec![],
            permissions: vec![],
            global_action_sequence: 1234,
            input_transactions: vec![InputTransactionSidecarRow {
                trx_id: hex::encode(trx_id),
                expiration: 5678,
            }],
            transactions: vec![],
        };
        let temp = TempDir::new().unwrap();
        let mut database = Database::new(temp.path().to_str().unwrap(), 1024 * 1024).unwrap();
        database
            .xpr_import_input_transactions(&[(trx_id, 5678)])
            .unwrap();
        database.xpr_import_global_action_sequence(1234).unwrap();

        assert_eq!(
            sidecar_tables(&sidecar).unwrap(),
            arena_sidecar_tables(&database).unwrap()
        );
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let _program = args.next();
    let Some(log_path) = args.next() else {
        usage();
        return ExitCode::from(2);
    };
    let Some(checkpoint_path) = args.next() else {
        usage();
        return ExitCode::from(2);
    };
    let Some(arena_path) = args.next() else {
        usage();
        return ExitCode::from(2);
    };
    let Some(chain_id) = args.next() else {
        usage();
        return ExitCode::from(2);
    };
    let Some(sidecar_path) = args.next() else {
        usage();
        return ExitCode::from(2);
    };
    let report_path = args.next();
    if args.next().is_some() {
        usage();
        return ExitCode::from(2);
    }

    let chain_id_text = chain_id.to_string_lossy();
    let chain_id = match hex::decode(chain_id_text.as_bytes()) {
        Ok(bytes) if bytes.len() == 32 => <[u8; 32]>::try_from(bytes).unwrap(),
        _ => {
            eprintln!("source chain id must be exactly 64 hexadecimal characters");
            return ExitCode::from(2);
        }
    };
    let log = match fs::read(&log_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read nodeos history log: {error}");
            return ExitCode::from(1);
        }
    };
    let entry = match parse_initial_state_history_log(&log) {
        Ok(entry) => entry,
        Err(error) => {
            eprintln!("cannot parse nodeos full-state record: {error}");
            return ExitCode::from(1);
        }
    };
    let sidecar_bytes = match fs::read(&sidecar_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read chainbase sidecar: {error}");
            return ExitCode::from(1);
        }
    };
    let sidecar = match DeferredTransactionSidecar::from_json_bytes(&sidecar_bytes) {
        Ok(sidecar) => sidecar,
        Err(error) => {
            eprintln!("cannot parse chainbase sidecar: {error}");
            return ExitCode::from(1);
        }
    };
    if !sidecar
        .source_block_id
        .as_bytes()
        .eq_ignore_ascii_case(hex::encode(entry.block_id).as_bytes())
    {
        eprintln!("chainbase sidecar block does not match nodeos full-state record");
        return ExitCode::from(1);
    }
    let mut source_rows = match source_tables(&entry) {
        Ok(tables) => tables,
        Err(error) => {
            eprintln!("invalid nodeos table set: {error}");
            return ExitCode::from(1);
        }
    };
    // The converter moves XPR's microsecond CPU figures to metering points in
    // global_property and the three resource tables. Apply the same documented
    // transform to the source side so the comparison is like with like; every
    // other byte of every table is still compared exactly.
    if let Err(error) = pulsevm_database::redenominate_source_tables(&mut source_rows) {
        eprintln!("cannot apply the CPU redenomination to the nodeos tables: {error}");
        return ExitCode::from(1);
    }
    println!(
        "redenominated CPU figures in nodeos global_property, resource_limits_config, resource_limits_state and resource_usage (the converter's own transform)"
    );
    let mut database = match Database::new(&arena_path.to_string_lossy(), 64 * 1024 * 1024) {
        Ok(database) => database,
        Err(error) => {
            eprintln!("cannot create Arena database: {error}");
            return ExitCode::from(1);
        }
    };
    if let Err(error) = database.add_indices() {
        eprintln!("cannot initialize Arena tables: {error}");
        return ExitCode::from(1);
    }
    if let Err(error) = database.restore_from_path(Path::new(&checkpoint_path)) {
        eprintln!("cannot restore Arena checkpoint: {error}");
        return ExitCode::from(1);
    }
    // Say which deferred mode the checkpoint was built with, from its rows, so a
    // validator need not rebuild it to find out.
    match pulsevm_database::observed_deferred_policy(&database) {
        Ok(Some(policy)) => println!(
            "deferred mode shown by the checkpoint rows: {}",
            policy.as_str()
        ),
        Ok(None) => println!("deferred mode: the checkpoint holds no deferred rows"),
        Err(error) => {
            eprintln!("the checkpoint's deferred rows are inconsistent: {error}");
            return ExitCode::from(1);
        }
    }
    let schedule_producers = match pulsevm_database::read_source_schedule(&database) {
        Ok(schedule) => schedule.map(|schedule| schedule.producers.len()),
        Err(error) => {
            eprintln!("cannot read the checkpoint's migration schedule: {error}");
            return ExitCode::from(1);
        }
    };
    let arena_rows = match parse_framed_tables(&database.pack_deltas(true, &chain_id)) {
        Ok(mut tables) => {
            let removed = exclude_migration_schedule_rows(&mut tables);
            match check_excluded_counts(removed, schedule_producers) {
                Ok(line) => println!("{line}"),
                Err(error) => {
                    eprintln!("{error}");
                    return ExitCode::from(1);
                }
            }
            tables
        }
        Err(error) => {
            eprintln!("cannot parse Arena SHiP snapshot: {error}");
            return ExitCode::from(1);
        }
    };
    let source_sidecar_rows = match sidecar_tables(&sidecar) {
        Ok(tables) => tables,
        Err(error) => {
            eprintln!("cannot serialize source sidecar tables: {error}");
            return ExitCode::from(1);
        }
    };
    let arena_sidecar_rows = match arena_sidecar_tables(&database) {
        Ok(tables) => tables,
        Err(error) => {
            eprintln!("cannot serialize Arena sidecar tables: {error}");
            return ExitCode::from(1);
        }
    };

    let mut report_tables = BTreeMap::new();
    let mut mismatch = false;
    for name in TABLES {
        let left_rows = source_rows.get(name);
        let right_rows = arena_rows.get(name);
        let left = left_rows.map(|rows| hash_rows(rows));
        let right = right_rows.map(|rows| hash_rows(rows));
        // global_property is a different byte shape on the two sides by design
        // (PulseVM has no proposed schedule and no deferred-transaction fields,
        // 12 bytes shorter), so a byte hash can never match. Compare it field
        // by field instead, which still fails on any real difference.
        if name == "global_property" {
            match (left_rows.map(Vec::as_slice), right_rows.map(Vec::as_slice)) {
                (Some([(_, source)]), Some([(_, target)])) => {
                    match pulsevm_database::global_property_rows_equivalent(source, target) {
                        Ok(ignored) => {
                            println!(
                                "table {name}: equal field by field; ignored the Leap-only fields (proposed-schedule prefix, deferred_trx_expiration_window={}, max_transaction_delay={}); {}; nodeos row {} bytes, PulseVM row {} bytes",
                                ignored.deferred_trx_expiration_window,
                                ignored.max_transaction_delay,
                                if ignored.wasm_configuration_compared {
                                    "the eleven WASM limits were compared and match"
                                } else {
                                    "the nodeos row states no WASM limits (older format), so none were compared"
                                },
                                source.len(),
                                target.len()
                            );
                            if let Some(value) = &right {
                                report_tables.insert(name.to_owned(), value.clone());
                            }
                        }
                        Err(error) => {
                            mismatch = true;
                            eprintln!("table {name}: {error}");
                        }
                    }
                }
                _ => {
                    mismatch = true;
                    eprintln!(
                        "table {name}: expected exactly one row on each side, nodeos={:?} arena={:?}",
                        left_rows.map(|rows| rows.len()),
                        right_rows.map(|rows| rows.len())
                    );
                }
            }
            continue;
        }
        if left != right {
            mismatch = true;
            eprintln!("table {name}: nodeos={left:?} arena={right:?}");
            if let (Some(left_rows), Some(right_rows)) = (left_rows, right_rows) {
                diagnose_rows(name, left_rows, right_rows);
            }
        } else if let Some(value) = &left {
            println!("table {name}: rows={} sha256={}", value.rows, value.sha256);
            report_tables.insert(name.to_owned(), value.clone());
        }
        if left.is_none() && right.is_none() {
            continue;
        }
        if left.is_none() || right.is_none() {
            mismatch = true;
        }
    }
    for name in source_rows.keys().chain(arena_rows.keys()) {
        if !TABLES.contains(&name.as_str()) {
            mismatch = true;
            eprintln!("unexpected table {name:?}");
        }
    }
    for name in ["transaction", "dynamic_global_property"] {
        let left_rows = source_sidecar_rows.get(name);
        let right_rows = arena_sidecar_rows.get(name);
        let left = left_rows.map(|rows| hash_rows(rows));
        let right = right_rows.map(|rows| hash_rows(rows));
        if left != right {
            mismatch = true;
            eprintln!("table {name}: nodeos-sidecar={left:?} arena={right:?}");
            if let (Some(left_rows), Some(right_rows)) = (left_rows, right_rows) {
                diagnose_rows(name, left_rows, right_rows);
            }
        } else if let Some(value) = &left {
            println!("table {name}: rows={} sha256={}", value.rows, value.sha256);
            report_tables.insert(name.to_owned(), value.clone());
        }
    }

    let report = Report {
        passed: !mismatch,
        source_block_id: hex::encode(entry.block_id),
        source_chain_id: hex::encode(chain_id),
        tables: report_tables,
    };
    if let Some(path) = report_path {
        let bytes = match serde_json::to_vec_pretty(&report) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("cannot serialize comparison report: {error}");
                return ExitCode::from(1);
            }
        };
        if let Err(error) = fs::write(&path, bytes) {
            eprintln!("cannot write comparison report: {error}");
            return ExitCode::from(1);
        }
    }
    if mismatch {
        eprintln!("21-table nodeos/Arena comparison FAILED");
        ExitCode::from(1)
    } else {
        println!("21-table nodeos/Arena comparison passed");
        ExitCode::SUCCESS
    }
}
