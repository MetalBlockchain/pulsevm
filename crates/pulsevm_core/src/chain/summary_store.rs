//! The state summaries a node offers to peers that need to state-sync, kept on disk.
//!
//! A summary is a full snapshot of the state at one block, plus a small
//! commitment to it. The host accepts a summary only if more than half of the
//! validator weight returns the SAME summary for the same height in one vote, so
//! every validator has to offer the same heights: those that are a multiple of a
//! fixed interval. A summary is built once, in the background, when the block at
//! such a height is accepted, and the newest two are kept here. Nothing is built
//! while a peer is waiting for one, and a chunk is read from the file, not copied
//! out of memory under any lock.
//!
//! On disk, in the store's directory: `<height>.snapshot` (the envelope peers
//! download) and `<height>.summary` (a small JSON file: the summary bytes, id, the
//! envelope's hash and length). The `.summary` file is written last, after the
//! snapshot is durable, so its presence means the pair is whole. A peer checks every
//! chunk against the hash in the summary it voted for, so a damaged file cannot
//! poison a peer; it only fails that download.

use std::{
    fs,
    io::{
        Read,
        Seek,
        SeekFrom,
        Write,
    },
    path::{
        Path,
        PathBuf,
    },
    sync::Mutex,
};

use serde::{
    Deserialize,
    Serialize,
};

use pulsevm_error::ChainError;
use spdlog::{
    error,
    info,
    warn,
};

use crate::chain::{
    controller::BuiltSummary,
    id::Id,
    state_sync::SNAPSHOT_CHUNK_LEN,
};

/// How many summaries are kept: the newest and the one before it, so a peer that is
/// halfway through downloading the older one is not cut off the moment a newer one
/// appears.
pub const SUMMARIES_KEPT: usize = 2;

/// A summary on disk.
#[derive(Clone, Debug)]
pub struct StoredSummary {
    pub height: u64,
    pub id: Id,
    /// The summary as sent to a peer (`encode_summary_bytes`).
    pub bytes: Vec<u8>,
    /// The hash of the snapshot envelope the summary commits to.
    pub hash: [u8; 32],
    /// The length of the snapshot envelope.
    pub len: u64,
    /// One leaf hash per chunk, kept so a chunk request can be answered with
    /// its Merkle proof without re-reading and re-hashing the whole snapshot
    /// file (which the chunk itself already costs reading; the leaves are the
    /// few-hundred-KB-to-few-MB of metadata the proof is built from).
    chunk_merkle_leaves: Vec<[u8; 32]>,
    snapshot: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Meta {
    height: u64,
    id: String,
    summary: String,
    hash: String,
    len: u64,
    #[serde(default)]
    chunk_merkle_leaves: Vec<String>,
}

pub struct SummaryStore {
    dir: PathBuf,
    entries: Mutex<Vec<StoredSummary>>,
}

/// The outcome of reading a `.summary` file back.
///
/// The distinction matters at offer time: a summary whose files are genuinely
/// gone or damaged must be dropped, but one that could not be read because the
/// process was momentarily out of file descriptors (`EMFILE`/`ENFILE`) or a
/// read was interrupted (`EINTR`) is still perfectly good, and dropping it
/// would make this node offer a different height than its peers and lose the
/// state-sync vote.
enum LoadResult {
    /// The pair is present and parses.
    Loaded(Box<StoredSummary>),
    /// The pair is genuinely absent, truncated, or malformed.
    Missing,
    /// The read failed for a reason that may not repeat.
    Transient(std::io::Error),
}

/// Whether an I/O failure is a momentary condition rather than evidence that
/// the file is gone or damaged.
///
/// `EMFILE` (24) and `ENFILE` (23) are the process/system file-descriptor
/// limits; `EINTR` (4) is an interrupted read. All three are the same numbers
/// on Linux and macOS, and none of them says anything about the file itself.
fn is_transient_io_error(error: &std::io::Error) -> bool {
    const EINTR: i32 = 4;
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
    ) || matches!(error.raw_os_error(), Some(EINTR | ENFILE | EMFILE))
}

fn io_error(what: &str, path: &Path, error: impl std::fmt::Display) -> ChainError {
    ChainError::InternalError(format!("summary store: {what} {}: {error}", path.display()))
}

fn sync_dir(dir: &Path) -> Result<(), ChainError> {
    fs::File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|e| io_error("sync", dir, e))
}

fn names(height: u64) -> (String, String) {
    (format!("{height}.snapshot"), format!("{height}.summary"))
}

impl SummaryStore {
    /// Open (creating if needed) the store at `dir`, taking up the summaries a
    /// previous run left. Half-written files and orphaned/corrupt pairs are
    /// removed; they can be rebuilt from the accepted state.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, ChainError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| io_error("create", &dir, e))?;
        let mut entries = Vec::new();
        let listing = fs::read_dir(&dir).map_err(|e| io_error("list", &dir, e))?;
        let mut snapshots_with_valid_summaries = std::collections::BTreeSet::new();
        for entry in listing {
            let entry = entry.map_err(|e| io_error("list entry", &dir, e))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tmp") {
                remove_if_present(&path)?;
                continue;
            }
            if !name.ends_with(".summary") {
                continue;
            }
            // `Err(None)`: unreadable; `Err(Some(why))`: read, but fails its own check.
            let verdict = match Self::load(&dir, &path) {
                LoadResult::Loaded(summary) => {
                    Self::check(&summary).map(|()| *summary).map_err(Some)
                }
                LoadResult::Missing => Err(None),
                // A transient read failure at startup is not evidence the pair
                // is damaged; leave it alone and let the next start-up retry.
                LoadResult::Transient(error) => {
                    warn!(
                        "kept state summary {name}: it could not be read ({error}); it is not offered until it can be read again"
                    );
                    continue;
                }
            };
            if let Ok(summary) = verdict {
                snapshots_with_valid_summaries.insert(summary.height);
                entries.push(summary);
            } else {
                Self::log_removed_summary(&name, &path, verdict.err().flatten().as_deref());
                if let Some(height) = name
                    .strip_suffix(".summary")
                    .and_then(|height| height.parse::<u64>().ok())
                {
                    let (snapshot_name, _) = names(height);
                    remove_if_present(&dir.join(snapshot_name))?;
                }
                remove_if_present(&path)?;
            }
        }
        for entry in fs::read_dir(&dir).map_err(|e| io_error("list", &dir, e))? {
            let entry = entry.map_err(|e| io_error("list entry", &dir, e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(height) = name
                .strip_suffix(".snapshot")
                .and_then(|height| height.parse::<u64>().ok())
                && !snapshots_with_valid_summaries.contains(&height)
            {
                remove_if_present(&entry.path())?;
            }
        }
        entries.sort_by_key(|summary| summary.height);
        let store = Self {
            dir,
            entries: Mutex::new(entries),
        };
        store.prune()?;
        Ok(store)
    }

    /// Say why a kept summary is being deleted at startup. After an upgrade
    /// that changes the summary format every old summary goes here, and
    /// deleting them without a word looks like the node lost its snapshots.
    fn log_removed_summary(name: &str, meta_path: &Path, failed_check: Option<&str>) {
        let old_format = fs::read(meta_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Meta>(&bytes).ok())
            .and_then(|meta| hex::decode(meta.summary).ok())
            .and_then(|summary| crate::chain::state_sync::foreign_summary_format(&summary));
        match (old_format, failed_check) {
            (Some(format), _) => info!(
                "deleted state summary {name}: it is in the older format {format} and this build uses {}; a new one is built at the next summary height",
                crate::chain::state_sync::summary_format()
            ),
            (None, Some(why)) => warn!(
                "deleted state summary {name}: it is damaged ({why}); a new one is built at the next summary height"
            ),
            (None, None) => warn!(
                "deleted state summary {name}: its files were incomplete or unreadable; a new one is built at the next summary height"
            ),
        }
    }

    /// Check a summary against itself: the summary bytes must decode, and
    /// what they say (height, id, snapshot hash and length, chunk commitment)
    /// must agree with what the `.summary` file says next to them. `load` only
    /// checks that the file parses, so a changed hex digit in the summary or
    /// in a chunk leaf used to be kept and offered: peers then voted on a
    /// summary nobody built, or every chunk of it failed its proof. Nothing
    /// here reads the snapshot itself (gigabytes); its chunks are checked
    /// against the leaves as they are served.
    fn check(summary: &StoredSummary) -> Result<(), String> {
        let target = crate::chain::state_sync::decode_summary_bytes(&summary.bytes)
            .map_err(|e| format!("its summary bytes do not decode: {e}"))?;
        let commitment = target
            .protocol_commitment
            .ok_or("its summary has no protocol commitment")?;
        let id = crate::chain::state_sync::summary_id(
            &target.block,
            &target.schedule,
            &target.state_root,
            commitment,
        )
        .map_err(|e| format!("its summary has no id: {e}"))?;
        let disagreements = [
            (target.height != summary.height, "height"),
            (id != summary.id, "id"),
            (target.hash != summary.hash, "snapshot hash"),
            (target.total_len != summary.len, "snapshot length"),
            (
                target.chunk_merkle_root
                    != crate::chain::state_sync::chunk_merkle_root(&summary.chunk_merkle_leaves),
                "chunk commitment",
            ),
        ];
        match disagreements.iter().find(|(differs, _)| *differs) {
            Some((_, field)) => Err(format!(
                "its {field} differs from the one in its own summary bytes"
            )),
            None => Ok(()),
        }
    }

    /// Re-read the `.summary` file of a summary about to be offered and drop
    /// the summary if the file no longer loads, fails its own check, or no
    /// longer describes what is held in memory. Offers are rare (a peer's
    /// state-sync vote), and the file is small next to the snapshot.
    fn still_offerable(&self, entry: &StoredSummary) -> bool {
        let (_, meta_name) = names(entry.height);
        let meta_path = self.dir.join(&meta_name);
        let problem = match Self::load(&self.dir, &meta_path) {
            LoadResult::Missing => {
                Some("its file is missing, incomplete or unreadable".to_string())
            }
            LoadResult::Transient(error) => {
                // The pair is intact; this read just failed. Dropping it here
                // would make this node offer a different height than its peers
                // and lose the state-sync vote, so keep it and try again on the
                // next offer.
                warn!(
                    "kept state summary {meta_name}: it could not be re-read ({error}); it is not offered until it can be read again"
                );
                return false;
            }
            LoadResult::Loaded(on_disk) => Self::check(&on_disk).err().or_else(|| {
                let same = on_disk.id == entry.id
                    && on_disk.bytes == entry.bytes
                    && on_disk.hash == entry.hash
                    && on_disk.len == entry.len
                    && on_disk.chunk_merkle_leaves == entry.chunk_merkle_leaves;
                (!same).then(|| "its file no longer matches the summary that was built".into())
            }),
        };
        match problem {
            None => true,
            Some(why) => {
                self.drop_summary(entry);
                error!(
                    "dropped state summary {meta_name}: {why}; it is no longer offered or served, and a new one is built at the next summary height"
                );
                false
            }
        }
    }

    /// The newest summary at or below `max_height` whose files still pass
    /// their check, for offering to a peer. Damaged ones are dropped on the
    /// way, so an older intact one is offered instead. Summaries whose read
    /// hit a transient I/O error are kept and skipped for this offer so the loop
    /// never spins on the same entry.
    pub fn offer_newest_at_or_below(&self, max_height: u64) -> Option<StoredSummary> {
        let mut upper_bound = max_height;
        while let Some(entry) = self.newest_at_or_below(upper_bound) {
            if self.still_offerable(&entry) {
                return Some(entry);
            }
            upper_bound = match entry.height.checked_sub(1) {
                Some(prev) => prev,
                None => break,
            };
        }
        None
    }

    /// The summary for exactly `height`, if one is kept and its files still
    /// pass their check, for offering to a peer.
    pub fn offer_at(&self, height: u64) -> Option<StoredSummary> {
        self.at(height).filter(|entry| self.still_offerable(entry))
    }

    fn load(dir: &Path, meta_path: &Path) -> LoadResult {
        let meta_bytes = match fs::read(meta_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return LoadResult::Missing;
            }
            Err(error) if is_transient_io_error(&error) => return LoadResult::Transient(error),
            Err(_) => return LoadResult::Missing,
        };
        let Ok(meta) = serde_json::from_slice::<Meta>(&meta_bytes) else {
            return LoadResult::Missing;
        };
        let (snapshot_name, _) = names(meta.height);
        let snapshot = dir.join(snapshot_name);
        match fs::metadata(&snapshot) {
            Ok(metadata) if metadata.len() == meta.len => {}
            Ok(_) => return LoadResult::Missing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return LoadResult::Missing;
            }
            Err(error) if is_transient_io_error(&error) => return LoadResult::Transient(error),
            Err(_) => return LoadResult::Missing,
        }
        let Some(id) = hex::decode(&meta.id)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        else {
            return LoadResult::Missing;
        };
        let Some(hash) = hex::decode(&meta.hash)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        else {
            return LoadResult::Missing;
        };
        let chunk_merkle_leaves: Option<Vec<[u8; 32]>> = meta
            .chunk_merkle_leaves
            .iter()
            .map(|leaf| {
                hex::decode(leaf)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            })
            .collect();
        let Some(chunk_merkle_leaves) = chunk_merkle_leaves else {
            return LoadResult::Missing;
        };
        // A meta file from before this field existed, or a truncated one,
        // leaves this empty or short: a pair this node cannot correctly answer
        // chunk requests for, no different from a size mismatch above.
        if chunk_merkle_leaves.len() as u64 != crate::chain::state_sync::chunk_count(meta.len) {
            return LoadResult::Missing;
        }
        let Some(bytes) = hex::decode(&meta.summary).ok() else {
            return LoadResult::Missing;
        };
        LoadResult::Loaded(Box::new(StoredSummary {
            height: meta.height,
            id: Id::new(id),
            bytes,
            hash,
            len: meta.len,
            chunk_merkle_leaves,
            snapshot,
        }))
    }

    /// Write a built summary to disk and offer it. The snapshot is made durable
    /// first and the small `.summary` file last, so a kill part-way leaves either
    /// nothing or a whole pair. The older summaries beyond [`SUMMARIES_KEPT`] are
    /// then removed.
    pub fn register(&self, built: BuiltSummary) -> Result<StoredSummary, ChainError> {
        let (snapshot_name, meta_name) = names(built.height);
        let snapshot = self.dir.join(&snapshot_name);
        let write = |name: &str, bytes: &[u8]| -> Result<(), ChainError> {
            let tmp = self.dir.join(format!("{name}.tmp"));
            let mut file = fs::File::create(&tmp).map_err(|e| io_error("create", &tmp, e))?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| io_error("write", &tmp, e))?;
            fs::rename(&tmp, self.dir.join(name)).map_err(|e| io_error("rename", &tmp, e))
        };
        write(&snapshot_name, &built.envelope)?;
        let meta = Meta {
            height: built.height,
            id: hex::encode(built.id.as_bytes()),
            summary: hex::encode(&built.bytes),
            hash: hex::encode(built.hash),
            len: built.envelope.len() as u64,
            chunk_merkle_leaves: built.chunk_merkle_leaves.iter().map(hex::encode).collect(),
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|e| ChainError::InternalError(format!("summary store: encode: {e}")))?;
        write(&meta_name, &meta_bytes)?;
        sync_dir(&self.dir)?;
        let stored = StoredSummary {
            height: built.height,
            id: built.id,
            bytes: built.bytes,
            hash: built.hash,
            len: meta.len,
            chunk_merkle_leaves: built.chunk_merkle_leaves,
            snapshot,
        };
        {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            entries.retain(|entry| entry.height != stored.height);
            entries.push(stored.clone());
            entries.sort_by_key(|entry| entry.height);
        }
        self.prune()?;
        Ok(stored)
    }

    fn prune(&self) -> Result<(), ChainError> {
        let doomed: Vec<StoredSummary> = {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let excess = entries.len().saturating_sub(SUMMARIES_KEPT);
            entries.drain(..excess).collect()
        };
        for old in doomed {
            let (snapshot_name, meta_name) = names(old.height);
            // The marker first: a kill between the two leaves a snapshot with no
            // summary, which is ignored, not a summary with no snapshot.
            let _ = fs::remove_file(self.dir.join(meta_name));
            let _ = fs::remove_file(self.dir.join(snapshot_name));
        }
        Ok(())
    }

    /// The newest summary at or below `max_height`.
    pub fn newest_at_or_below(&self, max_height: u64) -> Option<StoredSummary> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries
            .iter()
            .rev()
            .find(|entry| entry.height <= max_height)
            .cloned()
    }

    /// The summary for exactly `height`, if one is kept.
    pub fn at(&self, height: u64) -> Option<StoredSummary> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.iter().find(|entry| entry.height == height).cloned()
    }

    pub fn heights(&self) -> Vec<u64> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.iter().map(|entry| entry.height).collect()
    }

    /// One chunk of a kept snapshot, read from its file, followed by its
    /// Merkle proof against the summary's chunk commitment. At most
    /// [`SNAPSHOT_CHUNK_LEN`] bytes of chunk data: the length is chosen by the
    /// peer, and an unclamped request used to copy up to the whole snapshot.
    /// The proof length is derived from the snapshot's own total size, which
    /// the peer already knows from the summary it voted for, so it needs no
    /// framing of its own.
    pub fn read_chunk(
        &self,
        height: u64,
        hash: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ChainError> {
        if len > SNAPSHOT_CHUNK_LEN {
            return Err(ChainError::InternalError(format!(
                "serve chunk: {len} bytes requested, at most {SNAPSHOT_CHUNK_LEN} are served per request"
            )));
        }
        let entry = self
            .at(height)
            .filter(|entry| &entry.hash == hash)
            .ok_or_else(|| {
                ChainError::InternalError(
                    "serve chunk: request does not match a summary this node keeps".into(),
                )
            })?;
        let end = offset
            .checked_add(u64::from(len))
            .filter(|end| *end <= entry.len)
            .ok_or_else(|| ChainError::InternalError("serve chunk: out of range".into()))?;
        if offset % u64::from(SNAPSHOT_CHUNK_LEN) != 0 {
            return Err(ChainError::InternalError(
                "serve chunk: offset is not chunk-aligned".into(),
            ));
        }
        let index = (offset / u64::from(SNAPSHOT_CHUNK_LEN)) as usize;
        if index >= entry.chunk_merkle_leaves.len() {
            return Err(ChainError::InternalError(
                "serve chunk: offset is out of range for this snapshot's chunk commitment".into(),
            ));
        }
        let proof = crate::chain::state_sync::chunk_proof(&entry.chunk_merkle_leaves, index);
        // Read the whole chunk the leaf covers, check it against the leaf this
        // node recorded when it built the file, then cut it to what was asked.
        // A damaged file otherwise gets served until a peer's own proof check
        // rejects it, once per requester, for as long as the file is kept.
        let chunk_end = (offset + u64::from(SNAPSHOT_CHUNK_LEN)).min(entry.len);
        let mut chunk = Self::read_range(&entry.snapshot, offset, chunk_end)?;
        if crate::chain::state_sync::chunk_leaf_hash(&chunk) != entry.chunk_merkle_leaves[index] {
            self.drop_summary(&entry);
            return Err(ChainError::InternalError(format!(
                "serve chunk: the snapshot file for height {height} no longer matches the commitment it was built with; it is no longer offered"
            )));
        }
        chunk.truncate((end - offset) as usize);
        for sibling in &proof {
            chunk.extend_from_slice(sibling);
        }
        Ok(chunk)
    }
}

impl SummaryStore {
    fn read_range(path: &Path, start: u64, end: u64) -> Result<Vec<u8>, ChainError> {
        let mut file = fs::File::open(path).map_err(|e| io_error("open", path, e))?;
        file.seek(SeekFrom::Start(start))
            .map_err(|e| io_error("seek", path, e))?;
        let mut bytes = vec![0u8; (end - start) as usize];
        file.read_exact(&mut bytes)
            .map_err(|e| io_error("read", path, e))?;
        Ok(bytes)
    }

    /// Stop offering `entry` and remove its files. The marker goes first, as in
    /// `prune`, so a kill in between never leaves a summary without a snapshot.
    fn drop_summary(&self, entry: &StoredSummary) {
        {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            entries.retain(|kept| !(kept.height == entry.height && kept.hash == entry.hash));
        }
        let (snapshot_name, meta_name) = names(entry.height);
        let _ = fs::remove_file(self.dir.join(meta_name));
        let _ = fs::remove_file(self.dir.join(snapshot_name));
    }

    /// Check every chunk of the kept snapshot at `height` whose hash is `hash`
    /// against the leaves recorded at build time, and drop it if any chunk
    /// differs or the file cannot be read. Returns whether it was dropped. A
    /// node calls this after peers' copies of the same snapshot all failed
    /// verification, when its own copy may be the damaged one; a summary
    /// that is intact (or not held) is left alone.
    pub fn drop_if_damaged(&self, height: u64, hash: &[u8; 32]) -> bool {
        let Some(entry) = self.at(height).filter(|entry| &entry.hash == hash) else {
            return false;
        };
        let chunk_len = u64::from(SNAPSHOT_CHUNK_LEN);
        let intact = entry
            .chunk_merkle_leaves
            .iter()
            .enumerate()
            .all(|(i, leaf)| {
                let start = i as u64 * chunk_len;
                let end = (start + chunk_len).min(entry.len);
                Self::read_range(&entry.snapshot, start, end)
                    .is_ok_and(|chunk| &crate::chain::state_sync::chunk_leaf_hash(&chunk) == leaf)
            });
        if !intact {
            self.drop_summary(&entry);
        }
        !intact
    }
}

/// A self-consistent summary of `envelope` at `height`, for tests here and in
/// the node crate: the store now refuses summaries whose bytes disagree with
/// their own file, so made-up summary bytes no longer load.
#[doc(hidden)]
pub fn fixture_summary(height: u64, envelope: Vec<u8>, fill: u8) -> BuiltSummary {
    use std::str::FromStr;

    use crate::chain::{
        block::SignedBlock,
        crypto::PrivateKey,
        name::Name,
        producer_schedule::{
            ProducerKey,
            ProducerSchedule,
        },
        protocol_features::ProtocolScheduleCommitment,
    };
    let mut previous = [fill; 32];
    previous[..4].copy_from_slice(&(height as u32 - 1).to_be_bytes());
    let block = SignedBlock::new(
        Id::new(previous),
        Default::default(),
        Name::from_str("pulse").unwrap(),
        Default::default(),
        Default::default(),
        Default::default(),
    );
    let schedule = ProducerSchedule {
        version: 0,
        producers: vec![ProducerKey {
            producer_name: Name::from_str("pulse").unwrap(),
            block_signing_key: PrivateKey::random().get_public_key(),
        }],
    };
    let commitment = ProtocolScheduleCommitment {
        protocol_version: 1,
        activated_schedule_hash: [fill; 32],
    };
    let built = BuiltSummary::new(
        &block,
        &schedule,
        commitment,
        [fill; 32],
        [fill ^ 0x55; 32],
        envelope,
    )
    .expect("fixture summary encodes");
    assert_eq!(built.height, height);
    built
}

fn remove_if_present(path: &Path) -> Result<(), ChainError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove stale file", path, error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built(height: u64, fill: u8, len: usize) -> BuiltSummary {
        let envelope: Vec<u8> = (0..len).map(|i| (i % 251) as u8 ^ fill).collect();
        fixture_summary(height, envelope, fill)
    }

    #[test]
    fn a_summary_is_kept_on_disk_and_found_by_height() {
        let dir = tempfile::tempdir().unwrap();
        let store = SummaryStore::open(dir.path().join("summaries")).unwrap();
        assert!(store.newest_at_or_below(u64::MAX).is_none());
        let summary = built(4096, 1, 1000);
        let id = summary.id.clone();
        let stored = store.register(summary).unwrap();
        assert_eq!(stored.height, 4096);
        assert_eq!(store.at(4096).unwrap().id, id);
        assert!(
            store.at(4097).is_none(),
            "only the aligned height is offered"
        );
        assert_eq!(store.newest_at_or_below(5000).unwrap().height, 4096);
        assert!(
            store.newest_at_or_below(4095).is_none(),
            "nothing older to offer"
        );
    }

    #[test]
    fn only_the_newest_two_are_kept_and_the_older_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        let store = SummaryStore::open(&path).unwrap();
        for (height, fill) in [(100u64, 1u8), (200, 2), (300, 3)] {
            store.register(built(height, fill, 500)).unwrap();
        }
        assert_eq!(store.heights(), vec![200, 300]);
        assert!(!path.join("100.snapshot").exists());
        assert!(!path.join("100.summary").exists());
        assert!(path.join("200.snapshot").exists() && path.join("300.summary").exists());
        // An older one is still offered while a newer one is not yet old enough.
        assert_eq!(store.newest_at_or_below(299).unwrap().height, 200);
    }

    #[test]
    fn a_restart_takes_up_what_was_kept_and_drops_half_written_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        let kept = {
            let store = SummaryStore::open(&path).unwrap();
            store.register(built(100, 1, 700)).unwrap();
            store.register(built(200, 2, 700)).unwrap()
        };
        // A kill part-way through writing the next one.
        fs::write(path.join("300.snapshot.tmp"), b"half").unwrap();
        // And a pair that is not whole: the summary file without its snapshot.
        fs::write(
            path.join("999.summary"),
            serde_json::to_vec(&Meta {
                height: 999,
                id: hex::encode([9u8; 32]),
                summary: hex::encode([9u8; 4]),
                hash: hex::encode([9u8; 32]),
                len: 10,
                chunk_merkle_leaves: vec![],
            })
            .unwrap(),
        )
        .unwrap();
        // A kill after the snapshot rename but before the summary rename.
        fs::write(path.join("400.snapshot"), b"orphan snapshot").unwrap();
        let reopened = SummaryStore::open(&path).unwrap();
        assert_eq!(reopened.heights(), vec![100, 200]);
        assert!(!path.join("300.snapshot.tmp").exists());
        assert!(!path.join("400.snapshot").exists());
        assert!(!path.join("999.summary").exists());
        assert_eq!(reopened.at(200).unwrap().bytes, kept.bytes);
    }

    #[test]
    fn a_chunk_is_read_from_the_file_and_the_request_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let store = SummaryStore::open(dir.path().join("summaries")).unwrap();
        let summary = built(100, 7, 3 * SNAPSHOT_CHUNK_LEN as usize);
        let envelope = summary.envelope.clone();
        let leaves = summary.chunk_merkle_leaves.clone();
        let root = summary.chunk_merkle_root;
        let stored = store.register(summary).unwrap();
        let chunk = SNAPSHOT_CHUNK_LEN;

        // Every chunk-aligned request returns the chunk's bytes followed by a
        // proof that verifies against the summary's own committed root.
        for index in 0..3u64 {
            let offset = index * u64::from(chunk);
            let response = store.read_chunk(100, &stored.hash, offset, chunk).unwrap();
            let (served_chunk, proof_bytes) = response.split_at(chunk as usize);
            assert_eq!(
                served_chunk,
                &envelope[offset as usize..offset as usize + chunk as usize]
            );
            let proof: Vec<[u8; 32]> = proof_bytes
                .chunks_exact(32)
                .map(|s| s.try_into().unwrap())
                .collect();
            assert!(crate::chain::state_sync::verify_chunk_proof(
                served_chunk,
                index,
                leaves.len() as u64,
                &proof,
                &root,
            ));
        }

        // The last bytes, exactly to the end, and one past it. Not
        // chunk-aligned (this snapshot is an exact multiple of the chunk
        // length), so it refuses before even reaching the length check.
        let len = envelope.len() as u64;
        assert!(store.read_chunk(100, &stored.hash, len - 10, 10).is_err());
        assert!(store.read_chunk(100, &stored.hash, len - 10, 11).is_err());
        // A chunk-misaligned offset, more than a chunk, the wrong hash, and a
        // height that is not kept are all refused.
        assert!(
            store
                .read_chunk(100, &stored.hash, u64::from(chunk) + 5, 100)
                .is_err()
        );
        assert!(store.read_chunk(100, &stored.hash, 0, chunk + 1).is_err());
        assert!(store.read_chunk(100, &stored.hash, 0, u32::MAX).is_err());
        assert!(store.read_chunk(100, &[0u8; 32], 0, 10).is_err());
        assert!(store.read_chunk(101, &stored.hash, 0, 10).is_err());
        assert!(store.read_chunk(100, &stored.hash, u64::MAX, 10).is_err());
    }

    #[test]
    fn a_chunk_is_read_with_the_exact_shorter_final_chunk_and_an_exact_proof() {
        let dir = tempfile::tempdir().unwrap();
        let store = SummaryStore::open(dir.path().join("summaries")).unwrap();
        // Not a multiple of the chunk length: the last chunk is short.
        let total_len = 2 * SNAPSHOT_CHUNK_LEN as usize + 777;
        let summary = built(100, 3, total_len);
        let envelope = summary.envelope.clone();
        let root = summary.chunk_merkle_root;
        let leaf_count = summary.chunk_merkle_leaves.len() as u64;
        assert_eq!(leaf_count, 3);
        let stored = store.register(summary).unwrap();
        let offset = 2 * u64::from(SNAPSHOT_CHUNK_LEN);
        let response = store.read_chunk(100, &stored.hash, offset, 777).unwrap();
        let (served_chunk, proof_bytes) = response.split_at(777);
        assert_eq!(served_chunk, &envelope[offset as usize..]);
        let proof: Vec<[u8; 32]> = proof_bytes
            .chunks_exact(32)
            .map(|s| s.try_into().unwrap())
            .collect();
        assert!(crate::chain::state_sync::verify_chunk_proof(
            served_chunk,
            2,
            leaf_count,
            &proof,
            &root,
        ));
        // A full chunk length at the final, short chunk's offset is refused:
        // it would read past the end of the file.
        assert!(
            store
                .read_chunk(100, &stored.hash, offset, SNAPSHOT_CHUNK_LEN)
                .is_err()
        );
    }

    fn damage_byte(path: &Path, at: u64) {
        let mut bytes = fs::read(path).unwrap();
        bytes[at as usize] ^= 0xff;
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn a_damaged_snapshot_file_is_dropped_the_first_time_it_is_served() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        let store = SummaryStore::open(&path).unwrap();
        let chunk = u64::from(SNAPSHOT_CHUNK_LEN);
        let stored = store
            .register(built(100, 3, 2 * SNAPSHOT_CHUNK_LEN as usize + 50))
            .unwrap();
        damage_byte(&path.join("100.snapshot"), chunk + 7);

        assert!(
            store
                .read_chunk(100, &stored.hash, 0, SNAPSHOT_CHUNK_LEN)
                .is_ok(),
            "an undamaged chunk is still served"
        );
        let error = store
            .read_chunk(100, &stored.hash, chunk, SNAPSHOT_CHUNK_LEN)
            .unwrap_err();
        assert!(error.to_string().contains("no longer offered"), "{error}");

        assert!(store.at(100).is_none(), "no longer offered to peers");
        assert!(!path.join("100.snapshot").exists() && !path.join("100.summary").exists());
        assert!(SummaryStore::open(&path).unwrap().heights().is_empty());
    }

    #[test]
    fn a_partial_chunk_read_of_a_damaged_chunk_is_also_caught() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        let store = SummaryStore::open(&path).unwrap();
        let stored = store.register(built(100, 3, 1000)).unwrap();
        // Damage lies past the bytes requested; the chunk as a whole is bad.
        damage_byte(&path.join("100.snapshot"), 900);
        assert!(store.read_chunk(100, &stored.hash, 0, 10).is_err());
        assert!(store.at(100).is_none());
    }

    #[test]
    fn drop_if_damaged_removes_only_a_damaged_matching_summary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        let store = SummaryStore::open(&path).unwrap();
        let a = store.register(built(100, 1, 1000)).unwrap();
        let b = store.register(built(200, 2, 1000)).unwrap();

        assert!(!store.drop_if_damaged(100, &a.hash), "intact stays");
        assert!(!store.drop_if_damaged(300, &a.hash), "not held");

        damage_byte(&path.join("100.snapshot"), 5);
        assert!(
            !store.drop_if_damaged(100, &[9u8; 32]),
            "a different snapshot's hash does not condemn this one"
        );
        assert!(store.at(100).is_some());
        assert!(store.drop_if_damaged(100, &a.hash));
        assert!(store.at(100).is_none());
        assert!(store.at(200).is_some_and(|kept| kept.hash == b.hash));
        assert!(!path.join("100.snapshot").exists());
    }

    #[test]
    fn an_old_format_summary_is_deleted_at_open_and_left_no_orphan_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        fs::create_dir_all(&path).unwrap();
        // What the previous release left: a summary with the older magic and no
        // chunk leaves, beside its snapshot.
        let meta = Meta {
            height: 4096,
            id: hex::encode([1u8; 32]),
            summary: hex::encode(b"PVMSUM02 and whatever followed"),
            hash: hex::encode([2u8; 32]),
            len: 10,
            chunk_merkle_leaves: Vec::new(),
        };
        fs::write(
            path.join("4096.summary"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        fs::write(path.join("4096.snapshot"), [0u8; 10]).unwrap();

        let store = SummaryStore::open(&path).unwrap();

        assert!(store.heights().is_empty());
        assert!(!path.join("4096.summary").exists() && !path.join("4096.snapshot").exists());
    }

    /// Change one hex digit of a field of a kept `.summary` file, keeping it
    /// valid JSON and valid hex: the damage `load` alone does not see.
    fn damage_meta(path: &Path, field: &str) {
        let mut meta: Meta = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let flip = |hex: &mut String| {
            let at = hex.len() - 3;
            let digit = if &hex[at..at + 1] == "0" { "1" } else { "0" };
            hex.replace_range(at..at + 1, digit);
        };
        match field {
            "summary" => flip(&mut meta.summary),
            "id" => flip(&mut meta.id),
            "hash" => flip(&mut meta.hash),
            "leaf" => flip(&mut meta.chunk_merkle_leaves[0]),
            other => panic!("no field {other}"),
        }
        fs::write(path, serde_json::to_vec(&meta).unwrap()).unwrap();
    }

    // Rehearsal: a damaged `.summary` file that no peer had asked a chunk of
    // stayed kept and offered. It must be dropped the next time it would be
    // offered, with an older intact one offered instead, and at a restart.
    #[test]
    fn a_damaged_summary_file_is_dropped_when_offered_and_at_restart() {
        for field in ["summary", "id", "hash", "leaf"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("summaries");
            let store = SummaryStore::open(&path).unwrap();
            store.register(built(100, 1, 1000)).unwrap();
            store.register(built(200, 2, 1000)).unwrap();
            assert_eq!(
                store.offer_newest_at_or_below(u64::MAX).unwrap().height,
                200
            );
            damage_meta(&path.join("200.summary"), field);

            assert_eq!(
                store.offer_newest_at_or_below(u64::MAX).unwrap().height,
                100,
                "{field}: the damaged one is skipped"
            );
            assert!(store.offer_at(200).is_none(), "{field}");
            assert_eq!(store.heights(), vec![100], "{field}");
            assert!(
                !path.join("200.summary").exists() && !path.join("200.snapshot").exists(),
                "{field}: dropped the way a damaged chunk drops it"
            );
            assert!(
                store.offer_at(100).is_some(),
                "{field}: the intact one stays"
            );

            // The same damage found at a restart, before anything is offered.
            let store = SummaryStore::open(&path).unwrap();
            store.register(built(300, 3, 1000)).unwrap();
            damage_meta(&path.join("300.summary"), field);
            drop(store);
            let reopened = SummaryStore::open(&path).unwrap();
            assert_eq!(reopened.heights(), vec![100], "{field}");
            assert!(!path.join("300.snapshot").exists(), "{field}");
        }
    }

    // A damaged chunk cannot be seen without reading the snapshot, which an
    // offer does not do: it is still offered, and dropped the first time the
    // chunk is served (see `a_damaged_snapshot_file_is_dropped_the_first_time_it_is_served`).
    #[test]
    fn a_damaged_chunk_is_caught_when_served_not_when_offered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("summaries");
        let store = SummaryStore::open(&path).unwrap();
        let stored = store.register(built(100, 3, 1000)).unwrap();
        damage_byte(&path.join("100.snapshot"), 10);

        assert!(store.offer_at(100).is_some());
        assert!(store.read_chunk(100, &stored.hash, 0, 10).is_err());
        assert!(store.offer_at(100).is_none());
        assert!(store.offer_newest_at_or_below(u64::MAX).is_none());
    }
}
