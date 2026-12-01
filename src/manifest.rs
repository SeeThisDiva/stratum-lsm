//! Atomic Manifest management, SSTable flush coordination, and startup orphan cleanup.
//!
//! Enforces the durability rules in the durability specification–§7 and `docs/DURABILITY.md` §4:
//! - Lists live SSTables per compaction level (`L0..=L6`), `last_seq`, `next_table_id`, and `active_wal_segment`.
//! - Persisted atomically via the Safe File Replacement Pattern:
//!   write `MANIFEST.tmp` -> `sync_all()` -> `rename` over `MANIFEST` -> `sync_directory()`.
//! - Whole-file Castagnoli CRC32C checksum over the manifest payload.
//! - Startup orphan sweep removes uncommitted `*.tmp` files, unreferenced `.sst` files,
//!   and obsolete `.wal` segments (`< active_wal_segment`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::crc32c::crc32c;
use crate::error::{SafetyError, StorageError};
use crate::failpoint::check_failpoint;
use crate::fs::OpenOptionsSpec;
use crate::memtable::{Memtable, MAX_KEY_SIZE};
use crate::safety::{ScratchDir, SENTINEL_FILE_NAME};
use crate::sstable::{parse_sst_table_id, SstableMeta, SstableWriter};
use crate::wal::{parse_wal_segment_number, wal_file_name, WalWriter};

/// Canonical filename for the active database manifest.
pub const MANIFEST_FILE_NAME: &str = "MANIFEST";

/// Temporary filename used during atomic manifest updates.
pub const MANIFEST_TEMP_FILE_NAME: &str = "MANIFEST.tmp";

/// Magic number for the manifest header (`"MNF1"` = `0x4D4E_4631`).
pub const MANIFEST_MAGIC: u32 = 0x4D4E_4631;

/// Current binary format version for the manifest.
pub const MANIFEST_VERSION: u32 = 1;

/// Default number of LSM compaction levels (`L0` through `L6`).
pub const DEFAULT_NUM_LEVELS: usize = 7;

/// Summary of orphan files cleaned up during startup recovery.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OrphanCleanupSummary {
    /// Temporary files (`*.tmp`) removed.
    pub temp_files_removed: Vec<PathBuf>,
    /// Unreferenced `.sst` files removed.
    pub orphan_ssts_removed: Vec<PathBuf>,
    /// Obsolete `.wal` segment files (`< active_wal_segment`) removed.
    pub obsolete_wals_removed: Vec<PathBuf>,
}

impl OrphanCleanupSummary {
    /// Returns the total count of orphan/obsolete files unlinked.
    pub fn total_removed(&self) -> usize {
        self.temp_files_removed.len()
            + self.orphan_ssts_removed.len()
            + self.obsolete_wals_removed.len()
    }
}

/// Telemetry summary returned after completing a compaction cycle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompactionSummary {
    /// Level being compacted from (e.g. 0).
    pub level_from: usize,
    /// Level being compacted to (e.g. 1).
    pub level_to: usize,
    /// Input SSTable IDs from both source and target levels.
    pub input_tables: Vec<u64>,
    /// Newly produced output SSTable IDs.
    pub output_tables: Vec<u64>,
    /// Total bytes of input SSTables.
    pub input_bytes: u64,
    /// Total bytes of output SSTables.
    pub output_bytes: u64,
    /// Count of older overwritten keys dropped during multi-way merge.
    pub keys_dropped: usize,
    /// Count of deletion tombstones dropped according to bottommost purging rules.
    pub tombstones_dropped: usize,
}

/// Persistent metadata catalog tracking live SSTables per level, sequence numbers, and active WAL segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Highest sequence number durable in flushed SSTables.
    pub last_seq: u64,
    /// Next SSTable ID to allocate on flush or compaction.
    pub next_table_id: u64,
    /// Minimum active WAL segment number containing unflushed mutations.
    pub active_wal_segment: u64,
    /// Live SSTable metadata organized by level (`levels[0]` is L0, etc.).
    pub levels: Vec<Vec<SstableMeta>>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self::new()
    }
}

impl Manifest {
    /// Creates a new empty `Manifest` with `DEFAULT_NUM_LEVELS` levels.
    pub fn new() -> Self {
        Self {
            last_seq: 0,
            next_table_id: 1,
            active_wal_segment: 1,
            levels: (0..DEFAULT_NUM_LEVELS).map(|_| Vec::new()).collect(),
        }
    }

    /// Returns the set of all currently live SSTable IDs across all levels.
    pub fn live_table_ids(&self) -> BTreeSet<u64> {
        let mut ids = BTreeSet::new();
        for level in &self.levels {
            for meta in level {
                ids.insert(meta.table_id);
            }
        }
        ids
    }

    /// Returns the total number of live SSTables across all levels.
    pub fn total_tables(&self) -> usize {
        self.levels.iter().map(|lvl| lvl.len()).sum()
    }

    /// Encodes the manifest into its binary representation with a trailing CRC32C checksum.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
        buf.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.last_seq.to_le_bytes());
        buf.extend_from_slice(&self.next_table_id.to_le_bytes());
        buf.extend_from_slice(&self.active_wal_segment.to_le_bytes());
        buf.extend_from_slice(&(self.levels.len() as u32).to_le_bytes());

        for (lvl_idx, tables) in self.levels.iter().enumerate() {
            buf.extend_from_slice(&(lvl_idx as u32).to_le_bytes());
            buf.extend_from_slice(&(tables.len() as u32).to_le_bytes());
            for meta in tables {
                buf.extend_from_slice(&meta.table_id.to_le_bytes());
                buf.extend_from_slice(&meta.level.to_le_bytes());
                buf.extend_from_slice(&meta.file_size.to_le_bytes());
                buf.extend_from_slice(&meta.entry_count.to_le_bytes());
                buf.extend_from_slice(&meta.min_seq.to_le_bytes());
                buf.extend_from_slice(&meta.max_seq.to_le_bytes());
                buf.extend_from_slice(&(meta.min_key.len() as u32).to_le_bytes());
                buf.extend_from_slice(&meta.min_key);
                buf.extend_from_slice(&(meta.max_key.len() as u32).to_le_bytes());
                buf.extend_from_slice(&meta.max_key);
            }
        }

        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Decodes and verifies a manifest byte slice.
    pub fn decode(data: &[u8]) -> Result<Self, StorageError> {
        // Minimum size: magic(4) + version(4) + last_seq(8) + next_table_id(8) + active_wal(8) + num_levels(4) + crc(4) = 40 bytes
        if data.len() < 40 {
            return Err(StorageError::ManifestCorrupted {
                reason: format!("Manifest too short: {} bytes (< 40)", data.len()),
            });
        }

        let crc_pos = data.len() - 4;
        let stored_crc = u32::from_le_bytes(data[crc_pos..].try_into().expect("4 bytes"));
        let computed_crc = crc32c(&data[..crc_pos]);
        if stored_crc != computed_crc {
            return Err(StorageError::CrcMismatch {
                offset: crc_pos as u64,
                expected: stored_crc,
                actual: computed_crc,
            });
        }

        let magic = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
        if magic != MANIFEST_MAGIC {
            return Err(StorageError::ManifestCorrupted {
                reason: format!(
                    "Invalid Manifest magic: expected 0x{:08X}, got 0x{:08X}",
                    MANIFEST_MAGIC, magic
                ),
            });
        }

        let version = u32::from_le_bytes(data[4..8].try_into().expect("4 bytes"));
        if version != MANIFEST_VERSION {
            return Err(StorageError::ManifestCorrupted {
                reason: format!("Unsupported Manifest version: {}", version),
            });
        }

        let last_seq = u64::from_le_bytes(data[8..16].try_into().expect("8 bytes"));
        let next_table_id = u64::from_le_bytes(data[16..24].try_into().expect("8 bytes"));
        let active_wal_segment = u64::from_le_bytes(data[24..32].try_into().expect("8 bytes"));
        let num_levels = u32::from_le_bytes(data[32..36].try_into().expect("4 bytes")) as usize;

        if num_levels == 0 || num_levels > 64 {
            return Err(StorageError::ManifestCorrupted {
                reason: format!("Invalid number of levels in Manifest: {}", num_levels),
            });
        }

        let mut cursor = 36usize;
        let mut levels = Vec::with_capacity(num_levels);

        for expected_lvl in 0..num_levels {
            if cursor + 8 > crc_pos {
                return Err(StorageError::ManifestCorrupted {
                    reason: "Truncated level header in Manifest".to_string(),
                });
            }
            let lvl_idx =
                u32::from_le_bytes(data[cursor..cursor + 4].try_into().expect("4 bytes")) as usize;
            let table_count =
                u32::from_le_bytes(data[cursor + 4..cursor + 8].try_into().expect("4 bytes"))
                    as usize;
            cursor += 8;

            if lvl_idx != expected_lvl {
                return Err(StorageError::ManifestCorrupted {
                    reason: format!(
                        "Level index mismatch in Manifest: expected {}, got {}",
                        expected_lvl, lvl_idx
                    ),
                });
            }

            // Minimum encoded size per SstableMeta: 48 fixed bytes before min_key + 4 bytes for max_key_len = 52 bytes
            const MIN_SST_META_ENCODED_SIZE: usize = 52;
            let max_possible_tables = crc_pos.saturating_sub(cursor) / MIN_SST_META_ENCODED_SIZE;
            if table_count > max_possible_tables {
                return Err(StorageError::ManifestCorrupted {
                    reason: format!(
                        "Level {} table_count {} exceeds maximum possible ({}) for remaining bytes",
                        expected_lvl, table_count, max_possible_tables
                    ),
                });
            }

            let mut tables = Vec::with_capacity(table_count);
            for _ in 0..table_count {
                // Fixed fields before min_key: table_id(8) + level(4) + file_size(8) + entry_count(8) + min_seq(8) + max_seq(8) + min_key_len(4) = 48 bytes
                if cursor + 48 > crc_pos {
                    return Err(StorageError::ManifestCorrupted {
                        reason: "Truncated SSTable metadata in Manifest".to_string(),
                    });
                }
                let table_id =
                    u64::from_le_bytes(data[cursor..cursor + 8].try_into().expect("8 bytes"));
                let level =
                    u32::from_le_bytes(data[cursor + 8..cursor + 12].try_into().expect("4 bytes"));
                let file_size =
                    u64::from_le_bytes(data[cursor + 12..cursor + 20].try_into().expect("8 bytes"));
                let entry_count =
                    u64::from_le_bytes(data[cursor + 20..cursor + 28].try_into().expect("8 bytes"));
                let min_seq =
                    u64::from_le_bytes(data[cursor + 28..cursor + 36].try_into().expect("8 bytes"));
                let max_seq =
                    u64::from_le_bytes(data[cursor + 36..cursor + 44].try_into().expect("8 bytes"));
                let min_klen =
                    u32::from_le_bytes(data[cursor + 44..cursor + 48].try_into().expect("4 bytes"))
                        as usize;
                cursor += 48;

                if min_klen > MAX_KEY_SIZE || cursor + min_klen + 4 > crc_pos {
                    return Err(StorageError::ManifestCorrupted {
                        reason: "Invalid or truncated min_key in Manifest".to_string(),
                    });
                }
                let min_key = data[cursor..cursor + min_klen].to_vec();
                cursor += min_klen;

                let max_klen =
                    u32::from_le_bytes(data[cursor..cursor + 4].try_into().expect("4 bytes"))
                        as usize;
                cursor += 4;
                if max_klen > MAX_KEY_SIZE || cursor + max_klen > crc_pos {
                    return Err(StorageError::ManifestCorrupted {
                        reason: "Invalid or truncated max_key in Manifest".to_string(),
                    });
                }
                let max_key = data[cursor..cursor + max_klen].to_vec();
                cursor += max_klen;

                tables.push(SstableMeta {
                    table_id,
                    level,
                    file_size,
                    entry_count,
                    min_seq,
                    max_seq,
                    min_key,
                    max_key,
                });
            }

            levels.push(tables);
        }

        if cursor != crc_pos {
            return Err(StorageError::ManifestCorrupted {
                reason: "Manifest trailing bytes mismatch".to_string(),
            });
        }

        Ok(Self {
            last_seq,
            next_table_id,
            active_wal_segment,
            levels,
        })
    }

    /// Atomically persists the Manifest to `MANIFEST` inside `scratch` using the
    /// Safe File Replacement Pattern (`MANIFEST.tmp` -> `sync_all` -> `rename` -> `sync_directory`).
    pub fn save(&self, scratch: &ScratchDir) -> Result<(), StorageError> {
        let final_path = scratch.resolve_and_validate(MANIFEST_FILE_NAME)?;
        let temp_path = scratch.resolve_and_validate(MANIFEST_TEMP_FILE_NAME)?;

        let current_usage = scratch.calculate_total_size()?;
        if current_usage >= scratch.quota() {
            return Err(StorageError::Safety(SafetyError::QuotaExceeded {
                current_bytes: current_usage,
                max_bytes: scratch.quota(),
            }));
        }

        let payload = self.encode();
        let fs = scratch.fs();

        let mut file = fs.open_file(
            &temp_path,
            OpenOptionsSpec::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true),
        )?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);

        fs.rename(&temp_path, &final_path)?;

        check_failpoint("manifest_after_rename_before_dir_sync");

        if let Some(parent) = final_path.parent() {
            fs.sync_dir(parent)?;
        }

        Ok(())
    }

    /// Loads and verifies an existing `MANIFEST` file from `scratch`.
    pub fn load(scratch: &ScratchDir) -> Result<Self, StorageError> {
        let final_path = scratch.resolve_and_validate(MANIFEST_FILE_NAME)?;
        let bytes = scratch.fs().read(&final_path)?;
        Self::decode(&bytes)
    }

    /// Loads the existing `MANIFEST` from `scratch` if present, or initializes and saves a new empty `Manifest`.
    pub fn load_or_create(scratch: &ScratchDir) -> Result<Self, StorageError> {
        let final_path = scratch.resolve_and_validate(MANIFEST_FILE_NAME)?;
        if scratch.fs().exists(&final_path) {
            Self::load(scratch)
        } else {
            let manifest = Self::new();
            manifest.save(scratch)?;
            Ok(manifest)
        }
    }

    /// Records a newly flushed L0 SSTable in the manifest, updates sequence and WAL tracking,
    /// and atomically persists the updated manifest to disk.
    pub fn record_flush(
        &mut self,
        sst_meta: SstableMeta,
        new_active_wal_segment: u64,
        scratch: &ScratchDir,
    ) -> Result<(), StorageError> {
        let mut staged = self.clone();
        if staged.levels.is_empty() {
            staged.levels = (0..DEFAULT_NUM_LEVELS).map(|_| Vec::new()).collect();
        }
        if sst_meta.max_seq > staged.last_seq {
            staged.last_seq = sst_meta.max_seq;
        }
        if sst_meta.table_id >= staged.next_table_id {
            staged.next_table_id = sst_meta.table_id + 1;
        }
        if new_active_wal_segment > staged.active_wal_segment {
            staged.active_wal_segment = new_active_wal_segment;
        }
        staged.levels[0].push(sst_meta);
        staged.save(scratch)?;
        *self = staged;
        Ok(())
    }

    /// Atomically applies a compaction result by removing input tables from source and target levels,
    /// inserting newly generated SSTables into the target level (keeping non-L0 levels sorted by `min_key`),
    /// advancing sequence and table ID watermarks, and committing the update via the
    /// Safe File Replacement Pattern (`MANIFEST.tmp` -> `sync_all` -> `rename` -> `sync_directory`).
    pub fn apply_compaction(
        &mut self,
        source_level: usize,
        target_level: usize,
        input_table_ids: &[u64],
        new_tables: Vec<SstableMeta>,
        scratch: &ScratchDir,
    ) -> Result<CompactionSummary, StorageError> {
        let mut staged = self.clone();
        let input_set: BTreeSet<u64> = input_table_ids.iter().copied().collect();
        let mut input_bytes = 0u64;

        while staged.levels.len() <= target_level || staged.levels.len() <= source_level {
            staged.levels.push(Vec::new());
        }

        for lvl_idx in 0..staged.levels.len() {
            if lvl_idx == source_level || lvl_idx == target_level {
                staged.levels[lvl_idx].retain(|meta| {
                    if input_set.contains(&meta.table_id) {
                        input_bytes += meta.file_size;
                        false
                    } else {
                        true
                    }
                });
            }
        }

        let output_bytes: u64 = new_tables.iter().map(|m| m.file_size).sum();
        let output_tables: Vec<u64> = new_tables.iter().map(|m| m.table_id).collect();

        // Advance next_table_id and last_seq
        for meta in &new_tables {
            if meta.table_id >= staged.next_table_id {
                staged.next_table_id = meta.table_id + 1;
            }
            if meta.max_seq > staged.last_seq {
                staged.last_seq = meta.max_seq;
            }
        }

        staged.levels[target_level].extend(new_tables);
        if target_level > 0 {
            staged.levels[target_level].sort_by(|a, b| a.min_key.cmp(&b.min_key));
        }

        // Safe File Replacement Pattern: MANIFEST.tmp -> sync_all -> rename -> dir sync
        staged.save(scratch)?;
        *self = staged;

        Ok(CompactionSummary {
            level_from: source_level,
            level_to: target_level,
            input_tables: input_table_ids.to_vec(),
            output_tables,
            input_bytes,
            output_bytes,
            keys_dropped: 0,
            tombstones_dropped: 0,
        })
    }

    /// Sweeps `scratch` to remove any orphan files left behind by an interrupted flush or compaction:
    /// 1. Any file ending with `.tmp` (e.g. `MANIFEST.tmp`, `000001.sst.tmp`).
    /// 2. Any `.sst` file whose `table_id` is not registered in `self.live_table_ids()`.
    /// 3. Any `.wal` file whose segment number is strictly `< self.active_wal_segment`.
    pub fn cleanup_orphans(
        &self,
        scratch: &ScratchDir,
    ) -> Result<OrphanCleanupSummary, StorageError> {
        scratch.verify_sentinel()?;
        let fs = scratch.fs();
        let live_ids = self.live_table_ids();
        let mut summary = OrphanCleanupSummary::default();

        for path in fs.read_dir(scratch.root())? {
            if !fs.is_file(&path) {
                continue;
            }
            let file_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(name) => name,
                None => continue,
            };

            // Never touch the sentinel file or the active MANIFEST
            if file_name == SENTINEL_FILE_NAME || file_name == MANIFEST_FILE_NAME {
                continue;
            }

            if file_name.ends_with(".tmp") {
                fs.remove_file(&path)?;
                summary.temp_files_removed.push(path);
                continue;
            }

            if let Some(table_id) = parse_sst_table_id(&path) {
                if !live_ids.contains(&table_id) {
                    fs.remove_file(&path)?;
                    summary.orphan_ssts_removed.push(path);
                }
                continue;
            }

            if let Some(seg_num) = parse_wal_segment_number(&path) {
                if seg_num < self.active_wal_segment {
                    fs.remove_file(&path)?;
                    summary.obsolete_wals_removed.push(path);
                }
            }
        }

        if summary.total_removed() > 0 {
            fs.sync_dir(scratch.root())?;
        }

        Ok(summary)
    }
}

/// Flushes an in-memory `Memtable` to a new Level-0 SSTable, rotates the `WalWriter`,
/// atomically commits the updated `Manifest`, deletes the obsolete WAL segment, and clears the `Memtable`.
///
/// Crash-atomicity guarantee:
/// - If a crash happens before `Manifest::record_flush` completes its atomic rename, the old `MANIFEST`
///   and old WAL file remain intact; on restart, `cleanup_orphans` removes the unreferenced `.sst` / `.tmp`
///   and WAL recovery replays all mutations.
/// - If a crash happens after `Manifest::record_flush` renames `MANIFEST`, the new `.sst` is live in L0
///   and `active_wal_segment` points to the new WAL; on restart, `cleanup_orphans` removes the old WAL if
///   it had not yet been unlinked.
pub fn flush_memtable_atomic(
    memtable: &mut Memtable,
    wal_writer: &mut WalWriter,
    manifest: &mut Manifest,
    scratch: &ScratchDir,
) -> Result<Option<SstableMeta>, StorageError> {
    flush_memtable_atomic_with_id(memtable, wal_writer, manifest, scratch, None)
}

pub(crate) fn flush_memtable_atomic_with_id(
    memtable: &mut Memtable,
    wal_writer: &mut WalWriter,
    manifest: &mut Manifest,
    scratch: &ScratchDir,
    explicit_table_id: Option<u64>,
) -> Result<Option<SstableMeta>, StorageError> {
    if memtable.is_empty() {
        return Ok(None);
    }

    let table_id = explicit_table_id.unwrap_or(manifest.next_table_id);
    let old_manifest_wal_seg = manifest.active_wal_segment;
    let current_wal_seg = wal_writer.segment_num();
    let next_wal_segment = old_manifest_wal_seg.max(current_wal_seg) + 1;

    // Step 1: Write immutable SSTable via safe replacement pattern (<id>.sst.tmp -> sync -> rename -> dir sync)
    let sst_meta = SstableWriter::write_from_memtable(memtable, table_id, 0, scratch)?;

    check_failpoint("after_sstable_before_manifest");

    // Step 2: Rotate WAL to the new segment before committing the manifest
    wal_writer.rotate(wal_file_name(next_wal_segment))?;

    // Step 3: Commit updated Manifest via safe replacement pattern (MANIFEST.tmp -> sync -> rename -> dir sync)
    manifest.record_flush(sst_meta.clone(), next_wal_segment, scratch)?;

    // Step 4: Now that the Manifest is durable on disk, remove all obsolete flushed WAL segments
    let start_seg = old_manifest_wal_seg.min(current_wal_seg);
    let mut removed_any = false;
    for seg in start_seg..next_wal_segment {
        let old_wal_name = wal_file_name(seg);
        let old_wal_path = scratch.resolve_and_validate(&old_wal_name)?;
        if scratch.fs().exists(&old_wal_path) {
            scratch.fs().remove_file(&old_wal_path)?;
            removed_any = true;
        }
    }
    if removed_any {
        scratch.fs().sync_dir(scratch.root())?;
    }

    // Step 5: Clear in-memory Memtable while preserving next_seq and flush_threshold
    memtable.clear();

    Ok(Some(sst_meta))
}
