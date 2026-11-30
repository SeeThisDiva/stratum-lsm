//! # stratum-lsm: LSM-tree Storage Engine (Phase 8)
//!
//! An LSM-tree key-value storage engine built from scratch using only the Rust standard library.
//! Enforces `#![forbid(unsafe_code)]` across the entire crate.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Pure Rust Bloom filter for SSTable point-lookup pruning.
pub mod bloom;
/// Pure Rust Castagnoli CRC32C implementation.
pub mod crc32c;
/// Unified LSM-tree storage engine, newest-first read path, and k-way merging iterators.
pub mod engine;
/// Error types for storage operations and safety guardrails.
pub mod error;
/// Deterministic environment-configured failpoints for process-kill crash fuzzing.
pub mod failpoint;
/// Storage I/O abstraction (`Fs`, `FsFile`), `RealFs`, and simulated-disk `SimFs`.
pub mod fs;
/// Atomic Manifest management, SSTable flush coordination, and startup orphan cleanup.
pub mod manifest;
/// In-memory sorted memtable and range iterators.
pub mod memtable;
/// Deterministic PRNG, reference oracle, and 6-invariant crash-durability verifier.
pub mod oracle;
/// Sandboxed scratch directory and child process management.
pub mod safety;
/// Immutable on-disk Sorted String Table (SSTable) writer, reader, and block index.
pub mod sstable;
/// Write-Ahead Log writer, reader, rotation, and crash recovery.
pub mod wal;

pub use bloom::{
    bloom_hash_pair, BloomFilter, BLOOM_HEADER_SIZE, BLOOM_MAGIC, BLOOM_VERSION,
    DEFAULT_BITS_PER_KEY,
};
pub use crc32c::{crc32c, crc32c_update, Crc32cHasher};
pub use engine::{
    CompactionOptions, EngineOpenSummary, LsmEngine, MergeEntryIter, MergeScanIter,
    ReadStatsSnapshot,
};
pub use error::{SafetyError, StorageError};
pub use failpoint::{
    check_failpoint, is_failpoint_armed, ALL_FAILPOINTS, ENV_FAILPOINT_HIT, ENV_FAILPOINT_NAME,
};
pub use fs::{
    CountingFs, Fs, FsFile, IoTelemetrySnapshot, OpenOptionsSpec, RealFs, SimCrashReport, SimFs,
    SimFsOmitSync, SimFsStats,
};
pub use manifest::{
    flush_memtable_atomic, CompactionSummary, Manifest, OrphanCleanupSummary, DEFAULT_NUM_LEVELS,
    MANIFEST_FILE_NAME, MANIFEST_MAGIC, MANIFEST_TEMP_FILE_NAME, MANIFEST_VERSION,
};
pub use memtable::{
    Memtable, MemtableEntry, MemtableScanIter, ValueKind, DEFAULT_FLUSH_THRESHOLD,
    ESTIMATED_ENTRY_OVERHEAD, MAX_KEY_SIZE, MAX_VALUE_SIZE,
};
pub use oracle::{
    hex_decode, hex_encode, verify_invariants, verify_recovery_idempotency,
    verify_simfs_recovery_idempotency, InFlightOp, ReferenceOracle, XorShift64,
};
pub use safety::{
    spawn_child_with_retry, sync_directory, ChildProcessGuard, ScratchDir,
    DEFAULT_MAX_SCRATCH_BYTES, SENTINEL_FILE_NAME,
};
pub use sstable::{
    parse_sst_table_id, sst_file_name, sst_temp_file_name, BlockIndexEntry, SstableFooter,
    SstableLookupOutcome, SstableMeta, SstableReader, SstableWriter, DEFAULT_BLOCK_SIZE,
    SSTABLE_FOOTER_SIZE, SSTABLE_MAGIC,
};
pub use wal::{
    encode_wal_record_into, parse_wal_segment_number, wal_file_name, WalReadResult, WalReader,
    WalRecord, WalRecordKind, WalRecovery, WalRecoverySummary, WalSyncPolicy, WalWriter,
    WAL_RECORD_HEADER_SIZE,
};
