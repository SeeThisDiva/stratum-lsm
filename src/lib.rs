//! # stratum-lsm
//!
//! A crash-durable LSM-tree key-value storage engine built from scratch using
//! strictly the Rust standard library (`#![forbid(unsafe_code)]`, zero external crates).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bloom;
mod crc32c;
mod engine;
mod error;
mod failpoint;
mod fs;
mod manifest;
mod memtable;
mod oracle;
mod safety;
mod sstable;
mod wal;

pub use engine::{
    CompactionOptions, EngineOpenSummary, LsmEngine, MergeScanIter, ReadStatsSnapshot,
};
pub use error::{SafetyError, StorageError};
pub use safety::ScratchDir;
pub use sstable::SstableMeta;
pub use wal::WalSyncPolicy;

/// Internal storage components, simulated filesystem (`SimFs`), reference oracle,
/// failpoint controls, and benchmark telemetry exposed for integration tests and
/// fuzzing/benchmark binaries.
#[doc(hidden)]
pub mod testing {
    pub use crate::bloom::{
        bloom_hash_pair, BloomFilter, BLOOM_HEADER_SIZE, BLOOM_MAGIC, BLOOM_VERSION,
        DEFAULT_BITS_PER_KEY,
    };
    pub use crate::crc32c::{
        crc32c, crc32c_update, Crc32cHasher, CASTAGNOLI_POLYNOMIAL_REFLECTED, CRC32C_TABLE,
    };
    pub use crate::engine::MergeEntryIter;
    pub use crate::failpoint::{
        check_failpoint, is_failpoint_armed, ALL_FAILPOINTS, ENV_FAILPOINT_HIT, ENV_FAILPOINT_NAME,
    };
    pub use crate::fs::{
        CountingFs, Fs, FsFile, IoTelemetrySnapshot, OpenOptionsSpec, RealFs, SimCrashReport,
        SimFs, SimFsOmitSync, SimFsStats,
    };
    pub use crate::manifest::{
        flush_memtable_atomic, CompactionSummary, Manifest, OrphanCleanupSummary,
        DEFAULT_NUM_LEVELS, MANIFEST_FILE_NAME, MANIFEST_MAGIC, MANIFEST_TEMP_FILE_NAME,
        MANIFEST_VERSION,
    };
    pub use crate::memtable::{
        Memtable, MemtableEntry, MemtableScanIter, ValueKind, DEFAULT_FLUSH_THRESHOLD,
        ESTIMATED_ENTRY_OVERHEAD, MAX_KEY_SIZE, MAX_VALUE_SIZE,
    };
    pub use crate::oracle::{
        hex_decode, hex_encode, verify_invariants, verify_recovery_idempotency,
        verify_simfs_recovery_idempotency, InFlightOp, ReferenceOracle, XorShift64,
    };
    pub use crate::safety::{
        spawn_child_with_retry, sync_directory, ChildProcessGuard, DEFAULT_MAX_SCRATCH_BYTES,
        SENTINEL_FILE_NAME,
    };
    pub use crate::sstable::{
        parse_sst_table_id, sst_file_name, sst_temp_file_name, BlockIndexEntry, SstableFooter,
        SstableLookupOutcome, SstableReader, SstableWriter, DEFAULT_BLOCK_SIZE,
        SSTABLE_FOOTER_SIZE, SSTABLE_MAGIC,
    };
    pub use crate::wal::{
        encode_wal_record_into, parse_wal_segment_number, wal_file_name, WalReadResult, WalReader,
        WalRecord, WalRecordKind, WalRecovery, WalRecoverySummary, WalWriter,
        WAL_RECORD_HEADER_SIZE,
    };
}
