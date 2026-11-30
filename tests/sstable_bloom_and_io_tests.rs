//! Comprehensive SSTable & Engine Bloom filter + Read I/O telemetry test suite.
//!
//! Validates:
//! 1. Flushed L0 and compacted L1/L2 SSTables automatically embed decoded `BloomFilter`
//!    with `num_hashes == 7` (`DEFAULT_BITS_PER_KEY = 10`).
//! 2. Tombstone-in-Bloom correctness: tombstones inserted into Bloom filter, shadowing
//!    older SSTables without resurrecting deleted keys.
//! 3. Head-to-head Read I/O Saved & Empirical FPR benchmark:
//!    - 8 SSTables across L0/L1/L2 with 4,000 keys total.
//!    - 10,000 missing key queries with Bloom disabled: reads ~70,000–80,000 blocks (> 200 MiB).
//!    - 10,000 missing key queries with Bloom enabled: block reads reduced by > 98.5%.
//!    - 0 false negatives across all 4,000 existing keys.
//! 4. Robust detection of corrupted Bloom block headers and CRCs on `SstableReader::open`.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::bloom::BLOOM_VERSION;
use stratum_lsm::crc32c::crc32c;
use stratum_lsm::engine::{CompactionOptions, LsmEngine};
use stratum_lsm::error::StorageError;
use stratum_lsm::safety::ScratchDir;
use stratum_lsm::sstable::{sst_file_name, SstableReader, SSTABLE_FOOTER_SIZE};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_scratch(name: &str) -> (PathBuf, ScratchDir) {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "stratum_bloom_io_test_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&p);
    let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
    (p, scratch)
}

#[test]
fn test_flushed_and_compacted_sstables_contain_bloom_filter() {
    let (dir, scratch) = unique_scratch("flushed_and_compacted");
    let mut engine = LsmEngine::open(scratch, false).expect("engine open");

    // 1. Flush an L0 SSTable
    for i in 0..100u32 {
        let key = format!("user_{:05}", i).into_bytes();
        let val = format!("val_{:05}", i).into_bytes();
        engine.put(key, val).expect("put");
    }
    let meta_l0 = engine.flush().expect("flush").expect("meta");
    assert_eq!(meta_l0.level, 0);

    // Open L0 SSTable reader directly
    let reader_l0 = SstableReader::open(sst_file_name(meta_l0.table_id), engine.scratch())
        .expect("open L0 reader");
    assert!(reader_l0.bloom_filter().is_some());
    let bf_l0 = reader_l0.bloom_filter().unwrap();
    assert_eq!(bf_l0.num_hashes(), 7); // DEFAULT_BITS_PER_KEY = 10 -> round(10 * ln(2)) = 7
    assert!(reader_l0.may_contain(b"user_00042"));
    assert!(reader_l0.may_contain(b"user_00099"));
    assert!(!reader_l0.may_contain(b"non_existent_key_xyz_9999"));

    // 2. Flush a second L0 SSTable and compact to L1
    for i in 100..200u32 {
        let key = format!("user_{:05}", i).into_bytes();
        let val = format!("val_{:05}", i).into_bytes();
        engine.put(key, val).expect("put");
    }
    engine.flush().expect("flush second table");

    let compaction = engine.compact_level(0).expect("compact").expect("summary");
    assert_eq!(compaction.level_to, 1);
    assert!(!compaction.output_tables.is_empty());

    let l1_table_id = compaction.output_tables[0];
    let reader_l1 =
        SstableReader::open(sst_file_name(l1_table_id), engine.scratch()).expect("open L1 reader");
    assert!(reader_l1.bloom_filter().is_some());
    let bf_l1 = reader_l1.bloom_filter().unwrap();
    assert_eq!(bf_l1.num_hashes(), 7);
    assert!(reader_l1.may_contain(b"user_00042"));
    assert!(reader_l1.may_contain(b"user_00150"));
    assert!(!reader_l1.may_contain(b"non_existent_key_xyz_9999"));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_tombstone_in_bloom_filter_correctness() {
    let (dir, scratch) = unique_scratch("tombstone_bloom");
    let mut engine = LsmEngine::open(scratch, false).expect("engine open");

    // 1. Write key "account_42" = "v1_old" along with padding keys and flush to L0
    engine.put_slice(b"account_00", b"val_00").unwrap();
    engine.put_slice(b"account_42", b"v1_old").unwrap();
    engine.put_slice(b"account_99", b"val_99").unwrap();
    let l0_meta1 = engine.flush().unwrap().unwrap();
    assert_eq!(l0_meta1.level, 0);

    // Compact L0 to L1
    let comp1 = engine.compact_level(0).unwrap().unwrap();
    assert_eq!(comp1.level_to, 1);

    // Verify engine.get("account_42") returns Some("v1_old") from L1
    assert_eq!(engine.get(b"account_42").unwrap(), Some(b"v1_old".to_vec()));

    // 2. Delete "account_42" and write other keys so [min_key, max_key] covers account_00..account_99
    engine.put_slice(b"account_00", b"val_00_v2").unwrap();
    engine.delete_slice(b"account_42").unwrap();
    engine.put_slice(b"account_99", b"val_99_v2").unwrap();
    let l0_meta2 = engine.flush().unwrap().unwrap();
    assert_eq!(l0_meta2.level, 0);

    // Verify L0 SSTable's Bloom filter returns may_contain(b"account_42") == true
    let l0_reader =
        SstableReader::open(sst_file_name(l0_meta2.table_id), engine.scratch()).unwrap();
    assert!(l0_reader.bloom_filter().is_some());
    assert!(
        l0_reader.may_contain(b"account_42"),
        "Tombstone MUST be inserted into SSTable Bloom filter"
    );

    // Reset stats before query
    engine.reset_read_stats();

    // Query "account_42": must return Ok(None) because tombstone in L0 shadows L1!
    let get_res = engine.get(b"account_42").unwrap();
    assert_eq!(
        get_res, None,
        "L0 tombstone MUST shadow L1 value, returning None instead of resurrecting v1_old"
    );

    let stats = engine.read_stats();
    assert_eq!(stats.point_lookups, 1);
    assert!(stats.bloom_checks >= 1);
    assert!(
        stats.bloom_true_positives >= 1,
        "bloom_true_positives MUST increment when Bloom filter matches tombstone in L0"
    );
    assert_eq!(stats.bloom_negatives, 0);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_read_io_saved_and_empirical_fpr_benchmark() {
    let (dir, scratch) = unique_scratch("read_io_benchmark");
    let mut engine = LsmEngine::open(scratch, false).expect("engine open");
    // Ensure automatic compaction does not run unexpectedly during setup
    engine.set_compaction_options(CompactionOptions::default().l0_trigger_files(100));

    // Construct 8 SSTables with 500 keys each (4,000 keys total).
    // Each value is 75 bytes so each SSTable spans ~12 data blocks of 4 KiB each.
    // Flushes span from user_000000..user_798400.
    let mut all_inserted_keys: Vec<Vec<u8>> = Vec::with_capacity(4000);

    for f in 0..8u64 {
        for k in 0..500u64 {
            let key = format!("user_{:06}_{:02}", k * 1600, f).into_bytes();
            let val = vec![b'p'; 75];
            engine.put(key.clone(), val).unwrap();
            all_inserted_keys.push(key);
        }
        let meta = engine.flush().unwrap().expect("flush must succeed");
        assert_eq!(meta.entry_count, 500);

        if f == 0 {
            // Move table 0 to L1, then to L2
            engine.compact_level(0).unwrap();
            engine.compact_level(1).unwrap();
        } else if f == 1 {
            // Move table 1 to L1
            engine.compact_level(0).unwrap();
        }
        // Tables 2..=7 remain in L0 (6 tables in L0, 1 in L1, 1 in L2 = 8 tables across L0/L1/L2)
    }

    assert_eq!(all_inserted_keys.len(), 4000);
    {
        let manifest = engine.manifest();
        assert_eq!(manifest.levels[0].len(), 6);
        assert_eq!(manifest.levels[1].len(), 1);
        assert_eq!(manifest.levels[2].len(), 1);
    }

    // Generate 10,000 distinct non-existent keys falling inside block [first_key, last_key] intervals
    let mut missing_keys: Vec<Vec<u8>> = Vec::with_capacity(10_000);
    for q in 0..10_000usize {
        let k = (q / 20) % 499;
        let sub = q % 20;
        let missing = format!("user_{:06}_m_{:03}", k * 1600, sub).into_bytes();
        missing_keys.push(missing);
    }

    // 1. Run 10,000 queries with Bloom filter DISABLED
    engine.set_bloom_enabled(false);
    engine.reset_read_stats();

    for key in &missing_keys {
        let res = engine.get(key).unwrap();
        assert_eq!(res, None);
    }

    let stats_no_bloom = engine.read_stats();
    assert_eq!(stats_no_bloom.point_lookups, 10_000);
    assert_eq!(stats_no_bloom.bloom_checks, 0);

    // Verify ~70,000–80,000 blocks read (> 200 MiB)
    assert!(
        (70_000..=80_000).contains(&stats_no_bloom.data_blocks_read),
        "Expected 70,000–80,000 data blocks read without Bloom, got {}",
        stats_no_bloom.data_blocks_read
    );
    assert!(
        stats_no_bloom.data_bytes_read > 200 * 1024 * 1024,
        "Expected > 200 MiB read without Bloom, got {} bytes",
        stats_no_bloom.data_bytes_read
    );

    // 2. Run the EXACT same 10,000 queries with Bloom filter ENABLED
    engine.set_bloom_enabled(true);
    engine.reset_read_stats();

    for key in &missing_keys {
        let res = engine.get(key).unwrap();
        assert_eq!(res, None);
    }

    let stats_with_bloom = engine.read_stats();
    assert_eq!(stats_with_bloom.point_lookups, 10_000);
    assert!(
        stats_with_bloom.bloom_checks >= 70_000,
        "Expected >= 70,000 Bloom checks, got {}",
        stats_with_bloom.bloom_checks
    );

    // Calculate block read reduction
    let blocks_saved = stats_no_bloom.data_blocks_read - stats_with_bloom.data_blocks_read;
    let reduction = blocks_saved as f64 / stats_no_bloom.data_blocks_read as f64;
    assert!(
        reduction > 0.985,
        "Expected > 98.5% block read reduction, got {:.2}% (no_bloom={}, with_bloom={})",
        reduction * 100.0,
        stats_no_bloom.data_blocks_read,
        stats_with_bloom.data_blocks_read
    );

    let bytes_saved = stats_no_bloom.data_bytes_read - stats_with_bloom.data_bytes_read;
    let bytes_reduction = bytes_saved as f64 / stats_no_bloom.data_bytes_read as f64;
    assert!(
        bytes_reduction > 0.985,
        "Expected > 98.5% bytes read reduction, got {:.2}%",
        bytes_reduction * 100.0
    );

    // Verify empirical FPR is ~0.8% (< 1.5%)
    let empirical_fpr = stats_with_bloom.empirical_fpr();
    assert!(
        empirical_fpr < 0.015,
        "Expected empirical FPR < 1.5%, got {:.4}",
        empirical_fpr
    );

    // Verify SSTable file opens saved (> 98.5% reduction thanks to in-memory Bloom filter pinning)
    let opens_saved = stats_no_bloom.sstables_opened - stats_with_bloom.sstables_opened;
    let opens_reduction = opens_saved as f64 / stats_no_bloom.sstables_opened as f64;
    assert!(
        opens_reduction > 0.985,
        "Expected > 98.5% SSTable open reduction, got {:.2}% (no_bloom={}, with_bloom={})",
        opens_reduction * 100.0,
        stats_no_bloom.sstables_opened,
        stats_with_bloom.sstables_opened
    );

    println!(
        "\n=== Phase 6 Head-to-Head Bloom Filter Read I/O Telemetry (10,000 missing-key point lookups across 8 SSTables / 4,000 keys) ===\n\
         Without Bloom Filters : sstables_opened = {}, data_blocks_read = {}, data_bytes_read = {} ({:.2} MiB)\n\
         With Bloom Filters    : sstables_opened = {}, data_blocks_read = {}, data_bytes_read = {} ({:.2} MiB)\n\
         Bloom Filter Probes   : checks = {}, negatives (skipped) = {}, false_positives = {}, empirical_fpr = {:.4}%\n\
         Read I/O Saved        : {} SSTable opens ({:.2}%), {} data blocks ({:.2}%), {} bytes ({:.2} MiB / {:.2}%)\n",
        stats_no_bloom.sstables_opened,
        stats_no_bloom.data_blocks_read,
        stats_no_bloom.data_bytes_read,
        stats_no_bloom.data_bytes_read as f64 / (1024.0 * 1024.0),
        stats_with_bloom.sstables_opened,
        stats_with_bloom.data_blocks_read,
        stats_with_bloom.data_bytes_read,
        stats_with_bloom.data_bytes_read as f64 / (1024.0 * 1024.0),
        stats_with_bloom.bloom_checks,
        stats_with_bloom.bloom_negatives,
        stats_with_bloom.bloom_false_positives,
        empirical_fpr * 100.0,
        opens_saved,
        opens_reduction * 100.0,
        blocks_saved,
        reduction * 100.0,
        bytes_saved,
        bytes_saved as f64 / (1024.0 * 1024.0),
        bytes_reduction * 100.0,
);

    // 3. Verify zero false negatives: all 4,000 existing keys must return Some(...)
    for key in &all_inserted_keys {
        let val = engine.get(key).unwrap();
        assert!(
            val.is_some(),
            "Zero false negatives contract violated for key {:?}",
            String::from_utf8_lossy(key)
        );
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_corrupted_bloom_block_detection() {
    let (dir, scratch) = unique_scratch("corrupt_bloom");
    let mut engine = LsmEngine::open(scratch, false).expect("engine open");

    for i in 0..50u32 {
        let key = format!("user_{:04}", i).into_bytes();
        let val = format!("val_{:04}", i).into_bytes();
        engine.put(key, val).unwrap();
    }
    let meta = engine.flush().unwrap().unwrap();
    let sst_path = engine
        .scratch()
        .resolve_and_validate(sst_file_name(meta.table_id))
        .unwrap();

    // Read footer to find bloom offset and length
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&sst_path)
        .unwrap();
    let file_len = file.metadata().unwrap().len();
    file.seek(SeekFrom::Start(file_len - SSTABLE_FOOTER_SIZE as u64))
        .unwrap();
    let mut footer_buf = [0u8; SSTABLE_FOOTER_SIZE];
    file.read_exact(&mut footer_buf).unwrap();
    let footer = stratum_lsm::sstable::SstableFooter::decode(
        &footer_buf,
        file_len - SSTABLE_FOOTER_SIZE as u64,
    )
    .unwrap();

    // 1. Corrupt the Bloom block CRC32C (last 4 bytes of bloom section)
    let crc_offset = footer.bloom_offset + footer.bloom_len - 4;
    file.seek(SeekFrom::Start(crc_offset)).unwrap();
    let mut orig_crc = [0u8; 4];
    file.read_exact(&mut orig_crc).unwrap();
    let corrupt_crc = [orig_crc[0] ^ 0xFF, orig_crc[1], orig_crc[2], orig_crc[3]];
    file.seek(SeekFrom::Start(crc_offset)).unwrap();
    file.write_all(&corrupt_crc).unwrap();
    file.sync_all().unwrap();

    let open_err = SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).unwrap_err();
    match open_err {
        StorageError::CrcMismatch { offset, .. } => {
            assert_eq!(offset, crc_offset);
        }
        other => panic!(
            "Expected CrcMismatch for corrupted bloom CRC, got {:?}",
            other
        ),
    }

    // Restore valid CRC
    file.seek(SeekFrom::Start(crc_offset)).unwrap();
    file.write_all(&orig_crc).unwrap();
    file.sync_all().unwrap();

    // Verify it opens cleanly again
    assert!(SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).is_ok());

    // 2. Corrupt the Bloom filter version in the header (byte 4) and recompute CRC
    // Read the bloom payload
    let bloom_payload_len = (footer.bloom_len - 4) as usize;
    file.seek(SeekFrom::Start(footer.bloom_offset)).unwrap();
    let mut bloom_buf = vec![0u8; bloom_payload_len];
    file.read_exact(&mut bloom_buf).unwrap();

    // Modify version to 99
    bloom_buf[4] = 99;
    let new_crc = crc32c(&bloom_buf);

    file.seek(SeekFrom::Start(footer.bloom_offset)).unwrap();
    file.write_all(&bloom_buf).unwrap();
    file.write_all(&new_crc.to_le_bytes()).unwrap();
    file.sync_all().unwrap();

    let ver_err = SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).unwrap_err();
    match ver_err {
        StorageError::SstableCorrupted { reason, .. } => {
            assert!(
                reason.contains("version") || reason.contains("Bloom"),
                "Expected corruption error describing unsupported version, got: {}",
                reason
            );
        }
        other => panic!(
            "Expected SstableCorrupted for bad Bloom version, got {:?}",
            other
        ),
    }

    // 3. Corrupt num_hashes to 0
    bloom_buf[4] = BLOOM_VERSION;
    bloom_buf[5] = 0; // invalid num_hashes
    let new_crc2 = crc32c(&bloom_buf);
    file.seek(SeekFrom::Start(footer.bloom_offset)).unwrap();
    file.write_all(&bloom_buf).unwrap();
    file.write_all(&new_crc2.to_le_bytes()).unwrap();
    file.sync_all().unwrap();

    let hash_err = SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).unwrap_err();
    match hash_err {
        StorageError::SstableCorrupted { reason, .. } => {
            assert!(
                reason.contains("num_hashes") || reason.contains("Bloom"),
                "Expected corruption error describing invalid num_hashes, got: {}",
                reason
            );
        }
        other => panic!(
            "Expected SstableCorrupted for num_hashes=0, got {:?}",
            other
        ),
    }

    let _ = fs::remove_dir_all(dir);
}
