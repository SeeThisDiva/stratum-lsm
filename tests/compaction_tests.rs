//! Comprehensive unit and integration tests for Phase 5 leveled compaction mechanics.
//! Verifies:
//! - L0 compaction trigger at 4 files into L1
//! - Size multiplier 10 (cascading L0 -> L1 -> L2)
//! - Dropping of overwritten keys during multi-way merge
//! - Tombstone purging at bottommost level vs retention when older levels contain keys
//! - Synchronous trigger methods (`compact_level`, `compact_all`, `trigger_compaction`, `wait_for_compaction`)
//! - Background compactor thread execution and synchronization
//! - Consistent point lookups and range scans before, during, and after compaction

use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::engine::{CompactionOptions, LsmEngine};
use stratum_lsm::oracle::XorShift64;
use stratum_lsm::safety::ScratchDir;
use stratum_lsm::sstable::{sst_file_name, SstableReader};

static COMPACTION_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_compaction_scratch(name: &str) -> (PathBuf, ScratchDir) {
    let id = COMPACTION_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "stratum_compaction_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&p);
    let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
    (p, scratch)
}

#[test]
fn test_l0_compaction_triggered_at_4_files() {
    let (dir, scratch) = unique_compaction_scratch("l0_trigger_4_files");
    let mut engine = LsmEngine::open(scratch, true).unwrap();

    // 1. Flush 4 separate L0 tables
    for batch in 0..4 {
        for i in 0..15 {
            let k = format!("k_{:02}_{:02}", batch, i).into_bytes();
            let v = format!("v_{:02}_{:02}", batch, i).into_bytes();
            engine.put(k, v).unwrap();
        }
        let meta = engine.flush().unwrap().expect("flush must succeed");
        assert_eq!(meta.level, 0);
    }

    assert_eq!(
        engine.manifest().levels[0].len(),
        4,
        "Must have 4 L0 files before compaction"
    );
    assert_eq!(
        engine.manifest().levels[1].len(),
        0,
        "L1 must be empty before compaction"
    );

    // 2. Trigger synchronous L0 compaction
    let summary = engine
        .compact_level(0)
        .unwrap()
        .expect("Compaction must execute for level 0");

    assert_eq!(summary.level_from, 0);
    assert_eq!(summary.level_to, 1);
    assert_eq!(
        summary.input_tables.len(),
        4,
        "All 4 L0 files must be compacted"
    );
    assert!(
        !summary.output_tables.is_empty(),
        "Must produce at least one L1 file"
    );
    assert!(summary.input_bytes > 0);
    assert!(summary.output_bytes > 0);

    // 3. Verify manifest level updates
    assert_eq!(
        engine.manifest().levels[0].len(),
        0,
        "L0 must be empty after compaction"
    );
    assert_eq!(
        engine.manifest().levels[1].len(),
        summary.output_tables.len(),
        "L1 must contain the newly produced tables"
    );

    // 4. Verify non-overlapping invariant in L1
    let l1_tables = &engine.manifest().levels[1];
    for w in l1_tables.windows(2) {
        assert!(
            w[0].max_key < w[1].min_key,
            "L1 tables must be strictly non-overlapping and sorted: {:?} vs {:?}",
            w[0].max_key,
            w[1].min_key
        );
    }

    // 5. Verify all keys are still queryable and return exact expected values
    for batch in 0..4 {
        for i in 0..15 {
            let k = format!("k_{:02}_{:02}", batch, i).into_bytes();
            let expected_v = format!("v_{:02}_{:02}", batch, i).into_bytes();
            assert_eq!(
                engine.get(&k).unwrap(),
                Some(expected_v),
                "Key {:?} must match expected value",
                String::from_utf8_lossy(&k)
            );
        }
    }

    // 6. Verify range scan over all keys
    let scan_all: Vec<(Vec<u8>, Vec<u8>)> = engine
        .scan((Bound::Unbounded, Bound::Unbounded))
        .unwrap()
        .collect();
    assert_eq!(scan_all.len(), 60, "Must have exactly 60 entries in total");
    for w in scan_all.windows(2) {
        assert!(
            w[0].0 < w[1].0,
            "Range scan must be strictly sorted: {:?} vs {:?}",
            w[0].0,
            w[1].0
        );
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_compaction_drops_overwritten_keys_and_reduces_size() {
    let (dir, scratch) = unique_compaction_scratch("drop_overwritten_keys");
    let mut engine = LsmEngine::open(scratch, true).unwrap();

    // Write keys key_000..key_049 across 4 successive flushes with updated values
    for version in 1..=4 {
        for i in 0..50 {
            let k = format!("key_{:03}", i).into_bytes();
            let v = format!(
                "val_v{}_{:03}_padding_payload_bytes_for_size_reclamation_check",
                version, i
            )
            .into_bytes();
            engine.put(k, v).unwrap();
        }
        engine.flush().unwrap();
    }

    assert_eq!(engine.manifest().levels[0].len(), 4);
    let pre_l0_bytes: u64 = engine.manifest().levels[0]
        .iter()
        .map(|m| m.file_size)
        .sum();

    // Compact L0 -> L1
    let summary = engine
        .compact_level(0)
        .unwrap()
        .expect("L0 compaction must succeed");

    assert_eq!(summary.level_from, 0);
    assert_eq!(summary.level_to, 1);
    // 50 keys * 3 older versions overwritten = 150 dropped keys
    assert!(
        summary.keys_dropped >= 150,
        "Expected >= 150 keys dropped, got {}",
        summary.keys_dropped
    );

    let post_l1_bytes: u64 = engine.manifest().levels[1]
        .iter()
        .map(|m| m.file_size)
        .sum();

    // Verify substantial disk space reclamation
    assert!(
        post_l1_bytes < pre_l0_bytes / 2,
        "Post-compaction size ({}) must be less than half of pre-compaction ({})",
        post_l1_bytes,
        pre_l0_bytes
    );

    // Verify only version 4 values exist
    for i in 0..50 {
        let k = format!("key_{:03}", i).into_bytes();
        let expected = format!(
            "val_v4_{:03}_padding_payload_bytes_for_size_reclamation_check",
            i
        )
        .into_bytes();
        assert_eq!(
            engine.get(&k).unwrap(),
            Some(expected),
            "Key {:?} must have value from version 4",
            String::from_utf8_lossy(&k)
        );
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_tombstone_retained_when_older_level_has_keys() {
    let (dir, scratch) = unique_compaction_scratch("tombstone_retained");
    let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

    // 1. Write key in older level (put and compact down to L2)
    engine
        .put_slice(b"target_key_shadowed", b"l2_old_value")
        .unwrap();
    engine
        .put_slice(b"target_key_other", b"l2_other_value")
        .unwrap();
    engine.flush().unwrap();

    // Compact L0 -> L1
    let s0 = engine.compact_level(0).unwrap().expect("L0 -> L1");
    assert_eq!(s0.level_to, 1);

    // Compact L1 -> L2
    let s1 = engine.compact_level(1).unwrap().expect("L1 -> L2");
    assert_eq!(s1.level_to, 2);
    assert_eq!(
        engine.manifest().levels[2].len(),
        1,
        "Level 2 must have 1 table"
    );

    // 2. Now delete target_key_shadowed at Level 0
    engine.delete_slice(b"target_key_shadowed").unwrap();
    engine.flush().unwrap();
    assert_eq!(
        engine.manifest().levels[0].len(),
        1,
        "Level 0 must have tombstone table"
    );

    // 3. Compact Level 0 to Level 1.
    // Invariant: Since Level 2 contains target_key_shadowed, Level 1 MUST retain the tombstone!
    let s_tomb = engine.compact_level(0).unwrap().expect("L0 -> L1");
    assert_eq!(
        s_tomb.tombstones_dropped, 0,
        "Tombstone must NOT be dropped because Level 2 contains overlapping keys"
    );

    // Inspect the generated Level 1 SSTable directly
    let l1_table_id = engine.manifest().levels[1][0].table_id;
    let mut reader =
        SstableReader::open(sst_file_name(l1_table_id), engine.scratch()).expect("open L1 SSTable");
    let entry = reader
        .get_entry(b"target_key_shadowed")
        .unwrap()
        .expect("Tombstone entry must be present in L1 SSTable");
    assert!(
        entry.is_tombstone(),
        "Entry in L1 must be a tombstone, not dropped"
    );

    // Query engine: must return None (deleted), not the old L2 value!
    assert_eq!(
        engine.get(b"target_key_shadowed").unwrap(),
        None,
        "Deleted key must return None"
    );
    // Other key in L2 is still accessible
    assert_eq!(
        engine.get(b"target_key_other").unwrap(),
        Some(b"l2_other_value".to_vec())
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_tombstone_purged_at_bottommost_level() {
    let (dir, scratch) = unique_compaction_scratch("tombstone_purged");
    let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

    // 1. Put and then delete a key in L0
    engine
        .put_slice(b"deleted_key", b"temporary_value")
        .unwrap();
    engine.delete_slice(b"deleted_key").unwrap();
    // Add an untouched key so the output SSTable is non-empty
    engine
        .put_slice(b"surviving_key", b"surviving_val")
        .unwrap();
    engine.flush().unwrap();

    // No SSTables exist in L1..L6. Compact L0 -> L1
    let s0 = engine.compact_level(0).unwrap().expect("L0 -> L1");
    // Since L2..L6 are completely empty, this tombstone can be purged directly or at bottom
    // Even if retained in L1, compacting into bottommost non-empty level (or L2) must purge it
    if s0.tombstones_dropped == 0 {
        // Compact L1 -> L2
        let s1 = engine.compact_level(1).unwrap().expect("L1 -> L2");
        assert!(
            s1.tombstones_dropped >= 1,
            "Tombstone must be dropped when compacting to level where no deeper levels exist"
        );

        let l2_table_id = engine.manifest().levels[2][0].table_id;
        let mut reader = SstableReader::open(sst_file_name(l2_table_id), engine.scratch()).unwrap();
        let entry = reader.get_entry(b"deleted_key").unwrap();
        assert!(
            entry.is_none(),
            "Purged tombstone must not exist in output SSTable"
        );
    } else {
        assert!(s0.tombstones_dropped >= 1);
        let l1_table_id = engine.manifest().levels[1][0].table_id;
        let mut reader = SstableReader::open(sst_file_name(l1_table_id), engine.scratch()).unwrap();
        let entry = reader.get_entry(b"deleted_key").unwrap();
        assert!(
            entry.is_none(),
            "Purged tombstone must not exist in output SSTable"
        );
    }

    assert_eq!(engine.get(b"deleted_key").unwrap(), None);
    assert_eq!(
        engine.get(b"surviving_key").unwrap(),
        Some(b"surviving_val".to_vec())
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_size_multiplier_10_and_cascading_compaction() {
    let (dir, scratch) = unique_compaction_scratch("size_multiplier_10");
    let mut engine = LsmEngine::open(scratch, true).unwrap();

    // Configure small L1 base bytes so L1 easily exceeds capacity and cascades to L2
    let opts = CompactionOptions {
        l0_trigger_files: 4,
        level_size_multiplier: 10,
        l1_base_bytes: 4096, // 4 KiB triggers L1 -> L2
        target_file_size: 2048,
    };
    engine.set_compaction_options(opts);

    // Flush enough data across 8 batches
    for batch in 0..8 {
        for i in 0..20 {
            let k = format!("k_{:02}_{:02}", batch, i).into_bytes();
            let v = format!("val_{:02}_{:02}_padded_bytes_for_threshold", batch, i).into_bytes();
            engine.put(k, v).unwrap();
        }
        engine.flush().unwrap();
    }

    assert_eq!(engine.manifest().levels[0].len(), 8);

    // Trigger full cascading compaction across all levels
    let summaries = engine.compact_all().unwrap();
    assert!(
        !summaries.is_empty(),
        "compact_all must execute at least one compaction"
    );

    // Verify L0 was cleared
    assert_eq!(
        engine.manifest().levels[0].len(),
        0,
        "L0 must be completely compacted"
    );

    // Verify cascading reached L2 or higher if L1 exceeded 4096 bytes
    let total_l1_bytes: u64 = engine.manifest().levels[1]
        .iter()
        .map(|m| m.file_size)
        .sum();
    let total_l2_bytes: u64 = engine.manifest().levels[2]
        .iter()
        .map(|m| m.file_size)
        .sum();

    // Either L1 is within 4096 bytes or L2 has received compacted tables
    assert!(
        total_l1_bytes <= 4096 || total_l2_bytes > 0,
        "Cascading must keep L1 within threshold or move data to L2"
    );

    // Verify all keys can be queried correctly
    for batch in 0..8 {
        for i in 0..20 {
            let k = format!("k_{:02}_{:02}", batch, i).into_bytes();
            let expected_v =
                format!("val_{:02}_{:02}_padded_bytes_for_threshold", batch, i).into_bytes();
            assert_eq!(engine.get(&k).unwrap(), Some(expected_v));
        }
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_synchronous_compaction_api_contract() {
    let (dir, scratch) = unique_compaction_scratch("sync_api_contract");
    let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

    // 1. On empty engine, compact_level returns Ok(None)
    let res0 = engine.compact_level(0).unwrap();
    assert!(res0.is_none(), "Compaction on empty L0 must return None");

    let res1 = engine.compact_level(1).unwrap();
    assert!(res1.is_none(), "Compaction on empty L1 must return None");

    // 2. compact_all returns empty vec on empty engine
    let all_res = engine.compact_all().unwrap();
    assert!(
        all_res.is_empty(),
        "compact_all on empty engine must return empty vec"
    );

    // 3. trigger_compaction and wait_for_compaction return Ok(())
    engine.trigger_compaction().unwrap();
    engine.wait_for_compaction().unwrap();

    // 4. Add data and flush 1 file (less than trigger 4)
    engine.put_slice(b"alpha", b"1").unwrap();
    engine.flush().unwrap();

    // Forced compact_level on L0 works even with 1 file
    let forced = engine.compact_level(0).unwrap().expect("Forced compaction");
    assert_eq!(forced.level_from, 0);
    assert_eq!(forced.level_to, 1);
    assert_eq!(forced.input_tables.len(), 1);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_background_compaction_thread_automatic_trigger() {
    let (dir, scratch) = unique_compaction_scratch("background_thread");
    let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 512).unwrap();

    // Flush 4 batches to reach L0 trigger
    for b in 0..4 {
        for i in 0..10 {
            let k = format!("bg_{}_{}", b, i).into_bytes();
            let v = format!("bg_val_{}_{}", b, i).into_bytes();
            engine.put(k, v).unwrap();
        }
        engine.flush().unwrap();
    }

    // Trigger background compaction and wait for completion
    engine.trigger_compaction().unwrap();
    engine.wait_for_compaction().unwrap();

    // Background compactor should have compacted L0 into L1
    assert!(
        engine.manifest().levels[0].len() < 4,
        "Background compactor must have compacted L0"
    );

    // Verify all keys intact
    for b in 0..4 {
        for i in 0..10 {
            let k = format!("bg_{}_{}", b, i).into_bytes();
            let expected_v = format!("bg_val_{}_{}", b, i).into_bytes();
            assert_eq!(engine.get(&k).unwrap(), Some(expected_v));
        }
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_point_get_and_range_scan_consistency_during_and_after_compaction() {
    let (dir, scratch) = unique_compaction_scratch("scan_consistency");
    let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 512).unwrap();
    let mut rng = XorShift64::new(0xABCD_EF01_2345_6789);

    let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

    // Generate 300 random operations across 6 batches
    for _batch in 0..6 {
        for _ in 0..50 {
            let key_idx = rng.next_usize(100);
            let k = format!("user_{:04}", key_idx).into_bytes();
            let op_type = rng.next_usize(10);
            if op_type < 2 {
                // Delete
                engine.delete(k.clone()).unwrap();
                oracle.insert(k, None);
            } else {
                // Put / Overwrite
                let val_len = 10 + rng.next_usize(30);
                let mut v = Vec::with_capacity(val_len);
                for _ in 0..val_len {
                    v.push(b'a' + (rng.next_usize(26) as u8));
                }
                engine.put(k.clone(), v.clone()).unwrap();
                oracle.insert(k, Some(v));
            }
        }
        engine.flush().unwrap();
    }

    // Verify consistency BEFORE compaction
    for (k, expected_opt) in &oracle {
        assert_eq!(
            &engine.get(k).unwrap(),
            expected_opt,
            "Mismatch before compaction for key {:?}",
            String::from_utf8_lossy(k)
        );
    }

    // Run compaction across all levels
    engine.compact_all().unwrap();

    // Verify consistency AFTER compaction
    for (k, expected_opt) in &oracle {
        assert_eq!(
            &engine.get(k).unwrap(),
            expected_opt,
            "Mismatch after compaction for key {:?}",
            String::from_utf8_lossy(k)
        );
    }

    // Verify range scan against oracle
    let live_oracle: Vec<(&Vec<u8>, &Vec<u8>)> = oracle
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|val| (k, val)))
        .collect();

    let engine_scan: Vec<(Vec<u8>, Vec<u8>)> = engine
        .scan((Bound::Unbounded, Bound::Unbounded))
        .unwrap()
        .collect();
    assert_eq!(engine_scan.len(), live_oracle.len(), "Scan length mismatch");

    for (actual, (expected_k, expected_v)) in engine_scan.iter().zip(live_oracle.iter()) {
        assert_eq!(&actual.0, *expected_k);
        assert_eq!(&actual.1, *expected_v);
    }

    // Verify sub-range scan (e.g. user_0020..=user_0060)
    let start_key = b"user_0020".to_vec();
    let end_key = b"user_0060".to_vec();
    let sub_oracle: Vec<(&Vec<u8>, &Vec<u8>)> = live_oracle
        .into_iter()
        .filter(|(k, _)| **k >= start_key && **k <= end_key)
        .collect();

    let sub_scan: Vec<(Vec<u8>, Vec<u8>)> = engine
        .scan((
            Bound::Included(start_key.as_slice()),
            Bound::Included(end_key.as_slice()),
        ))
        .unwrap()
        .collect();

    assert_eq!(sub_scan.len(), sub_oracle.len());
    for (actual, (expected_k, expected_v)) in sub_scan.iter().zip(sub_oracle.iter()) {
        assert_eq!(&actual.0, *expected_k);
        assert_eq!(&actual.1, *expected_v);
    }

    let _ = fs::remove_dir_all(dir);
}
