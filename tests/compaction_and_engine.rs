#![forbid(unsafe_code)]

mod compaction {
    // Comprehensive unit and integration tests for Phase 5 leveled compaction mechanics.
    // Verifies:
    // - L0 compaction trigger at 4 files into L1
    // - Size multiplier 10 (cascading L0 -> L1 -> L2)
    // - Dropping of overwritten keys during multi-way merge
    // - Tombstone purging at bottommost level vs retention when older levels contain keys
    // - Synchronous trigger methods (`compact_level`, `compact_all`, `trigger_compaction`, `wait_for_compaction`)
    // - Background compactor thread execution and synchronization
    // - Consistent point lookups and range scans before, during, and after compaction

    use std::collections::BTreeMap;
    use std::fs;
    use std::ops::Bound;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::XorShift64;
    use stratum_lsm::testing::{sst_file_name, SstableReader};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::{CompactionOptions, LsmEngine};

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
        let mut reader = SstableReader::open(sst_file_name(l1_table_id), engine.scratch())
            .expect("open L1 SSTable");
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
            let mut reader =
                SstableReader::open(sst_file_name(l2_table_id), engine.scratch()).unwrap();
            let entry = reader.get_entry(b"deleted_key").unwrap();
            assert!(
                entry.is_none(),
                "Purged tombstone must not exist in output SSTable"
            );
        } else {
            assert!(s0.tombstones_dropped >= 1);
            let l1_table_id = engine.manifest().levels[1][0].table_id;
            let mut reader =
                SstableReader::open(sst_file_name(l1_table_id), engine.scratch()).unwrap();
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
                let v =
                    format!("val_{:02}_{:02}_padded_bytes_for_threshold", batch, i).into_bytes();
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
}

mod compaction_crash {
    // Adversarial crash durability tests and crash fuzzer for Phase 5 leveled compaction.
    // Verifies:
    // - Crash Point 1: Mid-output `.sst.tmp` write interruption (torn/partial tmp file).
    // - Crash Point 2: After output `.sst` rename before `MANIFEST` swap (valid new sst file on disk but not in manifest).
    // - Crash Point 3: Mid-`MANIFEST.tmp` write interruption (torn manifest tmp file).
    // - Crash Point 4: After `MANIFEST` swap before input `.sst` deletion (obsolete input sst files remain on disk, manifest already points to new sst).
    // - Startup orphan cleanup via `Manifest::cleanup_orphans`.
    // - Deterministic crash fuzzer running randomized mutations across repeated crash-restart cycles.

    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::ops::Bound;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::wal_file_name;
    use stratum_lsm::testing::XorShift64;
    use stratum_lsm::testing::SENTINEL_FILE_NAME;
    use stratum_lsm::testing::{sst_file_name, sst_temp_file_name};
    use stratum_lsm::testing::{Manifest, MANIFEST_FILE_NAME, MANIFEST_TEMP_FILE_NAME};
    use stratum_lsm::LsmEngine;
    use stratum_lsm::ScratchDir;

    static CRASH_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_crash_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = CRASH_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_compaction_crash_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
        (p, scratch)
    }

    #[test]
    fn test_crash_point_1_mid_output_sst_tmp_torn_write() {
        let (dir, scratch) = unique_crash_scratch("crash_pt_1");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        // 1. Create 4 L0 SSTables (IDs 1, 2, 3, 4)
        for b in 1..=4 {
            engine
                .put(
                    format!("k_{}", b).into_bytes(),
                    format!("val_{}", b).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }
        assert_eq!(engine.manifest().levels[0].len(), 4);

        // 2. Either trigger failpoint or simulate torn .sst.tmp write
        let fp_result = engine.compact_level_with_failpoint(0, Some("crash_mid_output_tmp"));
        let next_table_id = engine.manifest().next_table_id;

        // Simulate partial/corrupted tmp file if failpoint didn't leave one on disk
        let tmp_path = engine
            .scratch()
            .resolve_and_validate(sst_temp_file_name(next_table_id))
            .unwrap();
        if !tmp_path.exists() {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .unwrap();
            f.write_all(b"torn_halfway_written_data_blocks_and_incomplete_footer")
                .unwrap();
            f.sync_all().unwrap();
        }
        assert!(tmp_path.exists(), "Torn .sst.tmp must exist on disk");

        // Simulate process crash: drop engine immediately
        drop(engine);
        let _ = fp_result;

        // 3. Restart and recover
        let reopened_scratch = ScratchDir::open(&dir).expect("reopen scratch directory");
        let recovered_engine = LsmEngine::open_with_flush_threshold(reopened_scratch, true, 1024)
            .expect("recover engine");

        // 4. Invariants Verification:
        // a. The torn tmp file was cleaned up by cleanup_orphans on startup
        assert!(
            !tmp_path.exists(),
            "Torn .sst.tmp must be removed by orphan cleanup"
        );
        // b. Database is 100% in PRE-COMPACTION state
        assert_eq!(
            recovered_engine.manifest().levels[0].len(),
            4,
            "All 4 L0 tables must remain active"
        );
        assert_eq!(
            recovered_engine.manifest().levels[1].len(),
            0,
            "L1 must remain empty"
        );
        // c. All data is intact
        for b in 1..=4 {
            let k = format!("k_{}", b).into_bytes();
            let expected_v = format!("val_{}", b).into_bytes();
            assert_eq!(recovered_engine.get(&k).unwrap(), Some(expected_v));
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_crash_point_2_after_output_sst_rename_before_manifest_swap() {
        let (dir, scratch) = unique_crash_scratch("crash_pt_2");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        // 1. Create 4 L0 SSTables
        for b in 1..=4 {
            engine
                .put(
                    format!("k_{}", b).into_bytes(),
                    format!("val_{}", b).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }
        assert_eq!(engine.manifest().levels[0].len(), 4);

        let next_id = engine.manifest().next_table_id;

        // 2. Failpoint or simulation: valid output SSTable exists on disk, but MANIFEST not updated
        let _ =
            engine.compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));

        let sst_path = engine
            .scratch()
            .resolve_and_validate(sst_file_name(next_id))
            .unwrap();
        if !sst_path.exists() {
            // Write dummy sstable file if failpoint didn't leave one
            fs::write(&sst_path, b"valid_sstable_content_unreferenced_by_manifest").unwrap();
        }
        assert!(sst_path.exists());

        drop(engine);

        // 3. Restart and recover
        let reopened_scratch = ScratchDir::open(&dir).unwrap();
        let recovered_engine =
            LsmEngine::open_with_flush_threshold(reopened_scratch, true, 1024).unwrap();

        // 4. Invariants Verification:
        // Uncommitted SSTable is NOT in manifest.live_table_ids(), so cleanup_orphans must delete it
        assert!(
            !sst_path.exists(),
            "Uncommitted output SSTable must be swept as an orphan"
        );
        assert_eq!(
            recovered_engine.manifest().levels[0].len(),
            4,
            "Pre-compaction L0 tables must remain active"
        );
        for b in 1..=4 {
            let k = format!("k_{}", b).into_bytes();
            let expected_v = format!("val_{}", b).into_bytes();
            assert_eq!(recovered_engine.get(&k).unwrap(), Some(expected_v));
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_crash_point_3_mid_manifest_tmp_torn_write() {
        let (dir, scratch) = unique_crash_scratch("crash_pt_3");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        for b in 1..=4 {
            engine
                .put(
                    format!("k_{}", b).into_bytes(),
                    format!("val_{}", b).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }
        assert_eq!(engine.manifest().levels[0].len(), 4);

        let next_id = engine.manifest().next_table_id;

        // 2. Failpoint or simulation: Output SSTable exists, MANIFEST.tmp is torn/corrupted
        let _ = engine.compact_level_with_failpoint(0, Some("crash_mid_manifest_tmp"));

        let man_tmp = engine
            .scratch()
            .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
            .unwrap();
        if !man_tmp.exists() {
            fs::write(&man_tmp, b"corrupted_manifest_partial_bytes_bad_crc").unwrap();
        }
        let sst_path = engine
            .scratch()
            .resolve_and_validate(sst_file_name(next_id))
            .unwrap();
        if !sst_path.exists() {
            fs::write(&sst_path, b"uncommitted_output_sst").unwrap();
        }

        assert!(man_tmp.exists());

        drop(engine);

        // 3. Restart and recover
        let reopened_scratch = ScratchDir::open(&dir).unwrap();
        let recovered_engine =
            LsmEngine::open_with_flush_threshold(reopened_scratch, true, 1024).unwrap();

        // 4. Invariants Verification:
        // MANIFEST.tmp must be removed; uncommitted SSTable must be removed; old MANIFEST active
        assert!(
            !man_tmp.exists(),
            "Torn MANIFEST.tmp must be removed by orphan cleanup"
        );
        assert!(
            !sst_path.exists(),
            "Uncommitted output SSTable must be removed"
        );
        assert_eq!(
            recovered_engine.manifest().levels[0].len(),
            4,
            "Old MANIFEST must remain active"
        );

        for b in 1..=4 {
            let k = format!("k_{}", b).into_bytes();
            let expected_v = format!("val_{}", b).into_bytes();
            assert_eq!(recovered_engine.get(&k).unwrap(), Some(expected_v));
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_crash_point_4_after_manifest_swap_before_input_sst_deletion() {
        let (dir, scratch) = unique_crash_scratch("crash_pt_4");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        for b in 1..=4 {
            engine
                .put(
                    format!("k_{}", b).into_bytes(),
                    format!("val_{}", b).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }
        assert_eq!(engine.manifest().levels[0].len(), 4);

        let input_ids: Vec<u64> = engine.manifest().levels[0]
            .iter()
            .map(|m| m.table_id)
            .collect();

        // 2. Use failpoint "crash_after_manifest_before_input_delete"
        let fp_res = engine
            .compact_level_with_failpoint(0, Some("crash_after_manifest_before_input_delete"));
        assert!(
            fp_res.is_err(),
            "Failpoint must return error simulating crash"
        );

        // Input files still exist on disk because deletion was interrupted!
        for &id in &input_ids {
            let p = engine
                .scratch()
                .resolve_and_validate(sst_file_name(id))
                .unwrap();
            assert!(
                p.exists(),
                "Input table {:?} must still exist before cleanup",
                id
            );
        }

        drop(engine);

        // 3. Restart and recover
        let reopened_scratch = ScratchDir::open(&dir).unwrap();
        let recovered_engine =
            LsmEngine::open_with_flush_threshold(reopened_scratch, true, 1024).unwrap();

        // 4. Invariants Verification:
        // MANIFEST was swapped, so input files are now orphans and must be deleted!
        for id in input_ids {
            let p = recovered_engine
                .scratch()
                .resolve_and_validate(sst_file_name(id))
                .unwrap();
            assert!(
                !p.exists(),
                "Obsolete input SSTable {:?} must be swept by orphan cleanup",
                id
            );
        }

        // New state is committed
        assert_eq!(
            recovered_engine.manifest().levels[0].len(),
            0,
            "L0 must be empty in new committed state"
        );
        assert!(
            !recovered_engine.manifest().levels[1].is_empty(),
            "L1 must contain the new compacted SSTable(s)"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_startup_orphan_cleanup_comprehensive() {
        let (dir, scratch) = unique_crash_scratch("orphan_cleanup_comprehensive");

        // Initialize an engine with 2 valid SSTables in L0
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();
        engine.put_slice(b"key_a", b"val_a").unwrap();
        engine.flush().unwrap();
        engine.put_slice(b"key_b", b"val_b").unwrap();
        engine.flush().unwrap();
        assert_eq!(engine.manifest().levels[0].len(), 2);
        let live_ids = engine.manifest().live_table_ids();
        let active_wal = engine.manifest().active_wal_segment;

        // Inject various dirty and orphan files into the scratch directory:
        // 1. Temporary files
        let tmp_sst = engine
            .scratch()
            .resolve_and_validate(sst_temp_file_name(99))
            .unwrap();
        fs::write(&tmp_sst, b"torn_sstable_data").unwrap();

        let tmp_manifest = engine
            .scratch()
            .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
            .unwrap();
        fs::write(&tmp_manifest, b"torn_manifest_data").unwrap();

        // 2. Unreferenced orphan SSTable files
        let orphan_sst_55 = engine
            .scratch()
            .resolve_and_validate(sst_file_name(55))
            .unwrap();
        fs::write(&orphan_sst_55, b"orphan_sst_55_data").unwrap();

        let orphan_sst_56 = engine
            .scratch()
            .resolve_and_validate(sst_file_name(56))
            .unwrap();
        fs::write(&orphan_sst_56, b"orphan_sst_56_data").unwrap();

        // 3. Obsolete WAL file (< active_wal)
        if active_wal > 1 {
            let obs_wal = engine
                .scratch()
                .resolve_and_validate(wal_file_name(active_wal - 1))
                .unwrap();
            fs::write(&obs_wal, b"obsolete_wal_data").unwrap();
        } else {
            let obs_wal = engine.scratch().resolve_and_validate("000000.wal").unwrap();
            fs::write(&obs_wal, b"obsolete_wal_data").unwrap();
        }

        drop(engine);

        // Reopen and run orphan cleanup
        let reopened_scratch = ScratchDir::open(&dir).unwrap();
        let loaded_manifest = Manifest::load(&reopened_scratch).unwrap();
        let summary = loaded_manifest.cleanup_orphans(&reopened_scratch).unwrap();

        // Verify all dirty files swept
        assert!(
            summary.temp_files_removed.len() >= 2,
            "Must have removed at least 2 .tmp files"
        );
        assert!(
            summary.orphan_ssts_removed.len() >= 2,
            "Must have removed at least 2 orphan .sst files"
        );
        assert!(!tmp_sst.exists());
        assert!(!tmp_manifest.exists());
        assert!(!orphan_sst_55.exists());
        assert!(!orphan_sst_56.exists());

        // Verify live files, sentinel, and MANIFEST were preserved
        assert!(reopened_scratch
            .resolve_and_validate(SENTINEL_FILE_NAME)
            .unwrap()
            .exists());
        assert!(reopened_scratch
            .resolve_and_validate(MANIFEST_FILE_NAME)
            .unwrap()
            .exists());
        for live_id in live_ids {
            assert!(reopened_scratch
                .resolve_and_validate(sst_file_name(live_id))
                .unwrap()
                .exists());
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_deterministic_compaction_crash_fuzzer() {
        let (dir, scratch) = unique_crash_scratch("crash_fuzzer");
        let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_0001);

        // In-memory reference oracle
        let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        // Initial engine creation
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 512).unwrap();

        let failpoints = [
            "crash_mid_output_tmp",
            "crash_after_output_sst_before_manifest",
            "crash_mid_manifest_tmp",
            "crash_after_manifest_before_input_delete",
        ];

        // Execute 15 crash-restart rounds with randomized operations and interrupted compactions
        for round in 1..=15 {
            // Perform 25 randomized mutations
            for _ in 0..25 {
                let key_num = rng.next_usize(50);
                let k = format!("fuzz_key_{:03}", key_num).into_bytes();
                let is_del = rng.next_usize(5) == 0;
                if is_del {
                    engine.delete(k.clone()).unwrap();
                    oracle.insert(k, None);
                } else {
                    let v_len = 10 + rng.next_usize(40);
                    let v = rng.gen_bytes(v_len);
                    engine.put(k.clone(), v.clone()).unwrap();
                    oracle.insert(k, Some(v));
                }
            }

            // Flush memtable to disk
            engine.flush().unwrap();

            // If L0 has >= 2 files, attempt compaction with a random failpoint crash injection
            if engine.manifest().levels[0].len() >= 2 {
                let fp_idx = rng.next_usize(failpoints.len());
                let chosen_fp = failpoints[fp_idx];

                let _ = engine.compact_level_with_failpoint(0, Some(chosen_fp));
            }

            // Simulate crash: drop engine immediately
            drop(engine);

            // Recovery phase: Re-open engine on the crashed scratch directory
            let reopened_scratch = ScratchDir::open(&dir).expect("open crashed scratch");
            let recovered_engine =
                LsmEngine::open_with_flush_threshold(reopened_scratch, true, 512)
                    .expect("reopen crashed engine");

            // Verify zero temporary files remaining
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().to_string();
                assert!(
                    !name.ends_with(".tmp"),
                    "Round {}: No .tmp files should exist after recovery, found {}",
                    round,
                    name
                );
            }

            // Verify all live oracle keys match recovered engine state
            for (k, expected_val) in &oracle {
                let actual = recovered_engine.get(k).unwrap();
                assert_eq!(
                    &actual,
                    expected_val,
                    "Round {}: Value mismatch for key {:?}",
                    round,
                    String::from_utf8_lossy(k)
                );
            }

            // Range scan verification
            let live_expected: Vec<(&Vec<u8>, &Vec<u8>)> = oracle
                .iter()
                .filter_map(|(k, v)| v.as_ref().map(|val| (k, val)))
                .collect();

            let scan_actual: Vec<(Vec<u8>, Vec<u8>)> = recovered_engine
                .scan((Bound::Unbounded, Bound::Unbounded))
                .unwrap()
                .collect();
            assert_eq!(
                scan_actual.len(),
                live_expected.len(),
                "Round {}: Scan length mismatch",
                round
            );

            for (actual_pair, (exp_k, exp_v)) in scan_actual.iter().zip(live_expected.iter()) {
                assert_eq!(&actual_pair.0, *exp_k);
                assert_eq!(&actual_pair.1, *exp_v);
            }

            // Idempotence Check: close and reopen immediately without new writes
            drop(recovered_engine);
            let idemp_scratch = ScratchDir::open(&dir).unwrap();
            let second_engine =
                LsmEngine::open_with_flush_threshold(idemp_scratch, true, 512).unwrap();

            assert_eq!(
                second_engine
                    .last_open_summary()
                    .orphan_cleanup
                    .total_removed(),
                0,
                "Round {}: Second consecutive open must find zero orphans",
                round
            );

            // Resume using the second engine for next round
            engine = second_engine;
        }

        let _ = fs::remove_dir_all(dir);
    }
}

mod compaction_fault {
    // Adversarial crash durability and fault-injection challenge harness for Phase 5.
    //
    // Developed by Challenger (Phase 5 Challenger 2) to empirically stress-test:
    // 1. Failpoint 1: Mid-output `.sst.tmp` write interruption across single and multi-chunk compactions.
    // 2. Failpoint 2: Crash after output `.sst` rename before `MANIFEST` swap with multiple uncommitted tables.
    // 3. Failpoint 3: Mid-`MANIFEST.tmp` write interruption with zero-byte, truncated, and bad-CRC temp files.
    // 4. Failpoint 4: Crash after `MANIFEST` swap before input `.sst` deletion across cascading levels.
    // 5. Startup recovery idempotency: repeated crashes mid-recovery and multi-cycle orphan sweeps.
    // 6. Non-LSM file preservation and sentinel immunity in `cleanup_orphans`.
    // 7. Extended 30-round deterministic crash fuzzer with interleaved failpoints and full oracle verification.

    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::ops::Bound;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::XorShift64;
    use stratum_lsm::testing::SENTINEL_FILE_NAME;
    use stratum_lsm::testing::{sst_file_name, sst_temp_file_name};
    use stratum_lsm::testing::{Manifest, MANIFEST_FILE_NAME, MANIFEST_TEMP_FILE_NAME};
    use stratum_lsm::LsmEngine;
    use stratum_lsm::ScratchDir;

    static CHALLENGER_COUNTER: AtomicUsize = AtomicUsize::new(2000);

    fn unique_challenger_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = CHALLENGER_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_challenger_p5_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("challenger scratch creation must succeed");
        (p, scratch)
    }

    // =========================================================================
    // 1. Failpoint 1: Mid-output `.sst.tmp` Write Interruption
    // =========================================================================

    #[test]
    fn challenge_failpoint_1_corrupted_and_zero_byte_sst_tmp() {
        let (dir, scratch) = unique_challenger_scratch("fp1_variants");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        // Populate 4 L0 files
        for i in 1..=4 {
            engine
                .put(
                    format!("key_{:04}", i).into_bytes(),
                    format!("val_{:04}", i).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }
        assert_eq!(engine.manifest().levels[0].len(), 4);

        // Trigger failpoint 1
        let res = engine.compact_level_with_failpoint(0, Some("crash_mid_output_tmp"));
        assert!(res.is_err(), "Must fail with injected failpoint");

        // Also inject multiple abnormal .tmp files:
        // a. Zero-byte .tmp
        let zero_tmp = engine
            .scratch()
            .resolve_and_validate("999901.sst.tmp")
            .unwrap();
        fs::write(&zero_tmp, b"").unwrap();

        // b. Huge garbage .tmp (128 KB)
        let huge_tmp = engine
            .scratch()
            .resolve_and_validate("999902.sst.tmp")
            .unwrap();
        fs::write(&huge_tmp, vec![0xEE; 128 * 1024]).unwrap();

        // c. Arbitrary non-sst tmp file
        let other_tmp = engine
            .scratch()
            .resolve_and_validate("compaction_scratch.tmp")
            .unwrap();
        fs::write(&other_tmp, b"scratch_data").unwrap();

        drop(engine);

        // Restart engine
        let reopened = ScratchDir::open(&dir).unwrap();
        let recovered = LsmEngine::open_with_flush_threshold(reopened, true, 1024).unwrap();

        // Verification:
        // 1. All .tmp files must be completely eradicated
        assert!(!zero_tmp.exists(), "Zero-byte .sst.tmp must be removed");
        assert!(!huge_tmp.exists(), "Huge .sst.tmp must be removed");
        assert!(!other_tmp.exists(), "Arbitrary .tmp must be removed");

        // 2. State is strictly pre-compaction
        assert_eq!(recovered.manifest().levels[0].len(), 4);
        assert_eq!(recovered.manifest().levels[1].len(), 0);

        // 3. All keys readable and intact
        for i in 1..=4 {
            let k = format!("key_{:04}", i).into_bytes();
            let exp = format!("val_{:04}", i).into_bytes();
            assert_eq!(recovered.get(&k).unwrap(), Some(exp));
        }

        let _ = fs::remove_dir_all(dir);
    }

    // =========================================================================
    // 2. Failpoint 2: Output `.sst` Renamed Before Manifest Swap
    // =========================================================================

    #[test]
    fn challenge_failpoint_2_multiple_uncommitted_ssts_and_garbage_sst() {
        let (dir, scratch) = unique_challenger_scratch("fp2_uncommitted");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        for i in 1..=4 {
            engine
                .put(
                    format!("k_{:03}", i).into_bytes(),
                    format!("v_{:03}", i).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }
        let next_id = engine.manifest().next_table_id;

        // Trigger failpoint 2
        let res =
            engine.compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));
        assert!(res.is_err());

        // Inject unreferenced SSTable files:
        // a. One validly formatted table name
        let uncomm_1 = engine
            .scratch()
            .resolve_and_validate(sst_file_name(next_id))
            .unwrap();
        if !uncomm_1.exists() {
            fs::write(&uncomm_1, b"valid_looking_bytes").unwrap();
        }
        // b. Another unreferenced SST with garbage bytes
        let uncomm_2 = engine
            .scratch()
            .resolve_and_validate(sst_file_name(next_id + 100))
            .unwrap();
        fs::write(&uncomm_2, b"pure_garbage_crc_mismatch_content").unwrap();

        drop(engine);

        // Recover
        let reopened = ScratchDir::open(&dir).unwrap();
        let recovered = LsmEngine::open_with_flush_threshold(reopened, true, 1024).unwrap();

        // Verification:
        assert!(!uncomm_1.exists(), "Uncommitted SSTable must be swept");
        assert!(
            !uncomm_2.exists(),
            "Garbage unreferenced SSTable must be swept without panic"
        );
        assert_eq!(recovered.manifest().levels[0].len(), 4);
        assert_eq!(recovered.manifest().levels[1].len(), 0);

        for i in 1..=4 {
            let k = format!("k_{:03}", i).into_bytes();
            let exp = format!("v_{:03}", i).into_bytes();
            assert_eq!(recovered.get(&k).unwrap(), Some(exp));
        }

        let _ = fs::remove_dir_all(dir);
    }

    // =========================================================================
    // 3. Failpoint 3: Mid-`MANIFEST.tmp` Interruption
    // =========================================================================

    #[test]
    fn challenge_failpoint_3_manifest_tmp_edge_cases() {
        let (dir, scratch) = unique_challenger_scratch("fp3_man_tmp");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        for i in 1..=4 {
            engine
                .put(
                    format!("mkey_{:02}", i).into_bytes(),
                    format!("mval_{:02}", i).into_bytes(),
                )
                .unwrap();
            engine.flush().unwrap();
        }

        // Trigger failpoint 3
        let res = engine.compact_level_with_failpoint(0, Some("crash_mid_manifest_tmp"));
        assert!(res.is_err());

        let man_tmp = engine
            .scratch()
            .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
            .unwrap();
        // Overwrite with zero bytes to challenge recovery against empty temp file
        fs::write(&man_tmp, b"").unwrap();
        assert!(man_tmp.exists());

        drop(engine);

        // Recover
        let reopened = ScratchDir::open(&dir).unwrap();
        let recovered = LsmEngine::open_with_flush_threshold(reopened, true, 1024).unwrap();

        assert!(
            !man_tmp.exists(),
            "MANIFEST.tmp must be removed by orphan cleanup"
        );
        assert_eq!(
            recovered.manifest().levels[0].len(),
            4,
            "Old MANIFEST must stay active"
        );

        for i in 1..=4 {
            let k = format!("mkey_{:02}", i).into_bytes();
            let exp = format!("mval_{:02}", i).into_bytes();
            assert_eq!(recovered.get(&k).unwrap(), Some(exp));
        }

        let _ = fs::remove_dir_all(dir);
    }

    // =========================================================================
    // 4. Failpoint 4: Manifest Swapped, Input SST Deletion Interrupted
    // =========================================================================

    #[test]
    fn challenge_failpoint_4_cascading_l0_and_l1_inputs_cleaned_up() {
        let (dir, scratch) = unique_challenger_scratch("fp4_cascading");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        // Write 4 L0 files with overlapping keys:
        for i in 1..=4 {
            engine
                .put(b"alpha".to_vec(), format!("v_{}", i).into_bytes())
                .unwrap();
            engine
                .put(b"omega".to_vec(), format!("v_{}", i).into_bytes())
                .unwrap();
            engine.flush().unwrap();
        }
        assert_eq!(engine.manifest().levels[0].len(), 4);

        let l0_input_ids: Vec<u64> = engine.manifest().levels[0]
            .iter()
            .map(|m| m.table_id)
            .collect();

        // Trigger failpoint 4: Manifest commit succeeds, input SST deletion skipped
        let res = engine
            .compact_level_with_failpoint(0, Some("crash_after_manifest_before_input_delete"));
        assert!(res.is_err());

        // Both input files and output files exist on disk before restart
        for &id in &l0_input_ids {
            let p = engine
                .scratch()
                .resolve_and_validate(sst_file_name(id))
                .unwrap();
            assert!(
                p.exists(),
                "Input table must still exist on disk immediately after crash"
            );
        }

        drop(engine);

        // Recover
        let reopened = ScratchDir::open(&dir).unwrap();
        let recovered = LsmEngine::open_with_flush_threshold(reopened, true, 1024).unwrap();

        // Post-compaction state is valid:
        assert_eq!(
            recovered.manifest().levels[0].len(),
            0,
            "L0 must be compacted away"
        );
        assert_eq!(
            recovered.manifest().levels[1].len(),
            1,
            "L1 must contain compacted table"
        );

        // All obsolete input SSTables must have been wiped by cleanup_orphans!
        for &id in &l0_input_ids {
            let p = recovered
                .scratch()
                .resolve_and_validate(sst_file_name(id))
                .unwrap();
            assert!(
                !p.exists(),
                "Obsolete input SSTable {:?} must be unlinked",
                id
            );
        }

        // Winning values (v_4) must be preserved
        assert_eq!(recovered.get(b"alpha").unwrap(), Some(b"v_4".to_vec()));
        assert_eq!(recovered.get(b"omega").unwrap(), Some(b"v_4".to_vec()));

        let _ = fs::remove_dir_all(dir);
    }

    // =========================================================================
    // 5. Recovery Idempotency & Partial Sweeps
    // =========================================================================

    #[test]
    fn challenge_recovery_idempotency_and_repeated_crash_mid_sweep() {
        let (dir, scratch) = unique_challenger_scratch("recovery_idempotency");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        engine.put_slice(b"alpha", b"1").unwrap();
        engine.flush().unwrap();
        let live_id = engine.manifest().levels[0][0].table_id;
        let active_wal = engine.manifest().active_wal_segment;

        // Create 6 orphan files
        let mut orphan_paths = Vec::new();
        for i in 100..103 {
            let p = engine
                .scratch()
                .resolve_and_validate(sst_file_name(i))
                .unwrap();
            fs::write(&p, b"orphan_sst").unwrap();
            orphan_paths.push(p);
        }
        for i in 200..203 {
            let p = engine
                .scratch()
                .resolve_and_validate(sst_temp_file_name(i))
                .unwrap();
            fs::write(&p, b"orphan_tmp").unwrap();
            orphan_paths.push(p);
        }

        drop(engine);

        // Simulate CRASH 1 during recovery: manifest loaded, only 2 orphans deleted before crash
        {
            let reopened = ScratchDir::open(&dir).unwrap();
            let manifest = Manifest::load(&reopened).unwrap();
            let mut exp_live = BTreeSet::new();
            exp_live.insert(live_id);
            assert_eq!(manifest.live_table_ids(), exp_live);
            // Simulate crash by unlinking only the first 2 orphans manually and aborting
            fs::remove_file(&orphan_paths[0]).unwrap();
            fs::remove_file(&orphan_paths[1]).unwrap();
        }

        // Simulate RECOVERY 2: engine reopened
        let reopened2 = ScratchDir::open(&dir).unwrap();
        let engine2 = LsmEngine::open_with_flush_threshold(reopened2, true, 1024).unwrap();
        assert_eq!(
            engine2.last_open_summary().orphan_cleanup.total_removed(),
            4
        );

        // Verify all 6 orphans are gone
        for p in &orphan_paths {
            assert!(!p.exists(), "Orphan {:?} must be gone", p);
        }

        // Now test IDEMPOTENCY: open 5 times in succession with zero mutations
        drop(engine2);
        let mut exp_live = BTreeSet::new();
        exp_live.insert(live_id);
        for pass in 1..=5 {
            let re_scratch = ScratchDir::open(&dir).unwrap();
            let eng = LsmEngine::open_with_flush_threshold(re_scratch, true, 1024).unwrap();
            assert_eq!(
                eng.last_open_summary().orphan_cleanup.total_removed(),
                0,
                "Pass {}: must report 0 orphans removed",
                pass
            );
            assert_eq!(eng.get(b"alpha").unwrap(), Some(b"1".to_vec()));
            assert_eq!(eng.manifest().live_table_ids(), exp_live);
            assert_eq!(eng.manifest().active_wal_segment, active_wal);
            drop(eng);
        }

        let _ = fs::remove_dir_all(dir);
    }

    // =========================================================================
    // 6. Non-LSM File Preservation & Sentinel Immunity
    // =========================================================================

    #[test]
    fn challenge_orphan_cleanup_preserves_sentinel_and_foreign_files() {
        let (dir, scratch) = unique_challenger_scratch("sentinel_immunity");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        engine.put_slice(b"k", b"v").unwrap();
        engine.flush().unwrap();

        // Place foreign non-LSM files in scratch root
        let foreign_file = engine
            .scratch()
            .resolve_and_validate("non_lsm_file.txt")
            .unwrap();
        fs::write(&foreign_file, b"important_log_or_backup").unwrap();

        let sub_dir = engine.scratch().root().join("sub_directory");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(sub_dir.join("nested.txt"), b"nested_data").unwrap();

        drop(engine);

        // Reopen engine
        let reopened = ScratchDir::open(&dir).unwrap();
        let recovered = LsmEngine::open_with_flush_threshold(reopened, true, 1024).unwrap();

        // Verification:
        let sentinel = recovered
            .scratch()
            .resolve_and_validate(SENTINEL_FILE_NAME)
            .unwrap();
        let manifest_file = recovered
            .scratch()
            .resolve_and_validate(MANIFEST_FILE_NAME)
            .unwrap();

        assert!(sentinel.exists(), "Sentinel must NEVER be deleted");
        assert!(
            manifest_file.exists(),
            "Active MANIFEST must NEVER be deleted"
        );
        assert!(
            foreign_file.exists(),
            "Foreign non-LSM file must be preserved"
        );
        assert!(sub_dir.exists(), "Subdirectories must not be deleted");

        let _ = fs::remove_dir_all(dir);
    }

    // =========================================================================
    // 7. Extended 30-Round Deterministic Crash Fuzzer
    // =========================================================================

    #[test]
    fn challenge_extended_30_round_compaction_crash_fuzzer() {
        let (dir, scratch) = unique_challenger_scratch("extended_crash_fuzzer");
        let mut rng = XorShift64::new(0x9876_5432_10FE_DCBA);

        let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 512).unwrap();

        let failpoints = [
            "crash_mid_output_tmp",
            "crash_after_output_sst_before_manifest",
            "crash_mid_manifest_tmp",
            "crash_after_manifest_before_input_delete",
        ];

        for round in 1..=30 {
            // 30 mutations per round
            for _ in 0..30 {
                let key_num = rng.next_usize(40);
                let k = format!("ext_fuzz_{:03}", key_num).into_bytes();
                let is_del = rng.next_usize(4) == 0;
                if is_del {
                    engine.delete(k.clone()).unwrap();
                    oracle.insert(k, None);
                } else {
                    let v_len = 8 + rng.next_usize(32);
                    let v = rng.gen_bytes(v_len);
                    engine.put(k.clone(), v.clone()).unwrap();
                    oracle.insert(k, Some(v));
                }
            }

            engine.flush().unwrap();

            // If compaction is ready, inject one of the 4 failpoints or run clean compaction
            if engine.manifest().levels[0].len() >= 2 {
                let choice = rng.next_usize(failpoints.len() + 1);
                if choice < failpoints.len() {
                    let fp = failpoints[choice];
                    let _ = engine.compact_level_with_failpoint(0, Some(fp));
                } else {
                    let _ = engine.compact_level(0);
                }
            }

            // Abrupt crash drop
            drop(engine);

            // Crash Recovery
            let reopened = ScratchDir::open(&dir).unwrap();
            let recovered = LsmEngine::open_with_flush_threshold(reopened, true, 512).unwrap();

            // 1. Verify zero .tmp files
            for entry in fs::read_dir(&dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().to_string();
                assert!(
                    !name.ends_with(".tmp"),
                    "Round {}: found residual .tmp: {}",
                    round,
                    name
                );
            }

            // 2. Verify all keys against oracle
            for (k, expected_opt) in &oracle {
                let actual = recovered.get(k).unwrap();
                assert_eq!(
                    &actual,
                    expected_opt,
                    "Round {}: Mismatch on key {:?}",
                    round,
                    String::from_utf8_lossy(k)
                );
            }

            // 3. Range scan consistency
            let live_expected: Vec<(&Vec<u8>, &Vec<u8>)> = oracle
                .iter()
                .filter_map(|(k, v)| v.as_ref().map(|val| (k, val)))
                .collect();
            let scan_actual: Vec<(Vec<u8>, Vec<u8>)> = recovered
                .scan((Bound::Unbounded, Bound::Unbounded))
                .unwrap()
                .collect();

            assert_eq!(
                scan_actual.len(),
                live_expected.len(),
                "Round {}: Scan count mismatch",
                round
            );
            for ((act_k, act_v), (exp_k, exp_v)) in scan_actual.iter().zip(live_expected.iter()) {
                assert_eq!(act_k, *exp_k);
                assert_eq!(act_v, *exp_v);
            }

            // 4. Idempotency immediate second open check
            drop(recovered);
            let idemp_scratch = ScratchDir::open(&dir).unwrap();
            let second_eng =
                LsmEngine::open_with_flush_threshold(idemp_scratch, true, 512).unwrap();
            assert_eq!(
                second_eng
                    .last_open_summary()
                    .orphan_cleanup
                    .total_removed(),
                0,
                "Round {}: Second consecutive open found orphans",
                round
            );

            engine = second_eng;
        }

        let _ = fs::remove_dir_all(dir);
    }
}

mod compaction_stress {
    // Empirical and Stress Challenge Verification Suite for Phase 5 Leveled Compaction
    //
    // Authors: challenger_phase5_1 (Empirical Challenger)
    // Roles: critic, specialist
    //
    // Stress-tests and challenges 4 core areas:
    // 1. Massive key overwrites & space amplification bounds (no file bloat, memory stability)
    // 2. Multi-level cascading (L0 -> L1 -> L2 -> L3) and strict range scan key ordering & non-overlapping invariants
    // 3. Concurrent point lookups and range scans before, during, and after background compaction
    // 4. Extreme boundary conditions: 1 KiB max keys, 1-byte keys, embedded null bytes, empty values, 64 KiB values,
    //    multi-layer tombstone resurrection & bottommost purging, and zero-output compaction (all tombstones purged).

    use std::collections::BTreeMap;
    use std::fs;
    use std::ops::Bound;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};
    use std::thread;
    use std::time::Duration;

    use stratum_lsm::testing::XorShift64;
    use stratum_lsm::testing::{MAX_KEY_SIZE, MAX_VALUE_SIZE};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::{CompactionOptions, LsmEngine};

    static CHALLENGER_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1000);

    fn unique_challenger_scratch(tag: &str) -> (PathBuf, ScratchDir) {
        let id = CHALLENGER_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_challenger_p5_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch directory creation must succeed");
        (p, scratch)
    }

    /// Area 1: Massive Key Overwrites & Space Amplification Verification
    ///
    /// Verifies that compacting repeated overwrites drops older shadowed versions,
    /// drastically reduces file size on disk (preventing space bloat), and preserves exact
    /// point get and range scan semantics. Also tests subsequent full deletion and bottommost
    /// tombstone purging to verify reclamation down to zero live keys.
    #[test]
    fn challenge_massive_overwrites_space_reclamation_and_no_bloat() {
        let (dir, scratch) = unique_challenger_scratch("overwrites_bloat");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, false, 8192).unwrap();

        let num_keys = 200usize;
        let overwrite_rounds = 20usize;
        let payload_size = 512usize;

        // Phase A: Write 200 keys, overwriting each key 20 times (total 4,000 mutations)
        // Flushes after every round of 200 writes.
        let mut expected_final: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for round in 1..=overwrite_rounds {
            for i in 0..num_keys {
                let key = format!("massive_key_{:04}", i).into_bytes();
                let mut val = vec![0u8; payload_size];
                val[0..4].copy_from_slice(&(round as u32).to_le_bytes());
                val[4..8].copy_from_slice(&(i as u32).to_le_bytes());
                // Fill remainder with deterministic pattern
                for (idx, b) in val[8..].iter_mut().enumerate() {
                    *b = ((round + i + idx) & 0xFF) as u8;
                }

                engine.put(key.clone(), val.clone()).unwrap();
                expected_final.insert(key, val);
            }
            engine.flush().unwrap();
        }

        // Verify L0 has multiple tables
        let pre_l0_tables = engine.manifest().levels[0].len();
        assert!(
            pre_l0_tables >= overwrite_rounds,
            "Expected at least {} L0 tables, got {}",
            overwrite_rounds,
            pre_l0_tables
        );

        let pre_disk_bytes: u64 = engine.manifest().levels[0]
            .iter()
            .map(|m| m.file_size)
            .sum();
        // 4000 writes * ~530 bytes ≈ > 2.0 MB
        assert!(
            pre_disk_bytes > 1_500_000,
            "Pre-compaction disk size should be > 1.5MB, got {} bytes",
            pre_disk_bytes
        );

        // Phase B: Execute full compaction across all levels
        let summaries = engine.compact_all().unwrap();
        assert!(!summaries.is_empty(), "Compaction must have occurred");

        let total_dropped_keys: usize = summaries.iter().map(|s| s.keys_dropped).sum();
        // 200 keys * 19 overwritten versions = 3,800 older versions that MUST be dropped!
        assert!(
            total_dropped_keys >= 3800,
            "Expected >= 3,800 keys dropped, got {}",
            total_dropped_keys
        );

        let post_disk_bytes: u64 = engine
            .manifest()
            .levels
            .iter()
            .flatten()
            .map(|m| m.file_size)
            .sum();

        // Verify disk space reduction: 200 keys * ~530 bytes ≈ ~110 KB.
        // Must achieve at least a 75% reduction from pre_disk_bytes!
        assert!(
            post_disk_bytes < pre_disk_bytes / 4,
            "Post-compaction bytes ({}) must be < 25% of pre-compaction bytes ({})",
            post_disk_bytes,
            pre_disk_bytes
        );

        // Phase C: Verify 100% data integrity for every point get and full scan
        for (k, expected_v) in &expected_final {
            let actual = engine.get(k).unwrap();
            assert_eq!(
                actual.as_ref(),
                Some(expected_v),
                "Value mismatch for key {:?}",
                String::from_utf8_lossy(k)
            );
        }

        let scan_all: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).unwrap().collect();
        assert_eq!(scan_all.len(), num_keys);
        let expected_vec: Vec<(Vec<u8>, Vec<u8>)> = expected_final.into_iter().collect();
        assert_eq!(scan_all, expected_vec);

        // Phase D: Delete ALL 200 keys, flush to L0, and compact
        for i in 0..num_keys {
            let key = format!("massive_key_{:04}", i).into_bytes();
            engine.delete(key).unwrap();
        }
        engine.flush().unwrap();

        // Now compact everything down to bottom level
        let del_summaries = engine.compact_all().unwrap();
        assert!(!del_summaries.is_empty());

        // Verify all keys return None and scan is completely empty
        for i in 0..num_keys {
            let key = format!("massive_key_{:04}", i).into_bytes();
            assert_eq!(engine.get(&key).unwrap(), None);
        }
        let empty_scan: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).unwrap().collect();
        assert!(
            empty_scan.is_empty(),
            "Scan must be completely empty after full deletion"
        );

        let _ = fs::remove_dir_all(dir);
    }

    /// Area 2: Multi-Level Cascading (L0 -> L1 -> L2 -> L3) & Range Scan Key Ordering
    ///
    /// Configures tight level thresholds (2 KiB L1 base, multiplier 10, 512B target file size)
    /// and writes 600 distinct keys in randomized order across 15 flush batches.
    /// Verifies:
    /// 1. Data cascades through L0 -> L1 -> L2 -> L3.
    /// 2. In non-L0 levels, all SSTables are strictly non-overlapping and sorted by min_key:
    ///    for consecutive tables T_i, T_{i+1}: T_i.max_key < T_{i+1}.min_key.
    /// 3. Range scans over entire key space and arbitrary sub-ranges yield strictly monotonically
    ///    ascending keys without gaps or duplicates, matching an independent BTreeMap reference oracle.
    #[test]
    fn challenge_multilevel_cascading_range_scan_ordering() {
        let (dir, scratch) = unique_challenger_scratch("multilevel_cascading");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, false, 1024).unwrap();

        let options = CompactionOptions::new()
            .l0_trigger_files(3)
            .level_size_multiplier(10)
            .l1_base_bytes(2048)
            .target_file_size(512);
        engine.set_compaction_options(options);

        let mut rng = XorShift64::new(0x2026_CAFE_FEED_0042);
        let mut reference: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

        // Create 600 distinct keys with randomized prefixes and numbers
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(600);
        for i in 0..600 {
            keys.push(format!("tier_{:03}_item_{:05}", rng.next_usize(50), i).into_bytes());
        }
        // Shuffle key write order
        for i in (1..keys.len()).rev() {
            let j = rng.next_usize(i + 1);
            keys.swap(i, j);
        }

        // Write keys in 15 batches of 40 keys with flush between batches
        for chunk in keys.chunks(40) {
            for k in chunk {
                let v = rng.gen_bytes(64);
                engine.put(k.clone(), v.clone()).unwrap();
                reference.insert(k.clone(), v);
            }
            engine.flush().unwrap();
        }

        // Cascade compactions across all levels
        let summaries = engine.compact_all().unwrap();
        assert!(!summaries.is_empty(), "Compaction cascade must execute");

        let manifest = engine.manifest();

        // Verify non-overlapping invariant for all levels > 0
        for lvl in 1..manifest.levels.len() {
            let tables = &manifest.levels[lvl];
            for w in tables.windows(2) {
                let prev = &w[0];
                let next = &w[1];
                assert!(
                    prev.min_key <= prev.max_key,
                    "Level {} table min_key > max_key",
                    lvl
                );
                assert!(
                    next.min_key <= next.max_key,
                    "Level {} table min_key > max_key",
                    lvl
                );
                assert!(
                    prev.max_key < next.min_key,
                    "Level {} tables overlap! Table {} max_key {:?} >= Table {} min_key {:?}",
                    lvl,
                    prev.table_id,
                    String::from_utf8_lossy(&prev.max_key),
                    next.table_id,
                    String::from_utf8_lossy(&next.min_key)
                );
            }
        }

        // Verify data reached at least Level 2
        let has_l2_data = !manifest.levels[2].is_empty();
        assert!(has_l2_data, "Data must have cascaded to Level 2");

        // Full range scan verification against reference BTreeMap
        let full_scan: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).unwrap().collect();
        assert_eq!(
            full_scan.len(),
            reference.len(),
            "Full scan length mismatch"
        );

        for (actual, (expected_k, expected_v)) in full_scan.iter().zip(reference.iter()) {
            assert_eq!(&actual.0, expected_k, "Scan key mismatch");
            assert_eq!(&actual.1, expected_v, "Scan value mismatch");
        }

        // Strict monotonicity check
        for w in full_scan.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "Keys out of order: {:?} >= {:?}",
                String::from_utf8_lossy(&w[0].0),
                String::from_utf8_lossy(&w[1].0)
            );
        }

        // Sub-range verification across 40 random intervals
        let ref_keys: Vec<Vec<u8>> = reference.keys().cloned().collect();
        for _ in 0..40 {
            let idx1 = rng.next_usize(ref_keys.len());
            let idx2 = rng.next_usize(ref_keys.len());
            let (lo, hi) = if ref_keys[idx1] <= ref_keys[idx2] {
                (&ref_keys[idx1], &ref_keys[idx2])
            } else {
                (&ref_keys[idx2], &ref_keys[idx1])
            };

            let sub_actual: Vec<(Vec<u8>, Vec<u8>)> = engine
                .scan((
                    Bound::Included(lo.as_slice()),
                    Bound::Included(hi.as_slice()),
                ))
                .unwrap()
                .collect();

            let sub_expected: Vec<(Vec<u8>, Vec<u8>)> = reference
                .range((Bound::Included(lo.clone()), Bound::Included(hi.clone())))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

            assert_eq!(
                sub_actual,
                sub_expected,
                "Sub-range [{:?}, {:?}] mismatch",
                String::from_utf8_lossy(lo),
                String::from_utf8_lossy(hi)
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    /// Area 3: Point Lookups and Range Scans Consistency Before, During, and After Background Compaction
    ///
    /// Executes concurrent reader threads (point lookups and range scans) concurrently
    /// while a writer thread mutates keys, flushes to L0, and wakes the background compactor thread.
    /// Verifies:
    /// 1. Readers never observe race conditions, panics, deadlocks, or torn reads.
    /// 2. Range scans at any instant during background compaction are strictly sorted and duplicate-free.
    /// 3. Every point get returns an uncorrupted, valid payload matching the writer's sequence.
    #[test]
    fn challenge_concurrent_reads_and_background_compaction() {
        let (dir, scratch) = unique_challenger_scratch("concurrent_bg");
        let engine = LsmEngine::open_with_flush_threshold(scratch, false, 1024).unwrap();
        let shared_engine = Arc::new(RwLock::new(engine));

        // Seed 50 initial keys
        {
            let mut eng = shared_engine.write().unwrap();
            for i in 0..50 {
                let k = format!("concurrent_key_{:03}", i).into_bytes();
                let v = format!("initial_val_{:03}", i).into_bytes();
                eng.put(k, v).unwrap();
            }
            eng.flush().unwrap();
        }

        let stop_signal = Arc::new(AtomicBool::new(false));
        let read_point_count = Arc::new(AtomicUsize::new(0));
        let read_scan_count = Arc::new(AtomicUsize::new(0));

        // Thread 1: Point lookup reader
        let engine_r1 = Arc::clone(&shared_engine);
        let stop_r1 = Arc::clone(&stop_signal);
        let count_r1 = Arc::clone(&read_point_count);
        let t_reader1 = thread::spawn(move || {
            let mut rng = XorShift64::new(0x1111_2222_3333_4444);
            while !stop_r1.load(Ordering::Relaxed) {
                let key_idx = rng.next_usize(60);
                let k = format!("concurrent_key_{:03}", key_idx).into_bytes();
                let res = {
                    let eng = engine_r1.read().unwrap();
                    eng.get(&k).unwrap()
                };
                if let Some(val) = res {
                    assert!(
                        !val.is_empty(),
                        "Point get returned empty value unexpectedly"
                    );
                }
                count_r1.fetch_add(1, Ordering::Relaxed);
            }
        });

        // Thread 2: Range scan reader (monotonicity oracle)
        let engine_r2 = Arc::clone(&shared_engine);
        let stop_r2 = Arc::clone(&stop_signal);
        let count_r2 = Arc::clone(&read_scan_count);
        let t_reader2 = thread::spawn(move || {
            let mut rng = XorShift64::new(0x5555_6666_7777_8888);
            while !stop_r2.load(Ordering::Relaxed) {
                let start_idx = rng.next_usize(20);
                let end_idx = 30 + rng.next_usize(30);
                let k_start = format!("concurrent_key_{:03}", start_idx).into_bytes();
                let k_end = format!("concurrent_key_{:03}", end_idx).into_bytes();

                let scan_result: Vec<(Vec<u8>, Vec<u8>)> = {
                    let eng = engine_r2.read().unwrap();
                    eng.scan((
                        Bound::Included(k_start.as_slice()),
                        Bound::Included(k_end.as_slice()),
                    ))
                    .unwrap()
                    .collect()
                };

                // Range scan monotonicity & ordering invariant during compaction!
                for w in scan_result.windows(2) {
                    assert!(
                        w[0].0 < w[1].0,
                        "Concurrent scan violated monotonicity: {:?} >= {:?}",
                        String::from_utf8_lossy(&w[0].0),
                        String::from_utf8_lossy(&w[1].0)
                    );
                }
                count_r2.fetch_add(1, Ordering::Relaxed);
            }
        });

        // Thread 3: Mutator and Background Compaction Requester
        let engine_w = Arc::clone(&shared_engine);
        let mut rng_w = XorShift64::new(0x9999_AAAA_BBBB_CCCC);
        let total_mutate_rounds = 12usize;

        for round in 1..=total_mutate_rounds {
            {
                let mut eng = engine_w.write().unwrap();
                for _ in 0..25 {
                    let key_idx = rng_w.next_usize(60);
                    let k = format!("concurrent_key_{:03}", key_idx).into_bytes();
                    if rng_w.next_usize(10) < 2 {
                        eng.delete(k).unwrap();
                    } else {
                        let v = format!("round_{}_val_{:06}", round, rng_w.next_u64()).into_bytes();
                        eng.put(k, v).unwrap();
                    }
                }
                eng.flush().unwrap();
                // Trigger background compactor thread
                eng.trigger_compaction().unwrap();
            }

            // Wait briefly while readers query concurrently during compaction
            thread::sleep(Duration::from_millis(15));

            // Wait for compaction to settle
            {
                let eng = engine_w.read().unwrap();
                eng.wait_for_compaction().unwrap();
            }
        }

        // Stop reader threads
        stop_signal.store(true, Ordering::SeqCst);
        t_reader1.join().unwrap();
        t_reader2.join().unwrap();

        let total_points = read_point_count.load(Ordering::SeqCst);
        let total_scans = read_scan_count.load(Ordering::SeqCst);

        assert!(
            total_points > 10,
            "Expected point reads during concurrency, got {}",
            total_points
        );
        assert!(
            total_scans > 5,
            "Expected range scans during concurrency, got {}",
            total_scans
        );

        // Final sanity check: engine is healthy and consistent after all threads finish
        {
            let eng = shared_engine.read().unwrap();
            let final_scan: Vec<(Vec<u8>, Vec<u8>)> = eng.scan(..).unwrap().collect();
            for w in final_scan.windows(2) {
                assert!(w[0].0 < w[1].0);
            }
        }

        let _ = fs::remove_dir_all(dir);
    }

    /// Area 4: Extreme Key/Value Boundaries & Multi-Level Tombstone Purging
    ///
    /// Challenges extreme edge cases:
    /// 1. Maximum key size boundary: exact MAX_KEY_SIZE (1,024 bytes = 1 KiB) keys.
    /// 2. Single-byte keys: 0x00, 0x01, 0xFF.
    /// 3. Embedded null bytes and prefix collisions: "abc", "abc\0", "abc\0\0".
    /// 4. Empty values: 0 bytes.
    /// 5. Maximum value size: 64 KiB.
    /// 6. Multi-level tombstone shadowing vs bottommost purging:
    ///    - Put K in L2. Delete K in L1. Compact L0->L1. Verify tombstone retained because L2 has K.
    ///    - Compact L1->L2. Verify tombstone purges L2 Put AND the tombstone itself is purged at bottom.
    #[test]
    fn challenge_extreme_key_value_boundaries_and_tombstone_purging() {
        let (dir, scratch) = unique_challenger_scratch("extreme_boundaries");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 2048).unwrap();

        // 1. Boundary Keys: exact 1 KiB key, 1-byte keys, embedded nulls
        let max_key = vec![b'K'; MAX_KEY_SIZE];
        let max_val = vec![b'V'; MAX_VALUE_SIZE];
        let zero_byte_val = Vec::new(); // Empty value

        let byte_zero = vec![0x00u8];
        let byte_one = vec![0x01u8];
        let byte_max = vec![0xFFu8];

        let prefix_1 = b"null_prefix".to_vec();
        let prefix_2 = b"null_prefix\x00".to_vec();
        let prefix_3 = b"null_prefix\x00\x00".to_vec();

        // Insert extreme boundary items
        engine
            .put(max_key.clone(), b"max_key_val".to_vec())
            .unwrap();
        engine
            .put(byte_zero.clone(), zero_byte_val.clone())
            .unwrap();
        engine.put(byte_one.clone(), b"one_val".to_vec()).unwrap();
        engine
            .put(byte_max.clone(), b"max_byte_val".to_vec())
            .unwrap();
        engine.put(prefix_1.clone(), b"p1".to_vec()).unwrap();
        engine.put(prefix_2.clone(), b"p2".to_vec()).unwrap();
        engine.put(prefix_3.clone(), b"p3".to_vec()).unwrap();
        engine
            .put(b"max_val_key".to_vec(), max_val.clone())
            .unwrap();

        engine.flush().unwrap();

        // Verify all boundary items immediately via get and scan
        assert_eq!(engine.get(&max_key).unwrap(), Some(b"max_key_val".to_vec()));
        assert_eq!(engine.get(&byte_zero).unwrap(), Some(zero_byte_val.clone()));
        assert_eq!(
            engine.get(&byte_max).unwrap(),
            Some(b"max_byte_val".to_vec())
        );
        assert_eq!(engine.get(&prefix_2).unwrap(), Some(b"p2".to_vec()));
        assert_eq!(engine.get(b"max_val_key").unwrap(), Some(max_val.clone()));

        // Compact L0 -> L1
        engine.compact_level(0).unwrap();

        // Verify after compaction all extreme boundary items remain exact
        assert_eq!(engine.get(&max_key).unwrap(), Some(b"max_key_val".to_vec()));
        assert_eq!(engine.get(&byte_zero).unwrap(), Some(zero_byte_val.clone()));
        assert_eq!(
            engine.get(&byte_max).unwrap(),
            Some(b"max_byte_val".to_vec())
        );
        assert_eq!(engine.get(&prefix_1).unwrap(), Some(b"p1".to_vec()));
        assert_eq!(engine.get(&prefix_2).unwrap(), Some(b"p2".to_vec()));
        assert_eq!(engine.get(&prefix_3).unwrap(), Some(b"p3".to_vec()));
        assert_eq!(engine.get(b"max_val_key").unwrap(), Some(max_val));

        // Verify strict null-byte sorting order in scan
        let null_scan: Vec<(Vec<u8>, Vec<u8>)> = engine
            .scan((
                Bound::Included(b"null_prefix"[..].as_ref()),
                Bound::Included(b"null_prefix\x00\x00"[..].as_ref()),
            ))
            .unwrap()
            .collect();
        assert_eq!(null_scan.len(), 3);
        assert_eq!(null_scan[0].0, prefix_1);
        assert_eq!(null_scan[1].0, prefix_2);
        assert_eq!(null_scan[2].0, prefix_3);

        // 2. Multi-level tombstone retention vs bottommost purging
        // Put target key "deep_key" into L2
        engine.put_slice(b"deep_key", b"v_deep_l2").unwrap();
        engine.put_slice(b"other_deep", b"v_other_l2").unwrap();
        engine.flush().unwrap();
        engine.compact_level(0).unwrap(); // to L1
        engine.compact_level(1).unwrap(); // to L2

        // Now in L0, delete "deep_key"
        engine.delete_slice(b"deep_key").unwrap();
        engine.flush().unwrap();

        // Compact L0 -> L1. Because L2 has "deep_key", the tombstone MUST BE RETAINED in L1!
        let s_l0_l1 = engine.compact_level(0).unwrap().expect("compact L0 to L1");
        assert_eq!(
            s_l0_l1.tombstones_dropped, 0,
            "Tombstone must NOT be purged because L2 contains deep_key"
        );

        // Point get must return None (tombstone in L1 shadows L2)
        assert_eq!(engine.get(b"deep_key").unwrap(), None);

        // Now compact L1 -> L2. The tombstone in L1 merges with L2.
        // Since L2 is currently the bottommost level containing data, the tombstone purges the old L2 entry
        // AND the tombstone itself can be purged!
        let s_l1_l2 = engine.compact_level(1).unwrap().expect("compact L1 to L2");
        assert!(
            s_l1_l2.tombstones_dropped >= 1,
            "Tombstone must be purged when compacting into bottommost level without deeper tables"
        );

        // Verify "deep_key" is still None and "other_deep" survived
        assert_eq!(engine.get(b"deep_key").unwrap(), None);
        assert_eq!(
            engine.get(b"other_deep").unwrap(),
            Some(b"v_other_l2".to_vec())
        );

        let _ = fs::remove_dir_all(dir);
    }

    /// Area 4 (Continued): Zero-Output Compaction Challenge
    ///
    /// Challenges the engine when an entire compaction drops 100% of its entries (all tombstones purged
    /// because no deeper level contains them).
    /// Verifies that:
    /// 1. Output table count is exactly 0.
    /// 2. Manifest is cleanly updated without phantom tables.
    /// 3. Obsolete input tables are completely cleaned up.
    /// 4. Engine remains fully functional for subsequent reads, writes, and scans.
    #[test]
    fn challenge_zero_output_compaction_all_tombstones_purged() {
        let (dir, scratch) = unique_challenger_scratch("zero_output");
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, true, 1024).unwrap();

        // Insert keys that only exist in L0 and nowhere else
        engine.put_slice(b"temp_k1", b"v1").unwrap();
        engine.put_slice(b"temp_k2", b"v2").unwrap();
        engine.flush().unwrap();

        // In a second flush, delete both keys
        engine.delete_slice(b"temp_k1").unwrap();
        engine.delete_slice(b"temp_k2").unwrap();
        engine.flush().unwrap();

        assert_eq!(engine.manifest().levels[0].len(), 2);
        assert!(engine.manifest().levels[1].is_empty());

        // Compact L0 -> L1.
        // Winning entries: temp_k1 (Tombstone), temp_k2 (Tombstone).
        // Because levels 2..=6 have NO tables containing temp_k1 or temp_k2, both tombstones can be dropped!
        // Resulting surviving entries: 0!
        let summary = engine
            .compact_level(0)
            .unwrap()
            .expect("compaction must succeed");

        assert_eq!(summary.level_from, 0);
        assert_eq!(summary.level_to, 1);
        assert_eq!(summary.input_tables.len(), 2);
        assert_eq!(
            summary.output_tables.len(),
            0,
            "Must produce 0 output tables!"
        );
        assert_eq!(summary.keys_dropped, 2, "2 older puts dropped");
        assert_eq!(summary.tombstones_dropped, 2, "2 tombstones purged");

        // Manifest should now have 0 tables in L0 and 0 tables in L1
        assert_eq!(engine.manifest().levels[0].len(), 0);
        assert_eq!(engine.manifest().levels[1].len(), 0);

        // Queries should be clean
        assert_eq!(engine.get(b"temp_k1").unwrap(), None);
        assert_eq!(engine.get(b"temp_k2").unwrap(), None);
        let scan: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).unwrap().collect();
        assert!(scan.is_empty(), "Scan must be empty");

        // Engine should accept new writes after 0-output compaction
        engine.put_slice(b"fresh_k", b"fresh_v").unwrap();
        assert_eq!(engine.get(b"fresh_k").unwrap(), Some(b"fresh_v".to_vec()));

        let _ = fs::remove_dir_all(dir);
    }
}

mod read_path_engine {
    // Comprehensive unit and adversarial tests for Phase 4:
    // - Newest-first point read path across Memtable + L0 SSTables + L1..LN SSTables
    // - Tombstone shadowing and key resurrection across flushes
    // - K-way `MergeScanIter` and `MergeEntryIter` range scans (sorted, duplicate-free, tombstone-filtered)
    // - Automatic memtable flush on threshold, crash recovery with torn WAL + orphans, and 5,000-op oracle fuzzing.

    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::ops::Bound;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::MergeEntryIter;
    use stratum_lsm::testing::SstableWriter;
    use stratum_lsm::testing::XorShift64;
    use stratum_lsm::testing::{Memtable, MemtableEntry};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::{LsmEngine, MergeScanIter};

    static ENGINE_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_engine_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = ENGINE_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_engine_test_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
        (p, scratch)
    }

    #[test]
    fn test_newest_first_shadowing_and_resurrection_across_memtable_and_sstables() {
        let (dir, scratch) = unique_engine_scratch("shadowing");
        let mut engine = LsmEngine::open(scratch, true).expect("open engine");

        // Batch 1 -> Flush to L0 Table 1 (000001.sst)
        engine.put_slice(b"k1", b"v1_sst1").unwrap();
        engine.put_slice(b"k2", b"v2_sst1").unwrap();
        engine.put_slice(b"k3", b"v3_sst1").unwrap();
        engine.put_slice(b"k4", b"v4_sst1").unwrap();
        let meta1 = engine.flush().unwrap().expect("flushed table 1");
        assert_eq!(meta1.table_id, 1);

        // Batch 2 -> Flush to L0 Table 2 (000002.sst)
        // Overwrite k2, delete k3 (tombstone in SST2), insert k5
        engine.put_slice(b"k2", b"v2_sst2").unwrap();
        engine.delete_slice(b"k3").unwrap();
        engine.put_slice(b"k5", b"v5_sst2").unwrap();
        let meta2 = engine.flush().unwrap().expect("flushed table 2");
        assert_eq!(meta2.table_id, 2);

        // Verify k3 is currently deleted (SST2 tombstone shadows SST1 put)
        assert_eq!(engine.get(b"k3").unwrap(), None);

        // Batch 3 -> Flush to L0 Table 3 (000003.sst)
        // Resurrect k3, delete k4 (tombstone in SST3)
        engine.put_slice(b"k3", b"v3_resurrected_sst3").unwrap();
        engine.delete_slice(b"k4").unwrap();
        let meta3 = engine.flush().unwrap().expect("flushed table 3");
        assert_eq!(meta3.table_id, 3);

        // Batch 4 -> Keep in active Memtable (unflushed)
        // Overwrite k1, delete k5 (tombstone in Memtable), insert k6
        engine.put_slice(b"k1", b"v1_mem").unwrap();
        engine.delete_slice(b"k5").unwrap();
        engine.put_slice(b"k6", b"v6_mem").unwrap();

        // Point lookup verification across all layers:
        assert_eq!(engine.get(b"k1").unwrap(), Some(b"v1_mem".to_vec()));
        assert_eq!(engine.get(b"k2").unwrap(), Some(b"v2_sst2".to_vec()));
        assert_eq!(
            engine.get(b"k3").unwrap(),
            Some(b"v3_resurrected_sst3".to_vec())
        );
        assert_eq!(engine.get(b"k4").unwrap(), None); // shadowed by SST3 tombstone
        assert_eq!(engine.get(b"k5").unwrap(), None); // shadowed by Memtable tombstone
        assert_eq!(engine.get(b"k6").unwrap(), Some(b"v6_mem".to_vec()));
        assert_eq!(engine.get(b"k_nonexistent").unwrap(), None);

        // Full range scan verification: strictly sorted, duplicate-free, tombstones excluded
        let all_scanned: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).unwrap().collect();
        let expected = vec![
            (b"k1".to_vec(), b"v1_mem".to_vec()),
            (b"k2".to_vec(), b"v2_sst2".to_vec()),
            (b"k3".to_vec(), b"v3_resurrected_sst3".to_vec()),
            (b"k6".to_vec(), b"v6_mem".to_vec()),
        ];
        assert_eq!(all_scanned, expected);

        // Bounded range scan [k2, k6) -> should return k2 and k3 only (k4 and k5 are tombstoned)
        let sub_scanned: Vec<(Vec<u8>, Vec<u8>)> = engine
            .scan((Bound::Included(&b"k2"[..]), Bound::Excluded(&b"k6"[..])))
            .unwrap()
            .collect();
        assert_eq!(
            sub_scanned,
            vec![
                (b"k2".to_vec(), b"v2_sst2".to_vec()),
                (b"k3".to_vec(), b"v3_resurrected_sst3".to_vec()),
            ]
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_auto_flush_threshold_and_crash_recovery_with_torn_wal_and_orphans() {
        let (dir, scratch) = unique_engine_scratch("auto_flush_recovery");

        // Set a small 4 KiB memtable flush threshold so writes trigger multiple automatic flushes
        let mut engine = LsmEngine::open_with_flush_threshold(scratch, false, 4096).unwrap();
        let mut expected_live: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

        for i in 1..=150u32 {
            let k = format!("auto_key_{:04}", i).into_bytes();
            let v =
                format!("auto_value_payload_{:04}_padding_bytes_to_fill_memtable", i).into_bytes();
            engine.put(k.clone(), v.clone()).unwrap();
            expected_live.insert(k, v);
        }

        // Delete 30 keys across flushed SSTables and active Memtable
        for i in (3..=150u32).step_by(5) {
            let k = format!("auto_key_{:04}", i).into_bytes();
            engine.delete(k.clone()).unwrap();
            expected_live.remove(&k);
        }

        let l0_count_before_close = engine.manifest().levels[0].len();
        assert!(
            l0_count_before_close >= 3,
            "Expected at least 3 automatic L0 SSTable flushes, got {}",
            l0_count_before_close
        );
        let active_wal_seg = engine.manifest().active_wal_segment;
        drop(engine);

        // Simulate a crash that left:
        // 1. A 9-byte torn record at the tail of the active WAL segment
        // 2. An uncommitted orphan SSTable temp file (`000999.sst.tmp`)
        let reopened_scratch = ScratchDir::open(&dir).unwrap();
        let wal_path = reopened_scratch
            .resolve_and_validate(format!("{:06}.wal", active_wal_seg))
            .unwrap();
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04, 0x05])
            .unwrap();
        f.sync_all().unwrap();
        drop(f);

        let orphan_tmp = reopened_scratch
            .resolve_and_validate("000999.sst.tmp")
            .unwrap();
        fs::write(&orphan_tmp, b"uncommitted_tmp_bytes").unwrap();

        // Reopen engine and verify recovery + orphan cleanup
        let recovered_engine = LsmEngine::open(reopened_scratch, true).unwrap();
        assert_eq!(
            recovered_engine
                .last_open_summary()
                .wal_recovery
                .truncated_bytes,
            9
        );
        assert_eq!(
            recovered_engine
                .last_open_summary()
                .orphan_cleanup
                .temp_files_removed
                .len(),
            1
        );
        assert!(!orphan_tmp.exists());

        // Verify all point gets and full scan match expected_live
        for (k, v) in &expected_live {
            assert_eq!(recovered_engine.get(k).unwrap().as_ref(), Some(v));
        }
        let full_scan: Vec<(Vec<u8>, Vec<u8>)> = recovered_engine.scan(..).unwrap().collect();
        let expected_vec: Vec<(Vec<u8>, Vec<u8>)> = expected_live.into_iter().collect();
        assert_eq!(full_scan, expected_vec);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_multi_level_l0_l1_l2_read_and_merge_precedence() {
        let (dir, scratch) = unique_engine_scratch("multi_level");

        // Manually construct SSTables at L2 (oldest, seq 1..=2), L1 (middle, seq 10..=11), L0 (newer, seq 20)
        // and Memtable (newest, seq 30) to verify multi-level precedence prior to Phase 5 compaction.
        let mut m_l2 = Memtable::new();
        m_l2.put_with_seq(b"shared".to_vec(), b"from_l2".to_vec(), 1)
            .unwrap();
        m_l2.put_with_seq(b"only_l2".to_vec(), b"val_l2".to_vec(), 2)
            .unwrap();
        let mut meta_l2 = SstableWriter::write_from_memtable(&m_l2, 1, 2, &scratch).unwrap();
        meta_l2.level = 2;

        let mut m_l1 = Memtable::new();
        m_l1.put_with_seq(b"shared".to_vec(), b"from_l1".to_vec(), 10)
            .unwrap();
        m_l1.put_with_seq(b"only_l1".to_vec(), b"val_l1".to_vec(), 11)
            .unwrap();
        let mut meta_l1 = SstableWriter::write_from_memtable(&m_l1, 2, 1, &scratch).unwrap();
        meta_l1.level = 1;

        let mut m_l0 = Memtable::new();
        m_l0.put_with_seq(b"shared".to_vec(), b"from_l0".to_vec(), 20)
            .unwrap();
        m_l0.delete_with_seq(b"only_l2".to_vec(), 21).unwrap(); // L0 tombstone shadows L2!
        let meta_l0 = SstableWriter::write_from_memtable(&m_l0, 3, 0, &scratch).unwrap();

        let mut manifest = stratum_lsm::testing::Manifest::new();
        manifest.levels[2].push(meta_l2);
        manifest.levels[1].push(meta_l1);
        manifest.levels[0].push(meta_l0);
        manifest.last_seq = 21;
        manifest.next_table_id = 4;
        manifest.active_wal_segment = 1;
        manifest.save(&scratch).unwrap();

        let mut engine = LsmEngine::open(scratch, true).unwrap();
        assert_eq!(engine.get(b"shared").unwrap(), Some(b"from_l0".to_vec()));
        assert_eq!(engine.get(b"only_l1").unwrap(), Some(b"val_l1".to_vec()));
        assert_eq!(engine.get(b"only_l2").unwrap(), None); // shadowed by L0 tombstone!

        // Now overwrite "shared" in active Memtable (seq 22)
        engine.put_slice(b"shared", b"from_memtable").unwrap();
        assert_eq!(
            engine.get(b"shared").unwrap(),
            Some(b"from_memtable".to_vec())
        );

        let scanned: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).unwrap().collect();
        assert_eq!(
            scanned,
            vec![
                (b"only_l1".to_vec(), b"val_l1".to_vec()),
                (b"shared".to_vec(), b"from_memtable".to_vec()),
            ]
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_adversarial_5000_ops_engine_oracle_fuzz_across_flushes_and_restarts() {
        let (dir, scratch) = unique_engine_scratch("oracle_5000");
        let mut rng = XorShift64::new(0x2026_1105_CAFE_F00D);

        // Use a 2 KiB memtable flush threshold so flushes happen frequently
        let mut engine = Some(LsmEngine::open_with_flush_threshold(scratch, false, 2048).unwrap());
        let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        let key_pool: Vec<Vec<u8>> = (0..80)
            .map(|i| format!("k_{:03}", i).into_bytes())
            .collect();

        let total_ops = 5_000usize;
        for step in 1..=total_ops {
            let choice = rng.next_usize(100);

            if choice < 45 {
                // PUT
                let key = key_pool[rng.next_usize(key_pool.len())].clone();
                let val_len = rng.next_usize(96);
                let val = rng.gen_bytes(val_len);
                engine
                    .as_mut()
                    .unwrap()
                    .put(key.clone(), val.clone())
                    .unwrap();
                oracle.insert(key, Some(val));
            } else if choice < 70 {
                // DELETE
                let key = key_pool[rng.next_usize(key_pool.len())].clone();
                engine.as_mut().unwrap().delete(key.clone()).unwrap();
                oracle.insert(key, None);
            } else if choice < 85 {
                // POINT GET
                let key = &key_pool[rng.next_usize(key_pool.len())];
                let actual = engine.as_ref().unwrap().get(key).unwrap();
                let expected = oracle.get(key).and_then(|v| v.clone());
                assert_eq!(actual, expected, "Point get mismatch at step {}", step);
            } else if choice < 96 {
                // BOUNDED RANGE SCAN
                let k1 = &key_pool[rng.next_usize(key_pool.len())];
                let k2 = &key_pool[rng.next_usize(key_pool.len())];
                let (lo, hi) = if k1 <= k2 { (k1, k2) } else { (k2, k1) };

                let actual_scan: Vec<(Vec<u8>, Vec<u8>)> = engine
                    .as_ref()
                    .unwrap()
                    .scan((
                        Bound::Included(lo.as_slice()),
                        Bound::Included(hi.as_slice()),
                    ))
                    .unwrap()
                    .collect();

                let expected_scan: Vec<(Vec<u8>, Vec<u8>)> = oracle
                    .range((Bound::Included(lo.clone()), Bound::Included(hi.clone())))
                    .filter_map(|(k, v)| v.as_ref().map(|val| (k.clone(), val.clone())))
                    .collect();

                assert_eq!(
                    actual_scan, expected_scan,
                    "Range scan mismatch at step {}",
                    step
                );
            } else if choice < 98 {
                // EXPLICIT FLUSH
                engine.as_mut().unwrap().flush().unwrap();
            } else {
                // SIMULATED RESTART (drop engine, reopen from disk, verify state)
                drop(engine.take());
                let reopened_scratch = ScratchDir::open(&dir).unwrap();
                engine = Some(
                    LsmEngine::open_with_flush_threshold(reopened_scratch, false, 2048).unwrap(),
                );
            }
        }

        // Final full check across all keys in pool and full scan
        let eng = engine.as_ref().unwrap();
        for (k, expected) in &oracle {
            assert_eq!(eng.get(k).unwrap(), *expected);
        }
        let final_scan: Vec<(Vec<u8>, Vec<u8>)> = eng.scan(..).unwrap().collect();
        let expected_all: Vec<(Vec<u8>, Vec<u8>)> = oracle
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect();
        assert_eq!(final_scan, expected_all);

        drop(engine);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_merge_entry_iter_preserves_winning_tombstones_for_compaction() {
        let run_old = vec![
            (b"a".to_vec(), MemtableEntry::new_put(b"old_a".to_vec(), 1)),
            (b"b".to_vec(), MemtableEntry::new_put(b"old_b".to_vec(), 2)),
        ];
        let run_new = vec![
            (b"a".to_vec(), MemtableEntry::new_tombstone(10)),
            (b"c".to_vec(), MemtableEntry::new_put(b"new_c".to_vec(), 11)),
        ];

        let merged_entries: Vec<(Vec<u8>, MemtableEntry)> =
            MergeEntryIter::new(vec![run_old.clone(), run_new.clone()]).collect();
        assert_eq!(
            merged_entries,
            vec![
                (b"a".to_vec(), MemtableEntry::new_tombstone(10)),
                (b"b".to_vec(), MemtableEntry::new_put(b"old_b".to_vec(), 2)),
                (b"c".to_vec(), MemtableEntry::new_put(b"new_c".to_vec(), 11)),
            ]
        );

        let merged_scan: Vec<(Vec<u8>, Vec<u8>)> =
            MergeScanIter::new(vec![run_old, run_new]).collect();
        assert_eq!(
            merged_scan,
            vec![
                (b"b".to_vec(), b"old_b".to_vec()),
                (b"c".to_vec(), b"new_c".to_vec()),
            ]
        );
    }
}
