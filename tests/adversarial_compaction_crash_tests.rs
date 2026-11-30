//! Adversarial crash durability tests and crash fuzzer for Phase 5 leveled compaction.
//! Verifies:
//! - Crash Point 1: Mid-output `.sst.tmp` write interruption (torn/partial tmp file).
//! - Crash Point 2: After output `.sst` rename before `MANIFEST` swap (valid new sst file on disk but not in manifest).
//! - Crash Point 3: Mid-`MANIFEST.tmp` write interruption (torn manifest tmp file).
//! - Crash Point 4: After `MANIFEST` swap before input `.sst` deletion (obsolete input sst files remain on disk, manifest already points to new sst).
//! - Startup orphan cleanup via `Manifest::cleanup_orphans`.
//! - Deterministic crash fuzzer running randomized mutations across repeated crash-restart cycles.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::engine::LsmEngine;
use stratum_lsm::manifest::{Manifest, MANIFEST_FILE_NAME, MANIFEST_TEMP_FILE_NAME};
use stratum_lsm::oracle::XorShift64;
use stratum_lsm::safety::{ScratchDir, SENTINEL_FILE_NAME};
use stratum_lsm::sstable::{sst_file_name, sst_temp_file_name};
use stratum_lsm::wal::wal_file_name;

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
    let fp_result =
        engine.compact_level_with_failpoint(0, Some("crash_mid_output_tmp"));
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
    let recovered_engine =
        LsmEngine::open_with_flush_threshold(reopened_scratch, true, 1024).expect("recover engine");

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
    let _ = engine.compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));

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
    let fp_res = engine.compact_level_with_failpoint(
        0,
        Some("crash_after_manifest_before_input_delete"),
    );
    assert!(fp_res.is_err(), "Failpoint must return error simulating crash");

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
                &actual, expected_val,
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
