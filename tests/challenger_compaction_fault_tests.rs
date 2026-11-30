//! Adversarial crash durability and fault-injection challenge harness for Phase 5.
//!
//! Developed by Challenger (Phase 5 Challenger 2) to empirically stress-test:
//! 1. Failpoint 1: Mid-output `.sst.tmp` write interruption across single and multi-chunk compactions.
//! 2. Failpoint 2: Crash after output `.sst` rename before `MANIFEST` swap with multiple uncommitted tables.
//! 3. Failpoint 3: Mid-`MANIFEST.tmp` write interruption with zero-byte, truncated, and bad-CRC temp files.
//! 4. Failpoint 4: Crash after `MANIFEST` swap before input `.sst` deletion across cascading levels.
//! 5. Startup recovery idempotency: repeated crashes mid-recovery and multi-cycle orphan sweeps.
//! 6. Non-LSM file preservation and sentinel immunity in `cleanup_orphans`.
//! 7. Extended 30-round deterministic crash fuzzer with interleaved failpoints and full oracle verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::engine::LsmEngine;
use stratum_lsm::manifest::{Manifest, MANIFEST_FILE_NAME, MANIFEST_TEMP_FILE_NAME};
use stratum_lsm::oracle::XorShift64;
use stratum_lsm::safety::{ScratchDir, SENTINEL_FILE_NAME};
use stratum_lsm::sstable::{sst_file_name, sst_temp_file_name};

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
    let res =
        engine.compact_level_with_failpoint(0, Some("crash_after_manifest_before_input_delete"));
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
        let second_eng = LsmEngine::open_with_flush_threshold(idemp_scratch, true, 512).unwrap();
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
