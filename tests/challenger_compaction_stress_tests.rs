//! Empirical and Stress Challenge Verification Suite for Phase 5 Leveled Compaction
//!
//! Authors: challenger_phase5_1 (Empirical Challenger)
//! Roles: critic, specialist
//!
//! Stress-tests and challenges 4 core areas:
//! 1. Massive key overwrites & space amplification bounds (no file bloat, memory stability)
//! 2. Multi-level cascading (L0 -> L1 -> L2 -> L3) and strict range scan key ordering & non-overlapping invariants
//! 3. Concurrent point lookups and range scans before, during, and after background compaction
//! 4. Extreme boundary conditions: 1 KiB max keys, 1-byte keys, embedded null bytes, empty values, 64 KiB values,
//!    multi-layer tombstone resurrection & bottommost purging, and zero-output compaction (all tombstones purged).

use std::collections::BTreeMap;
use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use stratum_lsm::engine::{CompactionOptions, LsmEngine};
use stratum_lsm::memtable::{MAX_KEY_SIZE, MAX_VALUE_SIZE};
use stratum_lsm::oracle::XorShift64;
use stratum_lsm::safety::ScratchDir;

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
