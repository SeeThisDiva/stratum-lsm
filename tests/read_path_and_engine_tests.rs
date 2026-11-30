//! Comprehensive unit and adversarial tests for Phase 4:
//! - Newest-first point read path across Memtable + L0 SSTables + L1..LN SSTables
//! - Tombstone shadowing and key resurrection across flushes
//! - K-way `MergeScanIter` and `MergeEntryIter` range scans (sorted, duplicate-free, tombstone-filtered)
//! - Automatic memtable flush on threshold, crash recovery with torn WAL + orphans, and 5,000-op oracle fuzzing.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::engine::{LsmEngine, MergeEntryIter, MergeScanIter};
use stratum_lsm::memtable::{Memtable, MemtableEntry};
use stratum_lsm::oracle::XorShift64;
use stratum_lsm::safety::ScratchDir;
use stratum_lsm::sstable::SstableWriter;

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
        let v = format!("auto_value_payload_{:04}_padding_bytes_to_fill_memtable", i).into_bytes();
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
        recovered_engine.last_open_summary().wal_recovery.truncated_bytes,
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

    let mut manifest = stratum_lsm::manifest::Manifest::new();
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
                .range((
                    Bound::Included(lo.clone()),
                    Bound::Included(hi.clone()),
                ))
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
