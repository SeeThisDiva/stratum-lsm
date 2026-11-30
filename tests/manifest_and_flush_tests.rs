//! Comprehensive tests for Phase 3 Manifest persistence, atomic Memtable flush,
//! crash-stage atomicity (old state vs new state, never mixed), and orphan cleanup.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::error::StorageError;
use stratum_lsm::manifest::{
    flush_memtable_atomic, Manifest, DEFAULT_NUM_LEVELS, MANIFEST_FILE_NAME,
    MANIFEST_TEMP_FILE_NAME,
};
use stratum_lsm::memtable::Memtable;
use stratum_lsm::safety::{ScratchDir, SENTINEL_FILE_NAME};
use stratum_lsm::sstable::{
    sst_file_name, sst_temp_file_name, SstableMeta, SstableReader, SstableWriter,
};
use stratum_lsm::wal::{wal_file_name, WalRecordKind, WalRecovery, WalWriter};

static MANIFEST_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_manifest_scratch(name: &str) -> (PathBuf, ScratchDir) {
    let id = MANIFEST_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "stratum_manifest_test_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&p);
    let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
    (p, scratch)
}

#[test]
fn test_manifest_encode_decode_save_and_crc_verification() {
    let (dir, scratch) = unique_manifest_scratch("save_load");

    let mut manifest = Manifest::load_or_create(&scratch).expect("create initial manifest");
    assert_eq!(manifest.last_seq, 0);
    assert_eq!(manifest.next_table_id, 1);
    assert_eq!(manifest.active_wal_segment, 1);
    assert_eq!(manifest.levels.len(), DEFAULT_NUM_LEVELS);
    assert_eq!(manifest.total_tables(), 0);

    // Ensure MANIFEST.tmp was renamed away and MANIFEST exists
    assert!(!scratch
        .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
        .unwrap()
        .exists());
    assert!(scratch
        .resolve_and_validate(MANIFEST_FILE_NAME)
        .unwrap()
        .exists());

    // Record 2 flushed tables in L0 and 1 table in L1
    let meta1 = SstableMeta {
        table_id: 1,
        level: 0,
        file_size: 4096,
        entry_count: 50,
        min_seq: 1,
        max_seq: 50,
        min_key: b"a".to_vec(),
        max_key: b"m".to_vec(),
    };
    manifest.record_flush(meta1.clone(), 2, &scratch).unwrap();

    let meta2 = SstableMeta {
        table_id: 2,
        level: 0,
        file_size: 8192,
        entry_count: 100,
        min_seq: 51,
        max_seq: 150,
        min_key: b"b".to_vec(),
        max_key: b"z".to_vec(),
    };
    manifest.record_flush(meta2.clone(), 3, &scratch).unwrap();

    // Reload from disk and verify identical state
    let loaded = Manifest::load(&scratch).expect("load manifest from disk");
    assert_eq!(loaded, manifest);
    assert_eq!(loaded.last_seq, 150);
    assert_eq!(loaded.next_table_id, 3);
    assert_eq!(loaded.active_wal_segment, 3);
    assert_eq!(loaded.levels[0], vec![meta1, meta2]);
    assert!(loaded.live_table_ids().contains(&1));
    assert!(loaded.live_table_ids().contains(&2));

    // Flip 1 bit in MANIFEST on disk and verify CRC32C rejection
    let manifest_path = scratch.resolve_and_validate(MANIFEST_FILE_NAME).unwrap();
    let mut raw = fs::read(&manifest_path).unwrap();
    raw[10] ^= 0x01;
    fs::write(&manifest_path, &raw).unwrap();

    let err = Manifest::load(&scratch).unwrap_err();
    assert!(matches!(err, StorageError::CrcMismatch { .. }));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_atomic_memtable_flush_end_to_end_multi_cycle() {
    let (dir, scratch) = unique_manifest_scratch("atomic_flush_cycles");

    let mut manifest = Manifest::load_or_create(&scratch).unwrap();
    let mut wal =
        WalWriter::open(wal_file_name(manifest.active_wal_segment), &scratch, true).unwrap();
    let mut memtable = Memtable::new();

    // Flush on empty memtable is a clean no-op
    assert_eq!(
        flush_memtable_atomic(&mut memtable, &mut wal, &mut manifest, &scratch).unwrap(),
        None
    );

    // Cycle 1: Write 30 keys to WAL + Memtable, then flush
    for i in 1..=30u64 {
        let k = format!("k_{:03}", i).into_bytes();
        let v = format!("v_c1_{:03}", i).into_bytes();
        wal.append(i, WalRecordKind::Put, &k, &v).unwrap();
        memtable.put_with_seq(k, v, i).unwrap();
    }

    let meta1 = flush_memtable_atomic(&mut memtable, &mut wal, &mut manifest, &scratch)
        .unwrap()
        .expect("flush 1 must produce SstableMeta");

    assert_eq!(meta1.table_id, 1);
    assert_eq!(meta1.max_seq, 30);
    assert!(memtable.is_empty());
    assert_eq!(memtable.next_seq(), 31);
    assert_eq!(wal.segment_num(), 2);
    assert_eq!(manifest.active_wal_segment, 2);
    assert_eq!(manifest.last_seq, 30);
    // Old WAL segment 000001.wal must be deleted after manifest commit
    assert!(!scratch.resolve_and_validate("000001.wal").unwrap().exists());
    assert!(scratch.resolve_and_validate("000002.wal").unwrap().exists());
    assert!(scratch.resolve_and_validate("000001.sst").unwrap().exists());

    // Cycle 2: Write 20 more ops (including deletes), then flush
    for i in 31..=50u64 {
        let k = format!("k_{:03}", i - 30).into_bytes();
        if i % 2 == 0 {
            wal.append(i, WalRecordKind::Delete, &k, b"").unwrap();
            memtable.delete_with_seq(k, i).unwrap();
        } else {
            let v = format!("v_c2_{:03}", i).into_bytes();
            wal.append(i, WalRecordKind::Put, &k, &v).unwrap();
            memtable.put_with_seq(k, v, i).unwrap();
        }
    }

    let meta2 = flush_memtable_atomic(&mut memtable, &mut wal, &mut manifest, &scratch)
        .unwrap()
        .expect("flush 2 must produce SstableMeta");

    assert_eq!(meta2.table_id, 2);
    assert_eq!(meta2.min_seq, 31);
    assert_eq!(meta2.max_seq, 50);
    assert_eq!(memtable.next_seq(), 51);
    assert_eq!(wal.segment_num(), 3);
    assert!(!scratch.resolve_and_validate("000002.wal").unwrap().exists());
    assert!(scratch.resolve_and_validate("000003.wal").unwrap().exists());
    assert!(scratch.resolve_and_validate("000002.sst").unwrap().exists());

    // Verify both SSTables on disk can be opened and read cleanly
    let mut r1 = SstableReader::open(sst_file_name(1), &scratch).unwrap();
    let mut r2 = SstableReader::open(sst_file_name(2), &scratch).unwrap();
    assert_eq!(r1.get_value(b"k_002").unwrap(), Some(b"v_c1_002".to_vec()));
    // In table 2 (seq 32), k_002 was deleted (tombstone)
    assert!(r2.get_entry(b"k_002").unwrap().unwrap().is_tombstone());

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_crash_at_every_flush_stage_preserves_old_or_new_state_and_cleans_orphans() {
    let (dir, scratch) = unique_manifest_scratch("crash_stages");

    // Initialize Manifest (state 0: active_wal_segment = 1, no SSTables)
    let mut manifest = Manifest::load_or_create(&scratch).unwrap();
    let mut wal = WalWriter::open("000001.wal", &scratch, true).unwrap();
    let mut memtable = Memtable::new();

    for seq in 1..=10u64 {
        let k = format!("key_{:02}", seq).into_bytes();
        let v = format!("val_{:02}", seq).into_bytes();
        wal.append(seq, WalRecordKind::Put, &k, &v).unwrap();
        memtable.put_with_seq(k, v, seq).unwrap();
    }
    drop(wal);

    // =========================================================================
    // Stage A Crash: Crash while writing 000001.sst.tmp (before rename to .sst)
    // =========================================================================
    let partial_tmp = scratch.resolve_and_validate(sst_temp_file_name(1)).unwrap();
    fs::write(&partial_tmp, b"partial_uncommitted_sstable_bytes").unwrap();

    // Restart & Recover:
    let recovered_manifest_a = Manifest::load(&scratch).unwrap();
    assert_eq!(recovered_manifest_a.total_tables(), 0);
    let cleanup_a = recovered_manifest_a.cleanup_orphans(&scratch).unwrap();
    assert_eq!(cleanup_a.temp_files_removed.len(), 1);
    assert!(!partial_tmp.exists());

    // WAL 000001.wal is untouched and recovers all 10 records into Memtable
    let mut rec_mem_a = Memtable::new();
    let wal_sum_a = WalRecovery::recover("000001.wal", &scratch, &mut rec_mem_a).unwrap();
    assert_eq!(wal_sum_a.records_replayed, 10);
    assert_eq!(rec_mem_a.get(b"key_10"), Some(&b"val_10"[..]));

    // =========================================================================
    // Stage B Crash: 000001.sst was written & renamed, and MANIFEST.tmp was
    // partially written, but MANIFEST was NOT renamed yet!
    // =========================================================================
    SstableWriter::write_from_memtable(&memtable, 1, 0, &scratch).unwrap();
    let manifest_tmp = scratch
        .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
        .unwrap();
    fs::write(&manifest_tmp, b"partial_manifest_tmp").unwrap();

    // Restart & Recover:
    // Old MANIFEST is still authoritative (0 tables, active_wal_segment = 1).
    let recovered_manifest_b = Manifest::load(&scratch).unwrap();
    assert_eq!(recovered_manifest_b.total_tables(), 0);
    assert_eq!(recovered_manifest_b.active_wal_segment, 1);

    let cleanup_b = recovered_manifest_b.cleanup_orphans(&scratch).unwrap();
    // Both MANIFEST.tmp and unreferenced 000001.sst must be removed as orphans!
    assert_eq!(cleanup_b.temp_files_removed.len(), 1);
    assert_eq!(cleanup_b.orphan_ssts_removed.len(), 1);
    assert!(!manifest_tmp.exists());
    assert!(!scratch.resolve_and_validate("000001.sst").unwrap().exists());

    // And 000001.wal still recovers all 10 acknowledged writes (pure OLD state, zero mix!)
    let mut rec_mem_b = Memtable::new();
    let wal_sum_b = WalRecovery::recover("000001.wal", &scratch, &mut rec_mem_b).unwrap();
    assert_eq!(wal_sum_b.records_replayed, 10);
    assert_eq!(rec_mem_b.get(b"key_01"), Some(&b"val_01"[..]));

    // =========================================================================
    // Stage C Crash: 000001.sst written, 000002.wal created, MANIFEST atomically
    // renamed, but crash happened BEFORE obsolete 000001.wal was deleted!
    // =========================================================================
    let meta = SstableWriter::write_from_memtable(&memtable, 1, 0, &scratch).unwrap();
    let _wal2 = WalWriter::open("000002.wal", &scratch, true).unwrap();
    manifest.record_flush(meta, 2, &scratch).unwrap();
    // Notice 000001.wal still exists on disk right now!
    assert!(scratch.resolve_and_validate("000001.wal").unwrap().exists());

    // Restart & Recover:
    // New MANIFEST is authoritative (1 table in L0, active_wal_segment = 2).
    let recovered_manifest_c = Manifest::load(&scratch).unwrap();
    assert_eq!(recovered_manifest_c.total_tables(), 1);
    assert_eq!(recovered_manifest_c.active_wal_segment, 2);

    let cleanup_c = recovered_manifest_c.cleanup_orphans(&scratch).unwrap();
    // Obsolete 000001.wal (< active_wal_segment 2) is cleaned up!
    assert_eq!(cleanup_c.obsolete_wals_removed.len(), 1);
    assert!(!scratch.resolve_and_validate("000001.wal").unwrap().exists());
    // Live 000001.sst, active 000002.wal, MANIFEST, and .lsm-scratch sentinel remain intact!
    assert!(scratch.resolve_and_validate("000001.sst").unwrap().exists());
    assert!(scratch.resolve_and_validate("000002.wal").unwrap().exists());
    assert!(scratch
        .resolve_and_validate(MANIFEST_FILE_NAME)
        .unwrap()
        .exists());
    assert!(scratch
        .resolve_and_validate(SENTINEL_FILE_NAME)
        .unwrap()
        .exists());

    let _ = fs::remove_dir_all(dir);
}
