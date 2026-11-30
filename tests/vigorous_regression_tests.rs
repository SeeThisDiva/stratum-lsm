#![forbid(unsafe_code)]

use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use stratum_lsm::bloom::{BloomFilter, BLOOM_MAGIC, BLOOM_VERSION};
use stratum_lsm::crc32c::crc32c;
use stratum_lsm::error::{SafetyError, StorageError};
use stratum_lsm::fs::{CountingFs, Fs, OpenOptionsSpec, SimFs};
use stratum_lsm::manifest::{Manifest, MANIFEST_MAGIC, MANIFEST_VERSION};
use stratum_lsm::memtable::Memtable;
use stratum_lsm::safety::{ChildProcessGuard, ScratchDir};
use stratum_lsm::sstable::{sst_file_name, SstableFooter, SstableReader, SSTABLE_MAGIC};
use stratum_lsm::{CompactionOptions, LsmEngine};

#[test]
fn regression_bug01_auto_compaction_stops_on_error_without_deadlock() {
    let sim = Arc::new(SimFs::new());
    let counting = Arc::new(CountingFs::new(sim.clone()));
    let scratch = ScratchDir::create_with_fs("reg_bug01", counting.clone()).expect("scratch");

    let mut engine = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 4096).unwrap();
    engine.set_compaction_options(
        CompactionOptions::default()
            .l0_trigger_files(4)
            .target_file_size(4096),
    );
    for i in 0..4u32 {
        engine
            .put(
                format!("k_{}", i).into_bytes(),
                format!("v_{}", i).into_bytes(),
            )
            .unwrap();
        engine.flush().unwrap();
    }

    // Corrupt 000001.sst so background compaction encounters Err(CrcMismatch)
    let sst1 = scratch.resolve_and_validate(sst_file_name(1)).unwrap();
    let mut bytes = sim.read(&sst1).unwrap();
    bytes[0] ^= 0xFF;
    {
        let mut f = sim
            .open_file(
                &sst1,
                OpenOptionsSpec::new()
                    .write(true)
                    .create(true)
                    .truncate(true),
            )
            .unwrap();
        f.write_all(&bytes).unwrap();
        f.sync_all().unwrap();
    }

    counting.reset();
    let engine = Arc::new(engine);
    engine.set_auto_compaction(true);
    engine.trigger_compaction().unwrap();

    let (tx, rx) = mpsc::channel();
    let eng_clone = Arc::clone(&engine);
    let handle = thread::spawn(move || {
        let res = eng_clone.wait_for_compaction();
        let _ = tx.send(res);
    });

    let wait_res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("wait_for_compaction must not hang on error");
    assert!(wait_res.is_ok());
    handle.join().unwrap();
    assert!(!engine.compaction_in_progress());
    assert!(
        counting.snapshot().files_opened < 20,
        "Compactor must stop retrying on error instead of spinning (opened={})",
        counting.snapshot().files_opened
    );
}

#[test]
fn regression_bug02_wal_strictly_enforces_scratch_quota_on_hot_key_overwrites() {
    let sim = Arc::new(SimFs::new());
    let scratch = ScratchDir::create_with_fs("reg_bug02", sim)
        .expect("scratch")
        .with_quota(2_048);

    let mut engine = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 64 * 1024)
        .expect("open engine");
    let mut saw_quota = false;
    for i in 0..40u32 {
        let mut v = vec![b'X'; 512];
        v[0..4].copy_from_slice(&i.to_le_bytes());
        match engine.put(b"hot_key".to_vec(), v) {
            Ok(()) => {}
            Err(StorageError::Safety(SafetyError::QuotaExceeded { .. })) => {
                saw_quota = true;
                break;
            }
            Err(other) => panic!("Unexpected error: {:?}", other),
        }
    }
    assert!(
        saw_quota,
        "Expected QuotaExceeded during hot-key WAL appends"
    );
    let used = scratch.calculate_total_size().unwrap();
    assert!(used <= 2_048, "Scratch usage {} exceeded quota 2048", used);
}

#[test]
fn regression_bug03_failed_put_never_leaks_unacked_write_into_memtable_or_wal() {
    let sim = Arc::new(SimFs::new());
    let scratch = ScratchDir::create_with_fs("reg_bug03", sim.clone())
        .expect("scratch")
        .with_quota(600);

    let mut engine =
        LsmEngine::open_with_flush_threshold(scratch.clone(), true, 260).expect("open engine");
    let mut acked = Vec::new();
    let mut failed_key: Option<Vec<u8>> = None;

    for i in 0..20u32 {
        let k = format!("rk_{:02}", i).into_bytes();
        let v = vec![b'B'; 150];
        match engine.put(k.clone(), v.clone()) {
            Ok(()) => acked.push((k, v)),
            Err(StorageError::Safety(SafetyError::QuotaExceeded { .. })) => {
                failed_key = Some(k);
                break;
            }
            Err(other) => panic!("Unexpected error: {:?}", other),
        }
    }

    let fk = failed_key.expect("Expected put to fail with QuotaExceeded");
    assert_eq!(
        engine.get(&fk).unwrap(),
        None,
        "Failed put key must NOT be visible in Memtable"
    );
    drop(engine);

    sim.crash(0xFA11_BEEF);

    let raised = scratch.with_quota(64 * 1024);
    let recovered = LsmEngine::open_with_flush_threshold(raised, true, 260).unwrap();
    assert_eq!(
        recovered.get(&fk).unwrap(),
        None,
        "Failed put key must NOT survive in WAL across crash"
    );
    for (k, v) in acked {
        assert_eq!(recovered.get(&k).unwrap(), Some(v));
    }
}

#[test]
fn regression_bug04_manifest_and_sstable_reject_oom_bombs_without_panic() {
    // 1. Manifest table_count = u32::MAX
    let mut mbuf = Vec::new();
    mbuf.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    mbuf.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
    mbuf.extend_from_slice(&0u64.to_le_bytes());
    mbuf.extend_from_slice(&1u64.to_le_bytes());
    mbuf.extend_from_slice(&1u64.to_le_bytes());
    mbuf.extend_from_slice(&1u32.to_le_bytes());
    mbuf.extend_from_slice(&0u32.to_le_bytes());
    mbuf.extend_from_slice(&u32::MAX.to_le_bytes());
    let mcrc = crc32c(&mbuf);
    mbuf.extend_from_slice(&mcrc.to_le_bytes());
    assert!(matches!(
        Manifest::decode(&mbuf),
        Err(StorageError::ManifestCorrupted { .. })
    ));

    let sim = Arc::new(SimFs::new());
    let scratch = ScratchDir::create_with_fs("reg_bug04", sim.clone()).expect("scratch");

    // 2. SSTable index block_count = u32::MAX
    {
        let mut file = Vec::new();
        file.extend_from_slice(&crc32c(b"").to_le_bytes());
        let cnt = u32::MAX.to_le_bytes();
        file.extend_from_slice(&cnt);
        file.extend_from_slice(&crc32c(&cnt).to_le_bytes());
        file.extend_from_slice(
            &SstableFooter {
                index_offset: 4,
                index_len: 8,
                bloom_offset: 0,
                bloom_len: 4,
                entry_count: 0,
                min_seq: 0,
                max_seq: 0,
                footer_crc32c: 0,
                magic: SSTABLE_MAGIC,
            }
            .encode(),
        );
        let p = scratch.resolve_and_validate("000001.sst").unwrap();
        sim.write(&p, &file).unwrap();
        assert!(matches!(
            SstableReader::open("000001.sst", &scratch),
            Err(StorageError::SstableCorrupted { .. })
        ));
    }

    // 3. SSTable block entry_count = u32::MAX
    {
        let mut file = Vec::new();
        let cnt = u32::MAX.to_le_bytes();
        file.extend_from_slice(&cnt);
        file.extend_from_slice(&crc32c(&cnt).to_le_bytes());
        let bloom_offset = file.len() as u64;
        file.extend_from_slice(&crc32c(b"").to_le_bytes());
        let index_offset = file.len() as u64;
        let mut idx = Vec::new();
        idx.extend_from_slice(&1u32.to_le_bytes());
        idx.extend_from_slice(b"a");
        idx.extend_from_slice(&1u32.to_le_bytes());
        idx.extend_from_slice(b"z");
        idx.extend_from_slice(&0u64.to_le_bytes());
        idx.extend_from_slice(&8u32.to_le_bytes());
        idx.extend_from_slice(&u32::MAX.to_le_bytes());
        idx.extend_from_slice(&1u32.to_le_bytes());
        let icrc = crc32c(&idx);
        idx.extend_from_slice(&icrc.to_le_bytes());
        file.extend_from_slice(&idx);
        file.extend_from_slice(
            &SstableFooter {
                index_offset,
                index_len: idx.len() as u64,
                bloom_offset,
                bloom_len: 4,
                entry_count: 0,
                min_seq: 0,
                max_seq: 0,
                footer_crc32c: 0,
                magic: SSTABLE_MAGIC,
            }
            .encode(),
        );
        let p = scratch.resolve_and_validate("000002.sst").unwrap();
        sim.write(&p, &file).unwrap();
        assert!(matches!(
            SstableReader::open("000002.sst", &scratch),
            Err(StorageError::SstableCorrupted { .. })
        ));
    }

    // 4. SSTable footer.entry_count = u64::MAX
    {
        let mut file = Vec::new();
        file.extend_from_slice(&crc32c(b"").to_le_bytes());
        let mut idx = Vec::new();
        idx.extend_from_slice(&0u32.to_le_bytes());
        let icrc = crc32c(&idx);
        idx.extend_from_slice(&icrc.to_le_bytes());
        file.extend_from_slice(&idx);
        file.extend_from_slice(
            &SstableFooter {
                index_offset: 4,
                index_len: 8,
                bloom_offset: 0,
                bloom_len: 4,
                entry_count: u64::MAX,
                min_seq: 0,
                max_seq: 0,
                footer_crc32c: 0,
                magic: SSTABLE_MAGIC,
            }
            .encode(),
        );
        let p = scratch.resolve_and_validate("000003.sst").unwrap();
        sim.write(&p, &file).unwrap();
        assert!(matches!(
            SstableReader::open("000003.sst", &scratch),
            Err(StorageError::SstableCorrupted { .. })
        ));
    }
}

#[test]
fn regression_bug05_seq_u64_max_rejected_cleanly_in_debug_and_release() {
    let mut mem = Memtable::new();
    assert!(matches!(
        mem.put_with_seq(b"k".to_vec(), b"v1".to_vec(), u64::MAX),
        Err(StorageError::InvalidRecord { .. })
    ));
    assert!(matches!(
        mem.delete_with_seq(b"k".to_vec(), u64::MAX),
        Err(StorageError::InvalidRecord { .. })
    ));
    assert_eq!(mem.next_seq(), 1);

    mem.put_with_seq(b"k".to_vec(), b"v_max_minus_1".to_vec(), u64::MAX - 1)
        .unwrap();
    assert_eq!(mem.next_seq(), u64::MAX);
    // Subsequent put() would allocate u64::MAX and must fail cleanly instead of wrapping to 0
    assert!(matches!(
        mem.put(b"k".to_vec(), b"v_should_err".to_vec()),
        Err(StorageError::InvalidRecord { .. })
    ));
    assert_eq!(mem.get(b"k"), Some(b"v_max_minus_1".as_slice()));
}

#[test]
fn regression_bug06_child_process_guard_try_wait_detects_early_exit() {
    let child = if cfg!(windows) {
        Command::new("cmd")
            .args(["/c", "exit", "1"])
            .spawn()
            .unwrap()
    } else {
        Command::new("sh").args(["-c", "exit 1"]).spawn().unwrap()
    };
    let mut guard = ChildProcessGuard::new(child, "early_exit");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut observed = None;
    while std::time::Instant::now() < deadline {
        if let Some(status) = guard.try_wait().unwrap() {
            observed = Some(status);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let status = observed.expect("try_wait must observe exited child");
    assert!(!status.success());
    assert!(guard.id().is_none());
}

#[test]
fn regression_glitch01_scratch_dir_rejects_sentinel_dir_and_dot_file_creation() {
    let sim = Arc::new(SimFs::new());
    sim.create_dir_all(&PathBuf::from("bad_root/.lsm-scratch"))
        .unwrap();
    assert!(matches!(
        ScratchDir::create_with_fs("bad_root", sim.clone()),
        Err(SafetyError::MissingSentinel(_))
    ));

    let scratch = ScratchDir::create_with_fs("good_root", sim).unwrap();
    assert!(matches!(
        scratch.create_child_file("."),
        Err(SafetyError::PathOutsideScratch(_))
    ));
    assert!(matches!(
        scratch.remove_child_file("."),
        Err(SafetyError::PathOutsideScratch(_))
    ));
}

#[test]
fn regression_glitch02_simfs_inplace_overwrite_preserves_durable_tail() {
    let mut saw_revert = false;
    let mut saw_overwrite = false;
    for seed in 1..=64u64 {
        let sim = SimFs::new();
        let dir = PathBuf::from("reg_overwrite");
        sim.create_dir_all(&dir).unwrap();
        sim.sync_dir(dir.parent().unwrap()).unwrap();
        sim.sync_dir(&dir).unwrap();
        let p = dir.join("data.bin");
        {
            let mut f = sim
                .open_file(
                    &p,
                    OpenOptionsSpec::new().read(true).write(true).create(true),
                )
                .unwrap();
            f.write_all(b"0123456789_DURABLE!!").unwrap();
            f.sync_all().unwrap();
            sim.sync_dir(&dir).unwrap();

            f.seek(SeekFrom::Start(4)).unwrap();
            f.write_all(b"XXXX").unwrap();
        }
        sim.crash(seed);
        let after = sim.read(&p).unwrap();
        assert_eq!(
            after.len(),
            20,
            "Durable file length shrunk on seed {}",
            seed
        );
        assert_eq!(
            &after[8..],
            b"89_DURABLE!!",
            "Durable tail corrupted on seed {}",
            seed
        );
        if after == b"0123456789_DURABLE!!" {
            saw_revert = true;
        } else if after.starts_with(b"0123X") {
            saw_overwrite = true;
        }
    }
    assert!(saw_revert && saw_overwrite);
}

#[test]
fn regression_glitch03_failed_compaction_preserves_in_memory_next_table_id() {
    let sim = Arc::new(SimFs::new());
    let scratch = ScratchDir::create_with_fs("reg_glitch03", sim).unwrap();
    let mut engine = LsmEngine::open(scratch.clone(), true).unwrap();
    for i in 0..4 {
        engine
            .put_slice(format!("k{}", i).as_bytes(), b"val")
            .unwrap();
        engine.flush().unwrap();
    }
    let tid_before = engine.manifest().next_table_id;
    let _ = engine.compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));
    assert_eq!(engine.manifest().next_table_id, tid_before);
    assert_eq!(Manifest::load(&scratch).unwrap().next_table_id, tid_before);
}

#[test]
fn regression_glitch04_cleanup_orphans_ignores_non_6digit_foreign_files() {
    let sim = Arc::new(SimFs::new());
    let scratch = ScratchDir::create_with_fs("reg_glitch04", sim.clone()).unwrap();
    let mut engine = LsmEngine::open(scratch.clone(), true).unwrap();
    engine.put_slice(b"a", b"1").unwrap();
    engine.flush().unwrap();
    drop(engine);

    for name in ["0.wal", "+2.sst", "notes.wal", "foo.sst"] {
        let p = scratch.resolve_and_validate(name).unwrap();
        sim.write(&p, b"foreign").unwrap();
    }
    sim.sync_dir(scratch.root()).unwrap();

    let manifest = Manifest::load(&scratch).unwrap();
    let summary = manifest.cleanup_orphans(&scratch).unwrap();
    assert_eq!(summary.total_removed(), 0);
    for name in ["0.wal", "+2.sst", "notes.wal", "foo.sst"] {
        assert!(sim.exists(&scratch.resolve_and_validate(name).unwrap()));
    }
}

#[test]
fn regression_glitch05_bloom_cache_evicts_compacted_table_ids() {
    let sim = Arc::new(SimFs::new());
    let scratch = ScratchDir::create_with_fs("reg_glitch05", sim).unwrap();
    let mut engine = LsmEngine::open(scratch, true).unwrap();

    for i in 0..4u32 {
        engine
            .put(format!("key_{:02}", i).into_bytes(), b"val".to_vec())
            .unwrap();
        engine.flush().unwrap();
    }
    // Probe a key inside each table's range to populate bloom_cache for all 4 L0 tables
    for i in 0..4u32 {
        let _ = engine.get(format!("key_{:02}", i).as_bytes()).unwrap();
    }
    assert_eq!(engine.bloom_cache_len(), 4);

    engine.compact_level(0).unwrap();
    assert_eq!(
        engine.bloom_cache_len(),
        0,
        "Compacted input table_ids must be evicted from bloom_cache"
    );

    assert_eq!(engine.get(b"key_00").unwrap(), Some(b"val".to_vec()));
    assert_eq!(engine.bloom_cache_len(), 1);
}

#[test]
fn regression_glitch07_bloom_decode_enforces_64bit_alignment() {
    let mut bad = Vec::new();
    bad.extend_from_slice(&BLOOM_MAGIC.to_le_bytes());
    bad.push(BLOOM_VERSION);
    bad.push(7);
    bad.extend_from_slice(&0u16.to_le_bytes());
    bad.extend_from_slice(&72u64.to_le_bytes());
    bad.extend_from_slice(&[0u8; 9]);
    let err = BloomFilter::decode(&bad).unwrap_err();
    assert!(matches!(err, StorageError::SstableCorrupted { .. }));
}
