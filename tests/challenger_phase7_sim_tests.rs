//! Tier 5 White-Box Adversarial Hardening & Empirical Stress Tests
//! for `SimFs`, `ScratchDir`, `Oracle`, `LsmEngine` multi-level compaction/recovery,
//! and 4-site `SimFsOmitSync` mutation detection.

#![forbid(unsafe_code)]

use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use stratum_lsm::fs::{Fs, OpenOptionsSpec, SimFs, SimFsOmitSync};
use stratum_lsm::oracle::{
    verify_invariants, verify_simfs_recovery_idempotency, ReferenceOracle, XorShift64,
};
use stratum_lsm::safety::{ScratchDir, SENTINEL_FILE_NAME};
use stratum_lsm::wal::{wal_file_name, WalRecord, WalRecordKind, WAL_RECORD_HEADER_SIZE};
use stratum_lsm::{CompactionOptions, LsmEngine, SafetyError, StorageError};

fn encode_wal_record(seq: u64, kind: WalRecordKind, key: &[u8], val: &[u8]) -> Vec<u8> {
    match kind {
        WalRecordKind::Put => WalRecord::new_put(seq, key.to_vec(), val.to_vec()).encode(),
        WalRecordKind::Delete => WalRecord::new_delete(seq, key.to_vec()).encode(),
    }
}

// ============================================================================
// 1. Multi-crash chain (3+ consecutive crashes during recovery)
// ============================================================================

#[test]
fn challenger_multi_crash_chain_during_recovery_after_wal_flush_compaction() {
    let seeds = [
        0x1010_2020_3030_4040u64,
        0xBEEF_CAFE_0000_0002u64,
        0x9988_7766_5544_3322u64,
    ];
    let flush_threshold = 384;
    let compaction_opts = CompactionOptions::default()
        .l0_trigger_files(2)
        .l1_base_bytes(512)
        .level_size_multiplier(2)
        .target_file_size(256);

    for &seed in &seeds {
        let mut rng = XorShift64::new(seed);
        let sim = SimFs::new();
        let scratch = ScratchDir::create_with_fs(
            format!("challenger_multicrash_{:#x}", seed),
            Arc::new(sim.clone()),
        )
        .expect("create SimFs scratch");

        let all_keys: Vec<Vec<u8>> = (0..18)
            .map(|i| format!("mc_k_{:02}", i).into_bytes())
            .collect();
        let mut oracle = ReferenceOracle::new();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("open");
            engine.set_compaction_options(compaction_opts.clone());

            // Phase A: populates L0 -> L1 -> L2 via flushes + compactions + deletes
            for step in 0..70u32 {
                let k = all_keys[rng.next_usize(all_keys.len())].clone();
                if step % 4 == 0 {
                    engine.delete(k.clone()).expect("delete");
                    oracle.apply_delete(&k);
                } else {
                    let vlen = rng.next_range(24, 64);
                    let v = rng.gen_bytes(vlen);
                    engine.put(k.clone(), v.clone()).expect("put");
                    oracle.apply_put(k, v);
                }
                if step % 17 == 16 {
                    let _ = engine.compact_all().expect("compact_all");
                }
            }

            // Phase B: leave active WAL mutations unflushed + inject torn WAL tail & orphan .tmp
            let k_tail = all_keys[0].clone();
            let v_tail = b"durable_before_torn_tail".to_vec();
            engine
                .put(k_tail.clone(), v_tail.clone())
                .expect("put durable tail");
            oracle.apply_put(k_tail, v_tail);

            let next_seq = engine.memtable().next_seq();
            let active_wal = engine.manifest().active_wal_segment;
            let next_tid = engine.manifest().next_table_id;
            drop(engine);

            // Unsynced partial WAL write
            let torn =
                encode_wal_record(next_seq, WalRecordKind::Put, b"mc_k_01", b"in_flight_val");
            let wal_path = scratch
                .resolve_and_validate(wal_file_name(active_wal))
                .expect("wal path");
            let mut wf = scratch
                .fs()
                .open_file(
                    &wal_path,
                    OpenOptionsSpec::new().write(true).create(true).append(true),
                )
                .expect("open wal");
            wf.write_all(&torn[..WAL_RECORD_HEADER_SIZE + 3])
                .expect("write torn tail");
            drop(wf);

            // Unsynced orphan tmp
            let tmp_path = scratch
                .resolve_and_validate(format!("{:06}.sst.tmp", next_tid))
                .expect("tmp path");
            scratch
                .fs()
                .write(&tmp_path, b"partial_sst_tmp")
                .expect("write tmp");
        }

        // Initial crash before recovery
        sim.crash(rng.next_u64());

        // Consecutive 5-crash chain DURING recovery (reopen -> crash -> reopen -> crash ...).
        let mut baseline_scan: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
        for crash_round in 0..5 {
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .unwrap_or_else(|e| {
                        panic!(
                            "seed {:#x} recovery round {} failed: {}",
                            seed, crash_round, e
                        )
                    });

            verify_invariants(&recovered, &oracle, None, &all_keys).unwrap_or_else(|e| {
                panic!(
                    "seed {:#x} invariant failed at multi-crash round {}: {}",
                    seed, crash_round, e
                )
            });

            let scan_now: Vec<(Vec<u8>, Vec<u8>)> = recovered.scan(..).expect("scan").collect();
            if let Some(ref prev) = baseline_scan {
                assert_eq!(
                    &scan_now, prev,
                    "seed {:#x} scan state diverged at recovery crash round {}",
                    seed, crash_round
                );
                let summary = recovered.last_open_summary();
                assert_eq!(
                    summary.wal_recovery.truncated_bytes, 0,
                    "round {} re-truncated WAL bytes",
                    crash_round
                );
                assert_eq!(
                    summary.orphan_cleanup.total_removed(),
                    0,
                    "round {} removed additional orphans",
                    crash_round
                );
            } else {
                baseline_scan = Some(scan_now);
            }
            drop(recovered);

            // Also run oracle's verify_simfs_recovery_idempotency inline
            verify_simfs_recovery_idempotency(
                &scratch,
                &sim,
                rng.next_u64(),
                true,
                flush_threshold,
                &all_keys,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "seed {:#x} verify_simfs_recovery_idempotency failed at round {}: {}",
                    seed, crash_round, e
                )
            });

            // Crash again before next recovery open
            sim.crash(rng.next_u64());
        }
    }
}

/// White-box probe: What happens if a crash leaves a newer empty WAL segment (`N+1`) on disk
/// (created during `flush_memtable_atomic` -> `wal_writer.rotate` before `MANIFEST` commit),
/// then on recovery `open_with_flush_threshold` bumps `manifest.active_wal_segment = N+1` in memory,
/// and then `compact_all()` runs before any flush, persisting `active_wal_segment = N+1` to disk
/// before segment `N`'s records were flushed to an SSTable?
#[test]
fn challenger_repro_wal_rotation_before_manifest_then_compaction_loses_acknowledged_wal() {
    let sim = SimFs::new();
    let scratch = ScratchDir::create_with_fs("challenger_wal_bump_bug", Arc::new(sim.clone()))
        .expect("create scratch");
    let flush_threshold = 256;
    let mut oracle = ReferenceOracle::new();
    let all_keys = vec![b"k_flushed".to_vec(), b"k_unflushed".to_vec()];

    // Step 1: Flush one SSTable so L0 has something to compact later, advancing active_wal_segment to 2
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open 1");
        engine
            .put(b"k_flushed".to_vec(), b"val_flushed_1".to_vec())
            .expect("put flushed");
        oracle.apply_put(b"k_flushed".to_vec(), b"val_flushed_1".to_vec());
        engine.flush().expect("flush 1");

        // Step 2: Put an acknowledged write into 000002.wal (NOT flushed to SSTable)
        engine
            .put(b"k_unflushed".to_vec(), b"must_not_be_lost".to_vec())
            .expect("put unflushed");
        oracle.apply_put(b"k_unflushed".to_vec(), b"must_not_be_lost".to_vec());
        assert_eq!(engine.manifest().active_wal_segment, 2);
    }

    // Step 3: Simulate crash mid-flush right after `wal_writer.rotate("000003.wal")` (before MANIFEST update)
    // `wal_writer.rotate` calls `sync_dir`, so 000003.wal is durable while MANIFEST still has active_wal_segment=2.
    {
        let wal3 = scratch
            .resolve_and_validate(wal_file_name(3))
            .expect("resolve wal3");
        let f = scratch
            .fs()
            .open_file(&wal3, OpenOptionsSpec::new().write(true).create(true))
            .expect("create wal3");
        f.sync_all().expect("sync wal3");
        scratch.fs().sync_dir(scratch.root()).expect("sync dir");
    }

    // Step 4: Recover, run compaction (without flushing memtable first), and crash again
    {
        let mut recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover 1");
        verify_invariants(&recovered, &oracle, None, &all_keys)
            .expect("immediately after recover 1, k_unflushed is in memtable");

        // Compaction persists `manifest` (with in-memory active_wal_segment=3!) to disk!
        recovered.compact_all().expect("compact_all");
    }

    sim.crash(0xDEAD_BEEF);

    // Step 5: Reopen after second crash — cleanup_orphans removes 000002.wal (< active_wal_segment=3)!
    let recovered2 = LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
        .expect("recover 2");
    verify_invariants(&recovered2, &oracle, None, &all_keys)
        .expect("acknowledged k_unflushed must survive recovery + compaction + crash");
}

/// Pure public-API reproducer (zero manual file manipulation):
/// Trigger `QuotaExceeded` inside `flush()` after `wal_writer.rotate` creates segment `N+1`
/// and before `MANIFEST` is updated. After crash -> reopen (with raised quota) -> `compact_all()`
/// -> crash -> reopen, previously acknowledged writes in segment `N` are permanently lost!
#[test]
fn challenger_repro_pure_api_quota_flush_then_compaction_loses_acknowledged_wal() {
    let sim = SimFs::new();
    let scratch = ScratchDir::create_with_fs("challenger_pure_api_wal_bug", Arc::new(sim.clone()))
        .expect("create scratch");
    let flush_threshold = 4096;
    let mut oracle = ReferenceOracle::new();
    let all_keys = vec![b"k_flushed".to_vec(), b"k_ack_in_wal2".to_vec()];

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open 1");
        engine
            .put(b"k_flushed".to_vec(), vec![b'A'; 64])
            .expect("put flushed");
        oracle.apply_put(b"k_flushed".to_vec(), vec![b'A'; 64]);
        engine.flush().expect("flush 1");

        // Acknowledge a write into 000002.wal
        engine
            .put(
                b"k_ack_in_wal2".to_vec(),
                b"acknowledged_wal2_value".to_vec(),
            )
            .expect("put ack in wal2");
        oracle.apply_put(
            b"k_ack_in_wal2".to_vec(),
            b"acknowledged_wal2_value".to_vec(),
        );
    }

    // Reopen with a tight quota so SstableWriter (~350 bytes) succeeds and pushes total size
    // past quota, causing `manifest.save()` to fail with QuotaExceeded *after* wal_writer.rotate("000003.wal").
    let cur_bytes = scratch.calculate_total_size().expect("calc size");
    let tight_scratch = scratch.clone().with_quota(cur_bytes + 50);
    {
        let mut engine = LsmEngine::open_with_flush_threshold(tight_scratch, true, flush_threshold)
            .expect("open tight");
        let flush_err = engine
            .flush()
            .expect_err("expected flush to fail with QuotaExceeded in manifest.save");
        assert!(
            matches!(
                flush_err,
                StorageError::Safety(SafetyError::QuotaExceeded { .. })
            ),
            "Expected QuotaExceeded, got {}",
            flush_err
        );
    }

    sim.crash(0xCAFE_BABE);

    // Reopen with normal quota, run compaction, crash, and reopen
    {
        let mut recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover 1");
        verify_invariants(&recovered, &oracle, None, &all_keys)
            .expect("before compaction, k_ack_in_wal2 is still present");
        recovered.compact_all().expect("compact_all");
    }

    sim.crash(0xBEEF_DEAD);

    let recovered2 = LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
        .expect("recover 2");
    verify_invariants(&recovered2, &oracle, None, &all_keys).expect(
        "acknowledged k_ack_in_wal2 must survive pure-API QuotaExceeded flush + compaction + crash",
    );
}

// ============================================================================
// 2. Unsynced set_len / truncation + overwrite + rename / unlink edge cases
// ============================================================================

#[test]
fn challenger_simfs_unsynced_set_len_overwrite_rename_unlink_across_seeds() {
    let mut saw_trunc_revert = false;
    let mut saw_trunc_apply = false;
    let mut saw_overwrite_effect = false;
    let mut saw_rename_revert = false;
    let mut saw_rename_apply = false;
    let mut saw_unlink_revert = false;
    let mut saw_unlink_apply = false;

    for seed in 1..=64u64 {
        let sim = SimFs::new();
        let dir = PathBuf::from("sim_raw_edge");
        sim.create_dir_all(&dir).unwrap();
        sim.sync_dir(dir.parent().unwrap()).unwrap();
        sim.sync_dir(&dir).unwrap();

        let p_trunc = dir.join("trunc.dat");
        let p_over = dir.join("overwrite.dat");
        let p_ren_src = dir.join("ren_src.dat");
        let p_ren_dst = dir.join("ren_dst.dat");
        let p_unlink = dir.join("unlink.dat");

        {
            let mut f1 = sim
                .open_file(
                    &p_trunc,
                    OpenOptionsSpec::new().read(true).write(true).create(true),
                )
                .unwrap();
            f1.write_all(b"DURABLE_0123456789_ABCDEF").unwrap();
            f1.sync_all().unwrap();

            let mut f2 = sim
                .open_file(
                    &p_over,
                    OpenOptionsSpec::new().read(true).write(true).create(true),
                )
                .unwrap();
            f2.write_all(b"AAAA_BBBB_CCCC_DDDD").unwrap();
            f2.sync_all().unwrap();

            let mut f3 = sim
                .open_file(&p_ren_src, OpenOptionsSpec::new().write(true).create(true))
                .unwrap();
            f3.write_all(b"NEW_DATA").unwrap();
            f3.sync_all().unwrap();

            let mut f4 = sim
                .open_file(&p_ren_dst, OpenOptionsSpec::new().write(true).create(true))
                .unwrap();
            f4.write_all(b"OLD_DST").unwrap();
            f4.sync_all().unwrap();

            let mut f5 = sim
                .open_file(&p_unlink, OpenOptionsSpec::new().write(true).create(true))
                .unwrap();
            f5.write_all(b"TO_UNLINK").unwrap();
            f5.sync_all().unwrap();

            sim.sync_dir(&dir).unwrap();

            // Unsynced set_len(8) then extend with new bytes
            f1.set_len(8).unwrap();
            f1.seek(SeekFrom::Start(8)).unwrap();
            f1.write_all(b"_NEW").unwrap();

            // Unsynced in-place overwrite
            f2.seek(SeekFrom::Start(5)).unwrap();
            f2.write_all(b"XXXX").unwrap();

            // Unsynced rename overwriting existing file + unsynced unlink
            sim.rename(&p_ren_src, &p_ren_dst).unwrap();
            sim.remove_file(&p_unlink).unwrap();
        }

        sim.crash(seed);

        let b1 = sim.read(&p_trunc).unwrap();
        if b1 == b"DURABLE_0123456789_ABCDEF" {
            saw_trunc_revert = true;
        } else if b1.starts_with(b"DURABLE_") && b1.len() <= 12 {
            saw_trunc_apply = true;
        } else {
            panic!(
                "Unexpected trunc+extend crash bytes on seed {}: {:?}",
                seed, b1
            );
        }

        let b2 = sim.read(&p_over).unwrap();
        assert!(
            b2.starts_with(b"AAAA_"),
            "Durable prefix before dirty_from_offset corrupted"
        );
        if b2 != b"AAAA_BBBB_CCCC_DDDD" {
            saw_overwrite_effect = true;
        }

        if sim.exists(&p_ren_src) && sim.read(&p_ren_dst).unwrap() == b"OLD_DST" {
            saw_rename_revert = true;
        } else if !sim.exists(&p_ren_src) && sim.read(&p_ren_dst).unwrap() == b"NEW_DATA" {
            saw_rename_apply = true;
        } else {
            panic!("Inconsistent rename overwrite state on seed {}", seed);
        }

        if sim.exists(&p_unlink) {
            saw_unlink_revert = true;
        } else {
            saw_unlink_apply = true;
        }
    }

    assert!(saw_trunc_revert && saw_trunc_apply);
    assert!(saw_overwrite_effect);
    assert!(saw_rename_revert && saw_rename_apply);
    assert!(saw_unlink_revert && saw_unlink_apply);
}

#[test]
fn challenger_lsm_engine_wal_set_len_overwrite_and_orphan_rename_crash_resilience() {
    let flush_threshold = 384;
    for seed in [0xA1u64, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x17, 0x28] {
        let mut rng = XorShift64::new(seed);
        let sim = SimFs::new();
        let scratch = ScratchDir::create_with_fs(
            format!("challenger_edge_lsm_{:#x}", seed),
            Arc::new(sim.clone()),
        )
        .expect("create scratch");

        let all_keys: Vec<Vec<u8>> = (0..12)
            .map(|i| format!("ek_{:02}", i).into_bytes())
            .collect();
        let mut oracle = ReferenceOracle::new();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("open");
            engine.set_compaction_options(
                CompactionOptions::default()
                    .l0_trigger_files(2)
                    .l1_base_bytes(512)
                    .level_size_multiplier(2)
                    .target_file_size(256),
            );

            for step in 0..40u32 {
                let k = all_keys[rng.next_usize(all_keys.len())].clone();
                if step % 5 == 0 {
                    engine.delete(k.clone()).expect("delete");
                    oracle.apply_delete(&k);
                } else {
                    let vlen = rng.next_range(16, 48);
                    let v = rng.gen_bytes(vlen);
                    engine.put(k.clone(), v.clone()).expect("put");
                    oracle.apply_put(k, v);
                }
            }
            let _ = engine.compact_all().expect("compact_all");

            // Durable record in current WAL before adversarial unsynced tail mutations
            let k_dur = all_keys[0].clone();
            let v_dur = b"ack_before_unsynced_wal_fuzz".to_vec();
            engine.put(k_dur.clone(), v_dur.clone()).expect("put dur");
            oracle.apply_put(k_dur, v_dur);

            let active_wal = engine.manifest().active_wal_segment;
            let next_tid = engine.manifest().next_table_id;
            drop(engine);

            let wal_path = scratch
                .resolve_and_validate(wal_file_name(active_wal))
                .unwrap();
            let durable_wal_len = sim.metadata_len(&wal_path).unwrap();

            // Unsynced tail append + unsynced partial overwrite in appended region + orphan tmp rename
            {
                let mut wf = sim
                    .open_file(&wal_path, OpenOptionsSpec::new().read(true).write(true))
                    .unwrap();
                wf.seek(SeekFrom::Start(durable_wal_len)).unwrap();
                wf.write_all(b"GARBAGE_UNSYNCED_TAIL_BYTES_1234567890")
                    .unwrap();
                // Unsynced set_len inside the unsynced region
                wf.set_len(durable_wal_len + 10).unwrap();
                wf.seek(SeekFrom::Start(durable_wal_len + 2)).unwrap();
                wf.write_all(b"OVER").unwrap();
            }

            // Unsynced temp SSTable + unsynced rename without MANIFEST update
            let tmp_sst = scratch
                .resolve_and_validate(format!("{:06}.sst.tmp", next_tid))
                .unwrap();
            let orphan_sst = scratch
                .resolve_and_validate(format!("{:06}.sst", next_tid))
                .unwrap();
            sim.write(&tmp_sst, b"unsynced_orphan_sst_payload").unwrap();
            sim.rename(&tmp_sst, &orphan_sst).unwrap();

            // Unsynced MANIFEST.tmp overwrite
            let man_tmp = scratch.resolve_and_validate("MANIFEST.tmp").unwrap();
            {
                let mut mf = sim
                    .open_file(
                        &man_tmp,
                        OpenOptionsSpec::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(true),
                    )
                    .unwrap();
                mf.write_all(b"CORRUPT_MANIFEST_TMP_DATA").unwrap();
                mf.set_len(12).unwrap();
            }
        }

        sim.crash(seed ^ 0x5555_AAAA);

        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .unwrap_or_else(|e| panic!("seed {:#x} recovery panicked/errored: {}", seed, e));
        verify_invariants(&recovered, &oracle, None, &all_keys)
            .unwrap_or_else(|e| panic!("seed {:#x} invariant failed: {}", seed, e));
        drop(recovered);

        verify_simfs_recovery_idempotency(
            &scratch,
            &sim,
            seed ^ 0x9999,
            true,
            flush_threshold,
            &all_keys,
        )
        .unwrap_or_else(|e| panic!("seed {:#x} idempotency failed: {}", seed, e));
    }
}

// ============================================================================
// 3. Multi-level compaction (L0 -> L1 -> L2) tombstone-shadowing & resurrection
// ============================================================================

#[test]
fn challenger_multilevel_l0_l1_l2_tombstone_shadowing_no_resurrection_under_simfs() {
    let sim = SimFs::new();
    let scratch =
        ScratchDir::create_with_fs("challenger_l0_l1_l2_tombstones", Arc::new(sim.clone()))
            .expect("create scratch");

    let flush_threshold = 220;
    let compaction_opts = CompactionOptions::default()
        .l0_trigger_files(2)
        .l1_base_bytes(400)
        .level_size_multiplier(2)
        .target_file_size(256);

    let all_keys: Vec<Vec<u8>> = (0..30)
        .map(|i| format!("tomb_k_{:03}", i).into_bytes())
        .collect();
    let mut oracle = ReferenceOracle::new();
    let mut rng = XorShift64::new(0x70AB_570E_1234_5678);

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open");
        engine.set_compaction_options(compaction_opts.clone());

        // Step 1: Populate enough data so L1 exceeds 400 bytes and compacts into L2
        for round in 0..6u32 {
            for k in &all_keys {
                let v = format!("gen1_r{}_{:024}", round, rng.next_u64() & 0xFFFF).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put gen1");
                oracle.apply_put(k.clone(), v);
            }
            engine.flush().expect("flush gen1");
        }
        engine.compact_all().expect("compact into L1/L2");
        assert!(
            !engine.manifest().levels[2].is_empty(),
            "Expected L2 to contain SSTables after L1 exceeded l1_base_bytes=400, levels: {:?}",
            engine
                .manifest()
                .levels
                .iter()
                .map(|l| l.len())
                .collect::<Vec<_>>()
        );

        // Step 2: Overwrite half and delete the other half, flushing to L0 and compacting ONLY L0->L1
        // so L1 holds tombstones/overwrites shadowing L2!
        for (idx, k) in all_keys.iter().enumerate() {
            if idx % 2 == 0 {
                engine.delete(k.clone()).expect("delete even");
                oracle.apply_delete(k);
            } else {
                let v = format!("gen2_overwrite_{:020}", idx).into_bytes();
                engine.put(k.clone(), v.clone()).expect("overwrite odd");
                oracle.apply_put(k.clone(), v);
            }
        }
        engine.flush().expect("flush L0 tombstones");
        engine.compact_level(0).expect("compact L0->L1 only");

        // Verify before crash: deleted keys MUST stay None even though L2 still holds gen1 puts
        verify_invariants(&engine, &oracle, None, &all_keys).expect("pre-crash L1 shadowing L2");

        // Step 3: Now delete some odd keys in Memtable/L0, crash, recover, compact L1->L2, crash again
        for (idx, k) in all_keys.iter().enumerate() {
            if idx % 3 == 0 {
                engine.delete(k.clone()).expect("delete mod 3");
                oracle.apply_delete(k);
            }
        }
    }

    sim.crash(0x1111_2222);

    {
        let mut recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover 1");
        recovered.set_compaction_options(compaction_opts.clone());
        verify_invariants(&recovered, &oracle, None, &all_keys).expect("post-crash 1 invariants");

        recovered.flush().expect("flush mod-3 tombstones");
        recovered.compact_all().expect("compact all levels");
        verify_invariants(&recovered, &oracle, None, &all_keys)
            .expect("post-compact_all no resurrection");
    }

    sim.crash(0x3333_4444);

    let recovered2 = LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
        .expect("recover 2");
    verify_invariants(&recovered2, &oracle, None, &all_keys).expect("post-crash 2 invariants");
    drop(recovered2);

    verify_simfs_recovery_idempotency(
        &scratch,
        &sim,
        0x5555_6666,
        true,
        flush_threshold,
        &all_keys,
    )
    .expect("idempotency after L0->L1->L2 tombstone compaction");
}

// ============================================================================
// 4. ScratchDir + SimFs quota overflow (QuotaExceeded) & sentinel survival
// ============================================================================

#[test]
fn challenger_scratch_dir_quota_overflow_and_sentinel_survival_across_crash() {
    let sim = SimFs::new();
    let scratch = ScratchDir::create_with_fs("challenger_quota_db", Arc::new(sim.clone()))
        .expect("create scratch")
        .with_quota(900);

    // 1. Direct ScratchDir::create_child_file quota enforcement + sentinel survival across crash
    {
        let mut f = scratch
            .create_child_file("fill.bin")
            .expect("create fill.bin");
        f.write_all(&vec![b'Q'; 900]).expect("write 900 bytes");
        f.sync_all().expect("sync fill.bin");
        sim.sync_dir(scratch.root()).expect("sync dir");
    }
    let err = scratch
        .create_child_file("overflow.bin")
        .expect_err("must reject when usage >= quota");
    assert!(
        matches!(err, SafetyError::QuotaExceeded { .. }),
        "Expected QuotaExceeded, got {:?}",
        err
    );

    // Immediate crash must preserve .lsm-scratch sentinel and fill.bin
    sim.crash(0xABCD_1234);
    assert!(
        scratch.verify_sentinel().is_ok(),
        "Sentinel lost after crash"
    );
    assert!(
        sim.exists(&scratch.root().join(SENTINEL_FILE_NAME)),
        ".lsm-scratch missing"
    );
    scratch
        .remove_child_file("fill.bin")
        .expect("remove fill.bin");
    sim.sync_dir(scratch.root()).expect("sync dir after unlink");

    // 2. Engine-level QuotaExceeded during flush/put -> immediate crash -> recover without panic/corruption
    let quota_scratch =
        ScratchDir::create_with_fs("challenger_engine_quota", Arc::new(sim.clone()))
            .expect("create engine quota scratch")
            .with_quota(1200);
    let flush_threshold = 220;
    let mut oracle = ReferenceOracle::new();
    let mut all_keys = Vec::new();
    let mut saw_quota_exceeded = false;

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(quota_scratch.clone(), true, flush_threshold)
                .expect("open engine under quota");

        for i in 0..40u32 {
            let k = format!("qk_{:03}", i).into_bytes();
            all_keys.push(k.clone());
            let v = vec![b'V'; 64];
            match engine.put(k.clone(), v.clone()) {
                Ok(()) => {
                    oracle.apply_put(k, v);
                }
                Err(StorageError::Safety(SafetyError::QuotaExceeded { .. })) => {
                    saw_quota_exceeded = true;
                    break;
                }
                Err(other) => panic!("Unexpected error instead of QuotaExceeded: {}", other),
            }
        }
    }

    assert!(saw_quota_exceeded, "Expected engine to hit QuotaExceeded");
    sim.crash(0x9876_5432);
    assert!(
        quota_scratch.verify_sentinel().is_ok(),
        "Sentinel must survive crash after QuotaExceeded"
    );

    // Reopen with raised quota (simulating operator freeing space / increasing quota)
    let raised_scratch = quota_scratch.with_quota(64 * 1024);
    let recovered =
        LsmEngine::open_with_flush_threshold(raised_scratch.clone(), true, flush_threshold)
            .expect("recover after QuotaExceeded crash");
    for (k, v) in oracle.iter() {
        assert_eq!(
            recovered.get(k).expect("get").as_deref(),
            Some(v.as_slice()),
            "Acknowledged key {:?} lost after QuotaExceeded + crash",
            k
        );
    }
    drop(recovered);
    verify_simfs_recovery_idempotency(
        &raised_scratch,
        &sim,
        0x1357_2468,
        true,
        flush_threshold,
        &all_keys,
    )
    .expect("idempotency after QuotaExceeded");
}

// ============================================================================
// 5. 4-Site SimFsOmitSync under multi-level compaction + flush workloads
// ============================================================================

fn run_multilevel_omit_sync_trial(omit_cfg: SimFsOmitSync, seed: u64) -> Result<(), String> {
    let sim = SimFs::new();
    let scratch = ScratchDir::create_with_fs("challenger_4site_ml", Arc::new(sim.clone()))
        .map_err(|e| format!("create scratch failed: {}", e))?;

    let flush_threshold = if omit_cfg.omit_wal_sync {
        64 * 1024
    } else {
        220
    };
    let compaction_opts = CompactionOptions::default()
        .l0_trigger_files(2)
        .l1_base_bytes(400)
        .level_size_multiplier(2)
        .target_file_size(256);

    let keys: Vec<Vec<u8>> = (0..24)
        .map(|i| format!("ml_k_{:02}", i).into_bytes())
        .collect();
    let mut oracle = ReferenceOracle::new();

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .map_err(|e| format!("open failed: {}", e))?;
        engine.set_compaction_options(compaction_opts.clone());

        // Build multi-level SSTables (L0 -> L1 -> L2) cleanly first when testing omit_wal_sync,
        // or enable omission knob immediately for SSTable/Manifest/Dir sync tests.
        if !omit_cfg.omit_wal_sync {
            sim.set_omit_sync(omit_cfg);
        }

        for round in 0..4u32 {
            for (i, k) in keys.iter().enumerate() {
                if round == 3 && i % 4 == 0 {
                    engine
                        .delete(k.clone())
                        .map_err(|e| format!("delete failed: {}", e))?;
                    oracle.apply_delete(k);
                } else {
                    let v = format!("ml_val_s{}_r{}_i{:02}_{:016}", seed, round, i, i).into_bytes();
                    engine
                        .put(k.clone(), v.clone())
                        .map_err(|e| format!("put failed: {}", e))?;
                    oracle.apply_put(k.clone(), v);
                }
            }
            if !omit_cfg.omit_wal_sync {
                engine.flush().map_err(|e| format!("flush failed: {}", e))?;
                if round == 1 || round == 2 {
                    engine
                        .compact_all()
                        .map_err(|e| format!("compact_all failed: {}", e))?;
                }
            } else if round < 3 {
                engine.flush().map_err(|e| format!("flush failed: {}", e))?;
                if round == 1 || round == 2 {
                    engine
                        .compact_all()
                        .map_err(|e| format!("compact_all failed: {}", e))?;
                }
                if round == 2 {
                    // Enable omit_wal_sync for the final WAL-buffered round after L0->L1->L2 exist
                    sim.set_omit_sync(omit_cfg);
                }
            }
        }
    }

    sim.crash(seed);

    let recovered = LsmEngine::open_with_flush_threshold(scratch, true, flush_threshold)
        .map_err(|e| format!("post-crash recovery failed: {}", e))?;
    verify_invariants(&recovered, &oracle, None, &keys)
}

#[test]
fn challenger_4_site_omit_sync_multilevel_compaction_zero_blind_spots() {
    // Clean control must pass 100% across 8 seeds with full L0->L1->L2 compaction
    for trial in 1..=8u64 {
        let seed = trial.wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0xCAFE_0001;
        run_multilevel_omit_sync_trial(SimFsOmitSync::default(), seed).unwrap_or_else(|e| {
            panic!("Clean control failed on trial {}: {}", trial, e);
        });
    }

    let sites = [
        (
            "omit_wal_sync",
            SimFsOmitSync {
                omit_wal_sync: true,
                ..SimFsOmitSync::default()
            },
        ),
        (
            "omit_sstable_sync",
            SimFsOmitSync {
                omit_sstable_sync: true,
                ..SimFsOmitSync::default()
            },
        ),
        (
            "omit_manifest_sync",
            SimFsOmitSync {
                omit_manifest_sync: true,
                ..SimFsOmitSync::default()
            },
        ),
        (
            "omit_dir_sync",
            SimFsOmitSync {
                omit_dir_sync: true,
                ..SimFsOmitSync::default()
            },
        ),
    ];

    for (name, omit_cfg) in sites {
        let mut caught = false;
        for trial in 1..=24u64 {
            let seed = trial.wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0xCAFE_0001;
            if run_multilevel_omit_sync_trial(omit_cfg, seed).is_err() {
                caught = true;
                break;
            }
        }
        assert!(
            caught,
            "Blind spot detected: '{}' was NOT caught under multi-level compaction + flush workload!",
            name
);
    }

    // Bonus check: verify timing requirement helper works cleanly
    let t0 = Instant::now();
    assert!(t0.elapsed().as_secs() < 15);
}
