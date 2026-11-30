use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use stratum_lsm::fs::{Fs, OpenOptionsSpec, RealFs, SimFs, SimFsOmitSync};
use stratum_lsm::oracle::{
    verify_invariants, verify_recovery_idempotency, verify_simfs_recovery_idempotency, InFlightOp,
    ReferenceOracle, XorShift64,
};
use stratum_lsm::safety::{ChildProcessGuard, ScratchDir};
use stratum_lsm::{CompactionOptions, LsmEngine};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_temp_dir(name: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "stratum_fs_sim_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    p
}

#[test]
fn test_real_fs_basic_file_and_dir_ops() {
    let fs = RealFs;
    let base = unique_temp_dir("realfs");
    let sub = base.join("nested");
    fs.create_dir_all(&sub).expect("create_dir_all");
    assert!(fs.exists(&sub));
    assert!(fs.is_dir(&sub));
    assert!(!fs.is_file(&sub));

    let canon = fs.canonicalize(&sub).expect("canonicalize");
    assert!(fs.is_dir(&canon));

    let tmp_path = canon.join("sample.tmp");
    let final_path = canon.join("sample.dat");
    {
        let mut f = fs
            .open_file(
                &tmp_path,
                OpenOptionsSpec::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true),
            )
            .expect("open_file");
        f.write_all(b"hello realfs!").expect("write_all");
        f.sync_data().expect("sync_data");
        assert_eq!(f.file_len().expect("file_len"), 13);
        f.set_len(5).expect("set_len");
        assert_eq!(f.file_len().expect("file_len after set_len"), 5);
        f.seek(SeekFrom::Start(0)).expect("seek");
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).expect("read_to_end");
        assert_eq!(buf, b"hello");
        f.sync_all().expect("sync_all");
    }

    fs.rename(&tmp_path, &final_path).expect("rename");
    fs.sync_dir(&canon).expect("sync_dir");
    assert!(!fs.exists(&tmp_path));
    assert!(fs.is_file(&final_path));
    assert_eq!(fs.metadata_len(&final_path).expect("metadata_len"), 5);
    assert_eq!(fs.read(&final_path).expect("read"), b"hello");

    let entries = fs.read_dir(&canon).expect("read_dir");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].file_name().unwrap(), "sample.dat");

    fs.remove_file(&final_path).expect("remove_file");
    assert!(!fs.exists(&final_path));
    fs.remove_dir_all(&base).expect("remove_dir_all");
    assert!(!fs.exists(&base));
}

#[test]
fn test_sim_fs_durable_vs_pending_bytes_and_crash_truncation() {
    let mut saw_partial_or_discarded = false;
    let mut saw_torn_or_shorter = false;

    for seed in 1..=32u64 {
        let sim = SimFs::new();
        let dir = PathBuf::from("sim_durable");
        sim.create_dir_all(&dir).expect("create dir");
        sim.sync_dir(dir.parent().unwrap()).expect("sync parent");
        sim.sync_dir(&dir).expect("sync dir");

        let file_path = dir.join("000001.wal");
        let mut f = sim
            .open_file(
                &file_path,
                OpenOptionsSpec::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .append(true),
            )
            .expect("open");

        let durable_payload = b"DURABLE_HEADER_AND_PAYLOAD_0123456789";
        f.write_all(durable_payload).expect("write durable");
        f.sync_all().expect("sync durable");
        sim.sync_dir(&dir).expect("sync dir after create");

        let pending_payload = b"_UNSYNCED_PENDING_BYTES_ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        f.write_all(pending_payload).expect("write pending");
        assert_eq!(
            f.file_len().unwrap(),
            (durable_payload.len() + pending_payload.len()) as u64
        );

        let report = sim.crash(seed);
        assert_eq!(report.files_affected, 1);

        // Stale pre-crash handle must not silently mutate post-crash state
        assert!(f.write_all(b"stale").is_err());

        let recovered = sim.read(&file_path).expect("read post-crash");
        assert!(
            recovered.len() >= durable_payload.len(),
            "Durable bytes lost on seed {}",
            seed
        );
        assert_eq!(
            &recovered[..durable_payload.len()],
            durable_payload,
            "Durable prefix corrupted on seed {}",
            seed
        );

        if report.pending_bytes_discarded > 0 {
            saw_partial_or_discarded = true;
        }
        if recovered.len() < durable_payload.len() + pending_payload.len()
            || &recovered[durable_payload.len()..] != pending_payload
        {
            saw_torn_or_shorter = true;
        }
    }

    assert!(saw_partial_or_discarded);
    assert!(saw_torn_or_shorter);

    // Verify unsynced set_len truncation either reverts cleanly or applies cleanly
    let mut saw_reverted = false;
    let mut saw_truncated = false;
    for seed in 100..=140u64 {
        let sim = SimFs::new();
        let dir = PathBuf::from("sim_trunc");
        sim.create_dir_all(&dir).unwrap();
        sim.sync_dir(dir.parent().unwrap()).unwrap();
        sim.sync_dir(&dir).unwrap();
        let p = dir.join("data.bin");
        let f = sim
            .open_file(
                &p,
                OpenOptionsSpec::new().read(true).write(true).create(true),
            )
            .unwrap();
        let mut fh = f;
        fh.write_all(b"0123456789ABCDEF").unwrap();
        fh.sync_all().unwrap();
        sim.sync_dir(&dir).unwrap();

        // Unsynced truncate down to 4 bytes
        fh.set_len(4).unwrap();
        sim.crash(seed);
        let bytes = sim.read(&p).unwrap();
        if bytes == b"0123456789ABCDEF" {
            saw_reverted = true;
        } else if bytes == b"0123" {
            saw_truncated = true;
        } else {
            panic!("Unexpected post-crash truncate state: {:?}", bytes);
        }
    }
    assert!(
        saw_reverted,
        "Expected unsynced set_len to revert on some seeds"
    );
    assert!(
        saw_truncated,
        "Expected unsynced set_len to persist on some seeds"
    );
}

#[test]
fn test_sim_fs_directory_ops_create_rename_unlink_sync_behavior() {
    let mut saw_create_dropped = false;
    let mut saw_create_kept = false;
    let mut saw_rename_dropped = false;
    let mut saw_rename_kept = false;
    let mut saw_unlink_dropped = false;
    let mut saw_unlink_kept = false;

    for seed in 1..=64u64 {
        let sim = SimFs::new();
        let dir = PathBuf::from("dir_ops");
        sim.create_dir_all(&dir).unwrap();
        sim.sync_dir(dir.parent().unwrap()).unwrap();
        sim.sync_dir(&dir).unwrap();

        // Create and sync durable baseline files
        let durable_a = dir.join("durable_a.txt");
        let durable_b = dir.join("durable_b.txt");
        {
            let mut fa = sim
                .open_file(&durable_a, OpenOptionsSpec::new().write(true).create(true))
                .unwrap();
            fa.write_all(b"A").unwrap();
            fa.sync_all().unwrap();
            let mut fb = sim
                .open_file(&durable_b, OpenOptionsSpec::new().write(true).create(true))
                .unwrap();
            fb.write_all(b"B").unwrap();
            fb.sync_all().unwrap();
        }
        sim.sync_dir(&dir).unwrap();

        // Unsynced directory ops:
        // 1. Create unsynced_c.txt
        let unsynced_c = dir.join("unsynced_c.txt");
        {
            let mut fc = sim
                .open_file(&unsynced_c, OpenOptionsSpec::new().write(true).create(true))
                .unwrap();
            fc.write_all(b"C").unwrap();
            fc.sync_all().unwrap();
        }
        // 2. Rename durable_a.txt -> renamed_a.txt without sync_dir
        let renamed_a = dir.join("renamed_a.txt");
        sim.rename(&durable_a, &renamed_a).unwrap();
        // 3. Unlink durable_b.txt without sync_dir
        sim.remove_file(&durable_b).unwrap();

        sim.crash(seed);

        if sim.exists(&unsynced_c) {
            saw_create_kept = true;
        } else {
            saw_create_dropped = true;
        }
        if sim.exists(&renamed_a) && !sim.exists(&durable_a) {
            saw_rename_kept = true;
        } else if sim.exists(&durable_a) && !sim.exists(&renamed_a) {
            saw_rename_dropped = true;
        } else {
            panic!("Inconsistent rename state on seed {}", seed);
        }
        if sim.exists(&durable_b) {
            saw_unlink_dropped = true;
        } else {
            saw_unlink_kept = true;
        }
    }

    assert!(saw_create_dropped && saw_create_kept);
    assert!(saw_rename_dropped && saw_rename_kept);
    assert!(saw_unlink_dropped && saw_unlink_kept);

    // After sync_dir, directory ops are 100% durable across crashes
    let sim = SimFs::new();
    let dir = PathBuf::from("dir_synced");
    sim.create_dir_all(&dir).unwrap();
    sim.sync_dir(dir.parent().unwrap()).unwrap();
    sim.sync_dir(&dir).unwrap();
    let f_tmp = dir.join("x.tmp");
    let f_final = dir.join("x.final");
    {
        let mut f = sim
            .open_file(&f_tmp, OpenOptionsSpec::new().write(true).create(true))
            .unwrap();
        f.write_all(b"synced_payload").unwrap();
        f.sync_all().unwrap();
    }
    sim.rename(&f_tmp, &f_final).unwrap();
    sim.sync_dir(&dir).unwrap();
    sim.crash(42);
    assert!(!sim.exists(&f_tmp));
    assert_eq!(sim.read(&f_final).unwrap(), b"synced_payload");
}

#[test]
fn test_sim_fs_omit_sync_knobs() {
    // 1. omit_wal_sync
    let sim_wal = SimFs::with_omit_sync(SimFsOmitSync {
        omit_wal_sync: true,
        ..SimFsOmitSync::default()
    });
    sim_wal.create_dir_all(&PathBuf::from("w")).unwrap();
    sim_wal.sync_dir(&PathBuf::from("w")).unwrap();
    let wal_p = PathBuf::from("w/000001.wal");
    {
        let mut wf = sim_wal
            .open_file(&wal_p, OpenOptionsSpec::new().write(true).create(true))
            .unwrap();
        wf.write_all(b"WAL_RECORD_BYTES_1234567890").unwrap();
        wf.sync_all().unwrap(); // omitted!
    }
    sim_wal.sync_dir(&PathBuf::from("w")).unwrap();
    assert_eq!(sim_wal.stats().sync_file_calls, 1);
    assert_eq!(sim_wal.stats().sync_file_committed, 0);

    // 2. omit_sstable_sync
    let sim_sst = SimFs::with_omit_sync(SimFsOmitSync {
        omit_sstable_sync: true,
        ..SimFsOmitSync::default()
    });
    sim_sst.create_dir_all(&PathBuf::from("s")).unwrap();
    sim_sst.sync_dir(&PathBuf::from("s")).unwrap();
    let sst_tmp = PathBuf::from("s/000001.sst.tmp");
    {
        let mut sf = sim_sst
            .open_file(&sst_tmp, OpenOptionsSpec::new().write(true).create(true))
            .unwrap();
        sf.write_all(b"SSTABLE_BYTES_0123456789").unwrap();
        sf.sync_all().unwrap(); // omitted!
    }
    assert_eq!(sim_sst.stats().sync_file_committed, 0);

    // 3. omit_manifest_sync
    let sim_man = SimFs::with_omit_sync(SimFsOmitSync {
        omit_manifest_sync: true,
        ..SimFsOmitSync::default()
    });
    sim_man.create_dir_all(&PathBuf::from("m")).unwrap();
    sim_man.sync_dir(&PathBuf::from("m")).unwrap();
    let man_tmp = PathBuf::from("m/MANIFEST.tmp");
    {
        let mut mf = sim_man
            .open_file(&man_tmp, OpenOptionsSpec::new().write(true).create(true))
            .unwrap();
        mf.write_all(b"MANIFEST_BYTES").unwrap();
        mf.sync_all().unwrap(); // omitted!
    }
    assert_eq!(sim_man.stats().sync_file_committed, 0);

    // 4. omit_dir_sync
    let sim_dir = SimFs::with_omit_sync(SimFsOmitSync {
        omit_dir_sync: true,
        ..SimFsOmitSync::default()
    });
    sim_dir.create_dir_all(&PathBuf::from("d")).unwrap();
    sim_dir.sync_dir(&PathBuf::from("d")).unwrap(); // omitted!
    assert_eq!(sim_dir.stats().sync_dir_calls, 1);
    assert_eq!(sim_dir.stats().sync_dir_committed, 0);
}

#[test]
fn test_scratch_dir_with_sim_fs_and_lsm_engine_crash_recovery() {
    let sim = SimFs::new();
    let fs_arc: Arc<dyn Fs> = Arc::new(sim.clone());
    let scratch =
        ScratchDir::create_with_fs("sim_engine_root", fs_arc).expect("create sim scratch");

    // Immediate crash must preserve .lsm-scratch sentinel and scratch root
    sim.crash(1);
    assert!(scratch.verify_sentinel().is_ok());

    let mut oracle = ReferenceOracle::new();
    let mut all_keys = Vec::new();
    for i in 0..40u32 {
        all_keys.push(format!("k_{:03}", i).into_bytes());
    }

    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_BABE);
    let flush_threshold = 512;

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open engine on SimFs");
        engine.set_compaction_options(
            CompactionOptions::default()
                .l0_trigger_files(2)
                .target_file_size(512),
        );

        for step in 0..120u32 {
            let k = all_keys[rng.next_usize(all_keys.len())].clone();
            if step % 5 == 0 {
                engine.delete(k.clone()).expect("delete");
                oracle.apply_delete(&k);
            } else {
                let v = format!("val_{}_{}", step, rng.next_u64()).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k, v);
            }
            if step == 80 {
                engine
                    .trigger_compaction()
                    .expect("trigger background compaction");
                engine
                    .wait_for_compaction()
                    .expect("wait background compaction");
            }
        }
        engine.compact_all().expect("compact_all");
    }

    // Crash after operations + flushes + compactions
    sim.crash(777);

    let recovered = LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
        .expect("recover engine on SimFs");
    verify_invariants(&recovered, &oracle, None, &all_keys).expect("invariants pass");
    drop(recovered);

    verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
        .expect("recovery idempotency pass");
    verify_simfs_recovery_idempotency(&scratch, &sim, 888, true, flush_threshold, &all_keys)
        .expect("simfs recovery idempotency pass");
}

#[test]
fn test_sim_fs_omit_sync_catches_all_4_engine_durability_bugs() {
    // Verify each of the 4 SimFsOmitSync flags causes a detectable durability/corruption failure
    let modes = [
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

    for (label, omit_cfg) in modes {
        let mut detected = false;
        for trial in 1..=20u64 {
            let sim = SimFs::new();
            let scratch = ScratchDir::create_with_fs("mut_db", Arc::new(sim.clone())).unwrap();
            let mut oracle = ReferenceOracle::new();
            let mut keys = Vec::new();
            for i in 0..16u32 {
                keys.push(format!("mkey_{:02}", i).into_bytes());
            }

            // Initialize engine with normal syncs first, then enable the omission mutation
            let do_flush = !omit_cfg.omit_wal_sync;
            let flush_threshold = if do_flush { 256 } else { 1024 * 1024 };
            {
                let mut engine =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                        .unwrap();
                sim.set_omit_sync(omit_cfg);

                for i in 0..24u32 {
                    let k = keys[(i as usize) % keys.len()].clone();
                    let v = format!("value_payload_{}_{:032}", trial, i).into_bytes();
                    engine.put(k.clone(), v.clone()).unwrap();
                    oracle.apply_put(k, v);
                }
                if do_flush {
                    let _ = engine.flush();
                }
            }

            sim.crash(trial * 1337 + 7);

            match LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold) {
                Err(_) => {
                    detected = true;
                    break;
                }
                Ok(recovered) => {
                    if verify_invariants(&recovered, &oracle, None, &keys).is_err() {
                        detected = true;
                        break;
                    }
                }
            }
        }
        assert!(
            detected,
            "Mutation check '{}' was NOT detected by SimFs!",
            label
        );
    }
}

#[test]
fn test_child_process_guard_kill_and_wait() {
    let child = if cfg!(windows) {
        Command::new("cmd")
            .args(["/c", "ping", "-n", "20", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy windows child")
    } else {
        Command::new("sleep")
            .arg("20")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy unix child")
    };

    let mut guard = ChildProcessGuard::new(child, "kill_and_wait_test");
    assert!(guard.id().is_some());

    let status = guard.kill_and_wait().expect("kill_and_wait must succeed");
    assert!(!status.success());
    assert_eq!(guard.id(), None);
    assert!(guard.kill_and_wait().is_err());
}

#[test]
fn test_reference_oracle_and_invariant_checks() {
    let dir = unique_temp_dir("oracle_check");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let mut engine = LsmEngine::open(scratch.clone(), true).expect("open engine");
    let mut oracle = ReferenceOracle::new();

    let k1 = b"alpha".to_vec();
    let k2 = b"beta".to_vec();
    let k3 = b"gamma".to_vec();
    let all_keys = vec![k1.clone(), k2.clone(), k3.clone()];

    engine.put(k1.clone(), b"v1".to_vec()).unwrap();
    oracle.apply_put(k1.clone(), b"v1".to_vec());

    engine.put(k2.clone(), b"v2".to_vec()).unwrap();
    oracle.apply_put(k2.clone(), b"v2".to_vec());

    engine.delete(k2.clone()).unwrap();
    oracle.apply_delete(&k2);

    // Valid state passes all checks
    verify_invariants(&engine, &oracle, None, &all_keys).expect("valid state");

    // In-flight op matching old state passes
    let in_flight_put = InFlightOp::Put {
        key: k3.clone(),
        value: b"v3_new".to_vec(),
    };
    verify_invariants(&engine, &oracle, Some(&in_flight_put), &all_keys)
        .expect("in-flight absent passes");

    // Simulate in-flight op having committed to engine before ACK reached oracle
    engine.put(k3.clone(), b"v3_new".to_vec()).unwrap();
    verify_invariants(&engine, &oracle, Some(&in_flight_put), &all_keys)
        .expect("in-flight committed passes");

    // Partial/corrupted in-flight op is caught (Invariant 3)
    let wrong_in_flight = InFlightOp::Put {
        key: k3.clone(),
        value: b"v3_expected_but_different".to_vec(),
    };
    assert!(verify_invariants(&engine, &oracle, Some(&wrong_in_flight), &all_keys).is_err());

    // Ghost key in engine (without in-flight) is caught (Invariant 4)
    assert!(verify_invariants(&engine, &oracle, None, &all_keys).is_err());

    // Sync oracle with k3 and verify lost write detection (Invariant 1)
    oracle.apply_put(k3.clone(), b"v3_new".to_vec());
    verify_invariants(&engine, &oracle, None, &all_keys).expect("synced state passes");

    oracle.apply_put(b"missing_key".to_vec(), b"val".to_vec());
    assert!(verify_invariants(&engine, &oracle, None, &all_keys).is_err());

    drop(engine);
    verify_recovery_idempotency(
        &scratch,
        true,
        stratum_lsm::DEFAULT_FLUSH_THRESHOLD,
        &all_keys,
    )
    .expect("idempotent recovery");
    scratch.destroy_and_cleanup().expect("cleanup");
}
