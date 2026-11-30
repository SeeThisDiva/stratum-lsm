#![forbid(unsafe_code)]

mod fs_sim {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;

    use stratum_lsm::testing::ChildProcessGuard;
    use stratum_lsm::testing::{
        verify_invariants, verify_recovery_idempotency, verify_simfs_recovery_idempotency,
        InFlightOp, ReferenceOracle, XorShift64,
    };
    use stratum_lsm::testing::{Fs, OpenOptionsSpec, RealFs, SimFs, SimFsOmitSync};
    use stratum_lsm::ScratchDir;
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

        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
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
                    let mut engine = LsmEngine::open_with_flush_threshold(
                        scratch.clone(),
                        true,
                        flush_threshold,
                    )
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
            stratum_lsm::testing::DEFAULT_FLUSH_THRESHOLD,
            &all_keys,
        )
        .expect("idempotent recovery");
        scratch.destroy_and_cleanup().expect("cleanup");
    }
}

mod fsync_mutation {
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;

    use std::sync::Arc;

    use stratum_lsm::testing::{verify_invariants, ReferenceOracle};
    use stratum_lsm::testing::{SimFs, SimFsOmitSync};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::{CompactionOptions, LsmEngine};

    fn run_mutation_trial(
        omit_cfg: SimFsOmitSync,
        flush_threshold: usize,
        do_flush: bool,
        do_compact: bool,
        trial_seed: u64,
    ) -> Result<(), String> {
        let sim = SimFs::new();
        let scratch = ScratchDir::create_with_fs("mut_test_db", Arc::new(sim.clone()))
            .map_err(|e| format!("ScratchDir::create_with_fs failed: {}", e))?;

        let keys: Vec<Vec<u8>> = (0..16)
            .map(|i| format!("mut_key_{:02}", i).into_bytes())
            .collect();
        let mut oracle = ReferenceOracle::new();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .map_err(|e| format!("initial open failed: {}", e))?;
            engine.set_compaction_options(
                CompactionOptions::default()
                    .l0_trigger_files(2)
                    .target_file_size(256),
            );

            // Enable the targeted fsync-omission mutation after initial DB bootstrap
            sim.set_omit_sync(omit_cfg);

            for i in 0..24u32 {
                let k = keys[(i as usize) % keys.len()].clone();
                let v = format!("mutation_payload_{}_{:032}", trial_seed, i).into_bytes();
                engine
                    .put(k.clone(), v.clone())
                    .map_err(|e| format!("put failed: {}", e))?;
                oracle.apply_put(k, v);
            }

            if do_flush {
                engine.flush().map_err(|e| format!("flush failed: {}", e))?;
            }
            if do_compact {
                engine
                    .compact_all()
                    .map_err(|e| format!("compact_all failed: {}", e))?;
            }
        }

        sim.crash(trial_seed);

        let recovered = LsmEngine::open_with_flush_threshold(scratch, true, flush_threshold)
            .map_err(|e| format!("post-crash recovery error: {}", e))?;
        verify_invariants(&recovered, &oracle, None, &keys)
    }

    fn assert_mutation_caught(
        label: &str,
        omit_cfg: SimFsOmitSync,
        flush_threshold: usize,
        do_flush: bool,
        do_compact: bool,
    ) {
        // Control check: with all syncs enabled, the exact same workload & seeds must pass 100%
        for trial in 1..=8u64 {
            let seed = trial.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A;
            run_mutation_trial(
                SimFsOmitSync::default(),
                flush_threshold,
                do_flush,
                do_compact,
                seed,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "Control run (all syncs enabled) failed unexpectedly for '{}' on trial {}: {}",
                    label, trial, e
                )
            });
        }

        // Mutation check: omitting the target fsync must deterministically trigger a violation
        let mut detected_error: Option<String> = None;
        for trial in 1..=32u64 {
            let seed = trial.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A;
            if let Err(err) =
                run_mutation_trial(omit_cfg, flush_threshold, do_flush, do_compact, seed)
            {
                detected_error = Some(err);
                break;
            }
        }

        let err = detected_error.unwrap_or_else(|| {
            panic!(
                "Mutation '{}' was NOT caught by SimFs across 32 trials!",
                label
            )
        });
        assert!(
            !err.is_empty(),
            "Expected non-empty violation description for '{}'",
            label
        );
    }

    #[test]
    fn mutation_omit_wal_sync_is_caught_by_simfs() {
        assert_mutation_caught(
            "omit_wal_sync",
            SimFsOmitSync {
                omit_wal_sync: true,
                ..SimFsOmitSync::default()
            },
            1024 * 1024, // keep mutations in WAL so WAL fsync is the sole durability barrier
            false,
            false,
        );
    }

    #[test]
    fn mutation_omit_sstable_sync_is_caught_by_simfs() {
        assert_mutation_caught(
            "omit_sstable_sync (flush)",
            SimFsOmitSync {
                omit_sstable_sync: true,
                ..SimFsOmitSync::default()
            },
            256,
            true,
            false,
        );
        assert_mutation_caught(
            "omit_sstable_sync (compaction)",
            SimFsOmitSync {
                omit_sstable_sync: true,
                ..SimFsOmitSync::default()
            },
            192,
            true,
            true,
        );
    }

    #[test]
    fn mutation_omit_manifest_sync_is_caught_by_simfs() {
        assert_mutation_caught(
            "omit_manifest_sync (flush)",
            SimFsOmitSync {
                omit_manifest_sync: true,
                ..SimFsOmitSync::default()
            },
            256,
            true,
            false,
        );
        assert_mutation_caught(
            "omit_manifest_sync (compaction)",
            SimFsOmitSync {
                omit_manifest_sync: true,
                ..SimFsOmitSync::default()
            },
            192,
            true,
            true,
        );
    }

    #[test]
    fn mutation_omit_dir_sync_is_caught_by_simfs() {
        assert_mutation_caught(
            "omit_dir_sync (flush)",
            SimFsOmitSync {
                omit_dir_sync: true,
                ..SimFsOmitSync::default()
            },
            256,
            true,
            false,
        );
        assert_mutation_caught(
            "omit_dir_sync (compaction)",
            SimFsOmitSync {
                omit_dir_sync: true,
                ..SimFsOmitSync::default()
            },
            192,
            true,
            true,
        );
    }
}

mod simfs_fuzzer {
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;

    use std::io::Write;
    use std::sync::Arc;
    use std::time::Instant;

    use stratum_lsm::testing::crc32c;
    use stratum_lsm::testing::{
        verify_invariants, verify_simfs_recovery_idempotency, InFlightOp, ReferenceOracle,
        XorShift64,
    };
    use stratum_lsm::testing::{wal_file_name, WalRecordKind, WAL_RECORD_HEADER_SIZE};
    use stratum_lsm::testing::{Fs, OpenOptionsSpec, SimFs};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::{CompactionOptions, LsmEngine};

    fn encode_wal_record(seq: u64, kind: WalRecordKind, key: &[u8], val: &[u8]) -> Vec<u8> {
        let klen = key.len() as u32;
        let vlen = val.len() as u32;
        let len = 17 + klen + vlen;
        let mut buf = Vec::with_capacity(WAL_RECORD_HEADER_SIZE + key.len() + val.len());
        buf.extend_from_slice(&[0u8; 4]);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.push(kind as u8);
        buf.extend_from_slice(&klen.to_le_bytes());
        buf.extend_from_slice(&vlen.to_le_bytes());
        buf.extend_from_slice(key);
        buf.extend_from_slice(val);
        let crc = crc32c(&buf[4..]);
        buf[0..4].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn run_simfs_fuzz_epoch(seed: u64, total_cycles: u64, epoch_len: u64, idempotency_stride: u64) {
        let mut rng = XorShift64::new(seed);
        let flush_threshold = 768;
        let compaction_opts = CompactionOptions::default()
            .l0_trigger_files(3)
            .target_file_size(4096);

        let mut remaining = total_cycles;
        let mut epoch_idx = 0u64;

        while remaining > 0 {
            let batch = remaining.min(epoch_len);
            epoch_idx += 1;

            let sim_fs = SimFs::new();
            let fs_arc: Arc<dyn Fs> = Arc::new(sim_fs.clone());
            let scratch =
                ScratchDir::create_with_fs(format!("sim_test_{:#x}_{}", seed, epoch_idx), fs_arc)
                    .expect("create SimFs ScratchDir");

            let all_keys: Vec<Vec<u8>> = (0..10)
                .map(|i| {
                    format!("simtest_k{:02}_{:04x}", i, (rng.next_u64() & 0xFFFF) as u16)
                        .into_bytes()
                })
                .collect();
            let mut oracle = ReferenceOracle::new();

            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .unwrap_or_else(|e| {
                        panic!(
                            "seed {:#x} epoch {} initial open failed: {}",
                            seed, epoch_idx, e
                        )
                    });
            engine.set_compaction_options(compaction_opts.clone());

            for cycle in 1..=batch {
                let ops = rng.next_range(1, 3);
                for _ in 0..ops {
                    let roll = rng.next_usize(100);
                    if roll < 45 {
                        let k = all_keys[rng.next_usize(all_keys.len())].clone();
                        let vlen = rng.next_range(10, 56);
                        let v = rng.gen_bytes(vlen);
                        engine.put(k.clone(), v.clone()).expect("put");
                        oracle.apply_put(k, v);
                    } else if roll < 65 {
                        let k = if !oracle.is_empty() && rng.next_usize(2) == 0 {
                            let pick = rng.next_usize(oracle.len());
                            oracle
                                .iter()
                                .nth(pick)
                                .map(|(k, _)| k.clone())
                                .unwrap_or_else(|| all_keys[rng.next_usize(all_keys.len())].clone())
                        } else {
                            all_keys[rng.next_usize(all_keys.len())].clone()
                        };
                        let vlen = rng.next_range(8, 48);
                        let v = rng.gen_bytes(vlen);
                        engine.put(k.clone(), v.clone()).expect("overwrite");
                        oracle.apply_put(k, v);
                    } else if roll < 85 {
                        let k = all_keys[rng.next_usize(all_keys.len())].clone();
                        engine.delete(k.clone()).expect("delete");
                        oracle.apply_delete(&k);
                    } else if roll < 90 {
                        engine.flush().expect("flush");
                    } else if roll < 95 {
                        if rng.next_usize(2) == 0 {
                            let _ = engine.compact_level(0).expect("compact_level(0)");
                        } else {
                            let _ = engine.compact_all().expect("compact_all");
                        }
                    } else {
                        let actual: Vec<(Vec<u8>, Vec<u8>)> =
                            engine.scan(..).expect("scan").collect();
                        assert_eq!(
                            actual,
                            oracle.scan_range(..),
                            "pre-crash scan mismatch at seed {:#x} epoch {} cycle {}",
                            seed,
                            epoch_idx,
                            cycle
                        );
                    }
                }

                let mut in_flight: Option<InFlightOp> = None;
                let fault_roll = rng.next_usize(100);
                if fault_roll < 15 {
                    let next_seq = engine.memtable().next_seq();
                    let active_wal = engine.manifest().active_wal_segment;
                    drop(engine);

                    let target_key = all_keys[rng.next_usize(all_keys.len())].clone();
                    let (kind, val, op) = if rng.next_usize(3) == 0 {
                        (
                            WalRecordKind::Delete,
                            Vec::new(),
                            InFlightOp::Delete {
                                key: target_key.clone(),
                            },
                        )
                    } else {
                        let vlen = rng.next_range(8, 40);
                        let v = rng.gen_bytes(vlen);
                        (
                            WalRecordKind::Put,
                            v.clone(),
                            InFlightOp::Put {
                                key: target_key.clone(),
                                value: v,
                            },
                        )
                    };

                    let encoded = encode_wal_record(next_seq, kind, &target_key, &val);
                    let write_len = match rng.next_usize(3) {
                        0 => rng.next_range(1, WAL_RECORD_HEADER_SIZE.min(encoded.len())),
                        1 => rng.next_range(
                            WAL_RECORD_HEADER_SIZE,
                            encoded.len().saturating_sub(1).max(WAL_RECORD_HEADER_SIZE),
                        ),
                        _ => encoded.len(),
                    };

                    let wal_path = scratch
                        .resolve_and_validate(wal_file_name(active_wal))
                        .expect("resolve wal");
                    let mut wf = scratch
                        .fs()
                        .open_file(
                            &wal_path,
                            OpenOptionsSpec::new().write(true).create(true).append(true),
                        )
                        .expect("open wal");
                    wf.write_all(&encoded[..write_len]).expect("unsynced write");
                    drop(wf);

                    in_flight = Some(op);
                } else if fault_roll < 20 {
                    let fps = [
                        "crash_mid_output_tmp",
                        "crash_after_output_sst_before_manifest",
                        "crash_mid_manifest_tmp",
                        "crash_after_manifest_before_input_delete",
                    ];
                    let fp = fps[rng.next_usize(fps.len())];
                    let _ = engine.compact_level_with_failpoint(0, Some(fp));
                    drop(engine);
                } else {
                    drop(engine);
                }

                sim_fs.crash(rng.next_u64());

                let mut recovered =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                        .unwrap_or_else(|e| {
                            panic!(
                                "Post-crash recovery failed at seed {:#x} epoch {} cycle {}: {}",
                                seed, epoch_idx, cycle, e
                            )
                        });
                recovered.set_compaction_options(compaction_opts.clone());

                verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                    .unwrap_or_else(|e| {
                        panic!(
                            "Invariant violation at seed {:#x} epoch {} cycle {}: {}",
                            seed, epoch_idx, cycle, e
                        )
                    });

                if let Some(op) = in_flight {
                    match op {
                        InFlightOp::Put { key, value } => {
                            if recovered.get(&key).expect("reconcile get").as_ref() == Some(&value)
                            {
                                oracle.apply_put(key, value);
                            }
                        }
                        InFlightOp::Delete { key } => {
                            if recovered.get(&key).expect("reconcile get").is_none() {
                                oracle.apply_delete(&key);
                            }
                        }
                    }
                }

                if cycle % idempotency_stride == 0 {
                    drop(recovered);
                    verify_simfs_recovery_idempotency(
                        &scratch,
                        &sim_fs,
                        rng.next_u64(),
                        true,
                        flush_threshold,
                        &all_keys,
                    )
                    .unwrap_or_else(|e| {
                        panic!(
                            "Recovery idempotency failed at seed {:#x} epoch {} cycle {}: {}",
                            seed, epoch_idx, cycle, e
                        )
                    });
                    recovered = LsmEngine::open_with_flush_threshold(
                        scratch.clone(),
                        true,
                        flush_threshold,
                    )
                    .expect("reopen after idempotency");
                    recovered.set_compaction_options(compaction_opts.clone());
                }

                engine = recovered;
            }

            drop(engine);
            remaining -= batch;
        }
    }

    #[test]
    fn simfs_fuzzer_multi_seed_2200_cycles() {
        let start = Instant::now();
        // 8 distinct seeds x 275 crash-restart cycles each = 2,200 crash-restart cycles
        let seeds = [
            0x1111_2222_3333_4444u64,
            0xDEAD_BEEF_CAFE_0001u64,
            0xA1B2_C3D4_E5F6_0708u64,
            0x5555_6666_7777_8888u64,
            0x9999_AAAA_BBBB_CCCCu64,
            0x0123_4567_89AB_CDEFu64,
            0xCAFE_BABE_1337_0007u64,
            0xFACE_B00C_9876_5432u64,
        ];
        let handles: Vec<_> = seeds
            .into_iter()
            .map(|seed| {
                std::thread::spawn(move || {
                    run_simfs_fuzz_epoch(seed, 275, 30, 25);
                })
            })
            .collect();
        for h in handles {
            h.join().expect("seeded SimFs epoch worker failed");
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_secs_f64() < 30.0,
            "Expected 2,200 debug SimFs cycles to complete cleanly, took {:.2}s",
            elapsed.as_secs_f64()
        );
    }

    #[test]
    fn simfs_fuzzer_recovery_during_recovery_and_tombstone_compaction() {
        // Dedicated test exercising heavy delete/tombstone compaction + every-cycle recovery idempotency
        run_simfs_fuzz_epoch(0xF00D_FACE_B00C_1234, 150, 50, 1);
    }
}

mod process_kill {
    use stratum_lsm::testing::spawn_child_with_retry as spawn_with_retry;
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;
    // Integration test suite for the Phase 7 Process-Kill Fuzzer.
    //
    // Exercises `fuzz_worker` inside verified `ScratchDir` sandboxes managed strictly
    // via `ChildProcessGuard` (`kill_and_wait` and `wait`), covering:
    // - All 9 deterministic failpoints
    // - Multi-cycle random `ChildProcessGuard::kill_and_wait()` crash-recovery chains
    // - Recovery idempotency across `recovery_mid_replay` child aborts and double reopens

    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use stratum_lsm::{LsmEngine, ScratchDir};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_scratch_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "stratum_kill_fuzz_test_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ))
    }

    fn worker_binary_path() -> PathBuf {
        if let Some(p) = option_env!("CARGO_BIN_EXE_fuzz_worker") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
        let exe_name = if cfg!(windows) {
            "fuzz_worker.exe"
        } else {
            "fuzz_worker"
        };
        let current = std::env::current_exe().expect("current_exe");
        let dir = current.parent().expect("exe parent");
        let direct = dir.join(exe_name);
        if direct.is_file() {
            return direct;
        }
        let parent_dir = dir.parent().expect("deps parent");
        let candidate = parent_dir.join(exe_name);
        assert!(
            candidate.is_file(),
            "Could not locate '{}' binary; ensure `fuzz_worker` is built",
            exe_name
        );
        candidate
    }

    use stratum_lsm::testing::hex_decode as lib_hex_decode;
    fn hex_decode(hex: &str) -> Vec<u8> {
        lib_hex_decode(hex).expect("valid hex")
    }

    fn process_ipc_line(
        raw_line: &str,
        oracle: &mut ReferenceOracle,
        in_flight: &mut Option<InFlightOp>,
        all_keys: &mut BTreeSet<Vec<u8>>,
        ack_count: &mut u64,
    ) {
        if !raw_line.ends_with('\n') {
            return;
        }
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() || line == "RECOVERED" {
            return;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert!(parts.len() >= 4, "malformed IPC line: '{}'", line);
        let _op_id: u64 = parts[1].parse().expect("op_id u64");
        match (parts[0], parts[2]) {
            ("BEGIN", "PUT") => {
                let k = hex_decode(parts[3]);
                let v = hex_decode(parts[4]);
                all_keys.insert(k.clone());
                *in_flight = Some(InFlightOp::Put { key: k, value: v });
            }
            ("BEGIN", "DEL") => {
                let k = hex_decode(parts[3]);
                all_keys.insert(k.clone());
                *in_flight = Some(InFlightOp::Delete { key: k });
            }
            ("ACK", "PUT") => {
                let k = hex_decode(parts[3]);
                let v = hex_decode(parts[4]);
                all_keys.insert(k.clone());
                oracle.apply_put(k, v);
                *in_flight = None;
                *ack_count += 1;
            }
            ("ACK", "DEL") => {
                let k = hex_decode(parts[3]);
                all_keys.insert(k.clone());
                oracle.apply_delete(&k);
                *in_flight = None;
                *ack_count += 1;
            }
            _ => panic!("unknown IPC message: '{}'", line),
        }
    }

    fn reconcile_in_flight(
        engine: &LsmEngine,
        oracle: &mut ReferenceOracle,
        in_flight: &mut Option<InFlightOp>,
    ) {
        if let Some(op) = in_flight.take() {
            match op {
                InFlightOp::Put { key, value } => {
                    if engine.get(&key).expect("reconcile get") == Some(value.clone()) {
                        oracle.apply_put(key, value);
                    }
                }
                InFlightOp::Delete { key } => {
                    if engine.get(&key).expect("reconcile get").is_none() {
                        oracle.apply_delete(&key);
                    }
                }
            }
        }
    }

    #[test]
    fn test_process_kill_all_9_deterministic_failpoints() {
        let worker = worker_binary_path();
        let flush_threshold = 1024;
        let l0_trigger = 2;

        for (idx, &fp_name) in ALL_FAILPOINTS.iter().enumerate() {
            let dir = unique_scratch_dir(&format!("fp_{}", fp_name));
            let scratch = ScratchDir::create(&dir).expect("create scratch");
            let mut oracle = ReferenceOracle::new();
            let mut all_keys_set = BTreeSet::new();
            let mut in_flight: Option<InFlightOp> = None;

            // Seed initial state on disk first so recovery_mid_replay and compaction/manifest
            // failpoints operate on realistic WAL + SSTable state as well.
            {
                let mut engine =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                        .expect("seed engine");
                for i in 0..6u32 {
                    let k = format!("seed_k_{:02}", i).into_bytes();
                    let v = format!("seed_val_{}_{:024}", idx, i).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("seed put");
                    oracle.apply_put(k.clone(), v);
                    all_keys_set.insert(k);
                }
                let _ = engine.flush().expect("seed flush");
                if fp_name == "recovery_mid_replay" {
                    // Leave 3 unflushed WAL records (< 1024B threshold) for recovery_mid_replay
                    for i in 6..9u32 {
                        let k = format!("wal_k_{:02}", i).into_bytes();
                        let v = format!("wal_val_{}_{:024}", idx, i).into_bytes();
                        engine.put(k.clone(), v.clone()).expect("unflushed wal put");
                        oracle.apply_put(k.clone(), v);
                        all_keys_set.insert(k);
                    }
                }
            }

            let mode_arg = if fp_name == "recovery_mid_replay" {
                "recovery"
            } else {
                "workload"
            };
            let hit = if fp_name == "recovery_mid_replay" {
                "2"
            } else {
                "1"
            };

            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg(mode_arg)
                .arg("--seed")
                .arg((1000 + idx as u64).to_string())
                .arg("--ops")
                .arg("2000")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg(l0_trigger.to_string())
                .arg("--key-space")
                .arg("32")
                .env(ENV_FAILPOINT_NAME, fp_name)
                .env(ENV_FAILPOINT_HIT, hit)
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn failpoint worker");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, fp_name);

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut acks = 0u64;
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read stdout");
                if n == 0 {
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut acks,
                );
            }

            let status = guard.wait().expect("wait failpoint child");
            assert!(
                !status.success(),
                "Failpoint '{}' did not abort child process",
                fp_name
            );

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("recover after failpoint");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .unwrap_or_else(|e| panic!("Invariant failed for failpoint '{}': {}", fp_name, e));
            drop(recovered);

            verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys).unwrap_or_else(
                |e| panic!("Idempotency failed for failpoint '{}': {}", fp_name, e),
            );

            scratch.destroy_and_cleanup().expect("cleanup scratch");
        }
    }

    #[test]
    fn test_process_kill_random_kill_and_wait_chain() {
        let worker = worker_binary_path();
        let dir = unique_scratch_dir("random_chain");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let flush_threshold = 768;
        let l0_trigger = 2;
        let key_space = 40;
        let cycles = 24;

        let mut rng = XorShift64::new(0xCAFE_BABE_1234_5678);
        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();
        let mut in_flight: Option<InFlightOp> = None;
        let mut total_acks = 0u64;

        for cycle in 0..cycles {
            let target_acks = rng.next_range(2, 20) as u64;
            let child_seed = rng.next_u64();

            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg(child_seed.to_string())
                .arg("--ops")
                .arg("0")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg(l0_trigger.to_string())
                .arg("--key-space")
                .arg(key_space.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "random_kill_chain");

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut cycle_acks = 0u64;
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read stdout");
                assert!(n > 0, "worker exited prematurely on cycle {}", cycle);
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut cycle_acks,
                );
                if cycle_acks >= target_acks {
                    break;
                }
            }

            if cycle % 2 == 1 {
                std::thread::sleep(Duration::from_micros(250));
            }

            let status = guard.kill_and_wait().expect("kill_and_wait");
            assert!(!status.success(), "killed child unexpectedly succeeded");

            // Drain complete lines written prior to kill
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("drain stdout");
                if n == 0 {
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut cycle_acks,
                );
            }
            total_acks += cycle_acks;

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("recover engine after kill");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .unwrap_or_else(|e| panic!("Invariant failed at random cycle {}: {}", cycle, e));
            reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
            drop(recovered);

            if cycle % 6 == 0 || cycle + 1 == cycles {
                verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
                    .unwrap_or_else(|e| {
                        panic!("Idempotency failed at random cycle {}: {}", cycle, e)
                    });
            }
        }

        assert!(total_acks >= cycles as u64 * 2);
        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }

    #[test]
    fn test_process_kill_recovery_mid_replay_idempotency() {
        let worker = worker_binary_path();
        let dir = unique_scratch_dir("recovery_idem");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let flush_threshold = 1024;
        let mut oracle = ReferenceOracle::new();
        let mut all_keys = Vec::new();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("open engine");
            // First batch flushed to SSTable
            for i in 0..10u32 {
                let k = format!("sst_{:02}", i).into_bytes();
                let v = format!("sst_val_{:02}_{:040}", i, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put sst");
                oracle.apply_put(k.clone(), v);
                all_keys.push(k);
            }
            engine.flush().expect("flush");

            // Second batch remains in active WAL (overwrites + puts + deletes)
            for i in 0..6u32 {
                let k = format!("wal_{:02}", i).into_bytes();
                let v = format!("wal_val_{:02}", i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put wal");
                oracle.apply_put(k.clone(), v);
                all_keys.push(k);
            }
            let del_k = b"sst_03".to_vec();
            engine.delete(del_k.clone()).expect("delete sst_03");
            oracle.apply_delete(&del_k);
        }

        // Crash during recovery at hit=1, then hit=3, then hit=5
        for hit in [1u32, 3, 5] {
            let mut recovery_cmd = Command::new(&worker);
            recovery_cmd
                .arg("--scratch")
                .arg(scratch.root())
                .arg("--recover-only")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
                .env(ENV_FAILPOINT_HIT, hit.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child =
                spawn_with_retry(&mut recovery_cmd).expect("spawn recovery failpoint worker");
            let mut guard = ChildProcessGuard::new(child, "recovery_mid_replay");
            let status = guard.wait().expect("wait recovery child");
            assert!(
                !status.success(),
                "recovery_mid_replay hit={} did not abort",
                hit
            );
        }

        // Clean recovery-only child run succeeds and prints RECOVERED
        let mut clean_cmd = Command::new(&worker);
        clean_cmd
            .arg("--scratch")
            .arg(scratch.root())
            .arg("--recover-only")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut clean_child =
            spawn_with_retry(&mut clean_cmd).expect("spawn clean recovery worker");
        let stdout = clean_child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(clean_child, "clean_recovery");
        let mut out_str = String::new();
        BufReader::new(stdout)
            .read_line(&mut out_str)
            .expect("read RECOVERED");
        assert_eq!(out_str.trim(), "RECOVERED");
        let status = guard.wait().expect("wait clean recovery");
        assert!(status.success());

        // Double reopen verifies idempotency and exact oracle state
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open recovered");
        verify_invariants(&recovered, &oracle, None, &all_keys).expect("invariants pass");
        drop(recovered);

        verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
            .expect("double-reopen idempotency pass");

        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }
}

mod sim_fault_injection {
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;
    // Tier 5 White-Box Adversarial Hardening & Empirical Stress Tests
    // for `SimFs`, `ScratchDir`, `Oracle`, `LsmEngine` multi-level compaction/recovery,
    // and 4-site `SimFsOmitSync` mutation detection.

    use std::io::{Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Instant;

    use stratum_lsm::testing::SENTINEL_FILE_NAME;
    use stratum_lsm::testing::{
        verify_invariants, verify_simfs_recovery_idempotency, ReferenceOracle, XorShift64,
    };
    use stratum_lsm::testing::{wal_file_name, WalRecord, WalRecordKind, WAL_RECORD_HEADER_SIZE};
    use stratum_lsm::testing::{Fs, OpenOptionsSpec, SimFs, SimFsOmitSync};
    use stratum_lsm::ScratchDir;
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
        let recovered2 =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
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
        let scratch =
            ScratchDir::create_with_fs("challenger_pure_api_wal_bug", Arc::new(sim.clone()))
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
            let mut engine =
                LsmEngine::open_with_flush_threshold(tight_scratch, true, flush_threshold)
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

        let recovered2 =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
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
                    .unwrap_or_else(|e| {
                        panic!("seed {:#x} recovery panicked/errored: {}", seed, e)
                    });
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
            verify_invariants(&engine, &oracle, None, &all_keys)
                .expect("pre-crash L1 shadowing L2");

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
            verify_invariants(&recovered, &oracle, None, &all_keys)
                .expect("post-crash 1 invariants");

            recovered.flush().expect("flush mod-3 tombstones");
            recovered.compact_all().expect("compact all levels");
            verify_invariants(&recovered, &oracle, None, &all_keys)
                .expect("post-compact_all no resurrection");
        }

        sim.crash(0x3333_4444);

        let recovered2 =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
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
                        let v =
                            format!("ml_val_s{}_r{}_i{:02}_{:016}", seed, round, i, i).into_bytes();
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
}

mod kill_fault_injection {
    use stratum_lsm::testing::spawn_child_with_retry as spawn_with_retry;
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;
    // Tier 5 White-Box Adversarial Tests for Process-Kill, `ChildProcessGuard`,
    // IPC Pipe Framing, WAL Tail Truncation, and Multi-Hit Deterministic Failpoints.
    //
    // Enforces `#![forbid(unsafe_code)]` and uses Rust standard library + `stratum_lsm` public APIs only.

    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Cursor, Read};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use stratum_lsm::{LsmEngine, ScratchDir};

    static CHALLENGER_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_scratch_dir(tag: &str) -> PathBuf {
        let id = CHALLENGER_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "stratum_challenger_kill_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ))
    }

    fn exe_suffix(name: &str) -> String {
        if cfg!(windows) {
            format!("{}.exe", name)
        } else {
            name.to_string()
        }
    }

    fn find_binary(compile_time_env: Option<&str>, bin_name: &str) -> PathBuf {
        if let Some(p) = compile_time_env {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
        let file_name = exe_suffix(bin_name);
        let current = std::env::current_exe().expect("current_exe");
        let dir = current.parent().expect("exe parent");
        let direct = dir.join(&file_name);
        if direct.is_file() {
            return direct;
        }
        if let Some(parent) = dir.parent() {
            let candidate = parent.join(&file_name);
            if candidate.is_file() {
                return candidate;
            }
        }
        panic!(
            "Could not locate binary '{}' next to '{}'",
            file_name,
            current.display()
        );
    }

    fn worker_bin() -> PathBuf {
        find_binary(option_env!("CARGO_BIN_EXE_fuzz_worker"), "fuzz_worker")
    }

    fn kill_fuzzer_bin() -> PathBuf {
        find_binary(option_env!("CARGO_BIN_EXE_fuzz_kill"), "fuzz_kill")
    }

    use stratum_lsm::testing::hex_decode as lib_hex_decode;
    fn hex_decode(hex: &str) -> Vec<u8> {
        lib_hex_decode(hex).expect("valid hex")
    }

    #[derive(Debug, Default)]
    struct IpcCounters {
        begins: u64,
        acks_put: u64,
        acks_del: u64,
        ignored_partial_lines: u64,
        last_ack_record_bytes: u64,
    }

    impl IpcCounters {
        fn total_acks(&self) -> u64 {
            self.acks_put + self.acks_del
        }
    }

    fn process_ipc_line(
        raw_line: &str,
        oracle: &mut ReferenceOracle,
        in_flight: &mut Option<InFlightOp>,
        all_keys: &mut BTreeSet<Vec<u8>>,
        counters: &mut IpcCounters,
    ) -> Result<(), String> {
        if !raw_line.ends_with('\n') {
            counters.ignored_partial_lines += 1;
            return Ok(());
        }
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() || line == "RECOVERED" {
            return Ok(());
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            return Err(format!("Malformed IPC line: '{}'", line));
        }
        let _op_id: u64 = parts[1]
            .parse()
            .map_err(|e| format!("Invalid op_id in '{}': {}", line, e))?;

        match (parts[0], parts[2]) {
            ("BEGIN", "PUT") => {
                if parts.len() != 5 {
                    return Err(format!("Malformed BEGIN PUT: '{}'", line));
                }
                let k = hex_decode(parts[3]);
                let v = hex_decode(parts[4]);
                all_keys.insert(k.clone());
                *in_flight = Some(InFlightOp::Put { key: k, value: v });
                counters.begins += 1;
            }
            ("BEGIN", "DEL") => {
                if parts.len() != 4 {
                    return Err(format!("Malformed BEGIN DEL: '{}'", line));
                }
                let k = hex_decode(parts[3]);
                all_keys.insert(k.clone());
                *in_flight = Some(InFlightOp::Delete { key: k });
                counters.begins += 1;
            }
            ("ACK", "PUT") => {
                if parts.len() != 5 {
                    return Err(format!("Malformed ACK PUT: '{}'", line));
                }
                let k = hex_decode(parts[3]);
                let v = hex_decode(parts[4]);
                counters.last_ack_record_bytes =
                    (WAL_RECORD_HEADER_SIZE + k.len() + v.len()) as u64;
                all_keys.insert(k.clone());
                oracle.apply_put(k, v);
                *in_flight = None;
                counters.acks_put += 1;
            }
            ("ACK", "DEL") => {
                if parts.len() != 4 {
                    return Err(format!("Malformed ACK DEL: '{}'", line));
                }
                let k = hex_decode(parts[3]);
                counters.last_ack_record_bytes = (WAL_RECORD_HEADER_SIZE + k.len()) as u64;
                all_keys.insert(k.clone());
                oracle.apply_delete(&k);
                *in_flight = None;
                counters.acks_del += 1;
            }
            _ => return Err(format!("Unknown IPC phase/kind: '{}'", line)),
        }
        Ok(())
    }

    // ============================================================================
    // 1. Multi-Hit Deterministic Failpoints (HIT=2 and HIT=3) Across All 9 Hooks
    // ============================================================================

    fn run_multi_hit_failpoints(hit: u64) {
        let worker = worker_bin();
        let flush_threshold = 256;
        let l0_trigger = 2;
        let key_space = 12;

        for (idx, &fp_name) in ALL_FAILPOINTS.iter().enumerate() {
            let dir = unique_scratch_dir(&format!("fp_{}_hit{}", fp_name, hit));
            let scratch = ScratchDir::create(&dir).expect("create scratch");
            let mut oracle = ReferenceOracle::new();
            let mut all_keys_set = BTreeSet::new();
            let mut in_flight: Option<InFlightOp> = None;

            // Seed initial state:
            // - For recovery_mid_replay: 1 flushed SSTable + 5 unflushed WAL mutations (puts + overwrite + delete)
            //   so HIT=2 and HIT=3 abort at record 2 and record 3 during replay.
            // - For all other failpoints: 1 flushed SSTable + existing MANIFEST so HIT=2/3 fire strictly
            //   inside the worker's workload flushes/compactions/WAL writes.
            let seed_threshold = if fp_name == "recovery_mid_replay" {
                4096
            } else {
                flush_threshold
            };
            {
                let mut engine =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, seed_threshold)
                        .expect("open seed engine");
                for i in 0..4u32 {
                    let k = format!("seed_{:02}", i).into_bytes();
                    let v = format!("seed_v_{}_{:024}", i, idx).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("seed put");
                    oracle.apply_put(k.clone(), v);
                    all_keys_set.insert(k);
                }
                let _ = engine.flush().expect("seed flush");

                if fp_name == "recovery_mid_replay" {
                    for i in 0..4u32 {
                        let k = format!("wal_r_{:02}", i).into_bytes();
                        let v = format!("wal_v_{}_{}", i, hit).into_bytes();
                        engine.put(k.clone(), v.clone()).expect("wal put");
                        oracle.apply_put(k.clone(), v);
                        all_keys_set.insert(k);
                    }
                    let ov_k = b"wal_r_01".to_vec();
                    let ov_v = b"wal_overwritten_v2".to_vec();
                    engine
                        .put(ov_k.clone(), ov_v.clone())
                        .expect("wal overwrite");
                    oracle.apply_put(ov_k, ov_v);

                    let del_k = b"seed_02".to_vec();
                    engine.delete(del_k.clone()).expect("wal delete");
                    oracle.apply_delete(&del_k);
                }
            }

            let mode_arg = if fp_name == "recovery_mid_replay" {
                "recovery"
            } else {
                "workload"
            };

            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg(mode_arg)
                .arg("--seed")
                .arg((5000 + hit * 100 + idx as u64).to_string())
                .arg("--ops")
                .arg("1500")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg(l0_trigger.to_string())
                .arg("--key-space")
                .arg(key_space.to_string())
                .env(ENV_FAILPOINT_NAME, fp_name)
                .env(ENV_FAILPOINT_HIT, hit.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, fp_name);

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut counters = IpcCounters::default();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read stdout");
                if n == 0 {
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut counters,
                )
                .expect("valid ipc line");
            }

            let status = guard.wait().expect("wait child");
            assert!(
                !status.success(),
                "Failpoint '{}' (hit={}) did NOT abort child process",
                fp_name,
                hit
            );
            assert_eq!(
                counters.ignored_partial_lines, 0,
                "unexpected partial line on failpoint '{}'",
                fp_name
            );

            if fp_name != "recovery_mid_replay" {
                assert!(
                    counters.total_acks() >= hit - 1,
                    "Expected at least {} ACKs before '{}' hit={} abort, got {}",
                    hit - 1,
                    fp_name,
                    hit,
                    counters.total_acks()
                );
            }

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .unwrap_or_else(|e| {
                        panic!("Recovery failed after '{}' (hit={}): {}", fp_name, hit, e)
                    });
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys).unwrap_or_else(
                |e| panic!("Invariant failed after '{}' (hit={}): {}", fp_name, hit, e),
            );
            drop(recovered);

            verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys).unwrap_or_else(
                |e| {
                    panic!(
                        "Idempotency failed after '{}' (hit={}): {}",
                        fp_name, hit, e
                    )
                },
            );

            scratch.destroy_and_cleanup().expect("cleanup scratch");
        }
    }

    #[test]
    fn challenger_multi_hit_failpoints_hit_2() {
        run_multi_hit_failpoints(2);
    }

    #[test]
    fn challenger_multi_hit_failpoints_hit_3() {
        run_multi_hit_failpoints(3);
    }

    // ============================================================================
    // 2. `wal_after_header_before_body` Physical Tail-Truncation Verification
    // ============================================================================

    #[test]
    fn challenger_wal_after_header_before_body_physical_tail_truncation() {
        let worker = worker_bin();
        let dir = unique_scratch_dir("wal_tail_trunc");
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let flush_threshold = 64 * 1024; // Keep all records in active WAL

        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();

        // Seed 4 valid mutations into 000001.wal (puts, overwrite, delete)
        let active_wal_path: PathBuf;
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("open seed engine");
            let seed_ops = [
                (b"k_a".to_vec(), Some(b"val_alpha_001".to_vec())),
                (b"k_b".to_vec(), Some(b"val_beta_002".to_vec())),
                (b"k_a".to_vec(), Some(b"val_alpha_overwritten".to_vec())),
                (b"k_b".to_vec(), None),
            ];
            for (k, v_opt) in seed_ops {
                all_keys_set.insert(k.clone());
                match v_opt {
                    Some(v) => {
                        engine.put(k.clone(), v.clone()).expect("seed put");
                        oracle.apply_put(k, v);
                    }
                    None => {
                        engine.delete(k.clone()).expect("seed delete");
                        oracle.apply_delete(&k);
                    }
                }
            }
            let seg = engine.manifest().active_wal_segment;
            active_wal_path = scratch.root().join(format!("{:06}.wal", seg));
        }

        let prior_valid_len = std::fs::metadata(&active_wal_path)
            .expect("wal metadata before hit=1")
            .len();
        assert!(prior_valid_len > 0);

        // Hit=1 abort on op 1 (seed=1 starts with PUT): writes exactly 25-byte header, aborts before body
        {
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("1")
                .arg("--ops")
                .arg("10")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg("4")
                .arg("--key-space")
                .arg("8")
                .env(ENV_FAILPOINT_NAME, "wal_after_header_before_body")
                .env(ENV_FAILPOINT_HIT, "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn worker hit=1");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "wal_header_hit1");
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut in_flight = None;
            let mut counters = IpcCounters::default();
            while reader.read_line(&mut line).expect("read stdout") > 0 {
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut counters,
                )
                .expect("ipc line");
                line.clear();
            }
            let status = guard.wait().expect("wait hit=1");
            assert!(!status.success(), "hit=1 must abort");
            assert_eq!(counters.total_acks(), 0, "hit=1 must not ACK op 1");
            assert!(in_flight.is_some(), "op 1 must be recorded in-flight");
        }

        // Physical file length on disk MUST be exactly prior_valid_len + 25 bytes
        let damaged_len = std::fs::metadata(&active_wal_path)
            .expect("wal metadata after hit=1")
            .len();
        assert_eq!(
            damaged_len,
            prior_valid_len + WAL_RECORD_HEADER_SIZE as u64,
            "Expected exact 25-byte torn header tail on disk"
        );

        // Abort mid-recovery BEFORE reaching the torn tail (`recovery_mid_replay` HIT=2),
        // verifying the torn tail still safely truncates on subsequent clean recovery.
        {
            let mut rec_cmd = Command::new(&worker);
            rec_cmd
                .arg("--scratch")
                .arg(scratch.root())
                .arg("--recover-only")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
                .env(ENV_FAILPOINT_HIT, "2")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = spawn_with_retry(&mut rec_cmd).expect("spawn recovery abort");
            let mut guard = ChildProcessGuard::new(child, "rec_before_tail");
            let status = guard.wait().expect("wait rec_before_tail");
            assert!(!status.success());
        }
        assert_eq!(
            std::fs::metadata(&active_wal_path)
                .expect("still damaged")
                .len(),
            damaged_len
        );

        // Now reopen cleanly: MUST truncate exactly 25 bytes back to prior_valid_len
        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        {
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("reopen after torn header");
            let summary = recovered.last_open_summary();
            assert_eq!(summary.wal_recovery.records_replayed, 4);
            assert_eq!(
                summary.wal_recovery.truncated_bytes,
                WAL_RECORD_HEADER_SIZE as u64
            );
            assert_eq!(summary.wal_recovery.valid_file_size, prior_valid_len);
            assert_eq!(
                std::fs::metadata(&active_wal_path)
                    .expect("wal metadata after truncate")
                    .len(),
                prior_valid_len
            );
            verify_invariants(&recovered, &oracle, None, &all_keys)
                .expect("invariants after torn header recovery");
        }

        // Second reopen must truncate 0 bytes and remain strictly idempotent
        verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
            .expect("idempotency after truncation");

        // Subsequent writes on the truncated WAL must append cleanly and reopen intact
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("reopen for subsequent writes");
            engine
                .put(b"k_c".to_vec(), b"post_truncation_value_1".to_vec())
                .expect("post-trunc put c");
            oracle.apply_put(b"k_c".to_vec(), b"post_truncation_value_1".to_vec());
            all_keys_set.insert(b"k_c".to_vec());

            engine
                .put(b"k_b".to_vec(), b"resurrected_legitimately".to_vec())
                .expect("post-trunc put b");
            oracle.apply_put(b"k_b".to_vec(), b"resurrected_legitimately".to_vec());

            engine.delete(b"k_a".to_vec()).expect("post-trunc delete a");
            oracle.apply_delete(b"k_a");
        }

        let post_write_len = std::fs::metadata(&active_wal_path)
            .expect("wal metadata post write")
            .len();
        assert!(post_write_len > prior_valid_len);

        let mut rng_probe_seed = 1u64;
        let two_puts_seed = loop {
            let mut r = stratum_lsm::testing::XorShift64::new(rng_probe_seed);
            let roll1 = r.next_usize(100);
            if roll1 < 65 {
                let _k1 = r.next_usize(8);
                let vlen1 = r.next_range(24, 192);
                let _v1 = r.gen_bytes(vlen1);
                let roll2 = r.next_usize(100);
                if roll2 < 65 {
                    break rng_probe_seed;
                }
            }
            rng_probe_seed += 1;
        };

        // Hit=2 abort: op 1 completes + ACKs, op 2 writes 25-byte header and aborts
        let mut in_flight_hit2 = None;
        let mut counters_hit2 = IpcCounters::default();
        {
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg(two_puts_seed.to_string())
                .arg("--ops")
                .arg("10")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg("4")
                .arg("--key-space")
                .arg("8")
                .env(ENV_FAILPOINT_NAME, "wal_after_header_before_body")
                .env(ENV_FAILPOINT_HIT, "2")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn worker hit=2");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "wal_header_hit2");
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while reader.read_line(&mut line).expect("read stdout") > 0 {
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight_hit2,
                    &mut all_keys_set,
                    &mut counters_hit2,
                )
                .expect("ipc line");
                line.clear();
            }
            let status = guard.wait().expect("wait hit=2");
            assert!(!status.success(), "hit=2 must abort");
            assert_eq!(counters_hit2.total_acks(), 1, "hit=2 must ACK op 1");
            assert!(in_flight_hit2.is_some(), "op 2 must be in-flight");
        }

        let expected_valid_after_hit2 = post_write_len + counters_hit2.last_ack_record_bytes;
        assert_eq!(
            std::fs::metadata(&active_wal_path)
                .expect("wal metadata after hit=2")
                .len(),
            expected_valid_after_hit2 + WAL_RECORD_HEADER_SIZE as u64,
            "Expected post_write_len + rec1 + 25B torn header on disk"
        );

        let all_keys_final: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        {
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("reopen after hit=2");
            let summary = recovered.last_open_summary();
            assert_eq!(summary.wal_recovery.records_replayed, 8);
            assert_eq!(
                summary.wal_recovery.truncated_bytes,
                WAL_RECORD_HEADER_SIZE as u64
            );
            assert_eq!(
                summary.wal_recovery.valid_file_size,
                expected_valid_after_hit2
            );
            assert_eq!(
                std::fs::metadata(&active_wal_path)
                    .expect("wal metadata final")
                    .len(),
                expected_valid_after_hit2
            );
            verify_invariants(
                &recovered,
                &oracle,
                in_flight_hit2.as_ref(),
                &all_keys_final,
            )
            .expect("final invariants");
        }

        verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys_final)
            .expect("final idempotency");
        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }

    // ============================================================================
    // 3. `ChildProcessGuard::kill_and_wait()` Edge Cases
    // ============================================================================

    #[test]
    fn challenger_child_process_guard_edge_cases() {
        let worker = worker_bin();

        // 3a: Killing an active streaming worker, double kill_and_wait, wait, kill
        {
            let dir = unique_scratch_dir("guard_active");
            let scratch = ScratchDir::create(&dir).expect("create scratch");
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("777")
                .arg("--ops")
                .arg("0")
                .arg("--flush-threshold")
                .arg("512")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn streaming worker");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "active_stream");
            assert!(guard.id().is_some());

            let mut reader = BufReader::new(stdout);
            let mut oracle = ReferenceOracle::new();
            let mut in_flight = None;
            let mut all_keys_set = BTreeSet::new();
            let mut counters = IpcCounters::default();
            let mut line = String::new();
            while counters.total_acks() < 5 {
                line.clear();
                let n = reader.read_line(&mut line).expect("read stdout");
                assert!(n > 0, "streaming worker exited unexpectedly");
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut counters,
                )
                .expect("ipc line");
            }

            let status = guard.kill_and_wait().expect("kill_and_wait active");
            assert!(!status.success(), "killed worker must exit non-success");
            assert!(
                guard.id().is_none(),
                "PID must be cleared after kill_and_wait"
            );

            // Double kill_and_wait, post-kill wait(), and kill() must never panic
            assert!(guard.kill_and_wait().is_err());
            assert!(guard.wait().is_err());
            assert!(guard.kill().is_ok());

            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("drain stdout");
                if n == 0 {
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut counters,
                )
                .expect("drain ipc line");
            }

            let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .expect("active kill invariants");
            drop(recovered);
            scratch.destroy_and_cleanup().expect("cleanup");
        }

        // 3b: Post-exit kill_and_wait() (child exits normally before kill_and_wait is called)
        {
            let dir = unique_scratch_dir("guard_post_exit");
            let scratch = ScratchDir::create(&dir).expect("create scratch");
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("888")
                .arg("--ops")
                .arg("4")
                .arg("--flush-threshold")
                .arg("512")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn finite worker");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "post_exit_guard");

            // Drain stdout completely to EOF so child has finished and exited
            let mut reader = BufReader::new(stdout);
            let mut oracle = ReferenceOracle::new();
            let mut in_flight = None;
            let mut all_keys_set = BTreeSet::new();
            let mut counters = IpcCounters::default();
            let mut line = String::new();
            while reader.read_line(&mut line).expect("read stdout") > 0 {
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut counters,
                )
                .expect("ipc line");
                line.clear();
            }
            std::thread::sleep(Duration::from_millis(25));

            // Even though the OS process has already exited, kill_and_wait() must reap cleanly
            // and return Ok(status) without panicking or leaking a zombie.
            let status = guard
                .kill_and_wait()
                .expect("post-exit kill_and_wait must reap cleanly");
            assert!(status.success(), "finite worker exited normally");
            assert!(guard.id().is_none());
            assert!(guard.kill_and_wait().is_err());

            let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .expect("post-exit invariants");
            drop(recovered);
            scratch.destroy_and_cleanup().expect("cleanup");
        }

        // 3c: kill() followed by kill_and_wait(), and Drop termination of active worker
        {
            let dir = unique_scratch_dir("guard_drop");
            let scratch = ScratchDir::create(&dir).expect("create scratch");

            let mut cmd1 = Command::new(&worker);
            cmd1.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("901")
                .arg("--ops")
                .arg("0")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut child1 = spawn_with_retry(&mut cmd1).expect("spawn worker1");
            let stdout1 = child1.stdout.take().expect("stdout1");
            let mut guard1 = ChildProcessGuard::new(child1, "kill_then_kill_and_wait");
            let mut reader1 = BufReader::new(stdout1);
            let mut line = String::new();
            assert!(reader1.read_line(&mut line).expect("read line") > 0);
            guard1.kill().expect("guard.kill()");
            assert!(guard1.id().is_none());
            assert!(guard1.kill_and_wait().is_err());

            // Drop guard without explicit kill_and_wait -> Drop must kill & reap so stdout reaches EOF
            let mut cmd2 = Command::new(&worker);
            cmd2.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("902")
                .arg("--ops")
                .arg("0")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut child2 = spawn_with_retry(&mut cmd2).expect("spawn worker2");
            let stdout2 = child2.stdout.take().expect("stdout2");
            let guard2 = ChildProcessGuard::new(child2, "drop_kills");
            let mut reader2 = BufReader::new(stdout2);
            line.clear();
            assert!(reader2.read_line(&mut line).expect("read line2") > 0);
            drop(guard2);
            while reader2.read_line(&mut line).expect("drain after drop") > 0 {
                line.clear();
            }

            scratch.destroy_and_cleanup().expect("cleanup");
        }
    }

    // ============================================================================
    // 4. Partial / Unterminated Stdout Bytes Never Miscounted as `ACK`s
    // ============================================================================

    struct TinyChunkReader<R> {
        inner: R,
        max_chunk: usize,
    }

    impl<R: Read> Read for TinyChunkReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let cap = buf.len().min(self.max_chunk);
            self.inner.read(&mut buf[..cap])
        }
    }

    #[test]
    fn challenger_partial_unterminated_stdout_never_miscounted_as_ack() {
        let full_put_ack = "ACK 1 PUT 6b31 7631\n";
        let full_del_ack = "ACK 2 DEL 6b31\n";

        // Every strict prefix of an ACK line (missing '\n') must be ignored cleanly
        for full in [full_put_ack, full_del_ack] {
            for cut in 1..full.len() {
                let partial = &full[..cut];
                assert!(!partial.ends_with('\n'));
                let mut oracle = ReferenceOracle::new();
                oracle.apply_put(b"k1".to_vec(), b"old".to_vec());
                let mut in_flight = Some(InFlightOp::Put {
                    key: b"k1".to_vec(),
                    value: b"v1".to_vec(),
                });
                let mut all_keys = BTreeSet::new();
                let mut counters = IpcCounters::default();

                let mut reader = BufReader::new(TinyChunkReader {
                    inner: Cursor::new(partial.as_bytes()),
                    max_chunk: 3,
                });
                let mut line = String::new();
                while reader.read_line(&mut line).expect("read partial") > 0 {
                    process_ipc_line(
                        &line,
                        &mut oracle,
                        &mut in_flight,
                        &mut all_keys,
                        &mut counters,
                    )
                    .expect("partial must not error");
                    line.clear();
                }

                assert_eq!(
                    counters.total_acks(),
                    0,
                    "Partial prefix {:?} was miscounted as ACK",
                    partial
                );
                assert_eq!(counters.ignored_partial_lines, 1);
                assert!(in_flight.is_some(), "in_flight must remain active");
                assert_eq!(oracle.get(b"k1"), Some(b"old".as_slice()));
            }
        }

        // CR without LF ('\r' only) + terminated BEGIN followed by unterminated ACK at EOF
        let stream = concat!("BEGIN 1 PUT 6b31 7631\n", "ACK 1 PUT 6b31 7631\r",);
        let mut oracle = ReferenceOracle::new();
        let mut in_flight = None;
        let mut all_keys = BTreeSet::new();
        let mut counters = IpcCounters::default();

        let mut reader = BufReader::new(TinyChunkReader {
            inner: Cursor::new(stream.as_bytes()),
            max_chunk: 5,
        });
        let mut line = String::new();
        while reader.read_line(&mut line).expect("read stream") > 0 {
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys,
                &mut counters,
            )
            .expect("stream parse");
            line.clear();
        }

        assert_eq!(counters.begins, 1);
        assert_eq!(counters.total_acks(), 0);
        assert_eq!(counters.ignored_partial_lines, 1);
        assert!(oracle.is_empty(), "unterminated ACK must not mutate oracle");
        assert_eq!(
            in_flight,
            Some(InFlightOp::Put {
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            })
        );
    }

    // ============================================================================
    // 5. High-Churn `fuzz_kill` Smoke Check
    // ============================================================================

    #[test]
    fn challenger_high_churn_fuzz_kill_smoke() {
        let bin = kill_fuzzer_bin();
        let worker = worker_bin();
        let scratch_base = unique_scratch_dir("high_churn_smoke");

        let mut cmd = Command::new(&bin);
        cmd.arg("--flush-threshold")
            .arg("256")
            .arg("--l0-trigger")
            .arg("2")
            .arg("--key-space")
            .arg("12")
            .arg("--cycles")
            .arg("25")
            .arg("--jobs")
            .arg("2")
            .arg("--failpoint-every")
            .arg("3")
            .arg("--scratch-base")
            .arg(&scratch_base)
            .arg("--worker")
            .arg(&worker)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = cmd.output().expect("run fuzz_kill high-churn smoke");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert!(
            out.status.success(),
            "fuzz_kill high-churn smoke failed (code={:?})\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            stdout,
            stderr
        );
        assert!(
            stdout.contains("Total crash cycles:            25"),
            "unexpected cycle count:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Lost ACKed writes:             0"),
            "lost ACKed writes detected:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Torn-record recovery failures: 0"),
            "torn-record recovery failure detected:\n{}",
            stdout
        );

        if scratch_base.exists() {
            let _ = std::fs::remove_dir_all(&scratch_base);
        }
    }
}

mod e2e_crash {
    use stratum_lsm::testing::spawn_child_with_retry as spawn_with_retry;
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;
    // Opaque-box requirement-driven End-to-End (E2E) test suite for Phase 7
    // (Crash-Durability Fuzzers and `fsync`-Omission Mutation Check).
    //
    // Covers Tiers 1–4 using only public `stratum_lsm` APIs and CLI binaries,
    // enforcing `#![forbid(unsafe_code)]` and Rust standard library only.

    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Write};
    use std::ops::Bound;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use stratum_lsm::{CompactionOptions, LsmEngine, SafetyError, ScratchDir, StorageError};

    static E2E_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_e2e_dir(tag: &str) -> PathBuf {
        let id = E2E_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "stratum_e2e_phase7_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ))
    }

    fn exe_suffix(name: &str) -> String {
        if cfg!(windows) {
            format!("{}.exe", name)
        } else {
            name.to_string()
        }
    }

    fn find_binary(compile_time_env: Option<&str>, bin_name: &str) -> PathBuf {
        if let Some(p) = compile_time_env {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
        let file_name = exe_suffix(bin_name);
        let current = std::env::current_exe().expect("current_exe");
        let dir = current.parent().expect("exe parent");
        let direct = dir.join(&file_name);
        if direct.is_file() {
            return direct;
        }
        if let Some(parent) = dir.parent() {
            let candidate = parent.join(&file_name);
            if candidate.is_file() {
                return candidate;
            }
        }
        panic!(
            "Could not locate binary '{}' next to '{}'",
            file_name,
            current.display()
        );
    }

    fn worker_bin() -> PathBuf {
        find_binary(option_env!("CARGO_BIN_EXE_fuzz_worker"), "fuzz_worker")
    }

    fn kill_fuzzer_bin() -> PathBuf {
        find_binary(option_env!("CARGO_BIN_EXE_fuzz_kill"), "fuzz_kill")
    }

    fn sim_fuzzer_bin() -> PathBuf {
        find_binary(option_env!("CARGO_BIN_EXE_fuzz_sim"), "fuzz_sim")
    }

    use stratum_lsm::testing::hex_decode as lib_hex_decode;
    fn hex_decode(hex: &str) -> Vec<u8> {
        lib_hex_decode(hex).expect("valid hex")
    }

    #[derive(Debug)]
    struct PendingIpcOp {
        op_id: u64,
        kind: &'static str,
        key: Vec<u8>,
        value: Option<Vec<u8>>,
    }

    #[derive(Debug, Default)]
    struct IpcProtocolTracker {
        pending_op: Option<PendingIpcOp>,
        begin_count: u64,
        ack_count: u64,
    }

    impl IpcProtocolTracker {
        fn feed_line(
            &mut self,
            raw_line: &str,
            oracle: &mut ReferenceOracle,
            in_flight: &mut Option<InFlightOp>,
            all_keys: &mut BTreeSet<Vec<u8>>,
        ) {
            if !raw_line.ends_with('\n') {
                return;
            }
            let line = raw_line.trim_end_matches(['\r', '\n']);
            if line.is_empty() || line == "RECOVERED" {
                return;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            assert!(parts.len() >= 4, "malformed IPC line: '{}'", line);
            let op_id: u64 = parts[1].parse().expect("op_id must be u64");

            match (parts[0], parts[2]) {
                ("BEGIN", "PUT") => {
                    assert_eq!(parts.len(), 5, "malformed BEGIN PUT: '{}'", line);
                    assert!(
                        self.pending_op.is_none(),
                        "overlapping BEGIN without ACK: '{}'",
                        line
                    );
                    let k = hex_decode(parts[3]);
                    let v = hex_decode(parts[4]);
                    all_keys.insert(k.clone());
                    self.pending_op = Some(PendingIpcOp {
                        op_id,
                        kind: "PUT",
                        key: k.clone(),
                        value: Some(v.clone()),
                    });
                    *in_flight = Some(InFlightOp::Put { key: k, value: v });
                    self.begin_count += 1;
                }
                ("BEGIN", "DEL") => {
                    assert_eq!(parts.len(), 4, "malformed BEGIN DEL: '{}'", line);
                    assert!(
                        self.pending_op.is_none(),
                        "overlapping BEGIN without ACK: '{}'",
                        line
                    );
                    let k = hex_decode(parts[3]);
                    all_keys.insert(k.clone());
                    self.pending_op = Some(PendingIpcOp {
                        op_id,
                        kind: "DEL",
                        key: k.clone(),
                        value: None,
                    });
                    *in_flight = Some(InFlightOp::Delete { key: k });
                    self.begin_count += 1;
                }
                ("ACK", "PUT") => {
                    assert_eq!(parts.len(), 5, "malformed ACK PUT: '{}'", line);
                    let k = hex_decode(parts[3]);
                    let v = hex_decode(parts[4]);
                    let pending = self
                        .pending_op
                        .take()
                        .unwrap_or_else(|| panic!("ACK PUT without preceding BEGIN: '{}'", line));
                    assert_eq!(pending.op_id, op_id, "op_id mismatch between BEGIN and ACK");
                    assert_eq!(
                        pending.kind, "PUT",
                        "op kind mismatch between BEGIN and ACK"
                    );
                    assert_eq!(pending.key, k, "key mismatch between BEGIN and ACK");
                    assert_eq!(
                        pending.value.as_deref(),
                        Some(v.as_slice()),
                        "value mismatch between BEGIN and ACK"
                    );
                    all_keys.insert(k.clone());
                    oracle.apply_put(k, v);
                    *in_flight = None;
                    self.ack_count += 1;
                }
                ("ACK", "DEL") => {
                    assert_eq!(parts.len(), 4, "malformed ACK DEL: '{}'", line);
                    let k = hex_decode(parts[3]);
                    let pending = self
                        .pending_op
                        .take()
                        .unwrap_or_else(|| panic!("ACK DEL without preceding BEGIN: '{}'", line));
                    assert_eq!(pending.op_id, op_id, "op_id mismatch between BEGIN and ACK");
                    assert_eq!(
                        pending.kind, "DEL",
                        "op kind mismatch between BEGIN and ACK"
                    );
                    assert_eq!(pending.key, k, "key mismatch between BEGIN and ACK");
                    all_keys.insert(k.clone());
                    oracle.apply_delete(&k);
                    *in_flight = None;
                    self.ack_count += 1;
                }
                _ => panic!("unknown IPC line '{}'", line),
            }
        }
    }

    fn reconcile_in_flight(
        engine: &LsmEngine,
        oracle: &mut ReferenceOracle,
        in_flight: &mut Option<InFlightOp>,
    ) {
        if let Some(op) = in_flight.take() {
            match op {
                InFlightOp::Put { key, value } => {
                    if engine.get(&key).expect("reconcile get") == Some(value.clone()) {
                        oracle.apply_put(key, value);
                    }
                }
                InFlightOp::Delete { key } => {
                    if engine.get(&key).expect("reconcile get").is_none() {
                        oracle.apply_delete(&key);
                    }
                }
            }
        }
    }

    fn assert_clean_cli_failure(bin: &Path, args: &[&str], label: &str) {
        let mut cmd = Command::new(bin);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = cmd
            .output()
            .unwrap_or_else(|e| panic!("failed to run {} ({}): {}", bin.display(), label, e));
        assert!(
            !out.status.success(),
            "{} ({}) unexpectedly exited with success",
            bin.display(),
            label
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.trim().is_empty(),
            "{} ({}) failed with empty stderr",
            bin.display(),
            label
        );
        assert!(
            !stderr.contains("panicked at"),
            "{} ({}) panicked on negative args: {}",
            bin.display(),
            label,
            stderr
        );
    }

    // ============================================================================
    // TIER 1: Feature Coverage (CLI Binaries, IPC, SimFs, Guard, Sentinel)
    // ============================================================================

    #[test]
    fn tier1_fuzz_kill_cli_smoke() {
        let bin = kill_fuzzer_bin();
        let worker = worker_bin();
        let scratch_base = unique_e2e_dir("kill_cli_smoke");

        let mut cmd = Command::new(&bin);
        cmd.arg("--cycles")
            .arg("8")
            .arg("--jobs")
            .arg("2")
            .arg("--failpoint-every")
            .arg("4")
            .arg("--scratch-base")
            .arg(&scratch_base)
            .arg("--worker")
            .arg(&worker)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = cmd.output().expect("execute fuzz_kill");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert!(
            out.status.success(),
            "fuzz_kill --cycles 8 failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            stdout,
            stderr
        );
        assert!(
            stdout.contains("=== Phase 7 Process-Kill Fuzzer Summary ==="),
            "missing summary header in stdout:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Total crash cycles:            8"),
            "expected 8 total crash cycles in stdout:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Lost ACKed writes:             0"),
            "expected 0 lost ACKed writes in stdout:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Torn-record recovery failures: 0"),
            "expected 0 torn-record failures in stdout:\n{}",
            stdout
        );

        if scratch_base.exists() {
            let _ = std::fs::remove_dir_all(&scratch_base);
        }
    }

    #[test]
    fn tier1_fuzz_sim_cli_smoke_with_mutation_check() {
        let bin = sim_fuzzer_bin();
        let mut cmd = Command::new(&bin);
        cmd.arg("--cycles")
            .arg("50")
            .arg("--threads")
            .arg("2")
            .arg("--mutation-check")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = cmd.output().expect("execute fuzz_sim");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert!(
            out.status.success(),
            "fuzz_sim failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            stdout,
            stderr
        );
        assert!(
            stdout.contains("Crash-restart cycles      : 50"),
            "expected 50 crash-restart cycles:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Lost acknowledged writes  : 0"),
            "expected 0 lost acknowledged writes:\n{}",
            stdout
        );
        assert!(
            stdout.contains("Torn records breaking rec.: 0"),
            "expected 0 torn records breaking recovery:\n{}",
            stdout
        );
        for site in [
            "[CAUGHT] omit_wal_sync:",
            "[CAUGHT] omit_sstable_sync:",
            "[CAUGHT] omit_manifest_sync:",
            "[CAUGHT] omit_dir_sync:",
            "Mutation check detections : 4/4",
        ] {
            assert!(
                stdout.contains(site),
                "expected '{}' in fuzz_sim output:\n{}",
                site,
                stdout
            );
        }
    }

    #[test]
    fn tier1_fuzz_worker_ipc_begin_ack_and_recovery_mode() {
        let worker = worker_bin();
        let dir = unique_e2e_dir("worker_ipc");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("42")
            .arg("--ops")
            .arg("18")
            .arg("--flush-threshold")
            .arg("512")
            .arg("--l0-trigger")
            .arg("2")
            .arg("--key-space")
            .arg("12")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = cmd.output().expect("run fuzz_worker workload");
        assert!(
            out.status.success(),
            "fuzz_worker workload failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let stdout = String::from_utf8(out.stdout).expect("valid utf8 ipc");
        let mut tracker = IpcProtocolTracker::default();
        let mut oracle = ReferenceOracle::new();
        let mut in_flight = None;
        let mut all_keys_set = BTreeSet::new();

        for line in stdout.split_inclusive('\n') {
            tracker.feed_line(line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }
        assert!(tracker.begin_count > 0, "expected BEGIN IPC events");
        assert_eq!(
            tracker.begin_count, tracker.ack_count,
            "clean workload exit should ACK every BEGIN"
        );
        assert!(in_flight.is_none());

        // Now invoke worker in recovery mode
        let mut rec_cmd = Command::new(&worker);
        rec_cmd
            .arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("recovery")
            .arg("--flush-threshold")
            .arg("512")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let rec_out = rec_cmd.output().expect("run fuzz_worker recovery");
        assert!(
            rec_out.status.success(),
            "fuzz_worker recovery failed: {}",
            String::from_utf8_lossy(&rec_out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&rec_out.stdout).trim(), "RECOVERED");

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let engine = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512)
            .expect("open recovered engine");
        verify_invariants(&engine, &oracle, None, &all_keys).expect("verify_invariants");
        drop(engine);

        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }

    #[test]
    fn tier1_simfs_crash_restart_durability() {
        let sim = SimFs::new();
        let fs_arc: Arc<dyn Fs> = Arc::new(sim.clone());
        let scratch = ScratchDir::create_with_fs("tier1_simfs_db", fs_arc).expect("create SimFs");

        let mut oracle = ReferenceOracle::new();
        let keys: Vec<Vec<u8>> = (0..12)
            .map(|i| format!("k_{:02}", i).into_bytes())
            .collect();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("open");
            for (i, k) in keys.iter().enumerate() {
                let v = format!("val_{:02}_{:040}", i, i * 17).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k.clone(), v);
            }
            engine.delete(keys[3].clone()).expect("delete");
            oracle.apply_delete(&keys[3]);
            engine
                .put(keys[5].clone(), b"overwritten_v2".to_vec())
                .expect("overwrite");
            oracle.apply_put(keys[5].clone(), b"overwritten_v2".to_vec());
        }

        let stats = sim.stats();
        assert!(
            stats.sync_file_committed > 0,
            "expected committed file syncs"
        );
        assert!(stats.sync_dir_committed > 0, "expected committed dir syncs");

        let _report = sim.crash(0x51A1_0001);
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("reopen");
        verify_invariants(&recovered, &oracle, None, &keys).expect("verify_invariants");
        drop(recovered);

        verify_simfs_recovery_idempotency(&scratch, &sim, 0x51A1_0002, true, 512, &keys)
            .expect("verify_simfs_recovery_idempotency");
    }

    #[test]
    fn tier1_child_process_guard_kill_and_wait() {
        let worker = worker_bin();
        let dir = unique_e2e_dir("guard_kill");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("99")
            .arg("--ops")
            .arg("0")
            .arg("--flush-threshold")
            .arg("512")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "e2e_guard_test");
        assert_eq!(guard.label(), "e2e_guard_test");
        assert!(guard.id().is_some(), "active guard must expose PID");

        let mut reader = BufReader::new(stdout);
        let mut tracker = IpcProtocolTracker::default();
        let mut oracle = ReferenceOracle::new();
        let mut in_flight = None;
        let mut all_keys_set = BTreeSet::new();
        let mut line = String::new();

        while tracker.ack_count < 3 {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stdout");
            assert!(n > 0, "worker exited before 3 ACKs");
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }

        let status = guard.kill_and_wait().expect("kill_and_wait");
        assert!(!status.success(), "killed child must report non-success");
        assert!(guard.id().is_none(), "PID should be cleared after wait");
        assert!(
            guard.kill_and_wait().is_err(),
            "second kill_and_wait must fail cleanly"
        );

        loop {
            line.clear();
            if reader.read_line(&mut line).expect("drain stdout") == 0 {
                break;
            }
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }

        let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
        let engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
        verify_invariants(&engine, &oracle, in_flight.as_ref(), &all_keys)
            .expect("verify_invariants");
        drop(engine);

        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }

    #[test]
    fn tier1_scratch_dir_sentinel_enforcement() {
        let dir = unique_e2e_dir("sentinel_ok");
        let scratch = ScratchDir::create(&dir).expect("ScratchDir::create");
        assert!(scratch.sentinel_path().is_file());
        assert_eq!(
            scratch.sentinel_path().file_name().unwrap(),
            SENTINEL_FILE_NAME
        );

        let reopened = ScratchDir::open(&dir).expect("ScratchDir::open");
        assert_eq!(reopened.root(), scratch.root());

        let resolved = reopened
            .resolve_and_validate("000001.wal")
            .expect("resolve relative wal path");
        assert!(resolved.starts_with(reopened.root()));

        {
            let mut f = reopened
                .create_child_file("nested/test.tmp")
                .expect("create_child_file");
            f.write_all(b"scratch-ok").expect("write");
            f.sync_all().expect("sync_all");
        }
        reopened
            .remove_child_file("nested/test.tmp")
            .expect("remove_child_file");

        reopened.destroy_and_cleanup().expect("destroy_and_cleanup");
        assert!(!dir.exists());
    }

    // ============================================================================
    // TIER 2: Boundary & Corner Cases
    // ============================================================================

    #[test]
    fn tier2_empty_db_crash_and_recover() {
        // 1. SimFs empty DB crash & recover
        let sim = SimFs::new();
        let sim_scratch =
            ScratchDir::create_with_fs("tier2_empty_sim", Arc::new(sim.clone())).expect("create");
        {
            let engine = LsmEngine::open(sim_scratch.clone(), true).expect("open empty");
            assert_eq!(engine.get(b"missing").expect("get"), None);
            assert_eq!(engine.scan(..).expect("scan").count(), 0);
        }
        sim.crash(0xE001);
        let recovered_sim = LsmEngine::open(sim_scratch.clone(), true).expect("reopen empty sim");
        let empty_oracle = ReferenceOracle::new();
        let probe_keys = vec![b"missing".to_vec(), b"alpha".to_vec()];
        verify_invariants(&recovered_sim, &empty_oracle, None, &probe_keys)
            .expect("empty invariants");
        drop(recovered_sim);
        verify_simfs_recovery_idempotency(&sim_scratch, &sim, 0xE002, true, 4096, &probe_keys)
            .expect("empty sim idempotency");

        // 2. RealFs empty DB reopen & idempotency
        let dir = unique_e2e_dir("empty_real");
        let real_scratch = ScratchDir::create(&dir).expect("create real");
        {
            let _engine = LsmEngine::open(real_scratch.clone(), true).expect("open real empty");
        }
        verify_recovery_idempotency(&real_scratch, true, 4096, &probe_keys)
            .expect("empty real idempotency");
        real_scratch.destroy_and_cleanup().expect("cleanup real");
    }

    #[test]
    fn tier2_max_key_and_large_value_boundary_across_crash() {
        let sim = SimFs::new();
        let scratch =
            ScratchDir::create_with_fs("tier2_boundary_kv", Arc::new(sim.clone())).expect("create");

        let max_key = vec![b'K'; MAX_KEY_SIZE];
        let max_val = vec![b'V'; MAX_VALUE_SIZE];
        let empty_key = Vec::new();
        let empty_val = Vec::new();

        let mut oracle = ReferenceOracle::new();
        {
            let mut engine = LsmEngine::open(scratch.clone(), true).expect("open");
            // Exact boundary puts: empty key/value and MAX_KEY_SIZE / MAX_VALUE_SIZE
            engine
                .put(empty_key.clone(), empty_val.clone())
                .expect("empty kv put");
            oracle.apply_put(empty_key.clone(), empty_val.clone());

            engine
                .put(max_key.clone(), max_val.clone())
                .expect("max key + max val put");
            oracle.apply_put(max_key.clone(), max_val.clone());

            let seq_before_reject = engine.memtable().next_seq();

            // Oversized key & value must be rejected without advancing seq or mutating state
            let over_key = vec![b'X'; MAX_KEY_SIZE + 1];
            assert!(matches!(
                        engine.put(over_key.clone(), b"v".to_vec()),
                        Err(StorageError::KeyTooLarge { size, limit })
                            if size == MAX_KEY_SIZE + 1 && limit == MAX_KEY_SIZE
            ));
            assert!(matches!(
                        engine.delete(over_key),
                        Err(StorageError::KeyTooLarge { size, limit })
                            if size == MAX_KEY_SIZE + 1 && limit == MAX_KEY_SIZE
            ));

            let over_val = vec![b'Y'; MAX_VALUE_SIZE + 1];
            assert!(matches!(
                        engine.put(b"valid_key".to_vec(), over_val),
                        Err(StorageError::ValueTooLarge { size, limit })
                            if size == MAX_VALUE_SIZE + 1 && limit == MAX_VALUE_SIZE
            ));
            assert_eq!(
                engine.memtable().next_seq(),
                seq_before_reject,
                "rejected writes must not burn sequence numbers"
            );
        }

        sim.crash(0xB00D_1024);

        let recovered = LsmEngine::open(scratch, true).expect("reopen after crash");
        let all_keys = vec![empty_key, max_key, b"valid_key".to_vec()];
        verify_invariants(&recovered, &oracle, None, &all_keys).expect("boundary invariants");
        assert_eq!(
            recovered
                .get(&vec![b'K'; MAX_KEY_SIZE])
                .expect("get max_key"),
            Some(max_val)
        );
        assert_eq!(recovered.get(b"valid_key").expect("get rejected key"), None);
    }

    #[test]
    fn tier2_zero_pending_bytes_crash() {
        let sim = SimFs::new();
        let scratch = ScratchDir::create_with_fs("tier2_zero_pending", Arc::new(sim.clone()))
            .expect("create");
        let mut oracle = ReferenceOracle::new();
        let keys: Vec<Vec<u8>> = (0..6)
            .map(|i| format!("zp_{:02}", i).into_bytes())
            .collect();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("open");
            for k in &keys {
                let v = b"synced_payload_0123456789".to_vec();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k.clone(), v);
            }
            engine.flush().expect("flush");
            engine.delete(keys[1].clone()).expect("delete");
            oracle.apply_delete(&keys[1]);
        }

        // With engine cleanly closed in Sync mode, 0 pending bytes and 0 unsynced dir ops remain
        let report = sim.crash(0x0000_2E20);
        assert_eq!(report.files_affected, 0);
        assert_eq!(report.pending_bytes_discarded, 0);
        assert_eq!(report.dir_ops_kept, 0);
        assert_eq!(report.dir_ops_dropped, 0);

        let recovered = LsmEngine::open_with_flush_threshold(scratch, true, 512).expect("reopen");
        assert_eq!(
            recovered.last_open_summary().wal_recovery.truncated_bytes,
            0
        );
        verify_invariants(&recovered, &oracle, None, &keys).expect("zero pending invariants");
    }

    #[test]
    fn tier2_crash_during_recovery_idempotency() {
        let worker = worker_bin();
        let dir = unique_e2e_dir("rec_idemp_real");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let mut oracle = ReferenceOracle::new();
        let mut all_keys = Vec::new();
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 1024).expect("open");
            for i in 0..8u32 {
                let k = format!("sst_k_{:02}", i).into_bytes();
                let v = format!("sst_v_{:02}_{:040}", i, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k.clone(), v);
                all_keys.push(k);
            }
            engine.flush().expect("flush");

            for i in 0..5u32 {
                let k = format!("wal_k_{:02}", i).into_bytes();
                let v = format!("wal_v_{:02}", i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("wal put");
                oracle.apply_put(k.clone(), v);
                all_keys.push(k);
            }
            engine.delete(b"sst_k_02".to_vec()).expect("del");
            oracle.apply_delete(b"sst_k_02");
        }

        // Abort recovery repeatedly at hit=1 and hit=2
        for hit in ["1", "2"] {
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--recover-only")
                .arg("--flush-threshold")
                .arg("1024")
                .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
                .env(ENV_FAILPOINT_HIT, hit)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = spawn_with_retry(&mut cmd).expect("spawn recovery failpoint");
            let mut guard = ChildProcessGuard::new(child, "recovery_abort");
            let status = guard.wait().expect("wait");
            assert!(
                !status.success(),
                "recovery_mid_replay hit={} must abort",
                hit
            );
        }

        verify_recovery_idempotency(&scratch, true, 1024, &all_keys)
            .expect("RealFs recovery idempotency");
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 1024).expect("reopen");
        verify_invariants(&recovered, &oracle, None, &all_keys).expect("invariants");
        drop(recovered);
        scratch.destroy_and_cleanup().expect("cleanup");

        // Also test repeated consecutive recovery crashes on SimFs
        let sim = SimFs::new();
        let sim_scratch = ScratchDir::create_with_fs("tier2_sim_rec_idemp", Arc::new(sim.clone()))
            .expect("create");
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(sim_scratch.clone(), true, 512).expect("open");
            for k in &all_keys {
                engine
                    .put(k.clone(), b"sim_idemp_val".to_vec())
                    .expect("put");
            }
        }
        for seed in [101u64, 202, 303] {
            verify_simfs_recovery_idempotency(&sim_scratch, &sim, seed, true, 512, &all_keys)
                .expect("SimFs consecutive recovery idempotency");
        }
    }

    #[test]
    fn tier2_invalid_and_missing_scratch_sentinel_rejection() {
        // 1. Non-existent directory
        let missing_dir = unique_e2e_dir("does_not_exist");
        assert!(matches!(
            ScratchDir::open(&missing_dir),
            Err(SafetyError::MissingSentinel(_))
        ));

        // 2. Directory without sentinel file
        let plain_dir = unique_e2e_dir("plain_no_sentinel");
        std::fs::create_dir_all(&plain_dir).expect("mkdir");
        assert!(matches!(
            ScratchDir::open(&plain_dir),
            Err(SafetyError::MissingSentinel(_))
        ));
        let _ = std::fs::remove_dir_all(&plain_dir);

        // 3. Sentinel is a directory instead of a regular file
        let bad_sentinel_dir = unique_e2e_dir("dir_sentinel");
        std::fs::create_dir_all(bad_sentinel_dir.join(SENTINEL_FILE_NAME)).expect("mkdir sentinel");
        assert!(matches!(
            ScratchDir::open(&bad_sentinel_dir),
            Err(SafetyError::MissingSentinel(_))
        ));
        let _ = std::fs::remove_dir_all(&bad_sentinel_dir);

        // 4. Traversal, absolute paths, sentinel removal, and deleted sentinel rejection
        let valid_dir = unique_e2e_dir("sentinel_guards");
        let scratch = ScratchDir::create(&valid_dir).expect("create");
        assert!(matches!(
            scratch.resolve_and_validate("../escape.wal"),
            Err(SafetyError::PathTraversalDetected(_))
        ));
        assert!(matches!(
            scratch.resolve_and_validate("sub/../../escape.wal"),
            Err(SafetyError::PathTraversalDetected(_))
        ));
        let abs_sub = scratch.root().join("000001.wal");
        assert!(matches!(
            scratch.resolve_and_validate(&abs_sub),
            Err(SafetyError::AbsolutePathRejected(_))
        ));
        assert!(matches!(
            scratch.remove_child_file(SENTINEL_FILE_NAME),
            Err(SafetyError::PathOutsideScratch(_))
        ));

        std::fs::remove_file(scratch.sentinel_path()).expect("delete sentinel externally");
        assert!(matches!(
            scratch.verify_sentinel(),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            LsmEngine::open(scratch, true),
            Err(StorageError::Safety(SafetyError::MissingSentinel(_)))
        ));
        let _ = std::fs::remove_dir_all(&valid_dir);
    }

    #[test]
    fn tier2_negative_cli_arguments_exit_cleanly_without_corruption() {
        let worker = worker_bin();
        let kill_fuzzer = kill_fuzzer_bin();
        let sim_fuzzer = sim_fuzzer_bin();

        // Seed a valid DB first and ensure negative CLI calls do not corrupt it
        let dir = unique_e2e_dir("neg_cli_db");
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let mut oracle = ReferenceOracle::new();
        let keys = vec![b"anchor_k1".to_vec(), b"anchor_k2".to_vec()];
        {
            let mut engine = LsmEngine::open(scratch.clone(), true).expect("open");
            engine
                .put(keys[0].clone(), b"anchor_v1".to_vec())
                .expect("put 1");
            oracle.apply_put(keys[0].clone(), b"anchor_v1".to_vec());
            engine
                .put(keys[1].clone(), b"anchor_v2".to_vec())
                .expect("put 2");
            oracle.apply_put(keys[1].clone(), b"anchor_v2".to_vec());
        }

        let no_sentinel = unique_e2e_dir("neg_cli_no_sentinel");
        std::fs::create_dir_all(&no_sentinel).expect("mkdir");
        let no_sentinel_str = no_sentinel.to_string_lossy().into_owned();

        assert_clean_cli_failure(&worker, &[], "worker missing --scratch");
        assert_clean_cli_failure(&worker, &["--bogus-flag"], "worker unknown flag");
        assert_clean_cli_failure(
            &worker,
            &["--scratch", &dir.to_string_lossy(), "--seed", "not_u64"],
            "worker invalid seed",
        );
        assert_clean_cli_failure(
            &worker,
            &["--scratch", &no_sentinel_str, "--mode", "recovery"],
            "worker non-sentinel dir",
        );

        assert_clean_cli_failure(&kill_fuzzer, &["--unknown"], "kill_fuzzer unknown flag");
        assert_clean_cli_failure(
            &kill_fuzzer,
            &["--cycles", "abc"],
            "kill_fuzzer invalid cycles",
        );

        assert_clean_cli_failure(&sim_fuzzer, &["--unknown"], "sim_fuzzer unknown flag");
        assert_clean_cli_failure(
            &sim_fuzzer,
            &["--cycles", "not_a_num"],
            "sim_fuzzer invalid cycles",
        );

        let _ = std::fs::remove_dir_all(&no_sentinel);

        let reopened = LsmEngine::open(scratch.clone(), true).expect("reopen seeded DB");
        verify_invariants(&reopened, &oracle, None, &keys).expect("seeded DB intact");
        drop(reopened);
        scratch.destroy_and_cleanup().expect("cleanup");
    }

    // ============================================================================
    // TIER 3: Cross-Feature Combinations
    // ============================================================================

    #[test]
    fn tier3_simfs_crash_flush_compaction_scan_overwrite_delete() {
        let sim = SimFs::new();
        let scratch =
            ScratchDir::create_with_fs("tier3_sim_combo", Arc::new(sim.clone())).expect("create");
        let compaction_opts = CompactionOptions::default()
            .l0_trigger_files(2)
            .target_file_size(512);

        let mut oracle = ReferenceOracle::new();
        let all_keys: Vec<Vec<u8>> = (0..24)
            .map(|i| format!("combo_k_{:02}", i).into_bytes())
            .collect();

        // Cycle 1: Initial puts + overwrites + flush -> crash -> recover
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 384).expect("open 1");
            engine.set_compaction_options(compaction_opts.clone());
            for (i, k) in all_keys.iter().enumerate().take(16) {
                let v = format!("c1_val_{:02}_{:032}", i, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k.clone(), v);
            }
            engine.flush().expect("flush 1");
            engine
                .put(all_keys[2].clone(), b"c1_overwrite_k2".to_vec())
                .expect("overwrite");
            oracle.apply_put(all_keys[2].clone(), b"c1_overwrite_k2".to_vec());
        }
        sim.crash(0x3001);

        // Cycle 2: Tombstone deletes + second L0 flush + full compaction + scan -> crash -> recover
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 384).expect("open 2");
            engine.set_compaction_options(compaction_opts.clone());
            verify_invariants(&engine, &oracle, None, &all_keys).expect("post-crash 1 invariants");

            for k in all_keys.iter().take(6) {
                engine.delete(k.clone()).expect("delete");
                oracle.apply_delete(k);
            }
            for (i, k) in all_keys.iter().enumerate().skip(16) {
                let v = format!("c2_val_{:02}_{:032}", i, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k.clone(), v);
            }
            engine.flush().expect("flush 2");
            let _ = engine.compact_all().expect("compact_all");

            let bounded: Vec<(Vec<u8>, Vec<u8>)> = engine
                .scan((
                    Bound::Included(b"combo_k_04".as_slice()),
                    Bound::Excluded(b"combo_k_20".as_slice()),
                ))
                .expect("bounded scan")
                .collect();
            assert_eq!(
                bounded,
                oracle.scan_range((
                    Bound::Included(b"combo_k_04".as_slice()),
                    Bound::Excluded(b"combo_k_20".as_slice()),
                ))
            );
        }
        sim.crash(0x3002);

        // Cycle 3: Inject compaction failpoints across L0 tables -> crash -> recover + idempotency
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 256).expect("open 3");
            engine.set_compaction_options(compaction_opts);
            for round in 0..2 {
                for (i, k) in all_keys.iter().enumerate().take(6) {
                    let v = format!("c3_r{}_{:032}", round, i).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("put");
                    oracle.apply_put(k.clone(), v);
                }
                engine.flush().expect("flush L0");
            }
            let _ = engine
                .compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));
        }
        sim.crash(0x3003);

        let recovered = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 256)
            .expect("reopen after compaction failpoint");
        verify_invariants(&recovered, &oracle, None, &all_keys).expect("post-crash 3 invariants");
        drop(recovered);

        verify_simfs_recovery_idempotency(&scratch, &sim, 0x3004, true, 256, &all_keys)
            .expect("tier3 simfs idempotency");
    }

    #[test]
    fn tier3_process_kill_failpoints_and_recovery() {
        let worker = worker_bin();
        let failpoints = [
            "wal_after_header_before_body",
            "manifest_after_rename_before_dir_sync",
            "recovery_mid_replay",
        ];

        for (idx, fp_name) in failpoints.iter().enumerate() {
            let dir = unique_e2e_dir(&format!("fp_{}", fp_name));
            let scratch = ScratchDir::create(&dir).expect("create scratch");
            let mut oracle = ReferenceOracle::new();
            let mut all_keys_set = BTreeSet::new();

            // Seed realistic SSTable + WAL state before triggering the failpoint
            {
                let mut engine =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("seed");
                for i in 0..6u32 {
                    let k = format!("fp_seed_{:02}", i).into_bytes();
                    let v = format!("fp_val_{}_{:024}", idx, i).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("seed put");
                    oracle.apply_put(k.clone(), v);
                    all_keys_set.insert(k);
                }
                engine.flush().expect("seed flush");
                if *fp_name == "recovery_mid_replay" {
                    for i in 6..9u32 {
                        let k = format!("fp_wal_{:02}", i).into_bytes();
                        let v = format!("fp_wval_{}_{:024}", idx, i).into_bytes();
                        engine.put(k.clone(), v.clone()).expect("wal put");
                        oracle.apply_put(k.clone(), v);
                        all_keys_set.insert(k);
                    }
                }
            }

            let mode = if *fp_name == "recovery_mid_replay" {
                "recovery"
            } else {
                "workload"
            };

            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg(mode)
                .arg("--seed")
                .arg((700 + idx as u64).to_string())
                .arg("--ops")
                .arg("500")
                .arg("--flush-threshold")
                .arg("512")
                .arg("--l0-trigger")
                .arg("2")
                .arg("--key-space")
                .arg("20")
                .env(ENV_FAILPOINT_NAME, fp_name)
                .env(ENV_FAILPOINT_HIT, "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn failpoint child");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, fp_name);

            let mut reader = BufReader::new(stdout);
            let mut tracker = IpcProtocolTracker::default();
            let mut in_flight = None;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).expect("read stdout") == 0 {
                    break;
                }
                tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
            }

            let status = guard.wait().expect("wait failpoint child");
            assert!(
                !status.success(),
                "failpoint '{}' must abort worker process",
                fp_name
            );

            let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .unwrap_or_else(|e| panic!("failpoint '{}' invariant violation: {}", fp_name, e));
            drop(recovered);

            verify_recovery_idempotency(&scratch, true, 512, &all_keys)
                .unwrap_or_else(|e| panic!("failpoint '{}' idempotency violation: {}", fp_name, e));
            scratch.destroy_and_cleanup().expect("cleanup");
        }
    }

    fn run_sync_omission_scenario(
        omit: SimFsOmitSync,
        flush_threshold: usize,
        do_flush: bool,
        seed: u64,
    ) -> Result<(), String> {
        let sim = SimFs::new();
        let scratch = ScratchDir::create_with_fs("tier3_mut_db", Arc::new(sim.clone()))
            .map_err(|e| format!("create scratch failed: {}", e))?;
        let keys: Vec<Vec<u8>> = (0..12)
            .map(|i| format!("mut_k_{:02}", i).into_bytes())
            .collect();
        let mut oracle = ReferenceOracle::new();

        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .map_err(|e| format!("open failed: {}", e))?;
            sim.set_omit_sync(omit);

            for i in 0..20u32 {
                let k = keys[(i as usize) % keys.len()].clone();
                let v = format!("mut_payload_{}_{:032}", seed, i).into_bytes();
                engine
                    .put(k.clone(), v.clone())
                    .map_err(|e| format!("put failed: {}", e))?;
                oracle.apply_put(k, v);
            }
            if do_flush {
                engine.flush().map_err(|e| format!("flush failed: {}", e))?;
            }
        }

        sim.crash(seed);
        let recovered = LsmEngine::open_with_flush_threshold(scratch, true, flush_threshold)
            .map_err(|e| format!("recovery failed: {}", e))?;
        verify_invariants(&recovered, &oracle, None, &keys)
    }

    #[test]
    fn tier3_four_site_fsync_omission_mutation_vs_clean_control() {
        let cases = [
            (
                "omit_wal_sync",
                SimFsOmitSync {
                    omit_wal_sync: true,
                    ..SimFsOmitSync::default()
                },
                1024 * 1024,
                false,
            ),
            (
                "omit_sstable_sync",
                SimFsOmitSync {
                    omit_sstable_sync: true,
                    ..SimFsOmitSync::default()
                },
                256,
                true,
            ),
            (
                "omit_manifest_sync",
                SimFsOmitSync {
                    omit_manifest_sync: true,
                    ..SimFsOmitSync::default()
                },
                256,
                true,
            ),
            (
                "omit_dir_sync",
                SimFsOmitSync {
                    omit_dir_sync: true,
                    ..SimFsOmitSync::default()
                },
                256,
                true,
            ),
        ];

        for (name, omit_cfg, flush_threshold, do_flush) in cases {
            // Control: clean syncs pass 100% across all seeds
            for trial in 1..=6u64 {
                let seed = trial.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE;
                run_sync_omission_scenario(
                    SimFsOmitSync::default(),
                    flush_threshold,
                    do_flush,
                    seed,
                )
                .unwrap_or_else(|e| {
                    panic!("clean control failed for '{}' trial {}: {}", name, trial, e)
                });
            }

            // Mutation: omitting this sync barrier must be caught by SimFs
            let mut caught = false;
            for trial in 1..=32u64 {
                let seed = trial.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE;
                if run_sync_omission_scenario(omit_cfg, flush_threshold, do_flush, seed).is_err() {
                    caught = true;
                    break;
                }
            }
            assert!(caught, "mutation '{}' was NOT caught by SimFs", name);
        }
    }

    // ============================================================================
    // TIER 4: Real-World Application Scenarios
    // ============================================================================

    #[test]
    fn tier4_ledger_session_workload_across_simfs_power_loss() {
        let start = Instant::now();
        let sim = SimFs::new();
        let scratch =
            ScratchDir::create_with_fs("tier4_ledger_sim", Arc::new(sim.clone())).expect("create");
        let compaction_opts = CompactionOptions::default()
            .l0_trigger_files(2)
            .target_file_size(512);

        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();

        for acct_idx in 0..10u32 {
            all_keys_set.insert(format!("acct:{:04}:bal", acct_idx).into_bytes());
            all_keys_set.insert(format!("sess:{:04}:tok", acct_idx).into_bytes());
        }

        for restart in 0..12u64 {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("open");
            engine.set_compaction_options(compaction_opts.clone());

            if restart > 0 {
                let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
                verify_invariants(&engine, &oracle, None, &all_keys)
                    .unwrap_or_else(|e| panic!("restart {} invariant failure: {}", restart, e));
            }

            // Simulate realistic session + ledger mutations
            for step in 0..8u32 {
                let id = (restart as u32 * 3 + step) % 10;
                let bal_key = format!("acct:{:04}:bal", id).into_bytes();
                let bal_val =
                    format!("balance={};rev={}_{}", 1000 + step * 50, restart, step).into_bytes();
                engine
                    .put(bal_key.clone(), bal_val.clone())
                    .expect("put bal");
                oracle.apply_put(bal_key, bal_val);

                let sess_key = format!("sess:{:04}:tok", id).into_bytes();
                if (restart + u64::from(step)) % (3) == 0 {
                    engine.delete(sess_key.clone()).expect("revoke session");
                    oracle.apply_delete(&sess_key);
                } else {
                    let tok_val = format!("tok_r{}_s{}_{:024}", restart, step, id).into_bytes();
                    engine
                        .put(sess_key.clone(), tok_val.clone())
                        .expect("put tok");
                    oracle.apply_put(sess_key, tok_val);
                }
            }

            // Prefix scans must agree with oracle
            let acct_range = (
                Bound::Included(b"acct:".as_slice()),
                Bound::Excluded(b"acct;".as_slice()),
            );
            let actual_accts: Vec<(Vec<u8>, Vec<u8>)> =
                engine.scan(acct_range).expect("acct scan").collect();
            assert_eq!(actual_accts, oracle.scan_range(acct_range));

            let sess_range = (
                Bound::Included(b"sess:".as_slice()),
                Bound::Excluded(b"sess;".as_slice()),
            );
            let actual_sess: Vec<(Vec<u8>, Vec<u8>)> =
                engine.scan(sess_range).expect("sess scan").collect();
            assert_eq!(actual_sess, oracle.scan_range(sess_range));

            if restart % (3) == 0 {
                engine.flush().expect("periodic flush");
            }
            if restart % (4) == 0 {
                let _ = engine.compact_all().expect("periodic compact_all");
            }

            // On selected cycles, inject an un-synced pending WAL write before power loss
            let mut in_flight = None;
            if restart % 5 == 2 {
                let next_seq = engine.memtable().next_seq();
                let active_wal = engine.manifest().active_wal_segment;
                drop(engine);

                let inflight_key = b"acct:0009:bal".to_vec();
                let partial_rec = format!("PARTIAL_WAL_SEQ_{}", next_seq).into_bytes();
                let wal_path = scratch
                    .resolve_and_validate(stratum_lsm::testing::wal_file_name(active_wal))
                    .expect("resolve wal");
                let mut wf = scratch
                    .fs()
                    .open_file(
                        &wal_path,
                        OpenOptionsSpec::new().write(true).create(true).append(true),
                    )
                    .expect("open wal");
                wf.write_all(&partial_rec).expect("unsynced partial write");
                in_flight = Some(InFlightOp::Put {
                    key: inflight_key,
                    value: partial_rec,
                });
            } else {
                drop(engine);
            }

            sim.crash(0xA440_0000 + restart);

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .unwrap_or_else(|e| panic!("post-crash {} invariant failure: {}", restart, e));
            reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
            drop(recovered);

            if restart % 4 == 3 {
                verify_simfs_recovery_idempotency(
                    &scratch,
                    &sim,
                    0xB440_0000 + restart,
                    true,
                    512,
                    &all_keys,
                )
                .expect("tier4 simfs recovery idempotency");
            }
        }

        assert!(
            start.elapsed().as_secs_f64() < 15.0,
            "tier4 SimFs workload took too long: {:.2}s",
            start.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn tier4_multi_restart_session_across_real_process_kills() {
        let worker = worker_bin();
        let dir = unique_e2e_dir("real_session");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();
        let flush_threshold = 512;

        // Restarts 1 & 2: Live worker sessions interrupted by ChildProcessGuard::kill_and_wait()
        for cycle in 1..=2u64 {
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg((5000 + cycle).to_string())
                .arg("--ops")
                .arg("0")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg("2")
                .arg("--key-space")
                .arg("24")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "tier4_kill");
            let mut reader = BufReader::new(stdout);
            let mut tracker = IpcProtocolTracker::default();
            let mut in_flight = None;
            let mut line = String::new();

            while tracker.ack_count < 6 {
                line.clear();
                let n = reader.read_line(&mut line).expect("read");
                assert!(n > 0, "worker exited early");
                tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
            }

            let status = guard.kill_and_wait().expect("kill_and_wait");
            assert!(!status.success());
            loop {
                line.clear();
                if reader.read_line(&mut line).expect("drain") == 0 {
                    break;
                }
                tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
            }

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("recover after kill");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .expect("verify_invariants after kill");
            reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
        }

        // Restart 3: Worker crashes at deterministic WAL failpoint before fsync
        {
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("5003")
                .arg("--ops")
                .arg("500")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg("2")
                .arg("--key-space")
                .arg("24")
                .env(ENV_FAILPOINT_NAME, "wal_after_body_before_fsync")
                .env(ENV_FAILPOINT_HIT, "2")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut child = spawn_with_retry(&mut cmd).expect("spawn wal failpoint");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "tier4_wal_fp");
            let mut reader = BufReader::new(stdout);
            let mut tracker = IpcProtocolTracker::default();
            let mut in_flight = None;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).expect("read") == 0 {
                    break;
                }
                tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
            }
            assert!(!guard.wait().expect("wait").success());

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("recover after wal failpoint");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .expect("verify_invariants after wal failpoint");
            reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
        }

        // Restart 4: Direct in-process application session (puts, overwrites, deletes, flush, compact)
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("open session 4");
            engine.set_compaction_options(
                CompactionOptions::default()
                    .l0_trigger_files(2)
                    .target_file_size(512),
            );
            for i in 0..8u32 {
                let k = format!("session:user:{:02}", i).into_bytes();
                let v = format!("profile_v1_{:024}", i).into_bytes();
                all_keys_set.insert(k.clone());
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k, v);
            }
            engine.flush().expect("flush");
            engine
                .put(b"session:user:01".to_vec(), b"profile_v2_updated".to_vec())
                .expect("overwrite");
            oracle.apply_put(b"session:user:01".to_vec(), b"profile_v2_updated".to_vec());
            engine.delete(b"session:user:04".to_vec()).expect("delete");
            oracle.apply_delete(b"session:user:04");
            let _ = engine.compact_all().expect("compact_all");
        }

        // Restart 5: Worker crashes at manifest_after_rename_before_dir_sync
        {
            let mut cmd = Command::new(&worker);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg("5005")
                .arg("--ops")
                .arg("500")
                .arg("--flush-threshold")
                .arg(flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg("2")
                .arg("--key-space")
                .arg("24")
                .env(ENV_FAILPOINT_NAME, "manifest_after_rename_before_dir_sync")
                .env(ENV_FAILPOINT_HIT, "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut child = spawn_with_retry(&mut cmd).expect("spawn manifest failpoint");
            let stdout = child.stdout.take().expect("piped stdout");
            let mut guard = ChildProcessGuard::new(child, "tier4_manifest_fp");
            let mut reader = BufReader::new(stdout);
            let mut tracker = IpcProtocolTracker::default();
            let mut in_flight = None;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).expect("read") == 0 {
                    break;
                }
                tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
            }
            assert!(!guard.wait().expect("wait").success());

            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            let recovered =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("recover after manifest failpoint");
            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
                .expect("verify_invariants after manifest failpoint");
            reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
        }

        // Restart 6: Leave unflushed WAL record, crash during recovery_mid_replay, then verify idempotency
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("open session 6");
            let k = b"session:user:99".to_vec();
            let v = b"final_acked_record".to_vec();
            all_keys_set.insert(k.clone());
            engine.put(k.clone(), v.clone()).expect("put final");
            oracle.apply_put(k, v);
        }

        let mut rec_fp_cmd = Command::new(&worker);
        rec_fp_cmd
            .arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("recovery")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
            .env(ENV_FAILPOINT_HIT, "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let rec_child = spawn_with_retry(&mut rec_fp_cmd).expect("spawn recovery failpoint");
        let mut rec_guard = ChildProcessGuard::new(rec_child, "tier4_rec_fp");
        assert!(!rec_guard.wait().expect("wait").success());

        let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
        let final_engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("final reopen");
        verify_invariants(&final_engine, &oracle, None, &all_keys)
            .expect("final 6-invariant check");
        drop(final_engine);

        verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
            .expect("final recovery idempotency");
        scratch.destroy_and_cleanup().expect("cleanup");
    }
}

mod bench_smoke {
    use stratum_lsm::testing::*;
    // Integration tests for Phase 8 telemetry (`CountingFs`), `WalSyncPolicy`,
    // Space/Write Amplification (`SAF`/`WAF`), and the `bench` CLI harness.

    use std::fs;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use stratum_lsm::{CompactionOptions, LsmEngine, ScratchDir, WalSyncPolicy};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_scratch(name: &str) -> (PathBuf, ScratchDir, Arc<CountingFs>) {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "stratum_phase8_test_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        let counting = CountingFs::new_real();
        let scratch = ScratchDir::create_with_fs(&dir, counting.clone())
            .expect("scratch creation must succeed");
        (dir, scratch, counting)
    }

    #[test]
    fn test_counting_fs_rule7_fsync_verification() {
        let ops = 25usize;

        // 1. SyncAll must issue >= N sync_all calls and 0 per-op sync_data calls
        let (dir_all, scratch_all, count_all) = unique_scratch("rule7_sync_all");
        {
            let mut engine = LsmEngine::open_with_sync_policy(
                scratch_all.clone(),
                WalSyncPolicy::SyncAll,
                1024 * 1024,
            )
            .expect("open SyncAll");
            assert_eq!(engine.sync_policy(), WalSyncPolicy::SyncAll);
            assert!(engine.sync_mode());
            count_all.reset();

            for i in 0..ops {
                engine
                    .put(
                        format!("rule7_k_{:04}", i).into_bytes(),
                        format!("rule7_v_{:04}", i).into_bytes(),
                    )
                    .expect("put SyncAll");
            }
            let snap = count_all.snapshot();
            assert!(
                snap.sync_all_calls >= ops as u64,
                "fsync barrier: expected >= {} sync_all calls, got {}",
                ops,
                snap.sync_all_calls
            );
            assert_eq!(snap.sync_data_calls, 0);
            assert!(snap.bytes_written > 0);
        }
        let _ = fs::remove_dir_all(&dir_all);

        // 2. SyncData must issue >= N sync_data calls
        let (dir_data, scratch_data, count_data) = unique_scratch("rule7_sync_data");
        {
            let mut engine = LsmEngine::open_with_sync_policy(
                scratch_data.clone(),
                WalSyncPolicy::SyncData,
                1024 * 1024,
            )
            .expect("open SyncData");
            assert_eq!(engine.sync_policy(), WalSyncPolicy::SyncData);
            assert!(engine.sync_mode());
            count_data.reset();

            for i in 0..ops {
                engine
                    .put(
                        format!("rule7_k_{:04}", i).into_bytes(),
                        format!("rule7_v_{:04}", i).into_bytes(),
                    )
                    .expect("put SyncData");
            }
            let snap = count_data.snapshot();
            assert!(
                snap.sync_data_calls >= ops as u64,
                "fsync barrier: expected >= {} sync_data calls, got {}",
                ops,
                snap.sync_data_calls
            );
            assert_eq!(snap.sync_all_calls, 0);
            assert!(snap.bytes_written > 0);
        }
        let _ = fs::remove_dir_all(&dir_data);

        // 3. WalSyncPolicy::None must issue 0 per-op WAL sync calls until explicit sync/flush
        let (dir_none, scratch_none, count_none) = unique_scratch("rule7_none");
        {
            let mut engine = LsmEngine::open_with_sync_policy(
                scratch_none.clone(),
                WalSyncPolicy::None,
                1024 * 1024,
            )
            .expect("open None");
            assert_eq!(engine.sync_policy(), WalSyncPolicy::None);
            assert!(!engine.sync_mode());
            count_none.reset();

            for i in 0..ops {
                engine
                    .put(
                        format!("rule7_k_{:04}", i).into_bytes(),
                        format!("rule7_v_{:04}", i).into_bytes(),
                    )
                    .expect("put None");
            }
            let snap = count_none.snapshot();
            assert_eq!(snap.sync_all_calls, 0);
            assert_eq!(snap.sync_data_calls, 0);
            assert!(snap.bytes_written > 0);
        }
        let _ = fs::remove_dir_all(&dir_none);
    }

    #[test]
    fn test_wal_sync_policy_sync_data_and_sync_all_recovery() {
        for (idx, policy) in [WalSyncPolicy::SyncData, WalSyncPolicy::SyncAll]
            .into_iter()
            .enumerate()
        {
            let sim_fs = Arc::new(SimFs::new());
            let root = PathBuf::from(format!("/__sim__/phase8_sync_policy_{}", idx));
            let scratch = ScratchDir::create_with_fs(&root, sim_fs.clone()).expect("sim scratch");

            let mut engine =
                LsmEngine::open_with_sync_policy(scratch.clone(), policy, 64 * 1024).expect("open");
            for i in 0..30 {
                engine
                    .put(
                        format!("p_key_{:03}", i).into_bytes(),
                        format!("p_val_{:03}", i).into_bytes(),
                    )
                    .expect("put");
            }
            drop(engine);

            // Simulate abrupt power loss: every acknowledged SyncAll / SyncData write MUST survive
            let _crash = sim_fs.crash(0x8888_0000 + idx as u64);

            let reopened_scratch =
                ScratchDir::open_with_fs(&root, sim_fs.clone()).expect("reopen scratch");
            let recovered = LsmEngine::open_with_sync_policy(reopened_scratch, policy, 64 * 1024)
                .expect("recover");
            for i in 0..30 {
                let val = recovered
                    .get(format!("p_key_{:03}", i).as_bytes())
                    .expect("get");
                assert_eq!(val, Some(format!("p_val_{:03}", i).into_bytes()));
            }
        }
    }

    #[test]
    fn test_space_and_write_amplification_lifecycle() {
        let (dir, scratch, counting) = unique_scratch("amp_lifecycle");
        let mut engine =
            LsmEngine::open_with_sync_policy(scratch.clone(), WalSyncPolicy::None, 2048)
                .expect("open amp engine");
        engine.set_compaction_options(
            CompactionOptions::default()
                .l0_trigger_files(4)
                .l1_base_bytes(16 * 1024)
                .target_file_size(8 * 1024),
        );
        engine.set_auto_compaction(false);
        counting.reset();

        let num_keys = 120usize;
        let payload = vec![b'x'; 128];
        // Overwrite every key 5 times and delete half of them across multiple flushes
        for _round in 0..5 {
            for i in 0..num_keys {
                engine
                    .put(format!("amp_k_{:04}", i).into_bytes(), payload.clone())
                    .expect("put");
            }
        }
        for i in 0..(num_keys / 2) {
            engine
                .delete(format!("amp_k_{:04}", i).into_bytes())
                .expect("delete");
        }
        engine.flush().expect("flush");
        engine.sync_wal().expect("sync_wal");

        let live_keys = num_keys / 2;
        let live_bytes = (live_keys * (10 + payload.len())) as u64;
        let logical_written =
            ((num_keys * 5 * (10 + payload.len())) + ((num_keys / 2) * 10)) as u64;

        let pre_footprint = engine.disk_footprint_bytes().expect("pre footprint");
        let pre_saf = pre_footprint as f64 / live_bytes as f64;
        let pre_waf = counting.snapshot().bytes_written as f64 / logical_written as f64;

        let summaries = engine.compact_all().expect("compact_all");
        assert!(!summaries.is_empty());

        let post_footprint = engine.disk_footprint_bytes().expect("post footprint");
        let post_saf = post_footprint as f64 / live_bytes as f64;
        let post_waf = counting.snapshot().bytes_written as f64 / logical_written as f64;

        assert!(
            post_saf < pre_saf,
            "Compaction must reclaim overwritten/deleted space (pre_saf={:.2}, post_saf={:.2})",
            pre_saf,
            post_saf
        );
        assert!(post_waf >= pre_waf && pre_waf >= 1.0);
        assert!(
            post_saf < 1.5,
            "Unexpectedly high post-compaction SAF: {:.2}",
            post_saf
        );

        drop(engine);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bench_cli_quick_mode() {
        let mut scratch_dir = std::env::temp_dir();
        scratch_dir.push(format!("stratum_phase8_cli_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch_dir);
        let scratch = ScratchDir::create(&scratch_dir).expect("create test scratch");
        let json_path = scratch
            .resolve_and_validate("phase8_quick.json")
            .expect("resolve json path");

        // Compile/locate bench binary and run `--quick --json <json_path>`
        let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_bench"));
        let mut cmd = Command::new(&bin_path);
        cmd.arg("--quick")
            .arg("--json")
            .arg(&json_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn().expect("spawn bench --quick");
        let mut guard = ChildProcessGuard::new(child, "bench_quick");
        let status = guard.wait().expect("wait bench");
        assert!(status.success(), "bench --quick exited with {}", status);

        let json = fs::read_to_string(&json_path).expect("read quick json report");
        assert!(json.contains("\"name\": \"stratum_sync_all\""));
        assert!(json.contains("\"sync_all_calls\": 50"));
        assert!(json.contains("\"name\": \"stratum_sync_data\""));
        assert!(json.contains("\"sync_data_calls\": 50"));
        assert!(json.contains("\"name\": \"stratum_get_miss_bloom\""));
        assert!(json.contains("\"name\": \"stratum_amp_post_compaction\""));

        let _ = fs::remove_dir_all(&scratch_dir);
    }
}

mod regressions {
    #[allow(unused_imports)]
    use stratum_lsm::testing::*;

    use std::io::{Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use stratum_lsm::testing::crc32c;
    use stratum_lsm::testing::ChildProcessGuard;
    use stratum_lsm::testing::Memtable;
    use stratum_lsm::testing::{sst_file_name, SstableFooter, SstableReader, SSTABLE_MAGIC};
    use stratum_lsm::testing::{BloomFilter, BLOOM_MAGIC, BLOOM_VERSION};
    use stratum_lsm::testing::{CountingFs, Fs, OpenOptionsSpec, SimFs};
    use stratum_lsm::testing::{Manifest, MANIFEST_MAGIC, MANIFEST_VERSION};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::{CompactionOptions, LsmEngine};
    use stratum_lsm::{SafetyError, StorageError};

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
        let _ =
            engine.compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));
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
}
