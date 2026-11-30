#![forbid(unsafe_code)]

use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use stratum_lsm::crc32c::crc32c;
use stratum_lsm::fs::{Fs, OpenOptionsSpec, SimFs};
use stratum_lsm::oracle::{
    verify_invariants, verify_simfs_recovery_idempotency, InFlightOp, ReferenceOracle, XorShift64,
};
use stratum_lsm::safety::ScratchDir;
use stratum_lsm::wal::{wal_file_name, WalRecordKind, WAL_RECORD_HEADER_SIZE};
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
        let scratch = ScratchDir::create_with_fs(
            format!("sim_test_{:#x}_{}", seed, epoch_idx),
            fs_arc,
        )
        .expect("create SimFs ScratchDir");

        let all_keys: Vec<Vec<u8>> = (0..10)
            .map(|i| {
                format!("simtest_k{:02}_{:04x}", i, (rng.next_u64() & 0xFFFF) as u16).into_bytes()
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
                    let actual: Vec<(Vec<u8>, Vec<u8>)> = engine.scan(..).expect("scan").collect();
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
                        encoded
                            .len()
                            .saturating_sub(1)
                            .max(WAL_RECORD_HEADER_SIZE),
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

            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys).unwrap_or_else(
                |e| {
                    panic!(
                        "Invariant violation at seed {:#x} epoch {} cycle {}: {}",
                        seed, epoch_idx, cycle, e
                    )
                },
            );

            if let Some(op) = in_flight {
                match op {
                    InFlightOp::Put { key, value } => {
                        if recovered.get(&key).expect("reconcile get").as_ref() == Some(&value) {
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
                recovered =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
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
