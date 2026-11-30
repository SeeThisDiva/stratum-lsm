#![forbid(unsafe_code)]

use std::sync::Arc;

use stratum_lsm::fs::{SimFs, SimFsOmitSync};
use stratum_lsm::oracle::{verify_invariants, ReferenceOracle};
use stratum_lsm::safety::ScratchDir;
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
            engine
                .flush()
                .map_err(|e| format!("flush failed: {}", e))?;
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
        if let Err(err) = run_mutation_trial(omit_cfg, flush_threshold, do_flush, do_compact, seed)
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
