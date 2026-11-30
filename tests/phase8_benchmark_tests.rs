//! Integration tests for Phase 8 telemetry (`CountingFs`), `WalSyncPolicy`,
//! Space/Write Amplification (`SAF`/`WAF`), and the `phase8_bench` CLI harness.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use stratum_lsm::{
    ChildProcessGuard, CompactionOptions, CountingFs, LsmEngine, ScratchDir, SimFs, WalSyncPolicy,
};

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
    let scratch =
        ScratchDir::create_with_fs(&dir, counting.clone()).expect("scratch creation must succeed");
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
        let recovered =
            LsmEngine::open_with_sync_policy(reopened_scratch, policy, 64 * 1024).expect("recover");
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
    let mut engine = LsmEngine::open_with_sync_policy(scratch.clone(), WalSyncPolicy::None, 2048)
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
    let logical_written = ((num_keys * 5 * (10 + payload.len())) + ((num_keys / 2) * 10)) as u64;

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
fn test_phase8_bench_cli_quick_mode() {
    let mut scratch_dir = std::env::temp_dir();
    scratch_dir.push(format!("stratum_phase8_cli_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch_dir);
    let scratch = ScratchDir::create(&scratch_dir).expect("create test scratch");
    let json_path = scratch
        .resolve_and_validate("phase8_quick.json")
        .expect("resolve json path");

    // Compile/locate phase8_bench binary and run `--quick --json <json_path>`
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_phase8_bench"));
    let mut cmd = Command::new(&bin_path);
    cmd.arg("--quick")
        .arg("--json")
        .arg(&json_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let child = cmd.spawn().expect("spawn phase8_bench --quick");
    let mut guard = ChildProcessGuard::new(child, "phase8_bench_quick");
    let status = guard.wait().expect("wait phase8_bench");
    assert!(
        status.success(),
        "phase8_bench --quick exited with {}",
        status
    );

    let json = fs::read_to_string(&json_path).expect("read quick json report");
    assert!(json.contains("\"name\": \"stratum_sync_all\""));
    assert!(json.contains("\"sync_all_calls\": 50"));
    assert!(json.contains("\"name\": \"stratum_sync_data\""));
    assert!(json.contains("\"sync_data_calls\": 50"));
    assert!(json.contains("\"name\": \"stratum_get_miss_bloom\""));
    assert!(json.contains("\"name\": \"stratum_amp_post_compaction\""));

    let _ = fs::remove_dir_all(&scratch_dir);
}
