use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::error::SafetyError;
use stratum_lsm::safety::{ChildProcessGuard, ScratchDir, SENTINEL_FILE_NAME};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_test_dir(name: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "stratum_test_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    p
}

#[test]
fn test_scratch_dir_creation_and_sentinel_verification() {
    let test_dir = unique_test_dir("create_sentinel");
    let scratch = ScratchDir::create(&test_dir).expect("scratch creation should succeed");

    assert!(scratch.root().exists());
    assert!(scratch.sentinel_path().exists());
    assert!(scratch.sentinel_path().is_file());
    assert_eq!(
        scratch.sentinel_path().file_name().unwrap(),
        SENTINEL_FILE_NAME
    );

    // Verify sentinel check passes
    assert!(scratch.verify_sentinel().is_ok());

    // Verify open succeeds
    let opened = ScratchDir::open(&test_dir).expect("open should succeed on valid scratch");
    assert_eq!(scratch.root(), opened.root());

    // Cleanup
    scratch.destroy_and_cleanup().expect("cleanup must succeed");
    assert!(!test_dir.exists());
}

#[test]
fn test_scratch_dir_missing_sentinel_rejected() {
    let test_dir = unique_test_dir("missing_sentinel");
    fs::create_dir_all(&test_dir).expect("create bare dir");

    // Attempting to open without sentinel must fail immediately
    let open_res = ScratchDir::open(&test_dir);
    match open_res {
        Err(SafetyError::MissingSentinel(p)) => {
            assert!(p.ends_with(SENTINEL_FILE_NAME));
        }
        other => panic!("Expected MissingSentinel error, got: {:?}", other),
    }

    // Now create properly with sentinel
    let scratch = ScratchDir::create(&test_dir).expect("create with sentinel");
    assert!(scratch.verify_sentinel().is_ok());

    // Manually remove sentinel file to simulate tampering / invalid scratch
    fs::remove_file(scratch.sentinel_path()).expect("delete sentinel");

    // All safety operations must now abort with MissingSentinel
    assert!(matches!(
        scratch.verify_sentinel(),
        Err(SafetyError::MissingSentinel(_))
    ));
    assert!(matches!(
        scratch.resolve_and_validate("wal.log"),
        Err(SafetyError::MissingSentinel(_))
    ));
    assert!(matches!(
        scratch.create_child_file("wal.log"),
        Err(SafetyError::MissingSentinel(_))
    ));
    assert!(matches!(
        scratch.calculate_total_size(),
        Err(SafetyError::MissingSentinel(_))
    ));

    // Cleanup bare dir
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_scratch_dir_path_traversal_rejected() {
    let test_dir = unique_test_dir("traversal");
    let scratch = ScratchDir::create(&test_dir).expect("create scratch");

    // Syntactic traversal checks must reject ..
    let traversal_cases = [
        "../escaped.txt",
        "..\\escaped.txt",
        "sub/../../secret.txt",
        "sub/../..",
        "foo/bar/../../../outside",
    ];

    for case in traversal_cases {
        let res = scratch.resolve_and_validate(case);
        match res {
            Err(SafetyError::PathTraversalDetected(_)) => {}
            other => panic!(
                "Expected PathTraversalDetected for '{}', got {:?}",
                case, other
            ),
        }
    }

    scratch.destroy_and_cleanup().expect("cleanup");
}

#[test]
fn test_scratch_dir_absolute_path_rejected() {
    let test_dir = unique_test_dir("absolute_path");
    let scratch = ScratchDir::create(&test_dir).expect("create scratch");

    let abs_cases = if cfg!(windows) {
        vec!["C:\\Windows\\System32\\calc.exe", "\\Windows\\System32"]
    } else {
        vec!["/etc/passwd", "/usr/bin/bash", "/var/log"]
    };

    for case in abs_cases {
        let res = scratch.resolve_and_validate(case);
        match res {
            Err(SafetyError::AbsolutePathRejected(_)) => {}
            other => panic!(
                "Expected AbsolutePathRejected for '{}', got {:?}",
                case, other
            ),
        }
    }

    scratch.destroy_and_cleanup().expect("cleanup");
}

#[test]
fn test_scratch_dir_child_file_operations() {
    let test_dir = unique_test_dir("child_ops");
    let scratch = ScratchDir::create(&test_dir).expect("create scratch");

    // Create child file with nested subdirectories
    let mut file = scratch
        .create_child_file("data/logs/000001.log")
        .expect("create child file");

    let payload = b"WAL_RECORD_DATA_BYTES_HERE";
    file.write_all(payload).expect("write to child file");
    drop(file);

    // Calculate total size: sentinel + payload
    let total_size = scratch.calculate_total_size().expect("calculate size");
    assert!(total_size >= payload.len() as u64);

    // Remove child file
    scratch
        .remove_child_file("data/logs/000001.log")
        .expect("remove child file");

    let resolved = scratch
        .resolve_and_validate("data/logs/000001.log")
        .expect("resolve deleted file");
    assert!(!resolved.exists());

    scratch.destroy_and_cleanup().expect("cleanup");
}

#[test]
fn test_scratch_dir_protects_sentinel_and_root_from_deletion() {
    let test_dir = unique_test_dir("protect_sentinel");
    let scratch = ScratchDir::create(&test_dir).expect("create scratch");

    // Attempting to delete sentinel file via remove_child_file must be rejected
    let sentinel_del_res = scratch.remove_child_file(SENTINEL_FILE_NAME);
    assert!(matches!(
        sentinel_del_res,
        Err(SafetyError::PathOutsideScratch(_))
    ));
    assert!(scratch.sentinel_path().exists());

    // Attempting to overwrite sentinel via create_child_file must be rejected
    let sentinel_create_res = scratch.create_child_file(SENTINEL_FILE_NAME);
    assert!(matches!(
        sentinel_create_res,
        Err(SafetyError::PathOutsideScratch(_))
    ));

    scratch.destroy_and_cleanup().expect("cleanup");
}

#[test]
fn test_scratch_dir_quota_enforcement() {
    let test_dir = unique_test_dir("quota");
    let scratch = ScratchDir::create(&test_dir).expect("create scratch");

    // Configure a tiny quota: 40 bytes (sentinel is ~24 bytes)
    let tiny_scratch = scratch.with_quota(40);
    assert_eq!(tiny_scratch.quota(), 40);

    // Create first file that fits within quota
    let mut f1 = tiny_scratch
        .create_child_file("file1.dat")
        .expect("first file under quota");
    f1.write_all(b"12345678901234567890")
        .expect("write 20 bytes");
    drop(f1);

    // Now total size is ~44 bytes (24 sentinel + 20 file1), exceeding 40 bytes quota
    let quota_err = tiny_scratch
        .create_child_file("file2.dat")
        .expect_err("second file must trigger quota exceeded");

    match quota_err {
        SafetyError::QuotaExceeded {
            current_bytes,
            max_bytes,
        } => {
            assert!(current_bytes >= 40);
            assert_eq!(max_bytes, 40);
        }
        other => panic!("Expected QuotaExceeded, got: {:?}", other),
    }

    tiny_scratch.destroy_and_cleanup().expect("cleanup");
}

#[test]
fn test_scratch_dir_nested_directories() {
    let test_dir = unique_test_dir("nested_dir");
    let scratch = ScratchDir::create(&test_dir).expect("create scratch");

    let dir = scratch
        .create_child_dir("level0/sub/deep")
        .expect("create child dir");
    assert!(dir.exists());
    assert!(dir.is_dir());

    let mut file = scratch
        .create_child_file("level0/sub/deep/meta.json")
        .expect("create deep file");
    file.write_all(b"{\"level\":0}").expect("write");
    drop(file);

    assert!(scratch.calculate_total_size().unwrap() > 0);
    scratch.destroy_and_cleanup().expect("cleanup");
}

#[test]
fn test_child_process_guard_kill_and_wait() {
    let child = if cfg!(windows) {
        Command::new("cmd")
            .args(["/c", "ping", "-n", "10", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child on windows")
    } else {
        Command::new("sleep")
            .arg("10")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child on unix")
    };

    let mut guard = ChildProcessGuard::new(child, "test_dummy_worker");
    assert_eq!(guard.label(), "test_dummy_worker");
    assert!(guard.id().is_some());

    // Kill the specific child process handle
    guard.kill().expect("kill must succeed on spawned child");
    assert_eq!(guard.id(), None);

    // Subsequent kill is idempotent and safe
    assert!(guard.kill().is_ok());

    // Subsequent wait returns error since child handle was already consumed
    assert!(guard.wait().is_err());
}

#[test]
fn test_child_process_guard_natural_completion() {
    let child = if cfg!(windows) {
        Command::new("cmd")
            .args(["/c", "exit", "0"])
            .spawn()
            .expect("spawn exit 0 child on windows")
    } else {
        Command::new("true")
            .spawn()
            .expect("spawn true child on unix")
    };

    let mut guard = ChildProcessGuard::new(child, "test_exit_worker");
    let status = guard.wait().expect("wait for natural exit");
    assert!(status.success());
    assert_eq!(guard.id(), None);
}

#[test]
fn test_child_process_guard_drop_cleanup() {
    let child = if cfg!(windows) {
        Command::new("cmd")
            .args(["/c", "ping", "-n", "10", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child on windows")
    } else {
        Command::new("sleep")
            .arg("10")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child on unix")
    };

    let guard = ChildProcessGuard::new(child, "test_drop_worker");
    let pid = guard.id().expect("must have pid");
    assert!(pid > 0);

    // Drop guard - must kill child automatically without panicking
    drop(guard);
}
