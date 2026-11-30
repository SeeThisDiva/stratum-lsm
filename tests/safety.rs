#![forbid(unsafe_code)]

mod core {
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::{ChildProcessGuard, SENTINEL_FILE_NAME};
    use stratum_lsm::SafetyError;
    use stratum_lsm::ScratchDir;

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
}

mod stress {
    // Adversarial stress test harness for Safety Guardrails.
    //
    // Developed by Challenger 2 to empirically verify and challenge:
    // 1. `.lsm-scratch` sentinel verification and tampering resistance.
    // 2. Path traversal attack vectors and sandboxing escape prevention.
    // 3. Storage quota boundary enforcement and recovery.
    // 4. Child process isolation, termination, and handle cleanup.

    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::{ChildProcessGuard, SENTINEL_FILE_NAME};
    use stratum_lsm::SafetyError;
    use stratum_lsm::ScratchDir;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1000);

    fn unique_challenger_dir(name: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_challenger_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        p
    }

    // =========================================================================
    // 1. Sentinel Verification & Tampering Challenges
    // =========================================================================

    #[test]
    fn challenge_sentinel_missing_on_open() {
        let dir = unique_challenger_dir("sentinel_missing");
        fs::create_dir_all(&dir).unwrap();

        // Directory exists but has no .lsm-scratch
        let res = ScratchDir::open(&dir);
        match res {
            Err(SafetyError::MissingSentinel(p)) => {
                assert!(p.ends_with(SENTINEL_FILE_NAME));
            }
            other => panic!("Expected MissingSentinel, got {:?}", other),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn challenge_sentinel_replaced_with_directory() {
        let dir = unique_challenger_dir("sentinel_is_dir");
        let sentinel_dir_path = dir.join(SENTINEL_FILE_NAME);
        fs::create_dir_all(&sentinel_dir_path).unwrap();

        // Sentinel path exists, but is a directory, not a file!
        let open_res = ScratchDir::open(&dir);
        match open_res {
            Err(SafetyError::MissingSentinel(p)) => {
                assert!(p.ends_with(SENTINEL_FILE_NAME));
            }
            other => panic!(
                "Expected MissingSentinel for directory sentinel, got {:?}",
                other
            ),
        }

        // What if a ScratchDir was already created and sentinel was replaced with a dir mid-run?
        let dir2 = unique_challenger_dir("sentinel_replaced_mid_run");
        let scratch = ScratchDir::create(&dir2).unwrap();
        assert!(scratch.verify_sentinel().is_ok());

        // Replace regular file with directory
        fs::remove_file(scratch.sentinel_path()).unwrap();
        fs::create_dir(scratch.sentinel_path()).unwrap();

        // Verify all operations reject it immediately
        assert!(matches!(
            scratch.verify_sentinel(),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.resolve_and_validate("data.db"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.create_child_file("data.db"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.remove_child_file("data.db"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.create_child_dir("subdir"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.calculate_total_size(),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.destroy_and_cleanup(),
            Err(SafetyError::MissingSentinel(_))
        ));

        // Clean up
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn challenge_sentinel_deleted_mid_operation() {
        let dir = unique_challenger_dir("sentinel_deleted_mid");
        let scratch = ScratchDir::create(&dir).unwrap();
        assert!(scratch.verify_sentinel().is_ok());

        // Write one child file normally
        let mut f = scratch.create_child_file("pre_test.wal").unwrap();
        f.write_all(b"initial data").unwrap();
        drop(f);

        // Delete sentinel file mid-operation
        fs::remove_file(scratch.sentinel_path()).unwrap();
        assert!(!scratch.sentinel_path().exists());

        // Every subsequent operation must fail immediately with MissingSentinel
        assert!(matches!(
            scratch.verify_sentinel(),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.resolve_and_validate("another.wal"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.create_child_file("another.wal"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.remove_child_file("pre_test.wal"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.create_child_dir("new_sub"),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.calculate_total_size(),
            Err(SafetyError::MissingSentinel(_))
        ));
        assert!(matches!(
            scratch.destroy_and_cleanup(),
            Err(SafetyError::MissingSentinel(_))
        ));

        // Clean up
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn challenge_sentinel_self_overwrite_or_deletion_rejected() {
        let dir = unique_challenger_dir("sentinel_self_protect");
        let scratch = ScratchDir::create(&dir).unwrap();

        // 1. Attempting to delete sentinel directly via remove_child_file
        let del_direct = scratch.remove_child_file(SENTINEL_FILE_NAME);
        assert!(matches!(
            del_direct,
            Err(SafetyError::PathOutsideScratch(_))
        ));

        // 2. Attempting to delete sentinel via relative "./.lsm-scratch"
        let del_relative = scratch.remove_child_file(format!("./{}", SENTINEL_FILE_NAME));
        assert!(matches!(
            del_relative,
            Err(SafetyError::PathOutsideScratch(_))
        ));

        // 3. Attempting to overwrite sentinel directly via create_child_file
        let create_direct = scratch.create_child_file(SENTINEL_FILE_NAME);
        assert!(matches!(
            create_direct,
            Err(SafetyError::PathOutsideScratch(_))
        ));

        // 4. Attempting to overwrite sentinel via relative "./.lsm-scratch"
        let create_relative = scratch.create_child_file(format!("./{}", SENTINEL_FILE_NAME));
        assert!(matches!(
            create_relative,
            Err(SafetyError::PathOutsideScratch(_))
        ));

        // 5. Attempting to delete the root directory itself via remove_child_file("") or "."
        assert!(matches!(
            scratch.remove_child_file(""),
            Err(SafetyError::PathOutsideScratch(_))
        ));
        assert!(matches!(
            scratch.remove_child_file("."),
            Err(SafetyError::PathOutsideScratch(_))
        ));

        // Verify sentinel is still intact
        assert!(scratch.sentinel_path().exists());
        assert!(scratch.verify_sentinel().is_ok());

        scratch.destroy_and_cleanup().unwrap();
    }

    // =========================================================================
    // 2. Path Traversal & Escaping Challenges
    // =========================================================================

    #[test]
    fn challenge_path_traversal_diverse_vectors() {
        let dir = unique_challenger_dir("traversal_vectors");
        let scratch = ScratchDir::create(&dir).unwrap();

        let traversal_vectors = [
            "../escape.txt",
            "..\\escape.txt",
            "../../escape.txt",
            "..\\..\\escape.txt",
            "../../../etc/passwd",
            "..\\..\\..\\Windows\\System32\\cmd.exe",
            "subdir/../..",
            "subdir/..\\..",
            "subdir/../../escape.txt",
            "subdir/..\\..\\escape.txt",
            "a/b/c/../../../../escape.txt",
            "a/b/c/..\\..\\..\\..\\escape.txt",
            "nested/./../../escape.txt",
            "./../escape.txt",
            ".\\..\\escape.txt",
            "sub/subdir/../../outside.txt",
            "deep/level/one/two/three/../../../../../escape",
        ];

        for vector in traversal_vectors {
            // Must reject in resolve_and_validate
            let res = scratch.resolve_and_validate(vector);
            match res {
                Err(SafetyError::PathTraversalDetected(_)) => {}
                other => panic!(
                    "Vector '{}' was not rejected with PathTraversalDetected! Got: {:?}",
                    vector, other
                ),
            }

            // Must reject in create_child_file
            let create_res = scratch.create_child_file(vector);
            match create_res {
            Err(SafetyError::PathTraversalDetected(_)) => {}
            other => panic!("create_child_file with vector '{}' did not fail with PathTraversalDetected! Got: {:?}", vector, other),
        }

            // Must reject in remove_child_file
            let remove_res = scratch.remove_child_file(vector);
            match remove_res {
            Err(SafetyError::PathTraversalDetected(_)) => {}
            other => panic!("remove_child_file with vector '{}' did not fail with PathTraversalDetected! Got: {:?}", vector, other),
        }

            // Must reject in create_child_dir
            let dir_res = scratch.create_child_dir(vector);
            match dir_res {
            Err(SafetyError::PathTraversalDetected(_)) => {}
            other => panic!("create_child_dir with vector '{}' did not fail with PathTraversalDetected! Got: {:?}", vector, other),
        }
        }

        scratch.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_absolute_and_system_path_vectors() {
        let dir = unique_challenger_dir("abs_vectors");
        let scratch = ScratchDir::create(&dir).unwrap();

        let abs_vectors = [
            // Unix style absolute paths
            "/etc/passwd",
            "/var/log",
            "/tmp/secret",
            "/",
            // Windows style drive paths
            "C:\\Windows\\System32\\calc.exe",
            "C:/Windows/System32/calc.exe",
            "D:\\data\\db.wal",
            "\\Windows\\System32",
            "/Windows/System32",
            // Windows device and UNC prefixes
            "\\\\?\\C:\\secret.txt",
            "\\\\localhost\\c$\\secret.txt",
            "\\\\127.0.0.1\\share\\data",
        ];

        for vector in abs_vectors {
            let res = scratch.resolve_and_validate(vector);
            match res {
                Err(SafetyError::AbsolutePathRejected(_)) => {}
                other => panic!(
                    "Vector '{}' was not rejected with AbsolutePathRejected! Got: {:?}",
                    vector, other
                ),
            }

            let create_res = scratch.create_child_file(vector);
            match create_res {
                Err(SafetyError::AbsolutePathRejected(_)) => {}
                other => panic!(
                    "create_child_file for vector '{}' was not rejected! Got: {:?}",
                    vector, other
                ),
            }
        }

        scratch.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_deeply_nested_valid_paths_stay_contained() {
        let dir = unique_challenger_dir("nested_containment");
        let scratch = ScratchDir::create(&dir).unwrap();

        // 10 levels deep inside scratch
        let deep_path = "l1/l2/l3/l4/l5/l6/l7/l8/l9/l10/leaf.dat";
        let mut file = scratch
            .create_child_file(deep_path)
            .expect("valid deep file should succeed");
        file.write_all(b"deep payload").unwrap();
        drop(file);

        let resolved = scratch.resolve_and_validate(deep_path).unwrap();
        assert!(resolved.starts_with(scratch.root()));
        assert!(resolved.exists());

        // Verify calculating size traverses deep tree
        let total = scratch.calculate_total_size().unwrap();
        assert!(total >= 12); // "deep payload" length

        scratch.destroy_and_cleanup().unwrap();
    }

    // =========================================================================
    // 3. Storage Quota Stress & Boundary Challenges
    // =========================================================================

    #[test]
    fn challenge_storage_quota_exact_boundaries() {
        let dir = unique_challenger_dir("quota_boundaries");
        let scratch = ScratchDir::create(&dir).unwrap();

        let base_size = scratch.calculate_total_size().unwrap();
        // Configure quota to exactly base_size + 100 bytes
        let quota = base_size + 100;
        let scratch = scratch.with_quota(quota);
        assert_eq!(scratch.quota(), quota);

        // 1. Write file of 50 bytes (current = base + 50 < quota) -> Ok
        let mut f1 = scratch.create_child_file("chunk1.dat").unwrap();
        f1.write_all(&[0xAA; 50]).unwrap();
        drop(f1);

        // 2. Write file of 50 bytes (current = base + 100 == quota) -> Ok
        let mut f2 = scratch.create_child_file("chunk2.dat").unwrap();
        f2.write_all(&[0xBB; 50]).unwrap();
        drop(f2);

        let size_now = scratch.calculate_total_size().unwrap();
        assert_eq!(size_now, quota);

        // 3. Next file creation MUST be rejected because size_now >= quota
        let quota_err = scratch
            .create_child_file("chunk3.dat")
            .expect_err("should exceed quota");
        match quota_err {
            SafetyError::QuotaExceeded {
                current_bytes,
                max_bytes,
            } => {
                assert_eq!(current_bytes, quota);
                assert_eq!(max_bytes, quota);
            }
            other => panic!("Expected QuotaExceeded, got: {:?}", other),
        }

        // 4. Delete chunk1.dat (50 bytes freed)
        scratch.remove_child_file("chunk1.dat").unwrap();
        let freed_size = scratch.calculate_total_size().unwrap();
        assert_eq!(freed_size, quota - 50);

        // 5. Creation must now succeed again!
        let mut f3 = scratch
            .create_child_file("chunk3.dat")
            .expect("creation allowed after free");
        f3.write_all(&[0xCC; 25]).unwrap();
        drop(f3);

        scratch.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_storage_quota_zero_limit() {
        let dir = unique_challenger_dir("quota_zero");
        let scratch = ScratchDir::create(&dir).unwrap().with_quota(0);

        // Sentinel exists (> 0 bytes), so current size (24 bytes) >= quota (0 bytes)
        let res = scratch.create_child_file("test.txt");
        match res {
            Err(SafetyError::QuotaExceeded {
                current_bytes,
                max_bytes,
            }) => {
                assert!(current_bytes > 0);
                assert_eq!(max_bytes, 0);
            }
            other => panic!("Expected QuotaExceeded for 0 quota, got {:?}", other),
        }

        scratch.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_storage_quota_multi_directory_accounting() {
        let dir = unique_challenger_dir("quota_multidir");
        let scratch = ScratchDir::create(&dir).unwrap();

        let initial = scratch.calculate_total_size().unwrap();
        let scratch = scratch.with_quota(initial + 300);

        // Write 100 bytes in dir A
        let mut fa = scratch.create_child_file("a/b/c/file_a.bin").unwrap();
        fa.write_all(&[1u8; 100]).unwrap();
        drop(fa);

        // Write 100 bytes in dir B
        let mut fb = scratch.create_child_file("x/y/z/file_b.bin").unwrap();
        fb.write_all(&[2u8; 100]).unwrap();
        drop(fb);

        // Write 100 bytes at root
        let mut fc = scratch.create_child_file("root.bin").unwrap();
        fc.write_all(&[3u8; 100]).unwrap();
        drop(fc);

        let total = scratch.calculate_total_size().unwrap();
        assert_eq!(total, initial + 300);

        // Quota now reached; next creation fails
        assert!(matches!(
            scratch.create_child_file("overflow.bin"),
            Err(SafetyError::QuotaExceeded { .. })
        ));

        scratch.destroy_and_cleanup().unwrap();
    }

    // =========================================================================
    // 4. Child Process Isolation & Containment Challenges
    // =========================================================================

    #[test]
    fn challenge_child_process_kill_explicit() {
        let child = if cfg!(windows) {
            Command::new("cmd")
                .args(["/c", "ping", "-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn ping on windows")
        } else {
            Command::new("sleep")
                .arg("30")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleep on unix")
        };

        let mut guard = ChildProcessGuard::new(child, "stress_ping_worker");
        let pid = guard.id().expect("child must have PID");
        assert!(pid > 0);

        // Kill the handle
        guard.kill().expect("kill must succeed");
        assert_eq!(guard.id(), None);

        // Idempotent kill
        assert!(guard.kill().is_ok());

        // Wait returns error because handle was already reaped
        assert!(guard.wait().is_err());
    }

    #[test]
    fn challenge_child_process_drop_reaps_process() {
        let (pid, label) = {
            let child = if cfg!(windows) {
                Command::new("cmd")
                    .args(["/c", "ping", "-n", "30", "127.0.0.1"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn ping on windows")
            } else {
                Command::new("sleep")
                    .arg("30")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn sleep on unix")
            };

            let guard = ChildProcessGuard::new(child, "scoped_worker");
            let pid = guard.id().unwrap();
            (pid, guard.label().to_string())
        }; // Guard drops here!

        assert_eq!(label, "scoped_worker");

        // Give OS a moment to finish termination
        std::thread::sleep(std::time::Duration::from_millis(150));

        // Verify process is no longer running
        #[cfg(windows)]
        {
            let check = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!("Get-Process -Id {} -ErrorAction SilentlyContinue", pid),
                ])
                .output()
                .expect("run powershell check");
            // If process was killed, stdout will be empty or status non-zero
            let stdout = String::from_utf8_lossy(&check.stdout);
            assert!(
                !stdout.contains("ping"),
                "Child process PID {} should have been terminated on Drop!",
                pid
            );
        }

        #[cfg(not(windows))]
        {
            let check = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .output()
                .expect("check pid");
            assert!(
                !check.status.success(),
                "Child process PID {} should have been terminated on Drop!",
                pid
            );
        }
    }

    #[test]
    fn challenge_child_process_already_exited() {
        let child = if cfg!(windows) {
            Command::new("cmd")
                .args(["/c", "exit", "0"])
                .spawn()
                .expect("spawn quick exit child")
        } else {
            Command::new("true")
                .spawn()
                .expect("spawn quick exit child")
        };

        let mut guard = ChildProcessGuard::new(child, "quick_exit");
        // Wait for it to complete naturally
        let status = guard.wait().expect("wait must succeed on running child");
        assert!(status.success());
        assert_eq!(guard.id(), None);

        // Dropping guard now must not panic or cause issues
        drop(guard);
    }

    #[test]
    fn challenge_child_process_non_zero_exit() {
        let child = if cfg!(windows) {
            Command::new("cmd")
                .args(["/c", "exit", "42"])
                .spawn()
                .expect("spawn exit 42")
        } else {
            Command::new("sh")
                .args(["-c", "exit 42"])
                .spawn()
                .expect("spawn exit 42")
        };

        let mut guard = ChildProcessGuard::new(child, "exit_42");
        let status = guard.wait().expect("wait exit 42");
        assert_eq!(status.code(), Some(42));
        assert_eq!(guard.id(), None);
    }

    // =========================================================================
    // 5. Global Process Security Audit Check
    // =========================================================================

    #[test]
    fn challenge_no_forbidden_kill_utilities_in_codebase() {
        // Read src/safety.rs source code and ensure no dangerous shell kill commands are present
        let safety_code = fs::read_to_string("src/safety.rs").expect("read src/safety.rs");

        let forbidden_names = ["taskkill", "pkill", "killall"];
        for forbidden in forbidden_names {
            let lines: Vec<&str> = safety_code
                .lines()
                .filter(|line| {
                    !line.trim().starts_with("//")
                        && !line.trim().starts_with("///")
                        && !line.trim().starts_with("//!")
                })
                .filter(|line| line.contains(forbidden))
                .collect();
            assert!(
                lines.is_empty(),
                "Found forbidden kill utility '{}' in non-comment code in src/safety.rs: {:?}",
                forbidden,
                lines
            );
        }
    }

    // =========================================================================
    // 6. Additional Adversarial Edge Cases: Concurrency, Unicode, Edge Paths
    // =========================================================================

    #[test]
    fn challenge_empty_and_dot_path_handling() {
        let dir = unique_challenger_dir("edge_empty_dot");
        let scratch = ScratchDir::create(&dir).unwrap();

        // 1. remove_child_file with "" or "." must reject with PathOutsideScratch (cannot delete root)
        assert!(matches!(
            scratch.remove_child_file(""),
            Err(SafetyError::PathOutsideScratch(_))
        ));
        assert!(matches!(
            scratch.remove_child_file("."),
            Err(SafetyError::PathOutsideScratch(_))
        ));

        // 2. create_child_file with "" or "." tries to create a file at directory root, which must safely error (IO error: directory)
        assert!(scratch.create_child_file("").is_err());
        assert!(scratch.create_child_file(".").is_err());

        // 3. create_child_dir with "" or "." resolves to scratch root and is an idempotent no-op
        let d1 = scratch.create_child_dir("").unwrap();
        assert_eq!(&d1, scratch.root());
        let d2 = scratch.create_child_dir(".").unwrap();
        assert_eq!(&d2, scratch.root());

        scratch.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_unicode_and_complex_subpaths() {
        let dir = unique_challenger_dir("unicode_complex");
        let scratch = ScratchDir::create(&dir).unwrap();

        // Unicode paths with Cyrillic, emoji, and spaces
        let complex_paths = [
            "кириллица/таблица.db",
            "🚀_rocket/level_0.wal",
            "spaced folder name/sub spaced/file 123.dat",
            "./nested/./dot_folder/./file.txt",
        ];

        for path in complex_paths {
            let mut file = scratch
                .create_child_file(path)
                .expect("valid complex path must succeed");
            file.write_all(b"complex path content").unwrap();
            drop(file);

            let resolved = scratch.resolve_and_validate(path).unwrap();
            assert!(resolved.starts_with(scratch.root()));
            assert!(resolved.exists());

            // Cleanup the file
            scratch.remove_child_file(path).unwrap();
            assert!(!resolved.exists());
        }

        scratch.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_concurrent_scratch_dir_usage() {
        use std::sync::Arc;
        use std::thread;

        let dir = unique_challenger_dir("concurrency_stress");
        let scratch = Arc::new(
            ScratchDir::create(&dir)
                .unwrap()
                .with_quota(10 * 1024 * 1024),
        );

        let mut handles = Vec::new();
        let thread_count = 8;
        let ops_per_thread = 20;

        for t in 0..thread_count {
            let scratch_clone = Arc::clone(&scratch);
            handles.push(thread::spawn(move || {
                for i in 0..ops_per_thread {
                    let filename = format!("thread_{}/file_{}.dat", t, i);
                    let mut f = scratch_clone
                        .create_child_file(&filename)
                        .expect("concurrent child file create");
                    f.write_all(format!("thread {} payload {}", t, i).as_bytes())
                        .expect("write payload");
                    drop(f);

                    // Read and verify
                    let resolved = scratch_clone
                        .resolve_and_validate(&filename)
                        .expect("resolve concurrent file");
                    assert!(resolved.exists());

                    // Remove file
                    scratch_clone
                        .remove_child_file(&filename)
                        .expect("concurrent child file remove");
                }
            }));
        }

        for h in handles {
            h.join().expect("thread join must succeed without panic");
        }

        // Clean up
        let scratch_inner = Arc::try_unwrap(scratch).expect("all threads done");
        scratch_inner.destroy_and_cleanup().unwrap();
    }

    #[test]
    fn challenge_symlink_escape_detection() {
        let scratch_dir = unique_challenger_dir("symlink_scratch");
        let outside_dir = unique_challenger_dir("symlink_outside");

        fs::create_dir_all(&outside_dir).unwrap();
        let secret_file = outside_dir.join("secret_external.txt");
        fs::write(&secret_file, b"SENSITIVE_OUTSIDE_DATA").unwrap();

        let scratch = ScratchDir::create(&scratch_dir).unwrap();

        // Attempt to create a symlink inside scratch pointing outside
        let link_path = scratch.root().join("symlink_outside");

        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_dir(&outside_dir, &link_path).is_ok();
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink_dir(&outside_dir, &link_path).is_ok();

        if symlink_created {
            // Now try to resolve through the symlink to read/write outside
            let escape_attempt =
                scratch.resolve_and_validate("symlink_outside/secret_external.txt");
            match escape_attempt {
                Err(SafetyError::PathOutsideScratch(p)) => {
                    // Successfully detected and blocked!
                    assert!(p.ends_with("secret_external.txt"));
                }
                Err(SafetyError::MissingSentinel(_)) => {}
                other => panic!(
                    "Symlink escape was NOT blocked by PathOutsideScratch! Got: {:?}",
                    other
                ),
            }

            // Also test creating a child file through the symlink
            let create_attempt = scratch.create_child_file("symlink_outside/evil.txt");
            assert!(matches!(
                create_attempt,
                Err(SafetyError::PathOutsideScratch(_))
            ));
        }

        // Clean up
        let _ = fs::remove_file(&secret_file);
        let _ = fs::remove_dir_all(&outside_dir);
        let _ = scratch.destroy_and_cleanup();
    }
}
