use std::collections::BTreeMap;
use std::ops::Bound;

use stratum_lsm::error::StorageError;
use stratum_lsm::memtable::{Memtable, ESTIMATED_ENTRY_OVERHEAD, MAX_KEY_SIZE, MAX_VALUE_SIZE};
use stratum_lsm::oracle::XorShift64;

// 1. Comprehensive fuzzing against an independent reference oracle.
// Runs 20,000 operations (puts, deletes, overwrites, point gets, range scans)
// and verifies exact correspondence with BTreeMap<Vec<u8>, Option<Vec<u8>>>.
#[test]
fn test_adversarial_oracle_fuzzing() {
    let mut rng = XorShift64::new(0x20261104);
    let mut memtable = Memtable::new();
    let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

    // Pool of keys to force collisions, overwrites, and deletes
    let key_pool_size = 200;
    let mut key_pool: Vec<Vec<u8>> = Vec::with_capacity(key_pool_size);
    for _ in 0..key_pool_size {
        let len = rng.next_usize(32) + 1; // 1..32 bytes
        key_pool.push(rng.gen_bytes(len));
    }

    let iterations = 20_000;
    for op_idx in 0..iterations {
        let op_type = rng.next_usize(100);

        if op_type < 45 {
            // PUT (45% probability)
            let key = if rng.next_usize(10) < 8 {
                // 80% pick from existing key pool (triggers overwrites & re-insertions)
                key_pool[rng.next_usize(key_pool.len())].clone()
            } else {
                // 20% generate fresh random key
                let len = rng.next_usize(48) + 1;
                rng.gen_bytes(len)
            };

            let val_len = rng.next_usize(256);
            let val = rng.gen_bytes(val_len);

            memtable
                .put(key.clone(), val.clone())
                .expect("valid put must succeed");
            oracle.insert(key.clone(), Some(val.clone()));

            // Point query immediate assertion
            assert_eq!(memtable.get(&key), Some(val.as_slice()));
        } else if op_type < 70 {
            // DELETE (25% probability)
            let key = if rng.next_usize(10) < 8 && !key_pool.is_empty() {
                key_pool[rng.next_usize(key_pool.len())].clone()
            } else {
                let len = rng.next_usize(32) + 1;
                rng.gen_bytes(len)
            };

            memtable
                .delete(key.clone())
                .expect("valid delete must succeed");
            oracle.insert(key.clone(), None);

            // Point query immediate assertion (must be None)
            assert_eq!(memtable.get(&key), None);
        } else if op_type < 85 {
            // GET verification (15% probability)
            let key = if rng.next_usize(10) < 8 && !key_pool.is_empty() {
                key_pool[rng.next_usize(key_pool.len())].clone()
            } else {
                rng.gen_bytes(16)
            };

            let expected = oracle.get(&key).and_then(|v| v.as_deref());
            let actual = memtable.get(&key);
            assert_eq!(
                actual, expected,
                "Point get mismatch at op {} for key {:?}",
                op_idx, key
            );
        } else {
            // RANGE SCAN verification (15% probability)
            let k1 = key_pool[rng.next_usize(key_pool.len())].clone();
            let k2 = key_pool[rng.next_usize(key_pool.len())].clone();

            let (start, end) = if k1 <= k2 { (k1, k2) } else { (k2, k1) };

            let actual_scan: Vec<(Vec<u8>, Vec<u8>)> = memtable
                .scan_range(&start, &end)
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect();

            let expected_scan: Vec<(Vec<u8>, Vec<u8>)> = oracle
                .range(start..end)
                .filter_map(|(k, v)| v.as_ref().map(|val| (k.clone(), val.clone())))
                .collect();

            assert_eq!(
                actual_scan, expected_scan,
                "Range scan mismatch in half-open interval"
            );

            // Assert strict sorted order and no duplicates
            for window in actual_scan.windows(2) {
                assert!(
                    window[0].0 < window[1].0,
                    "Scan yielded non-strictly-increasing keys: {:?} >= {:?}",
                    window[0].0,
                    window[1].0
                );
            }
        }

        // Periodic structural invariant assertion (every 1000 ops)
        if op_idx % 1000 == 0 {
            assert_eq!(
                memtable.len(),
                oracle.len(),
                "Total entries mismatch at op {}",
                op_idx
            );

            let mut expected_raw = 0usize;
            let mut expected_live_count = 0usize;
            for (k, v) in &oracle {
                expected_raw += k.len();
                if let Some(val) = v {
                    expected_raw += val.len();
                    expected_live_count += 1;
                }
            }
            let expected_est = expected_raw + oracle.len() * ESTIMATED_ENTRY_OVERHEAD;

            assert_eq!(
                memtable.raw_data_size(),
                expected_raw,
                "Raw data size accounting drift at op {}",
                op_idx
            );
            assert_eq!(
                memtable.estimated_memory_size(),
                expected_est,
                "Estimated memory size accounting drift at op {}",
                op_idx
            );

            // Verify full range scan matches all live keys
            let full_scan_count = memtable.scan(..).count();
            assert_eq!(
                full_scan_count, expected_live_count,
                "Full scan live count mismatch at op {}",
                op_idx
            );
        }
    }
}

// 2. Extreme boundary condition tests.
// Tests 0-byte keys, 1024-byte keys, 1 MiB values, single-byte keys, and rejection limits.
#[test]
fn test_adversarial_boundary_conditions() {
    let mut memtable = Memtable::new();

    // 0-byte key (empty key)
    memtable
        .put_slice(b"", b"empty_key")
        .expect("empty key is valid");
    assert_eq!(memtable.get(b""), Some(b"empty_key".as_slice()));
    assert_eq!(memtable.len(), 1);

    // 0-byte value (empty value)
    memtable
        .put_slice(b"empty_val_key", b"")
        .expect("empty value is valid");
    assert_eq!(memtable.get(b"empty_val_key"), Some(b"".as_slice()));

    // Both key and value 0-bytes
    memtable
        .put_slice(b"", b"")
        .expect("empty key and empty value is valid");
    assert_eq!(memtable.get(b""), Some(b"".as_slice()));

    // 1024-byte key (exact maximum key size)
    let max_key = vec![0xAA; MAX_KEY_SIZE];
    memtable
        .put(max_key.clone(), b"max_key_payload".to_vec())
        .expect("1024-byte key must succeed");
    assert_eq!(memtable.get(&max_key), Some(b"max_key_payload".as_slice()));

    // Delete with 1024-byte key
    memtable
        .delete(max_key.clone())
        .expect("delete 1024-byte key must succeed");
    assert_eq!(memtable.get(&max_key), None);

    // 1 MiB value (exact maximum value size)
    let max_val = vec![0x55; MAX_VALUE_SIZE];
    memtable
        .put(b"max_val_key".to_vec(), max_val.clone())
        .expect("1 MiB value must succeed");
    assert_eq!(memtable.get(b"max_val_key"), Some(max_val.as_slice()));

    // Single byte keys across full u8 spectrum (0..=255)
    for b in 0u8..=255 {
        memtable
            .put(vec![b], vec![b.wrapping_mul(3)])
            .expect("single-byte key must succeed");
    }

    // Assert strictly sorted ordering across full byte range
    let byte_keys: Vec<u8> = memtable
        .scan((Bound::Included(&[0x00][..]), Bound::Included(&[0xFF][..])))
        .filter(|(k, _)| k.len() == 1)
        .map(|(k, _)| k[0])
        .collect();
    let expected_bytes: Vec<u8> = (0u8..=255).collect();
    assert_eq!(byte_keys, expected_bytes);
}

// 3. Size limit rejection tests (1025-byte keys, 1048577-byte values).
// Verifies strict rejection without state corruption or sequence number corruption.
#[test]
fn test_adversarial_rejection_limits() {
    let mut memtable = Memtable::new();

    // 1025-byte key on put
    let oversize_key = vec![0xFF; MAX_KEY_SIZE + 1];
    let put_err = memtable
        .put(oversize_key.clone(), b"valid_val".to_vec())
        .expect_err("1025-byte key on put must be rejected");
    match put_err {
        StorageError::KeyTooLarge { size, limit } => {
            assert_eq!(size, 1025);
            assert_eq!(limit, MAX_KEY_SIZE);
        }
        other => panic!("Unexpected error on oversize key put: {:?}", other),
    }

    // 1025-byte key on delete
    let del_err = memtable
        .delete(oversize_key.clone())
        .expect_err("1025-byte key on delete must be rejected");
    match del_err {
        StorageError::KeyTooLarge { size, limit } => {
            assert_eq!(size, 1025);
            assert_eq!(limit, MAX_KEY_SIZE);
        }
        other => panic!("Unexpected error on oversize key delete: {:?}", other),
    }

    // 1048577-byte value on put
    let oversize_val = vec![0x01; MAX_VALUE_SIZE + 1];
    let val_err = memtable
        .put(b"valid_key".to_vec(), oversize_val)
        .expect_err("1048577-byte value on put must be rejected");
    match val_err {
        StorageError::ValueTooLarge { size, limit } => {
            assert_eq!(size, MAX_VALUE_SIZE + 1);
            assert_eq!(limit, MAX_VALUE_SIZE);
        }
        other => panic!("Unexpected error on oversize val put: {:?}", other),
    }

    // Verify memtable remained completely clean
    assert_eq!(memtable.len(), 0);
    assert_eq!(memtable.raw_data_size(), 0);
    assert_eq!(memtable.estimated_memory_size(), 0);
    assert_eq!(memtable.next_seq(), 1);
}

// 4. Inverted, degenerate, and malformed range bounds.
// Asserts that no combination of inverted bounds triggers standard library panics.
#[test]
fn test_adversarial_inverted_and_degenerate_ranges() {
    let mut memtable = Memtable::new();
    memtable.put_slice(b"alpha", b"1").unwrap();
    memtable.put_slice(b"beta", b"2").unwrap();
    memtable.put_slice(b"gamma", b"3").unwrap();

    let high = b"zeta".as_slice();
    let low = b"alpha".as_slice();
    let mid = b"beta".as_slice();

    // Inverted [Included(high), Included(low)]
    let count = memtable
        .scan((Bound::Included(high), Bound::Included(low)))
        .count();
    assert_eq!(count, 0);

    // Inverted [Included(high), Excluded(low)]
    let count = memtable
        .scan((Bound::Included(high), Bound::Excluded(low)))
        .count();
    assert_eq!(count, 0);

    // Inverted [Excluded(high), Included(low)]
    let count = memtable
        .scan((Bound::Excluded(high), Bound::Included(low)))
        .count();
    assert_eq!(count, 0);

    // Inverted [Excluded(high), Excluded(low)]
    let count = memtable
        .scan((Bound::Excluded(high), Bound::Excluded(low)))
        .count();
    assert_eq!(count, 0);

    // Degenerate [Included(mid), Excluded(mid)] (empty set [mid, mid))
    let count = memtable
        .scan((Bound::Included(mid), Bound::Excluded(mid)))
        .count();
    assert_eq!(count, 0);

    // Degenerate [Excluded(mid), Included(mid)] (empty set (mid, mid])
    let count = memtable
        .scan((Bound::Excluded(mid), Bound::Included(mid)))
        .count();
    assert_eq!(count, 0);

    // Degenerate [Excluded(mid), Excluded(mid)] (empty set (mid, mid))
    let count = memtable
        .scan((Bound::Excluded(mid), Bound::Excluded(mid)))
        .count();
    assert_eq!(count, 0);

    // Valid singleton [Included(mid), Included(mid)]
    let items: Vec<(&[u8], &[u8])> = memtable
        .scan((Bound::Included(mid), Bound::Included(mid)))
        .collect();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0], (mid, b"2".as_slice()));

    // Excluded start, unbounded end (mid..)
    let items: Vec<(&[u8], &[u8])> = memtable
        .scan((Bound::Excluded(mid), Bound::Unbounded))
        .collect();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0], (b"gamma".as_slice(), b"3".as_slice()));

    // Unbounded start, excluded end (..mid)
    let items: Vec<(&[u8], &[u8])> = memtable
        .scan((Bound::Unbounded, Bound::Excluded(mid)))
        .collect();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0], (b"alpha".as_slice(), b"1".as_slice()));
}

// 5. Double-ended iterator adversarial interleaving.
// Alternates between next() and next_back() under random scheduling to prove
// that tombstones are seamlessly filtered in both directions and meeting in the middle is exact.
#[test]
fn test_adversarial_double_ended_interleaving() {
    let mut rng = XorShift64::new(0x1337c0de);
    let mut memtable = Memtable::new();
    let num_keys = 300;

    let mut live_keys: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    for i in 0..num_keys {
        let key = format!("k_{:04}", i).into_bytes();
        let val = format!("v_{:04}", i).into_bytes();
        memtable.put(key.clone(), val.clone()).unwrap();
        live_keys.insert(key, val);
    }

    // Delete half the keys randomly to riddle the tree with tombstones
    for i in (0..num_keys).step_by(2) {
        let key = format!("k_{:04}", i).into_bytes();
        memtable.delete(key.clone()).unwrap();
        live_keys.remove(&key);
    }

    let mut scan_iter = memtable.scan(..);
    let mut front_collected = Vec::new();
    let mut back_collected = Vec::new();

    loop {
        if rng.next_usize(2) == 0 {
            // Front step
            if let Some(item) = scan_iter.next() {
                front_collected.push((item.0.to_vec(), item.1.to_vec()));
            } else {
                // Drain remainder from back
                for item in scan_iter.by_ref().rev() {
                    back_collected.push((item.0.to_vec(), item.1.to_vec()));
                }
                break;
            }
        } else {
            // Back step
            if let Some(item) = scan_iter.next_back() {
                back_collected.push((item.0.to_vec(), item.1.to_vec()));
            } else {
                // Drain remainder from front
                for item in scan_iter.by_ref() {
                    front_collected.push((item.0.to_vec(), item.1.to_vec()));
                }
                break;
            }
        }
    }

    // Both iterators must now be exhausted
    assert_eq!(scan_iter.next(), None);
    assert_eq!(scan_iter.next_back(), None);

    // Reverse the back_collected items and concatenate
    back_collected.reverse();
    front_collected.extend(back_collected);

    let expected_items: Vec<(Vec<u8>, Vec<u8>)> = live_keys.into_iter().collect();
    assert_eq!(front_collected, expected_items);
}

// 6. Tombstone shadowing and resurrection cycles.
// Puts, deletes, overwrites, double-deletes, and resurrects across multi-cycle sequences.
#[test]
fn test_adversarial_tombstone_cycles() {
    let mut memtable = Memtable::new();
    let key = b"adversarial_target".to_vec();

    // Cycle 1: Put
    memtable.put(key.clone(), b"val1".to_vec()).unwrap();
    assert_eq!(memtable.get(&key), Some(b"val1".as_slice()));
    assert_eq!(memtable.scan(..).count(), 1);

    // Cycle 2: Delete
    memtable.delete(key.clone()).unwrap();
    assert_eq!(memtable.get(&key), None);
    assert_eq!(memtable.scan(..).count(), 0);

    // Cycle 3: Double delete
    memtable.delete(key.clone()).unwrap();
    assert_eq!(memtable.get(&key), None);
    assert_eq!(memtable.scan(..).count(), 0);
    assert_eq!(memtable.len(), 1);

    // Cycle 4: Resurrect with longer value
    memtable
        .put(key.clone(), b"val_resurrected_longer".to_vec())
        .unwrap();
    assert_eq!(
        memtable.get(&key),
        Some(b"val_resurrected_longer".as_slice())
    );
    assert_eq!(memtable.scan(..).count(), 1);

    // Cycle 5: Overwrite resurrected value with shorter value
    memtable.put(key.clone(), b"v2".to_vec()).unwrap();
    assert_eq!(memtable.get(&key), Some(b"v2".as_slice()));
    assert_eq!(memtable.scan(..).count(), 1);

    // Cycle 6: Delete again
    memtable.delete(key.clone()).unwrap();
    assert_eq!(memtable.get(&key), None);
    assert_eq!(memtable.scan(..).count(), 0);
}

// 7. Sequence number monotonicity and caller-assigned sequence handling.
#[test]
fn test_adversarial_sequence_monotonicity() {
    let mut memtable = Memtable::new();
    assert_eq!(memtable.next_seq(), 1);

    memtable.put_slice(b"k1", b"v1").unwrap();
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 1);
    assert_eq!(memtable.next_seq(), 2);

    memtable.delete_slice(b"k1").unwrap();
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 2);
    assert_eq!(memtable.next_seq(), 3);

    // Put with explicit sequence jump forward (e.g., WAL replay seq 100)
    memtable
        .put_with_seq(b"k2".to_vec(), b"v2".to_vec(), 100)
        .unwrap();
    assert_eq!(memtable.get_entry(b"k2").unwrap().seq(), 100);
    assert_eq!(memtable.next_seq(), 101);

    // Put with explicit sequence behind next_seq (e.g. out-of-order historical replay)
    memtable
        .put_with_seq(b"k3".to_vec(), b"v3".to_vec(), 50)
        .unwrap();
    assert_eq!(memtable.get_entry(b"k3").unwrap().seq(), 50);
    // next_seq should NOT regress
    assert_eq!(memtable.next_seq(), 101);
}

// 8. Stale sequence numbers cannot clobber newer entries.
// Verifies Put over Put, Delete over Put, Put over Delete, and Delete over Delete.
#[test]
fn test_adversarial_stale_sequence_ignored() {
    let mut memtable = Memtable::new();

    // 1. Put over Put: insert key at seq 10, then attempt put at seq 5
    memtable
        .put_with_seq(b"k1".to_vec(), b"newer_val".to_vec(), 10)
        .unwrap();
    assert_eq!(memtable.get(b"k1"), Some(b"newer_val".as_slice()));
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 10);
    assert_eq!(memtable.next_seq(), 11);

    // Stale put at seq 5 (seq < existing.seq)
    memtable
        .put_with_seq(b"k1".to_vec(), b"stale_val".to_vec(), 5)
        .unwrap();
    assert_eq!(memtable.get(b"k1"), Some(b"newer_val".as_slice()));
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 10);
    assert_eq!(memtable.next_seq(), 11);

    // 2. Delete over Put: key exists at seq 10, attempt delete at seq 5
    memtable.delete_with_seq(b"k1".to_vec(), 5).unwrap();
    assert_eq!(memtable.get(b"k1"), Some(b"newer_val".as_slice()));
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 10);
    assert_eq!(memtable.next_seq(), 11);

    // 3. Put over Delete: delete key at seq 20 (tombstone), attempt put at seq 15
    memtable.delete_with_seq(b"k1".to_vec(), 20).unwrap();
    assert_eq!(memtable.get(b"k1"), None);
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 20);
    assert!(memtable.get_entry(b"k1").unwrap().is_tombstone());
    assert_eq!(memtable.next_seq(), 21);

    // Stale put at seq 15 should not resurrect the deleted key
    memtable
        .put_with_seq(b"k1".to_vec(), b"stale_resurrect".to_vec(), 15)
        .unwrap();
    assert_eq!(memtable.get(b"k1"), None);
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 20);
    assert!(memtable.get_entry(b"k1").unwrap().is_tombstone());
    assert_eq!(memtable.next_seq(), 21);

    // 4. Delete over Delete: attempt stale delete at seq 12
    memtable.delete_with_seq(b"k1".to_vec(), 12).unwrap();
    assert_eq!(memtable.get(b"k1"), None);
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 20);
    assert!(memtable.get_entry(b"k1").unwrap().is_tombstone());
    assert_eq!(memtable.next_seq(), 21);

    // 5. Valid newer update: put at seq 25 should succeed and overwrite tombstone
    memtable
        .put_with_seq(b"k1".to_vec(), b"latest_val".to_vec(), 25)
        .unwrap();
    assert_eq!(memtable.get(b"k1"), Some(b"latest_val".as_slice()));
    assert_eq!(memtable.get_entry(b"k1").unwrap().seq(), 25);
    assert_eq!(memtable.next_seq(), 26);
}

// 9. Verify sync_directory is exported from both safety module and crate root.
#[test]
fn test_sync_directory_export() {
    let temp_dir = std::env::temp_dir();
    assert!(stratum_lsm::sync_directory(&temp_dir).is_ok());
    assert!(stratum_lsm::safety::sync_directory(&temp_dir).is_ok());
}
