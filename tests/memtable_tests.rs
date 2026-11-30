use std::ops::Bound;

use stratum_lsm::error::StorageError;
use stratum_lsm::memtable::{
    Memtable, ValueKind, ESTIMATED_ENTRY_OVERHEAD, MAX_KEY_SIZE, MAX_VALUE_SIZE,
};

#[test]
fn test_memtable_empty() {
    let m = Memtable::new();
    assert!(m.is_empty());
    assert_eq!(m.len(), 0);
    assert_eq!(m.raw_data_size(), 0);
    assert_eq!(m.estimated_memory_size(), 0);
    assert_eq!(m.get(b"missing"), None);
    assert_eq!(m.get_entry(b"missing"), None);
    assert_eq!(m.scan(..).count(), 0);
    assert!(!m.is_flush_ready());
}

#[test]
fn test_memtable_basic_put_get() {
    let mut m = Memtable::new();
    m.put_slice(b"k1", b"v1").expect("put must succeed");

    assert!(!m.is_empty());
    assert_eq!(m.len(), 1);
    assert_eq!(m.get(b"k1"), Some(b"v1".as_slice()));
    assert_eq!(m.get(b"k2"), None);

    let raw = 2 + 2;
    let est = raw + ESTIMATED_ENTRY_OVERHEAD;
    assert_eq!(m.raw_data_size(), raw);
    assert_eq!(m.estimated_memory_size(), est);
}

#[test]
fn test_memtable_overwrite() {
    let mut m = Memtable::new();
    m.put_slice(b"user_100", b"alice")
        .expect("initial put succeeds");
    assert_eq!(m.get(b"user_100"), Some(b"alice".as_slice()));
    assert_eq!(m.len(), 1);

    let old_raw = 8 + 5;
    assert_eq!(m.raw_data_size(), old_raw);

    // Overwrite with longer value
    m.put_slice(b"user_100", b"alice_updated_profile")
        .expect("overwrite put succeeds");
    assert_eq!(
        m.get(b"user_100"),
        Some(b"alice_updated_profile".as_slice())
    );
    assert_eq!(m.len(), 1);

    let new_raw = 8 + 21;
    let new_est = new_raw + ESTIMATED_ENTRY_OVERHEAD;
    assert_eq!(m.raw_data_size(), new_raw);
    assert_eq!(m.estimated_memory_size(), new_est);

    // Overwrite with shorter value
    m.put_slice(b"user_100", b"al")
        .expect("short overwrite put succeeds");
    assert_eq!(m.get(b"user_100"), Some(b"al".as_slice()));
    assert_eq!(m.len(), 1);
    assert_eq!(m.raw_data_size(), 8 + 2);
    assert_eq!(m.estimated_memory_size(), 8 + 2 + ESTIMATED_ENTRY_OVERHEAD);
}

#[test]
fn test_memtable_tombstone_shadowing() {
    let mut m = Memtable::new();
    m.put_slice(b"session_abc", b"active_jwt_token")
        .expect("put succeeds");
    assert_eq!(m.get(b"session_abc"), Some(b"active_jwt_token".as_slice()));

    // Delete should insert tombstone and shadow value
    m.delete_slice(b"session_abc").expect("delete succeeds");
    assert_eq!(m.get(b"session_abc"), None);
    assert_eq!(m.len(), 1);

    let entry = m
        .get_entry(b"session_abc")
        .expect("tombstone entry must be present");
    assert!(entry.is_tombstone());
    assert_eq!(entry.value(), None);

    // Scan must not yield the tombstoned key
    let scan_results: Vec<_> = m.scan(..).collect();
    assert!(scan_results.is_empty());

    // Raw size should reflect only key bytes, estimated reflects key + overhead
    assert_eq!(m.raw_data_size(), 11);
    assert_eq!(m.estimated_memory_size(), 11 + ESTIMATED_ENTRY_OVERHEAD);
}

#[test]
fn test_memtable_reinsert_after_delete() {
    let mut m = Memtable::new();
    m.put_slice(b"resurrect", b"v1").expect("first put");
    assert_eq!(m.get(b"resurrect"), Some(b"v1".as_slice()));

    m.delete_slice(b"resurrect").expect("delete");
    assert_eq!(m.get(b"resurrect"), None);

    // Resurrect key
    m.put_slice(b"resurrect", b"v2").expect("resurrect put");
    assert_eq!(m.get(b"resurrect"), Some(b"v2".as_slice()));

    let scan_items: Vec<_> = m.scan(..).collect();
    assert_eq!(scan_items.len(), 1);
    assert_eq!(scan_items[0], (b"resurrect".as_slice(), b"v2".as_slice()));
}

#[test]
fn test_memtable_delete_unseen_key() {
    let mut m = Memtable::new();
    m.delete_slice(b"never_seen").expect("delete of unseen key");

    assert_eq!(m.len(), 1);
    assert_eq!(m.get(b"never_seen"), None);

    let entry = m.get_entry(b"never_seen").expect("entry must exist");
    assert!(entry.is_tombstone());
    assert_eq!(m.raw_data_size(), 10);
    assert_eq!(m.estimated_memory_size(), 10 + ESTIMATED_ENTRY_OVERHEAD);

    assert_eq!(m.scan(..).count(), 0);
}

#[test]
fn test_memtable_sorted_scan_order() {
    let mut m = Memtable::new();
    let keys = vec![
        b"cherry".to_vec(),
        b"apple".to_vec(),
        b"elderberry".to_vec(),
        b"banana".to_vec(),
        b"date".to_vec(),
    ];

    for (i, k) in keys.into_iter().enumerate() {
        m.put(k, format!("val_{}", i).into_bytes())
            .expect("put succeeds");
    }

    let scan_keys: Vec<&[u8]> = m.scan(..).map(|(k, _)| k).collect();
    assert_eq!(
        scan_keys,
        vec![
            b"apple".as_slice(),
            b"banana".as_slice(),
            b"cherry".as_slice(),
            b"date".as_slice(),
            b"elderberry".as_slice(),
        ]
    );
}

#[test]
fn test_memtable_bounded_range_scan() {
    let mut m = Memtable::new();
    m.put_slice(b"k10", b"v10").unwrap();
    m.put_slice(b"k20", b"v20").unwrap();
    m.put_slice(b"k30", b"v30").unwrap();
    m.put_slice(b"k40", b"v40").unwrap();
    m.put_slice(b"k50", b"v50").unwrap();

    // Half-open range [k20, k40)
    let half_open: Vec<&[u8]> = m
        .scan_range(b"k20", b"k40")
        .map(|(k, _)| k)
        .collect();
    assert_eq!(half_open, vec![b"k20".as_slice(), b"k30".as_slice()]);

    // Range from [k30, ...)
    let from_k30: Vec<&[u8]> = m.scan_from(b"k30").map(|(k, _)| k).collect();
    assert_eq!(
        from_k30,
        vec![b"k30".as_slice(), b"k40".as_slice(), b"k50".as_slice()]
    );

    // Range to [..., k30)
    let to_k30: Vec<&[u8]> = m.scan_to(b"k30").map(|(k, _)| k).collect();
    assert_eq!(to_k30, vec![b"k10".as_slice(), b"k20".as_slice()]);

    // Inclusive range [k20, k40]
    let inclusive: Vec<&[u8]> = m
        .scan((
            Bound::Included(&b"k20"[..]),
            Bound::Included(&b"k40"[..]),
        ))
        .map(|(k, _)| k)
        .collect();
    assert_eq!(
        inclusive,
        vec![b"k20".as_slice(), b"k30".as_slice(), b"k40".as_slice()]
    );
}

#[test]
fn test_memtable_scan_skips_tombstones() {
    let mut m = Memtable::new();
    m.put_slice(b"a", b"val_a").unwrap();
    m.put_slice(b"b", b"val_b").unwrap();
    m.put_slice(b"c", b"val_c").unwrap();
    m.put_slice(b"d", b"val_d").unwrap();

    m.delete_slice(b"b").unwrap();
    m.delete_slice(b"d").unwrap();

    let items: Vec<(&[u8], &[u8])> = m.scan(..).collect();
    assert_eq!(
        items,
        vec![
            (b"a".as_slice(), b"val_a".as_slice()),
            (b"c".as_slice(), b"val_c".as_slice()),
        ]
    );
}

#[test]
fn test_memtable_reverse_scan() {
    let mut m = Memtable::new();
    m.put_slice(b"1", b"one").unwrap();
    m.put_slice(b"2", b"two").unwrap();
    m.put_slice(b"3", b"three").unwrap();

    let rev_keys: Vec<&[u8]> = m.scan(..).rev().map(|(k, _)| k).collect();
    assert_eq!(
        rev_keys,
        vec![b"3".as_slice(), b"2".as_slice(), b"1".as_slice()]
    );

    // Double ended next and next_back meeting in middle
    let mut iter = m.scan(..);
    assert_eq!(iter.next().unwrap().0, b"1".as_slice());
    assert_eq!(iter.next_back().unwrap().0, b"3".as_slice());
    assert_eq!(iter.next().unwrap().0, b"2".as_slice());
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next_back(), None);
}

#[test]
fn test_memtable_scan_no_duplicates() {
    let mut m = Memtable::new();
    for i in 0..50 {
        m.put_slice(b"repeat_key", format!("payload_{}", i).as_bytes())
            .unwrap();
    }

    assert_eq!(m.len(), 1);
    let items: Vec<(&[u8], &[u8])> = m.scan(..).collect();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0],
        (b"repeat_key".as_slice(), b"payload_49".as_slice())
    );
}

#[test]
fn test_memtable_empty_key() {
    let mut m = Memtable::new();
    m.put_slice(b"", b"empty_key_payload").unwrap();
    assert_eq!(m.get(b""), Some(b"empty_key_payload".as_slice()));
    assert_eq!(m.len(), 1);

    m.put_slice(b"a", b"a_val").unwrap();
    let keys: Vec<&[u8]> = m.scan(..).map(|(k, _)| k).collect();
    assert_eq!(keys, vec![b"".as_slice(), b"a".as_slice()]);
}

#[test]
fn test_memtable_key_size_limit() {
    let mut m = Memtable::new();
    let valid_key = vec![b'k'; MAX_KEY_SIZE];
    assert!(m.put(valid_key, vec![1, 2, 3]).is_ok());

    let invalid_key = vec![b'x'; MAX_KEY_SIZE + 1];
    let err = m
        .put(invalid_key.clone(), vec![1, 2, 3])
        .expect_err("key > 1024 must fail");
    match err {
        StorageError::KeyTooLarge { size, limit } => {
            assert_eq!(size, MAX_KEY_SIZE + 1);
            assert_eq!(limit, MAX_KEY_SIZE);
        }
        other => panic!("Unexpected error: {:?}", other),
    }

    let del_err = m
        .delete(invalid_key)
        .expect_err("delete with key > 1024 must fail");
    match del_err {
        StorageError::KeyTooLarge { size, limit } => {
            assert_eq!(size, MAX_KEY_SIZE + 1);
            assert_eq!(limit, MAX_KEY_SIZE);
        }
        other => panic!("Unexpected error: {:?}", other),
    }
}

#[test]
fn test_memtable_value_size_limit() {
    let mut m = Memtable::new();
    let valid_val = vec![b'v'; MAX_VALUE_SIZE];
    assert!(m.put(b"big_val".to_vec(), valid_val).is_ok());

    let invalid_val = vec![b'v'; MAX_VALUE_SIZE + 1];
    let err = m
        .put(b"too_big".to_vec(), invalid_val)
        .expect_err("value > 1 MiB must fail");
    match err {
        StorageError::ValueTooLarge { size, limit } => {
            assert_eq!(size, MAX_VALUE_SIZE + 1);
            assert_eq!(limit, MAX_VALUE_SIZE);
        }
        other => panic!("Unexpected error: {:?}", other),
    }
}

#[test]
fn test_memtable_empty_range() {
    let mut m = Memtable::new();
    m.put_slice(b"k1", b"v1").unwrap();
    m.put_slice(b"k2", b"v2").unwrap();

    // Range where start > end
    let empty_items: Vec<_> = m
        .scan((
            Bound::Excluded(&b"z"[..]),
            Bound::Included(&b"a"[..]),
        ))
        .collect();
    assert!(empty_items.is_empty());

    // Range outside all keys
    let non_matching: Vec<_> = m.scan_range(b"x1", b"x9").collect();
    assert!(non_matching.is_empty());
}

#[test]
fn test_memtable_flush_threshold() {
    let mut m = Memtable::with_flush_threshold(500);
    assert!(!m.is_flush_ready());

    let mut i = 0;
    while !m.is_flush_ready() {
        let key = format!("key_{:04}", i).into_bytes();
        let val = format!("val_{:04}", i).into_bytes();
        m.put(key, val).unwrap();
        i += 1;
    }

    assert!(m.is_flush_ready());
    assert!(m.estimated_memory_size() >= 500);
    assert!(i > 0);
}

#[test]
fn test_memtable_binary_transparency() {
    let mut m = Memtable::new();
    let binary_key = vec![0x00, 0xFF, 0x7F, 0x80, 0x01, 0x00];
    let binary_val = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xCA, 0xFE];

    m.put(binary_key.clone(), binary_val.clone()).unwrap();
    assert_eq!(m.get(&binary_key), Some(binary_val.as_slice()));

    let scan_res: Vec<_> = m.scan(..).collect();
    assert_eq!(scan_res.len(), 1);
    assert_eq!(scan_res[0].0, binary_key.as_slice());
    assert_eq!(scan_res[0].1, binary_val.as_slice());
}

#[test]
fn test_memtable_iter_entries_for_flush() {
    let mut m = Memtable::new();
    m.put_slice(b"k1", b"v1").unwrap();
    m.delete_slice(b"k2").unwrap();
    m.put_slice(b"k3", b"v3").unwrap();

    let entries: Vec<(&[u8], &stratum_lsm::memtable::MemtableEntry)> =
        m.iter_entries().collect();

    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].0, b"k1".as_slice());
    assert_eq!(entries[0].1.kind, ValueKind::Put(b"v1".to_vec()));
    assert_eq!(entries[0].1.seq, 1);

    assert_eq!(entries[1].0, b"k2".as_slice());
    assert_eq!(entries[1].1.kind, ValueKind::Tombstone);
    assert_eq!(entries[1].1.seq, 2);

    assert_eq!(entries[2].0, b"k3".as_slice());
    assert_eq!(entries[2].1.kind, ValueKind::Put(b"v3".to_vec()));
    assert_eq!(entries[2].1.seq, 3);
}
