//! Comprehensive unit and adversarial tests for Phase 3 SSTable writer, reader,
//! block index, and per-block Castagnoli CRC32C verification.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use stratum_lsm::error::StorageError;
use stratum_lsm::memtable::{Memtable, MemtableEntry};
use stratum_lsm::safety::{ScratchDir, SENTINEL_FILE_NAME};
use stratum_lsm::sstable::{
    parse_sst_table_id, sst_file_name, sst_temp_file_name, SstableReader, SstableWriter,
    SSTABLE_FOOTER_SIZE,
};

static SST_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_sst_scratch(name: &str) -> (PathBuf, ScratchDir) {
    let id = SST_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "stratum_sst_test_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&p);
    let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
    (p, scratch)
}

#[test]
fn test_sstable_naming_and_id_parsing() {
    assert_eq!(sst_file_name(1), "000001.sst");
    assert_eq!(sst_file_name(42), "000042.sst");
    assert_eq!(sst_temp_file_name(7), "000007.sst.tmp");

    assert_eq!(parse_sst_table_id(&PathBuf::from("000001.sst")), Some(1));
    assert_eq!(
        parse_sst_table_id(&PathBuf::from("/tmp/db/000099.sst")),
        Some(99)
    );
    assert_eq!(parse_sst_table_id(&PathBuf::from("000001.sst.tmp")), None);
    assert_eq!(parse_sst_table_id(&PathBuf::from("000001.wal")), None);
}

#[test]
fn test_sstable_write_and_read_multi_block_with_tombstones() {
    let (dir, scratch) = unique_sst_scratch("multi_block");
    let mut memtable = Memtable::new();

    // Insert 400 keys so payload spans multiple 4 KiB blocks
    for i in 0..400u32 {
        let key = format!("user_key_{:05}", i).into_bytes();
        let val = format!("payload_value_for_key_{:05}_with_extra_padding_bytes", i).into_bytes();
        memtable.put(key, val).unwrap();
    }

    // Delete every 5th key so tombstones are persisted into the SSTable
    for i in (0..400u32).step_by(5) {
        let key = format!("user_key_{:05}", i).into_bytes();
        memtable.delete(key).unwrap();
    }

    let meta = SstableWriter::write_from_memtable(&memtable, 1, 0, &scratch)
        .expect("SSTable flush must succeed");

    assert_eq!(meta.table_id, 1);
    assert_eq!(meta.level, 0);
    assert_eq!(meta.entry_count, 400);
    assert_eq!(meta.min_seq, 2); // key 0 (seq 1) was overwritten by delete at seq 401
    assert_eq!(meta.max_seq, 480); // 400 puts + 80 deletes
    assert_eq!(meta.min_key, b"user_key_00000".to_vec());
    assert_eq!(meta.max_key, b"user_key_00399".to_vec());

    // Ensure temporary file was renamed away cleanly
    assert!(!scratch
        .resolve_and_validate("000001.sst.tmp")
        .unwrap()
        .exists());
    assert!(scratch.resolve_and_validate("000001.sst").unwrap().exists());

    let mut reader = SstableReader::open("000001.sst", &scratch).expect("open SSTable");
    assert_eq!(reader.file_size(), meta.file_size);
    assert_eq!(reader.footer().entry_count, 400);
    assert!(
        reader.index().len() >= 5,
        "Expected multiple 4 KiB blocks, got {}",
        reader.index().len()
    );

    // Verify block index intervals are strictly non-overlapping and sorted
    for pair in reader.index().windows(2) {
        assert!(pair[0].first_key <= pair[0].last_key);
        assert!(pair[0].last_key < pair[1].first_key);
    }

    // Point lookups for all 400 keys
    for i in 0..400u32 {
        let key = format!("user_key_{:05}", i).into_bytes();
        let entry = reader
            .get_entry(&key)
            .unwrap()
            .expect("entry must exist in SSTable");

        if i % 5 == 0 {
            assert!(entry.is_tombstone());
            assert_eq!(reader.get_value(&key).unwrap(), None);
        } else {
            let expected_val =
                format!("payload_value_for_key_{:05}_with_extra_padding_bytes", i).into_bytes();
            assert_eq!(entry.value(), Some(expected_val.as_slice()));
            assert_eq!(reader.get_value(&key).unwrap(), Some(expected_val));
        }
    }

    // Lookup missing keys: before first block, between blocks, and after last block
    assert_eq!(reader.get_entry(b"aaaa_before_all").unwrap(), None);
    assert_eq!(reader.get_entry(b"user_key_00150_missing").unwrap(), None);
    assert_eq!(reader.get_entry(b"zzzz_after_all").unwrap(), None);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_sstable_range_scan_and_block_pruning() {
    let (dir, scratch) = unique_sst_scratch("range_scan");
    let mut memtable = Memtable::new();

    for i in 0..200u32 {
        let key = format!("k_{:04}", i).into_bytes();
        let val = format!("v_{:04}", i).into_bytes();
        memtable.put(key, val).unwrap();
    }
    // Tombstone k_0055
    memtable.delete(b"k_0055".to_vec()).unwrap();

    // Use a small 256-byte block size to create many blocks
    let bloom_sample = b"sample_bloom_filter_bits";
    SstableWriter::write_from_memtable_with_block_size(
        &memtable,
        2,
        0,
        256,
        bloom_sample,
        &scratch,
    )
    .unwrap();

    let mut reader = SstableReader::open("000002.sst", &scratch).unwrap();
    assert_eq!(reader.bloom_bytes(), bloom_sample);
    assert!(reader.index().len() > 20);

    // Scan sub-range [k_0050, k_0060)
    let scanned = reader
        .scan_entries((
            Bound::Included(&b"k_0050"[..]),
            Bound::Excluded(&b"k_0060"[..]),
        ))
        .unwrap();
    assert_eq!(scanned.len(), 10);
    assert_eq!(scanned[0].0, b"k_0050");
    assert_eq!(scanned[9].0, b"k_0059");
    assert!(scanned[5].1.is_tombstone()); // k_0055 is tombstone

    // Inverted range returns empty Vec without panicking
    let empty_scan = reader
        .scan_entries((
            Bound::Included(&b"k_0100"[..]),
            Bound::Included(&b"k_0010"[..]),
        ))
        .unwrap();
    assert!(empty_scan.is_empty());

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_sstable_large_value_and_empty_table() {
    let (dir, scratch) = unique_sst_scratch("large_and_empty");

    // 1. Empty memtable flushed to SSTable
    let empty_mem = Memtable::new();
    let empty_meta = SstableWriter::write_from_memtable(&empty_mem, 10, 0, &scratch).unwrap();
    assert_eq!(empty_meta.entry_count, 0);
    assert_eq!(empty_meta.min_seq, 0);
    assert_eq!(empty_meta.max_seq, 0);

    let mut empty_reader = SstableReader::open("000010.sst", &scratch).unwrap();
    assert_eq!(empty_reader.index().len(), 0);
    assert_eq!(empty_reader.get_entry(b"any").unwrap(), None);
    assert!(empty_reader.iter_all_entries().unwrap().is_empty());

    // 2. Memtable with a 64 KiB value (exceeding 4 KiB block target)
    let mut large_mem = Memtable::new();
    let big_val = vec![0xAB; 64 * 1024];
    large_mem.put(b"big_key".to_vec(), big_val.clone()).unwrap();
    large_mem
        .put(b"small_key".to_vec(), b"tiny".to_vec())
        .unwrap();

    SstableWriter::write_from_memtable(&large_mem, 11, 0, &scratch).unwrap();
    let mut large_reader = SstableReader::open("000011.sst", &scratch).unwrap();
    assert_eq!(large_reader.get_value(b"big_key").unwrap(), Some(big_val));
    assert_eq!(
        large_reader.get_value(b"small_key").unwrap(),
        Some(b"tiny".to_vec())
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_sstable_per_block_and_footer_crc32c_corruption_detection() {
    let (dir, scratch) = unique_sst_scratch("crc_corruption");
    let mut memtable = Memtable::new();
    for i in 0..100u32 {
        let k = format!("key_{:04}", i).into_bytes();
        let v = vec![b'x'; 120];
        memtable.put(k, v).unwrap();
    }

    SstableWriter::write_from_memtable_with_block_size(&memtable, 1, 0, 512, b"bloom123", &scratch)
        .unwrap();

    let orig_path = scratch.resolve_and_validate("000001.sst").unwrap();
    let orig_bytes = fs::read(&orig_path).unwrap();

    // Case 1: Corrupt 1 bit in Data Block 0 (byte offset 10)
    {
        let mut corrupt = orig_bytes.clone();
        corrupt[10] ^= 0x01;
        let p = scratch.resolve_and_validate("000002.sst").unwrap();
        fs::write(&p, &corrupt).unwrap();

        // Opening succeeds because footer, bloom, and index blocks are intact!
        let mut reader = SstableReader::open("000002.sst", &scratch).unwrap();

        // Reading key_0000 (in block 0) must detect the Data Block 0 CRC mismatch!
        let err = reader.get_entry(b"key_0000").unwrap_err();
        assert!(matches!(err, StorageError::CrcMismatch { .. }));

        // Reading key_0099 (in the last block) must succeed because block 0 is not read!
        let last_entry = reader.get_entry(b"key_0099").unwrap();
        assert!(last_entry.is_some());
    }

    // Case 2: Corrupt 1 bit in the Index Block
    {
        let reader = SstableReader::open("000001.sst", &scratch).unwrap();
        let idx_offset = reader.footer().index_offset as usize;
        drop(reader);

        let mut corrupt = orig_bytes.clone();
        corrupt[idx_offset + 2] ^= 0x04;
        let p = scratch.resolve_and_validate("000003.sst").unwrap();
        fs::write(&p, &corrupt).unwrap();

        let err = SstableReader::open("000003.sst", &scratch).unwrap_err();
        assert!(matches!(err, StorageError::CrcMismatch { .. }));
    }

    // Case 3: Corrupt 1 bit in the Bloom Block
    {
        let reader = SstableReader::open("000001.sst", &scratch).unwrap();
        let bloom_offset = reader.footer().bloom_offset as usize;
        drop(reader);

        let mut corrupt = orig_bytes.clone();
        corrupt[bloom_offset] ^= 0x80;
        let p = scratch.resolve_and_validate("000004.sst").unwrap();
        fs::write(&p, &corrupt).unwrap();

        let err = SstableReader::open("000004.sst", &scratch).unwrap_err();
        assert!(matches!(err, StorageError::CrcMismatch { .. }));
    }

    // Case 4: Corrupt 1 bit in the Footer payload (before magic)
    {
        let mut corrupt = orig_bytes.clone();
        let footer_start = corrupt.len() - SSTABLE_FOOTER_SIZE;
        corrupt[footer_start + 4] ^= 0x02;
        let p = scratch.resolve_and_validate("000005.sst").unwrap();
        fs::write(&p, &corrupt).unwrap();

        let err = SstableReader::open("000005.sst", &scratch).unwrap_err();
        assert!(matches!(err, StorageError::CrcMismatch { .. }));
    }

    // Case 5: Corrupt Footer magic number
    {
        let mut corrupt = orig_bytes.clone();
        let magic_pos = corrupt.len() - 1;
        corrupt[magic_pos] ^= 0xFF;
        let p = scratch.resolve_and_validate("000006.sst").unwrap();
        fs::write(&p, &corrupt).unwrap();

        let err = SstableReader::open("000006.sst", &scratch).unwrap_err();
        assert!(matches!(err, StorageError::SstableCorrupted { .. }));
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_sstable_rejects_unsorted_entries_and_protects_sentinel() {
    let (dir, scratch) = unique_sst_scratch("unsorted_and_sentinel");

    let e1 = MemtableEntry::new_put(b"v1".to_vec(), 1);
    let e2 = MemtableEntry::new_put(b"v2".to_vec(), 2);
    let unsorted = vec![(&b"zebra"[..], &e1), (&b"apple"[..], &e2)];

    let err = SstableWriter::write_from_entries(unsorted, 1, 0, 4096, &[], &scratch).unwrap_err();
    assert!(matches!(err, StorageError::SstableCorrupted { .. }));

    // Sentinel cannot be opened as an SSTable
    assert!(SstableReader::open(SENTINEL_FILE_NAME, &scratch).is_err());

    // Open and flip a byte in a file that is too short (< 64 bytes)
    let short_path = scratch.resolve_and_validate("short.sst").unwrap();
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&short_path)
        .unwrap();
    f.write_all(b"too_short").unwrap();
    drop(f);
    assert!(matches!(
        SstableReader::open("short.sst", &scratch).unwrap_err(),
        StorageError::SstableCorrupted { .. }
    ));

    let _ = fs::remove_dir_all(dir);
}
