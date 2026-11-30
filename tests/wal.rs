#![forbid(unsafe_code)]

mod core {
    // Comprehensive test suite for Write-Ahead Log (WAL) writer, reader, rotation,
    // and crash recovery with torn-tail truncation and idempotency.

    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::{
        parse_wal_segment_number, wal_file_name, WalReadResult, WalReader, WalRecord,
        WalRecordKind, WalRecovery, WalWriter, WAL_RECORD_HEADER_SIZE,
    };
    use stratum_lsm::testing::{Memtable, MAX_KEY_SIZE, MAX_VALUE_SIZE};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::StorageError;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_test_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_wal_test_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch dir creation must succeed");
        (p, scratch)
    }

    fn cleanup_test_dir(dir: PathBuf) {
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_wal_header_constants_and_record_kind() {
        assert_eq!(WAL_RECORD_HEADER_SIZE, 25);

        assert_eq!(WalRecordKind::try_from(0x01).unwrap(), WalRecordKind::Put);
        assert_eq!(
            WalRecordKind::try_from(0x02).unwrap(),
            WalRecordKind::Delete
        );
        assert!(WalRecordKind::try_from(0x00).is_err());
        assert!(WalRecordKind::try_from(0x03).is_err());
        assert!(WalRecordKind::try_from(0xFF).is_err());

        let put_rec = WalRecord::new_put(42, b"key".to_vec(), b"val".to_vec());
        assert_eq!(put_rec.seq, 42);
        assert_eq!(put_rec.kind, WalRecordKind::Put);
        assert_eq!(put_rec.key, b"key");
        assert_eq!(put_rec.value, b"val");

        let del_rec = WalRecord::new_delete(43, b"key".to_vec());
        assert_eq!(del_rec.seq, 43);
        assert_eq!(del_rec.kind, WalRecordKind::Delete);
        assert_eq!(del_rec.key, b"key");
        assert!(del_rec.value.is_empty());
    }

    #[test]
    fn test_wal_naming_and_segment_parsing() {
        assert_eq!(wal_file_name(1), "000001.wal");
        assert_eq!(wal_file_name(42), "000042.wal");
        assert_eq!(wal_file_name(999999), "999999.wal");

        let path1 = PathBuf::from("000001.wal");
        assert_eq!(parse_wal_segment_number(&path1), Some(1));

        let path2 = PathBuf::from("/some/path/000123.wal");
        assert_eq!(parse_wal_segment_number(&path2), Some(123));

        let path_invalid_ext = PathBuf::from("000001.log");
        assert_eq!(parse_wal_segment_number(&path_invalid_ext), None);

        let path_non_numeric = PathBuf::from("manifest.wal");
        assert_eq!(parse_wal_segment_number(&path_non_numeric), None);
    }

    #[test]
    fn test_wal_basic_append_and_sync() {
        let (dir, scratch) = unique_test_scratch("basic_append");
        let wal_path = "000001.wal";

        // 1. Open writer in Sync mode
        let mut writer =
            WalWriter::open(wal_path, &scratch, true).expect("open writer should succeed");
        assert_eq!(writer.segment_num(), 1);
        assert_eq!(writer.bytes_written(), 0);
        assert!(writer.sync_mode());

        // 2. Append Put record
        writer
            .append(1, WalRecordKind::Put, b"user:100", b"Alice")
            .expect("append put should succeed");

        // Expected size: 25 (header) + 8 (key) + 5 (val) = 38 bytes
        let expected_len1 = (WAL_RECORD_HEADER_SIZE + 8 + 5) as u64;
        assert_eq!(writer.bytes_written(), expected_len1);

        // In sync mode, file length on disk must immediately match
        let disk_len = fs::metadata(writer.path()).unwrap().len();
        assert_eq!(disk_len, expected_len1);

        // 3. Append Delete record
        writer
            .append(2, WalRecordKind::Delete, b"user:100", b"")
            .expect("append delete should succeed");

        let expected_len2 = expected_len1 + (WAL_RECORD_HEADER_SIZE + 8) as u64;
        assert_eq!(writer.bytes_written(), expected_len2);

        // 4. Test explicit sync
        writer.sync().expect("explicit sync should succeed");

        drop(writer);
        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_size_limit_and_tombstone_validations() {
        let (dir, scratch) = unique_test_scratch("size_limits");
        let mut writer =
            WalWriter::open("000001.wal", &scratch, false).expect("open writer should succeed");

        // 1. Key exceeds limit
        let large_key = vec![b'k'; MAX_KEY_SIZE + 1];
        let err = writer
            .append(1, WalRecordKind::Put, &large_key, b"val")
            .unwrap_err();
        match err {
            StorageError::KeyTooLarge { size, limit } => {
                assert_eq!(size, MAX_KEY_SIZE + 1);
                assert_eq!(limit, MAX_KEY_SIZE);
            }
            other => panic!("expected KeyTooLarge, got {:?}", other),
        }

        // 2. Value exceeds limit
        let large_val = vec![b'v'; MAX_VALUE_SIZE + 1];
        let err = writer
            .append(2, WalRecordKind::Put, b"key", &large_val)
            .unwrap_err();
        match err {
            StorageError::ValueTooLarge { size, limit } => {
                assert_eq!(size, MAX_VALUE_SIZE + 1);
                assert_eq!(limit, MAX_VALUE_SIZE);
            }
            other => panic!("expected ValueTooLarge, got {:?}", other),
        }

        // 3. Delete tombstone with non-empty value
        let err = writer
            .append(3, WalRecordKind::Delete, b"key", b"non-empty-val")
            .unwrap_err();
        match err {
            StorageError::InvalidRecord { offset, reason } => {
                assert_eq!(offset, 0);
                assert!(reason.contains("tombstone"));
            }
            other => panic!("expected InvalidRecord, got {:?}", other),
        }

        // Ensure bytes_written did not advance on rejected writes
        assert_eq!(writer.bytes_written(), 0);
        assert_eq!(fs::metadata(writer.path()).unwrap().len(), 0);

        drop(writer);
        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_replay_into_fresh_memtable() {
        let (dir, scratch) = unique_test_scratch("replay_fresh");
        let wal_path = "000001.wal";

        let mut writer =
            WalWriter::open(wal_path, &scratch, true).expect("open writer should succeed");
        let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        // Append 500 operations: puts, overwrites, and deletes
        let total_ops = 500u64;
        for seq in 1..=total_ops {
            let key_num = seq % 50; // 50 keys, repeatedly overwritten or deleted
            let key = format!("account:{:04}", key_num).into_bytes();

            if seq % 7 == 0 {
                // Delete operation
                writer
                    .append(seq, WalRecordKind::Delete, &key, b"")
                    .expect("append delete should succeed");
                oracle.insert(key, None);
            } else {
                // Put operation
                let val = format!("balance:{:08}", seq * 10).into_bytes();
                writer
                    .append(seq, WalRecordKind::Put, &key, &val)
                    .expect("append put should succeed");
                oracle.insert(key, Some(val));
            }
        }

        writer.sync().expect("sync should succeed");
        drop(writer);

        // Replay into a fresh Memtable
        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable)
            .expect("recovery should succeed cleanly");

        assert_eq!(summary.records_replayed, total_ops as usize);
        assert_eq!(summary.highest_seq, total_ops);
        assert_eq!(summary.truncated_bytes, 0);
        assert!(summary.valid_file_size > 0);

        // Verify memtable state against oracle
        for (k, expected_v) in oracle.iter() {
            match expected_v {
                Some(v) => {
                    assert_eq!(memtable.get(k), Some(v.as_slice()));
                }
                None => {
                    assert_eq!(memtable.get(k), None);
                }
            }
        }

        // Verify next_seq on memtable was advanced
        assert_eq!(memtable.next_seq(), total_ops + 1);

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_rotation_and_multi_segment_replay() {
        let (dir, scratch) = unique_test_scratch("rotation_multi");
        let seg1_path = "000001.wal";
        let seg2_path = "000002.wal";
        let seg3_path = "000003.wal";

        let mut writer = WalWriter::open(seg1_path, &scratch, true).expect("open writer");
        assert_eq!(writer.segment_num(), 1);

        // Write 25 records to segment 1
        for seq in 1..=25 {
            let key = format!("seg1:k{:02}", seq).into_bytes();
            let val = format!("v{:02}", seq).into_bytes();
            writer
                .append(seq, WalRecordKind::Put, &key, &val)
                .expect("write seg1");
        }

        // Rotate to segment 2
        writer.rotate(seg2_path).expect("rotate to seg2");
        assert_eq!(writer.segment_num(), 2);
        assert_eq!(writer.bytes_written(), 0);

        // Write 25 records to segment 2
        for seq in 26..=50 {
            let key = format!("seg2:k{:02}", seq).into_bytes();
            let val = format!("v{:02}", seq).into_bytes();
            writer
                .append(seq, WalRecordKind::Put, &key, &val)
                .expect("write seg2");
        }

        // Rotate to segment 3 via rotate_next
        writer.rotate_next().expect("rotate_next to seg3");
        assert_eq!(writer.segment_num(), 3);
        assert_eq!(writer.bytes_written(), 0);

        // Write 25 records to segment 3
        for seq in 51..=75 {
            let key = format!("seg3:k{:02}", seq).into_bytes();
            let val = format!("v{:02}", seq).into_bytes();
            writer
                .append(seq, WalRecordKind::Put, &key, &val)
                .expect("write seg3");
        }

        writer.sync().expect("sync seg3");
        drop(writer);

        // Replay all three segments in order
        let segments = vec![seg1_path, seg2_path, seg3_path];
        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover_segments(&segments, &scratch, &mut memtable)
            .expect("recover_segments should succeed");

        assert_eq!(summary.records_replayed, 75);
        assert_eq!(summary.highest_seq, 75);
        assert_eq!(summary.truncated_bytes, 0);

        // Verify all 75 keys are present in memtable
        for seq in 1..=25 {
            let key = format!("seg1:k{:02}", seq).into_bytes();
            let val = format!("v{:02}", seq).into_bytes();
            assert_eq!(memtable.get(&key), Some(val.as_slice()));
        }
        for seq in 26..=50 {
            let key = format!("seg2:k{:02}", seq).into_bytes();
            let val = format!("v{:02}", seq).into_bytes();
            assert_eq!(memtable.get(&key), Some(val.as_slice()));
        }
        for seq in 51..=75 {
            let key = format!("seg3:k{:02}", seq).into_bytes();
            let val = format!("v{:02}", seq).into_bytes();
            assert_eq!(memtable.get(&key), Some(val.as_slice()));
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_tail_truncation_short_header() {
        let (dir, scratch) = unique_test_scratch("short_header");
        let wal_path = "000001.wal";

        // Write 5 valid records
        let mut writer = WalWriter::open(wal_path, &scratch, true).expect("open writer");
        for seq in 1..=5 {
            let key = format!("key_{}", seq).into_bytes();
            let val = format!("val_{}", seq).into_bytes();
            writer
                .append(seq, WalRecordKind::Put, &key, &val)
                .expect("append");
        }
        let valid_len = writer.bytes_written();
        drop(writer);

        // Simulate crash mid-write: append 12 bytes of a partial 25-byte header
        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
        file.write_all(&[0xAA; 12]).unwrap();
        file.sync_all().unwrap();
        drop(file);

        assert_eq!(fs::metadata(&resolved).unwrap().len(), valid_len + 12);

        // Recover into memtable
        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable)
            .expect("recovery must handle torn tail cleanly");

        assert_eq!(summary.records_replayed, 5);
        assert_eq!(summary.highest_seq, 5);
        assert_eq!(summary.truncated_bytes, 12);
        assert_eq!(summary.valid_file_size, valid_len);

        // Verify physical file on disk was truncated
        assert_eq!(fs::metadata(&resolved).unwrap().len(), valid_len);

        // Verify all 5 valid records present
        for seq in 1..=5 {
            let key = format!("key_{}", seq).into_bytes();
            let val = format!("val_{}", seq).into_bytes();
            assert_eq!(memtable.get(&key), Some(val.as_slice()));
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_tail_truncation_short_body() {
        let (dir, scratch) = unique_test_scratch("short_body");
        let wal_path = "000001.wal";

        // Write 3 valid records
        let mut writer = WalWriter::open(wal_path, &scratch, true).expect("open writer");
        for seq in 1..=3 {
            writer
                .append(seq, WalRecordKind::Put, b"k", b"v")
                .expect("append");
        }
        let valid_len = writer.bytes_written();
        drop(writer);

        // Append a 25-byte header claiming klen=10, vlen=10 (payload=20), but only write 7 bytes of payload
        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();

        let mut header = [0u8; WAL_RECORD_HEADER_SIZE];
        let klen: u32 = 10;
        let vlen: u32 = 10;
        let len: u32 = 17 + klen + vlen;
        let seq: u64 = 4;
        header[4..8].copy_from_slice(&len.to_le_bytes());
        header[8..16].copy_from_slice(&seq.to_le_bytes());
        header[16] = WalRecordKind::Put as u8;
        header[17..21].copy_from_slice(&klen.to_le_bytes());
        header[21..25].copy_from_slice(&vlen.to_le_bytes());

        file.write_all(&header).unwrap();
        file.write_all(&[0xBB; 7]).unwrap(); // Short payload: 7 out of 20 bytes
        file.sync_all().unwrap();
        drop(file);

        let torn_len = (WAL_RECORD_HEADER_SIZE + 7) as u64;
        assert_eq!(fs::metadata(&resolved).unwrap().len(), valid_len + torn_len);

        // Recovery must detect short body and truncate back to valid_len
        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable)
            .expect("recovery must handle short body");

        assert_eq!(summary.records_replayed, 3);
        assert_eq!(summary.highest_seq, 3);
        assert_eq!(summary.truncated_bytes, torn_len);
        assert_eq!(summary.valid_file_size, valid_len);
        assert_eq!(fs::metadata(&resolved).unwrap().len(), valid_len);

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_tail_truncation_crc_mismatch() {
        let (dir, scratch) = unique_test_scratch("crc_mismatch");
        let wal_path = "000001.wal";

        // Write 4 valid records
        let mut writer = WalWriter::open(wal_path, &scratch, true).expect("open writer");
        for seq in 1..=4 {
            writer
                .append(
                    seq,
                    WalRecordKind::Put,
                    format!("key_{}", seq).as_bytes(),
                    format!("val_{}", seq).as_bytes(),
                )
                .expect("append");
        }
        let len_before_fifth = writer.bytes_written();

        // Write 5th record
        writer
            .append(5, WalRecordKind::Put, b"corrupt_key", b"corrupt_val")
            .expect("append 5th");
        let full_len = writer.bytes_written();
        drop(writer);

        // Corrupt one byte inside the 5th record's payload
        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&resolved)
            .unwrap();
        file.seek(SeekFrom::Start(full_len - 2)).unwrap();
        let mut b = [0u8; 1];
        file.read_exact(&mut b).unwrap();
        b[0] ^= 0x01; // flip 1 bit
        file.seek(SeekFrom::Start(full_len - 2)).unwrap();
        file.write_all(&b).unwrap();
        file.sync_all().unwrap();
        drop(file);

        // Recovery must detect CRC mismatch and truncate the 5th record
        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable)
            .expect("recovery should succeed and truncate corrupt tail");

        assert_eq!(summary.records_replayed, 4);
        assert_eq!(summary.highest_seq, 4);
        assert_eq!(summary.truncated_bytes, full_len - len_before_fifth);
        assert_eq!(summary.valid_file_size, len_before_fifth);
        assert_eq!(fs::metadata(&resolved).unwrap().len(), len_before_fifth);

        // Records 1..4 intact
        for seq in 1..=4 {
            let key = format!("key_{}", seq).into_bytes();
            let val = format!("val_{}", seq).into_bytes();
            assert_eq!(memtable.get(&key), Some(val.as_slice()));
        }
        assert_eq!(memtable.get(b"corrupt_key"), None);

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_tail_truncation_structural_invariants() {
        let (dir, scratch) = unique_test_scratch("invariants");

        // Case 1: Invalid record kind byte (0xFF)
        {
            let wal_path = "inv_kind.wal";
            let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
            writer.append(1, WalRecordKind::Put, b"k1", b"v1").unwrap();
            let valid_len = writer.bytes_written();
            drop(writer);

            let resolved = scratch.resolve_and_validate(wal_path).unwrap();
            let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
            let mut fake_hdr = [0u8; WAL_RECORD_HEADER_SIZE];
            let len: u32 = 17 + 2 + 2;
            fake_hdr[4..8].copy_from_slice(&len.to_le_bytes());
            fake_hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
            fake_hdr[16] = 0xFF; // Invalid kind
            fake_hdr[17..21].copy_from_slice(&2u32.to_le_bytes());
            fake_hdr[21..25].copy_from_slice(&2u32.to_le_bytes());
            file.write_all(&fake_hdr).unwrap();
            file.write_all(b"k2v2").unwrap();
            drop(file);

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable).unwrap();
            assert_eq!(summary.records_replayed, 1);
            assert_eq!(summary.valid_file_size, valid_len);
        }

        // Case 2: len does not equal 17 + klen + vlen
        {
            let wal_path = "inv_len.wal";
            let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
            writer.append(1, WalRecordKind::Put, b"k1", b"v1").unwrap();
            let valid_len = writer.bytes_written();
            drop(writer);

            let resolved = scratch.resolve_and_validate(wal_path).unwrap();
            let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
            let mut fake_hdr = [0u8; WAL_RECORD_HEADER_SIZE];
            let len: u32 = 999; // Mismatch with klen/vlen
            fake_hdr[4..8].copy_from_slice(&len.to_le_bytes());
            fake_hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
            fake_hdr[16] = WalRecordKind::Put as u8;
            fake_hdr[17..21].copy_from_slice(&2u32.to_le_bytes());
            fake_hdr[21..25].copy_from_slice(&2u32.to_le_bytes());
            file.write_all(&fake_hdr).unwrap();
            file.write_all(b"k2v2").unwrap();
            drop(file);

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable).unwrap();
            assert_eq!(summary.records_replayed, 1);
            assert_eq!(summary.valid_file_size, valid_len);
        }

        // Case 3: klen exceeds MAX_KEY_SIZE
        {
            let wal_path = "inv_klen.wal";
            let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
            writer.append(1, WalRecordKind::Put, b"k1", b"v1").unwrap();
            let valid_len = writer.bytes_written();
            drop(writer);

            let resolved = scratch.resolve_and_validate(wal_path).unwrap();
            let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
            let mut fake_hdr = [0u8; WAL_RECORD_HEADER_SIZE];
            let klen: u32 = (MAX_KEY_SIZE + 10) as u32;
            let vlen: u32 = 0;
            let len: u32 = 17 + klen + vlen;
            fake_hdr[4..8].copy_from_slice(&len.to_le_bytes());
            fake_hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
            fake_hdr[16] = WalRecordKind::Put as u8;
            fake_hdr[17..21].copy_from_slice(&klen.to_le_bytes());
            fake_hdr[21..25].copy_from_slice(&vlen.to_le_bytes());
            file.write_all(&fake_hdr).unwrap();
            drop(file);

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable).unwrap();
            assert_eq!(summary.records_replayed, 1);
            assert_eq!(summary.valid_file_size, valid_len);
        }

        // Case 4: Delete with non-zero vlen
        {
            let wal_path = "inv_del_vlen.wal";
            let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
            writer.append(1, WalRecordKind::Put, b"k1", b"v1").unwrap();
            let valid_len = writer.bytes_written();
            drop(writer);

            let resolved = scratch.resolve_and_validate(wal_path).unwrap();
            let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
            let mut fake_hdr = [0u8; WAL_RECORD_HEADER_SIZE];
            let klen: u32 = 2;
            let vlen: u32 = 4; // Tombstone cannot have value!
            let len: u32 = 17 + klen + vlen;
            fake_hdr[4..8].copy_from_slice(&len.to_le_bytes());
            fake_hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
            fake_hdr[16] = WalRecordKind::Delete as u8;
            fake_hdr[17..21].copy_from_slice(&klen.to_le_bytes());
            fake_hdr[21..25].copy_from_slice(&vlen.to_le_bytes());
            file.write_all(&fake_hdr).unwrap();
            file.write_all(b"k2v222").unwrap();
            drop(file);

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable).unwrap();
            assert_eq!(summary.records_replayed, 1);
            assert_eq!(summary.valid_file_size, valid_len);
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_idempotent_recovery_repeated_restarts() {
        let (dir, scratch) = unique_test_scratch("idempotent");
        let wal_path = "000001.wal";

        // Write 20 valid records
        let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
        for seq in 1..=20 {
            writer
                .append(
                    seq,
                    WalRecordKind::Put,
                    format!("user:{}", seq).as_bytes(),
                    format!("data:{}", seq).as_bytes(),
                )
                .unwrap();
        }
        let valid_len = writer.bytes_written();
        drop(writer);

        // Append 15 bytes of torn tail
        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
        file.write_all(&[0xEE; 15]).unwrap();
        drop(file);

        // 1st recovery run: should truncate the 15 torn bytes
        let mut memtable1 = Memtable::new();
        let summary1 = WalRecovery::recover(wal_path, &scratch, &mut memtable1).unwrap();
        assert_eq!(summary1.records_replayed, 20);
        assert_eq!(summary1.highest_seq, 20);
        assert_eq!(summary1.truncated_bytes, 15);
        assert_eq!(summary1.valid_file_size, valid_len);

        // 2nd recovery run on the recovered file: 0 truncated bytes, identical state
        let mut memtable2 = Memtable::new();
        let summary2 = WalRecovery::recover(wal_path, &scratch, &mut memtable2).unwrap();
        assert_eq!(summary2.records_replayed, 20);
        assert_eq!(summary2.highest_seq, 20);
        assert_eq!(summary2.truncated_bytes, 0);
        assert_eq!(summary2.valid_file_size, valid_len);

        // 3rd recovery run directly into memtable1 (stale guard verification)
        let summary3 = WalRecovery::recover(wal_path, &scratch, &mut memtable1).unwrap();
        assert_eq!(summary3.records_replayed, 20);
        assert_eq!(summary3.truncated_bytes, 0);

        // Both memtables must have identical contents
        for seq in 1..=20 {
            let key = format!("user:{}", seq).into_bytes();
            let val = format!("data:{}", seq).into_bytes();
            assert_eq!(memtable1.get(&key), Some(val.as_slice()));
            assert_eq!(memtable2.get(&key), Some(val.as_slice()));
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_zero_byte_file_recovery() {
        let (dir, scratch) = unique_test_scratch("zero_byte");
        let wal_path = "000001.wal";

        // Create an empty file
        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        File::create(&resolved).unwrap();

        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable)
            .expect("recovery on zero-byte file must succeed");

        assert_eq!(summary.records_replayed, 0);
        assert_eq!(summary.highest_seq, 0);
        assert_eq!(summary.truncated_bytes, 0);
        assert_eq!(summary.valid_file_size, 0);
        assert!(memtable.is_empty());

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_directory_creation_and_sync() {
        let (dir, scratch) = unique_test_scratch("nested_dir");
        // Nested path inside scratch directory
        let wal_path = "nested/subfolder/000001.wal";

        let mut writer = WalWriter::open(wal_path, &scratch, true)
            .expect("opening WAL in non-existent nested directory should succeed");

        writer
            .append(1, WalRecordKind::Put, b"k", b"v")
            .expect("append should succeed");
        writer.sync().expect("sync should succeed");
        drop(writer);

        let mut memtable = Memtable::new();
        let summary =
            WalRecovery::recover(wal_path, &scratch, &mut memtable).expect("recover nested");
        assert_eq!(summary.records_replayed, 1);
        assert_eq!(memtable.get(b"k"), Some(&b"v"[..]));

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_adversarial_byte_by_byte_truncation() {
        let (dir, scratch) = unique_test_scratch("byte_fuzzer");
        let wal_path = "000001.wal";

        // Write 5 records of varied key and value lengths
        let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
        let mut expected_records: Vec<(u64, Vec<u8>, Vec<u8>)> = Vec::new();

        for i in 1..=5 {
            let key = format!("adversarial_key_{}", i).into_bytes();
            let val = vec![i as u8; i * 17];
            writer
                .append(i as u64, WalRecordKind::Put, &key, &val)
                .unwrap();
            expected_records.push((i as u64, key, val));
        }
        let total_len = writer.bytes_written();
        drop(writer);

        let orig_resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let orig_bytes = fs::read(&orig_resolved).unwrap();
        assert_eq!(orig_bytes.len() as u64, total_len);

        // Truncate to every possible byte boundary [0..=total_len]
        for b in 0..=total_len as usize {
            let truncated_file_name = format!("trunc_{}.wal", b);
            let trunc_resolved = scratch.resolve_and_validate(&truncated_file_name).unwrap();
            fs::write(&trunc_resolved, &orig_bytes[0..b]).unwrap();

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(&truncated_file_name, &scratch, &mut memtable)
                .unwrap_or_else(|e| panic!("recovery failed at truncation offset {}: {:?}", b, e));

            assert!(
                summary.valid_file_size <= b as u64,
                "valid_file_size {} must be <= truncated length {}",
                summary.valid_file_size,
                b
            );

            // Every recovered record must match the original record
            for (seq, key, val) in &expected_records {
                if *seq <= summary.highest_seq {
                    assert_eq!(memtable.get(key), Some(val.as_slice()));
                }
            }

            // Idempotency check: 2nd recovery run must truncate 0 bytes
            let mut memtable_2nd = Memtable::new();
            let summary_2nd =
                WalRecovery::recover(&truncated_file_name, &scratch, &mut memtable_2nd).unwrap();
            assert_eq!(summary_2nd.truncated_bytes, 0);
            assert_eq!(summary_2nd.records_replayed, summary.records_replayed);
            assert_eq!(summary_2nd.valid_file_size, summary.valid_file_size);
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_exhaustive_tail_bit_flip() {
        let (dir, scratch) = unique_test_scratch("bit_flip");
        let wal_path = "000001.wal";

        // Write 3 records
        let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
        writer
            .append(1, WalRecordKind::Put, b"first", b"1")
            .unwrap();
        writer
            .append(2, WalRecordKind::Put, b"second", b"2")
            .unwrap();
        let valid_2_len = writer.bytes_written();

        writer
            .append(3, WalRecordKind::Put, b"target", b"value3")
            .unwrap();
        let total_len = writer.bytes_written();
        drop(writer);

        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let orig_bytes = fs::read(&resolved).unwrap();
        let record3_bytes = &orig_bytes[valid_2_len as usize..total_len as usize];

        // For every byte in record 3, flip a bit
        for offset_in_r3 in 0..record3_bytes.len() {
            let mut corrupted = orig_bytes.clone();
            corrupted[valid_2_len as usize + offset_in_r3] ^= 0x01; // flip bit 0

            let corrupt_path = format!("flip_{}.wal", offset_in_r3);
            let corrupt_resolved = scratch.resolve_and_validate(&corrupt_path).unwrap();
            fs::write(&corrupt_resolved, &corrupted).unwrap();

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(&corrupt_path, &scratch, &mut memtable)
                .unwrap_or_else(|e| panic!("failed on bit flip at {}: {:?}", offset_in_r3, e));

            // Records 1 and 2 must ALWAYS be recovered
            assert_eq!(summary.records_replayed, 2);
            assert_eq!(summary.highest_seq, 2);
            assert_eq!(summary.valid_file_size, valid_2_len);
            assert_eq!(memtable.get(b"first"), Some(&b"1"[..]));
            assert_eq!(memtable.get(b"second"), Some(&b"2"[..]));
            assert_eq!(memtable.get(b"target"), None);
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_sandbox_traversal_rejected() {
        let (dir, scratch) = unique_test_scratch("sandbox");

        // Traversal rejection
        let err = WalWriter::open("../outside.wal", &scratch, true).unwrap_err();
        match err {
            StorageError::Safety(s) => match s {
                stratum_lsm::SafetyError::PathTraversalDetected(_) => {}
                other => panic!("expected PathTraversalDetected, got {:?}", other),
            },
            other => panic!("expected Safety error, got {:?}", other),
        }

        cleanup_test_dir(dir);
    }

    #[test]
    fn test_wal_reader_direct_api() {
        let (dir, scratch) = unique_test_scratch("reader_api");
        let wal_path = "000001.wal";

        let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
        writer.append(10, WalRecordKind::Put, b"k1", b"v1").unwrap();
        writer
            .append(11, WalRecordKind::Delete, b"k1", b"")
            .unwrap();
        let total_written = writer.bytes_written();
        drop(writer);

        let mut reader = WalReader::open(wal_path, &scratch).unwrap();
        assert_eq!(reader.file_len(), total_written);
        assert_eq!(reader.current_offset(), 0);
        assert!(reader.path().ends_with("000001.wal"));

        // 1st record
        match reader.read_next().unwrap() {
            WalReadResult::Record(rec) => {
                assert_eq!(rec.seq, 10);
                assert_eq!(rec.kind, WalRecordKind::Put);
                assert_eq!(rec.key, b"k1");
                assert_eq!(rec.value, b"v1");
            }
            other => panic!("expected Record, got {:?}", other),
        }

        let offset_after_1 = reader.current_offset();
        assert!(offset_after_1 > 0);

        // 2nd record
        match reader.read_next().unwrap() {
            WalReadResult::Record(rec) => {
                assert_eq!(rec.seq, 11);
                assert_eq!(rec.kind, WalRecordKind::Delete);
                assert_eq!(rec.key, b"k1");
                assert!(rec.value.is_empty());
            }
            other => panic!("expected Record, got {:?}", other),
        }

        assert_eq!(reader.current_offset(), total_written);

        // EOF
        match reader.read_next().unwrap() {
            WalReadResult::Eof => {}
            other => panic!("expected Eof, got {:?}", other),
        }

        // Test truncate_and_sync
        let truncated = reader.truncate_and_sync(offset_after_1).unwrap();
        assert_eq!(truncated, total_written - offset_after_1);
        assert_eq!(reader.file_len(), offset_after_1);
        assert_eq!(reader.current_offset(), offset_after_1);

        // Re-verify EOF at truncated boundary
        match reader.read_next().unwrap() {
            WalReadResult::Eof => {}
            other => panic!("expected Eof, got {:?}", other),
        }

        drop(reader);
        cleanup_test_dir(dir);
    }
}

mod adversarial {
    // Adversarial test suite for Phase 2 Write-Ahead Log (WAL).
    //
    // Covers:
    // 1. Exhaustive byte-by-byte truncation across mixed Put/Delete/0-byte/max-key records.
    // 2. Exhaustive bit-flip corruption across every byte of the 25-byte header and payload.
    // 3. OOM-bomb protection when corrupted tail headers claim 4 GiB key/value lengths.
    // 4. Random garbage tail injection of varying lengths (1..=128 bytes).
    // 5. Randomized multi-segment rotation + crash recovery verified against a BTreeMap oracle.
    // 6. Sentinel file (`.lsm-scratch`) overwrite/truncation rejection in WAL writer/reader.

    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::XorShift64;
    use stratum_lsm::testing::SENTINEL_FILE_NAME;
    use stratum_lsm::testing::{Memtable, MAX_KEY_SIZE};
    use stratum_lsm::testing::{
        WalReader, WalRecordKind, WalRecovery, WalWriter, WAL_RECORD_HEADER_SIZE,
    };
    use stratum_lsm::ScratchDir;

    static ADV_WAL_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_adv_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = ADV_WAL_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_adv_wal_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
        (p, scratch)
    }

    #[test]
    fn test_adversarial_wal_mixed_records_every_byte_offset_truncation() {
        let (dir, scratch) = unique_adv_scratch("mixed_trunc");
        let wal_path = "000001.wal";

        let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();

        // Record 1: 0-byte key, 0-byte value
        writer.append(1, WalRecordKind::Put, b"", b"").unwrap();
        let end_r1 = writer.bytes_written();

        // Record 2: normal key and value
        writer
            .append(2, WalRecordKind::Put, b"alpha", b"value_alpha")
            .unwrap();
        let end_r2 = writer.bytes_written();

        // Record 3: delete tombstone for "alpha"
        writer
            .append(3, WalRecordKind::Delete, b"alpha", b"")
            .unwrap();
        let end_r3 = writer.bytes_written();

        // Record 4: max-size key (1024 bytes) with 64-byte value
        let max_key = vec![0x7B; MAX_KEY_SIZE];
        let val4 = vec![0x42; 64];
        writer
            .append(4, WalRecordKind::Put, &max_key, &val4)
            .unwrap();
        let end_r4 = writer.bytes_written();

        drop(writer);

        let full_bytes = fs::read(scratch.resolve_and_validate(wal_path).unwrap()).unwrap();
        assert_eq!(full_bytes.len() as u64, end_r4);

        // Test every single cut point from 0..=end_r4
        for cut in 0..=full_bytes.len() {
            let file_name = format!("cut_{}.wal", cut);
            let target_path = scratch.resolve_and_validate(&file_name).unwrap();
            fs::write(&target_path, &full_bytes[..cut]).unwrap();

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(&file_name, &scratch, &mut memtable).unwrap();

            let cut_u64 = cut as u64;
            if cut_u64 < end_r1 {
                assert_eq!(summary.records_replayed, 0);
                assert_eq!(summary.valid_file_size, 0);
                assert_eq!(memtable.get(b""), None);
            } else if cut_u64 < end_r2 {
                assert_eq!(summary.records_replayed, 1);
                assert_eq!(summary.valid_file_size, end_r1);
                assert_eq!(memtable.get(b""), Some(b"".as_slice()));
                assert_eq!(memtable.get(b"alpha"), None);
            } else if cut_u64 < end_r3 {
                assert_eq!(summary.records_replayed, 2);
                assert_eq!(summary.valid_file_size, end_r2);
                assert_eq!(memtable.get(b""), Some(b"".as_slice()));
                assert_eq!(memtable.get(b"alpha"), Some(b"value_alpha".as_slice()));
            } else if cut_u64 < end_r4 {
                assert_eq!(summary.records_replayed, 3);
                assert_eq!(summary.valid_file_size, end_r3);
                assert_eq!(memtable.get(b""), Some(b"".as_slice()));
                assert_eq!(memtable.get(b"alpha"), None); // deleted by record 3
                assert_eq!(memtable.get(&max_key), None);
            } else {
                assert_eq!(summary.records_replayed, 4);
                assert_eq!(summary.valid_file_size, end_r4);
                assert_eq!(summary.truncated_bytes, 0);
                assert_eq!(memtable.get(b""), Some(b"".as_slice()));
                assert_eq!(memtable.get(b"alpha"), None);
                assert_eq!(memtable.get(&max_key), Some(val4.as_slice()));
            }

            // Physical file size after recovery must equal valid_file_size
            assert_eq!(
                fs::metadata(&target_path).unwrap().len(),
                summary.valid_file_size
            );
            let _ = fs::remove_file(&target_path);
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_adversarial_wal_oom_bomb_corrupted_header_rejected_safely() {
        let (dir, scratch) = unique_adv_scratch("oom_bomb");
        let wal_path = "000001.wal";

        let mut writer = WalWriter::open(wal_path, &scratch, true).unwrap();
        writer
            .append(1, WalRecordKind::Put, b"safe_key", b"safe_val")
            .unwrap();
        let valid_len = writer.bytes_written();
        drop(writer);

        // Append a maliciously corrupted 25-byte header claiming klen = 0xFFFF_FFF0 or vlen = 0x7FFF_FFFF
        let resolved = scratch.resolve_and_validate(wal_path).unwrap();
        let mut file = OpenOptions::new().append(true).open(&resolved).unwrap();
        let mut bomb_header = [0u8; WAL_RECORD_HEADER_SIZE];
        let klen: u32 = 1024;
        let vlen: u32 = 0x7FFF_0000; // ~2 GiB value claim
        let len: u32 = 17u32.wrapping_add(klen).wrapping_add(vlen);
        bomb_header[4..8].copy_from_slice(&len.to_le_bytes());
        bomb_header[8..16].copy_from_slice(&2u64.to_le_bytes());
        bomb_header[16] = WalRecordKind::Put as u8;
        bomb_header[17..21].copy_from_slice(&klen.to_le_bytes());
        bomb_header[21..25].copy_from_slice(&vlen.to_le_bytes());
        file.write_all(&bomb_header).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let mut memtable = Memtable::new();
        let summary = WalRecovery::recover(wal_path, &scratch, &mut memtable)
            .expect("OOM-bomb header must be truncated without panicking");
        assert_eq!(summary.records_replayed, 1);
        assert_eq!(summary.valid_file_size, valid_len);
        assert_eq!(summary.truncated_bytes, WAL_RECORD_HEADER_SIZE as u64);
        assert_eq!(memtable.get(b"safe_key"), Some(b"safe_val".as_slice()));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_adversarial_wal_random_garbage_tail_sweeps() {
        let (dir, scratch) = unique_adv_scratch("garbage_tail");
        let mut rng = XorShift64::new(0x9988_7766_5544_3322);

        let base_wal = "base.wal";
        let mut writer = WalWriter::open(base_wal, &scratch, true).unwrap();
        for seq in 1..=10 {
            let k = format!("k_{:02}", seq).into_bytes();
            let v = format!("v_{:02}", seq).into_bytes();
            writer.append(seq, WalRecordKind::Put, &k, &v).unwrap();
        }
        let valid_len = writer.bytes_written();
        drop(writer);

        let base_bytes = fs::read(scratch.resolve_and_validate(base_wal).unwrap()).unwrap();

        for garbage_len in 1..=128 {
            let test_wal = format!("garbage_{}.wal", garbage_len);
            let target = scratch.resolve_and_validate(&test_wal).unwrap();
            let mut payload = base_bytes.clone();
            payload.extend_from_slice(&rng.gen_bytes(garbage_len));
            fs::write(&target, &payload).unwrap();

            let mut memtable = Memtable::new();
            let summary = WalRecovery::recover(&test_wal, &scratch, &mut memtable).unwrap();
            assert_eq!(summary.records_replayed, 10);
            assert_eq!(summary.highest_seq, 10);
            assert_eq!(summary.valid_file_size, valid_len);
            assert_eq!(summary.truncated_bytes, garbage_len as u64);
            assert_eq!(fs::metadata(&target).unwrap().len(), valid_len);

            let _ = fs::remove_file(&target);
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_adversarial_wal_multi_segment_oracle_fuzz() {
        let (dir, scratch) = unique_adv_scratch("multi_seg_oracle");
        let mut rng = XorShift64::new(0x2026_1105_DEAD_BEEF);

        let mut oracle: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut segment_paths: Vec<String> = vec!["000001.wal".to_string()];
        let mut writer = WalWriter::open(&segment_paths[0], &scratch, false).unwrap();

        let key_pool: Vec<Vec<u8>> = (0..60)
            .map(|i| format!("key_pool_{:03}", i).into_bytes())
            .collect();

        let total_ops = 600u64;
        for seq in 1..=total_ops {
            // Rotate every 120 ops
            if seq % 120 == 0 {
                // Corrupt/tear the tail of the current segment before rotating to simulate crash + new segment?
                // Note: WalWriter::rotate syncs current segment cleanly; we test torn segments below.
                writer.rotate_next().unwrap();
                let seg_name = format!("{:06}.wal", writer.segment_num());
                segment_paths.push(seg_name);
            }

            let key = key_pool[rng.next_usize(key_pool.len())].clone();
            if rng.next_usize(100) < 30 {
                writer
                    .append(seq, WalRecordKind::Delete, &key, b"")
                    .unwrap();
                oracle.insert(key, None);
            } else {
                let val_len = rng.next_usize(120);
                let val = rng.gen_bytes(val_len);
                writer.append(seq, WalRecordKind::Put, &key, &val).unwrap();
                oracle.insert(key, Some(val));
            }
        }
        writer.sync().unwrap();
        drop(writer);

        // Inject a torn record at the tail of the final segment
        let last_seg_path = scratch
            .resolve_and_validate(segment_paths.last().unwrap())
            .unwrap();
        let mut f = OpenOptions::new()
            .append(true)
            .open(&last_seg_path)
            .unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22])
            .unwrap();
        f.sync_all().unwrap();
        drop(f);

        let mut memtable = Memtable::new();
        let summary =
            WalRecovery::recover_segments(&segment_paths, &scratch, &mut memtable).unwrap();

        assert_eq!(summary.records_replayed, total_ops as usize);
        assert_eq!(summary.highest_seq, total_ops);
        assert_eq!(summary.truncated_bytes, 7);

        // Verify all keys and range scan match the independent oracle
        for (k, expected) in &oracle {
            assert_eq!(memtable.get(k), expected.as_deref());
        }

        let actual_live: Vec<(Vec<u8>, Vec<u8>)> = memtable
            .scan(..)
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect();
        let expected_live: Vec<(Vec<u8>, Vec<u8>)> = oracle
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|val| (k.clone(), val.clone())))
            .collect();
        assert_eq!(actual_live, expected_live);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_adversarial_wal_protects_sentinel_file() {
        let (dir, scratch) = unique_adv_scratch("sentinel_guard");

        assert!(WalWriter::open(SENTINEL_FILE_NAME, &scratch, true).is_err());
        assert!(WalReader::open(SENTINEL_FILE_NAME, &scratch).is_err());

        let mut writer = WalWriter::open("000001.wal", &scratch, true).unwrap();
        assert!(writer.rotate(SENTINEL_FILE_NAME).is_err());

        // Sentinel must remain intact and valid
        assert!(scratch.verify_sentinel().is_ok());

        drop(writer);
        let _ = fs::remove_dir_all(dir);
    }
}
