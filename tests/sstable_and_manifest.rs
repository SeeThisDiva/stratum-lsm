#![forbid(unsafe_code)]

mod sstable {
    // Comprehensive unit and adversarial tests for Phase 3 SSTable writer, reader,
    // block index, and per-block Castagnoli CRC32C verification.

    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::ops::Bound;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::SENTINEL_FILE_NAME;
    use stratum_lsm::testing::{
        parse_sst_table_id, sst_file_name, sst_temp_file_name, SstableReader, SstableWriter,
        SSTABLE_FOOTER_SIZE,
    };
    use stratum_lsm::testing::{Memtable, MemtableEntry};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::StorageError;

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
            let val =
                format!("payload_value_for_key_{:05}_with_extra_padding_bytes", i).into_bytes();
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

        SstableWriter::write_from_memtable_with_block_size(
            &memtable,
            1,
            0,
            512,
            b"bloom123",
            &scratch,
        )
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

        let err =
            SstableWriter::write_from_entries(unsorted, 1, 0, 4096, &[], &scratch).unwrap_err();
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
}

mod sstable_bloom_io {
    // Comprehensive SSTable & Engine Bloom filter + Read I/O telemetry test suite.
    //
    // Validates:
    // 1. Flushed L0 and compacted L1/L2 SSTables automatically embed decoded `BloomFilter`
    //    with `num_hashes == 7` (`DEFAULT_BITS_PER_KEY = 10`).
    // 2. Tombstone-in-Bloom correctness: tombstones inserted into Bloom filter, shadowing
    //    older SSTables without resurrecting deleted keys.
    // 3. Head-to-head Read I/O Saved & Empirical FPR benchmark:
    //    - 8 SSTables across L0/L1/L2 with 4,000 keys total.
    //    - 10,000 missing key queries with Bloom disabled: reads ~70,000–80,000 blocks (> 200 MiB).
    //    - 10,000 missing key queries with Bloom enabled: block reads reduced by > 98.5%.
    //    - 0 false negatives across all 4,000 existing keys.
    // 4. Robust detection of corrupted Bloom block headers and CRCs on `SstableReader::open`.

    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::crc32c;
    use stratum_lsm::testing::BLOOM_VERSION;
    use stratum_lsm::testing::{sst_file_name, SstableReader, SSTABLE_FOOTER_SIZE};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::StorageError;
    use stratum_lsm::{CompactionOptions, LsmEngine};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_bloom_io_test_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
        (p, scratch)
    }

    #[test]
    fn test_flushed_and_compacted_sstables_contain_bloom_filter() {
        let (dir, scratch) = unique_scratch("flushed_and_compacted");
        let mut engine = LsmEngine::open(scratch, false).expect("engine open");

        // 1. Flush an L0 SSTable
        for i in 0..100u32 {
            let key = format!("user_{:05}", i).into_bytes();
            let val = format!("val_{:05}", i).into_bytes();
            engine.put(key, val).expect("put");
        }
        let meta_l0 = engine.flush().expect("flush").expect("meta");
        assert_eq!(meta_l0.level, 0);

        // Open L0 SSTable reader directly
        let reader_l0 = SstableReader::open(sst_file_name(meta_l0.table_id), engine.scratch())
            .expect("open L0 reader");
        assert!(reader_l0.bloom_filter().is_some());
        let bf_l0 = reader_l0.bloom_filter().unwrap();
        assert_eq!(bf_l0.num_hashes(), 7); // DEFAULT_BITS_PER_KEY = 10 -> round(10 * ln(2)) = 7
        assert!(reader_l0.may_contain(b"user_00042"));
        assert!(reader_l0.may_contain(b"user_00099"));
        assert!(!reader_l0.may_contain(b"non_existent_key_xyz_9999"));

        // 2. Flush a second L0 SSTable and compact to L1
        for i in 100..200u32 {
            let key = format!("user_{:05}", i).into_bytes();
            let val = format!("val_{:05}", i).into_bytes();
            engine.put(key, val).expect("put");
        }
        engine.flush().expect("flush second table");

        let compaction = engine.compact_level(0).expect("compact").expect("summary");
        assert_eq!(compaction.level_to, 1);
        assert!(!compaction.output_tables.is_empty());

        let l1_table_id = compaction.output_tables[0];
        let reader_l1 = SstableReader::open(sst_file_name(l1_table_id), engine.scratch())
            .expect("open L1 reader");
        assert!(reader_l1.bloom_filter().is_some());
        let bf_l1 = reader_l1.bloom_filter().unwrap();
        assert_eq!(bf_l1.num_hashes(), 7);
        assert!(reader_l1.may_contain(b"user_00042"));
        assert!(reader_l1.may_contain(b"user_00150"));
        assert!(!reader_l1.may_contain(b"non_existent_key_xyz_9999"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_tombstone_in_bloom_filter_correctness() {
        let (dir, scratch) = unique_scratch("tombstone_bloom");
        let mut engine = LsmEngine::open(scratch, false).expect("engine open");

        // 1. Write key "account_42" = "v1_old" along with padding keys and flush to L0
        engine.put_slice(b"account_00", b"val_00").unwrap();
        engine.put_slice(b"account_42", b"v1_old").unwrap();
        engine.put_slice(b"account_99", b"val_99").unwrap();
        let l0_meta1 = engine.flush().unwrap().unwrap();
        assert_eq!(l0_meta1.level, 0);

        // Compact L0 to L1
        let comp1 = engine.compact_level(0).unwrap().unwrap();
        assert_eq!(comp1.level_to, 1);

        // Verify engine.get("account_42") returns Some("v1_old") from L1
        assert_eq!(engine.get(b"account_42").unwrap(), Some(b"v1_old".to_vec()));

        // 2. Delete "account_42" and write other keys so [min_key, max_key] covers account_00..account_99
        engine.put_slice(b"account_00", b"val_00_v2").unwrap();
        engine.delete_slice(b"account_42").unwrap();
        engine.put_slice(b"account_99", b"val_99_v2").unwrap();
        let l0_meta2 = engine.flush().unwrap().unwrap();
        assert_eq!(l0_meta2.level, 0);

        // Verify L0 SSTable's Bloom filter returns may_contain(b"account_42") == true
        let l0_reader =
            SstableReader::open(sst_file_name(l0_meta2.table_id), engine.scratch()).unwrap();
        assert!(l0_reader.bloom_filter().is_some());
        assert!(
            l0_reader.may_contain(b"account_42"),
            "Tombstone MUST be inserted into SSTable Bloom filter"
        );

        // Reset stats before query
        engine.reset_read_stats();

        // Query "account_42": must return Ok(None) because tombstone in L0 shadows L1!
        let get_res = engine.get(b"account_42").unwrap();
        assert_eq!(
            get_res, None,
            "L0 tombstone MUST shadow L1 value, returning None instead of resurrecting v1_old"
        );

        let stats = engine.read_stats();
        assert_eq!(stats.point_lookups, 1);
        assert!(stats.bloom_checks >= 1);
        assert!(
            stats.bloom_true_positives >= 1,
            "bloom_true_positives MUST increment when Bloom filter matches tombstone in L0"
        );
        assert_eq!(stats.bloom_negatives, 0);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_read_io_saved_and_empirical_fpr_benchmark() {
        let (dir, scratch) = unique_scratch("read_io_benchmark");
        let mut engine = LsmEngine::open(scratch, false).expect("engine open");
        // Ensure automatic compaction does not run unexpectedly during setup
        engine.set_compaction_options(CompactionOptions::default().l0_trigger_files(100));

        // Construct 8 SSTables with 500 keys each (4,000 keys total).
        // Each value is 75 bytes so each SSTable spans ~12 data blocks of 4 KiB each.
        // Flushes span from user_000000..user_798400.
        let mut all_inserted_keys: Vec<Vec<u8>> = Vec::with_capacity(4000);

        for f in 0..8u64 {
            for k in 0..500u64 {
                let key = format!("user_{:06}_{:02}", k * 1600, f).into_bytes();
                let val = vec![b'p'; 75];
                engine.put(key.clone(), val).unwrap();
                all_inserted_keys.push(key);
            }
            let meta = engine.flush().unwrap().expect("flush must succeed");
            assert_eq!(meta.entry_count, 500);

            if f == 0 {
                // Move table 0 to L1, then to L2
                engine.compact_level(0).unwrap();
                engine.compact_level(1).unwrap();
            } else if f == 1 {
                // Move table 1 to L1
                engine.compact_level(0).unwrap();
            }
            // Tables 2..=7 remain in L0 (6 tables in L0, 1 in L1, 1 in L2 = 8 tables across L0/L1/L2)
        }

        assert_eq!(all_inserted_keys.len(), 4000);
        {
            let manifest = engine.manifest();
            assert_eq!(manifest.levels[0].len(), 6);
            assert_eq!(manifest.levels[1].len(), 1);
            assert_eq!(manifest.levels[2].len(), 1);
        }

        // Generate 10,000 distinct non-existent keys falling inside block [first_key, last_key] intervals
        let mut missing_keys: Vec<Vec<u8>> = Vec::with_capacity(10_000);
        for q in 0..10_000usize {
            let k = (q / 20) % 499;
            let sub = q % 20;
            let missing = format!("user_{:06}_m_{:03}", k * 1600, sub).into_bytes();
            missing_keys.push(missing);
        }

        // 1. Run 10,000 queries with Bloom filter and block cache DISABLED to isolate Bloom I/O savings
        engine.set_block_cache_enabled(false);
        engine.set_bloom_enabled(false);
        engine.reset_read_stats();

        for key in &missing_keys {
            let res = engine.get(key).unwrap();
            assert_eq!(res, None);
        }

        let stats_no_bloom = engine.read_stats();
        assert_eq!(stats_no_bloom.point_lookups, 10_000);
        assert_eq!(stats_no_bloom.bloom_checks, 0);

        // Verify ~70,000–80,000 blocks read (> 200 MiB)
        assert!(
            (70_000..=80_000).contains(&stats_no_bloom.data_blocks_read),
            "Expected 70,000–80,000 data blocks read without Bloom, got {}",
            stats_no_bloom.data_blocks_read
        );
        assert!(
            stats_no_bloom.data_bytes_read > 200 * 1024 * 1024,
            "Expected > 200 MiB read without Bloom, got {} bytes",
            stats_no_bloom.data_bytes_read
        );

        // 2. Run the EXACT same 10,000 queries with Bloom filter ENABLED
        engine.set_bloom_enabled(true);
        engine.reset_read_stats();

        for key in &missing_keys {
            let res = engine.get(key).unwrap();
            assert_eq!(res, None);
        }

        let stats_with_bloom = engine.read_stats();
        assert_eq!(stats_with_bloom.point_lookups, 10_000);
        assert!(
            stats_with_bloom.bloom_checks >= 70_000,
            "Expected >= 70,000 Bloom checks, got {}",
            stats_with_bloom.bloom_checks
        );

        // Calculate block read reduction
        let blocks_saved = stats_no_bloom.data_blocks_read - stats_with_bloom.data_blocks_read;
        let reduction = blocks_saved as f64 / stats_no_bloom.data_blocks_read as f64;
        assert!(
            reduction > 0.985,
            "Expected > 98.5% block read reduction, got {:.2}% (no_bloom={}, with_bloom={})",
            reduction * 100.0,
            stats_no_bloom.data_blocks_read,
            stats_with_bloom.data_blocks_read
        );

        let bytes_saved = stats_no_bloom.data_bytes_read - stats_with_bloom.data_bytes_read;
        let bytes_reduction = bytes_saved as f64 / stats_no_bloom.data_bytes_read as f64;
        assert!(
            bytes_reduction > 0.985,
            "Expected > 98.5% bytes read reduction, got {:.2}%",
            bytes_reduction * 100.0
        );

        // Verify empirical FPR is ~0.8% (< 1.5%)
        let empirical_fpr = stats_with_bloom.empirical_fpr();
        assert!(
            empirical_fpr < 0.015,
            "Expected empirical FPR < 1.5%, got {:.4}",
            empirical_fpr
        );

        // Verify SSTable file opens saved (> 98.5% reduction thanks to in-memory Bloom filter pinning)
        let opens_saved = stats_no_bloom.sstables_opened - stats_with_bloom.sstables_opened;
        let opens_reduction = opens_saved as f64 / stats_no_bloom.sstables_opened as f64;
        assert!(
            opens_reduction > 0.985,
            "Expected > 98.5% SSTable open reduction, got {:.2}% (no_bloom={}, with_bloom={})",
            opens_reduction * 100.0,
            stats_no_bloom.sstables_opened,
            stats_with_bloom.sstables_opened
        );

        println!(
        "\n=== Phase 6 Head-to-Head Bloom Filter Read I/O Telemetry (10,000 missing-key point lookups across 8 SSTables / 4,000 keys) ===\n\
         Without Bloom Filters : sstables_opened = {}, data_blocks_read = {}, data_bytes_read = {} ({:.2} MiB)\n\
         With Bloom Filters    : sstables_opened = {}, data_blocks_read = {}, data_bytes_read = {} ({:.2} MiB)\n\
         Bloom Filter Probes   : checks = {}, negatives (skipped) = {}, false_positives = {}, empirical_fpr = {:.4}%\n\
         Read I/O Saved        : {} SSTable opens ({:.2}%), {} data blocks ({:.2}%), {} bytes ({:.2} MiB / {:.2}%)\n",
        stats_no_bloom.sstables_opened,
        stats_no_bloom.data_blocks_read,
        stats_no_bloom.data_bytes_read,
        stats_no_bloom.data_bytes_read as f64 / (1024.0 * 1024.0),
        stats_with_bloom.sstables_opened,
        stats_with_bloom.data_blocks_read,
        stats_with_bloom.data_bytes_read,
        stats_with_bloom.data_bytes_read as f64 / (1024.0 * 1024.0),
        stats_with_bloom.bloom_checks,
        stats_with_bloom.bloom_negatives,
        stats_with_bloom.bloom_false_positives,
        empirical_fpr * 100.0,
        opens_saved,
        opens_reduction * 100.0,
        blocks_saved,
        reduction * 100.0,
        bytes_saved,
        bytes_saved as f64 / (1024.0 * 1024.0),
        bytes_reduction * 100.0,
);

        // 3. Verify zero false negatives: all 4,000 existing keys must return Some(...)
        for key in &all_inserted_keys {
            let val = engine.get(key).unwrap();
            assert!(
                val.is_some(),
                "Zero false negatives contract violated for key {:?}",
                String::from_utf8_lossy(key)
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_corrupted_bloom_block_detection() {
        let (dir, scratch) = unique_scratch("corrupt_bloom");
        let mut engine = LsmEngine::open(scratch, false).expect("engine open");

        for i in 0..50u32 {
            let key = format!("user_{:04}", i).into_bytes();
            let val = format!("val_{:04}", i).into_bytes();
            engine.put(key, val).unwrap();
        }
        let meta = engine.flush().unwrap().unwrap();
        let sst_path = engine
            .scratch()
            .resolve_and_validate(sst_file_name(meta.table_id))
            .unwrap();

        // Read footer to find bloom offset and length
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&sst_path)
            .unwrap();
        let file_len = file.metadata().unwrap().len();
        file.seek(SeekFrom::Start(file_len - SSTABLE_FOOTER_SIZE as u64))
            .unwrap();
        let mut footer_buf = [0u8; SSTABLE_FOOTER_SIZE];
        file.read_exact(&mut footer_buf).unwrap();
        let footer = stratum_lsm::testing::SstableFooter::decode(
            &footer_buf,
            file_len - SSTABLE_FOOTER_SIZE as u64,
        )
        .unwrap();

        // 1. Corrupt the Bloom block CRC32C (last 4 bytes of bloom section)
        let crc_offset = footer.bloom_offset + footer.bloom_len - 4;
        file.seek(SeekFrom::Start(crc_offset)).unwrap();
        let mut orig_crc = [0u8; 4];
        file.read_exact(&mut orig_crc).unwrap();
        let corrupt_crc = [orig_crc[0] ^ 0xFF, orig_crc[1], orig_crc[2], orig_crc[3]];
        file.seek(SeekFrom::Start(crc_offset)).unwrap();
        file.write_all(&corrupt_crc).unwrap();
        file.sync_all().unwrap();

        let open_err =
            SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).unwrap_err();
        match open_err {
            StorageError::CrcMismatch { offset, .. } => {
                assert_eq!(offset, crc_offset);
            }
            other => panic!(
                "Expected CrcMismatch for corrupted bloom CRC, got {:?}",
                other
            ),
        }

        // Restore valid CRC
        file.seek(SeekFrom::Start(crc_offset)).unwrap();
        file.write_all(&orig_crc).unwrap();
        file.sync_all().unwrap();

        // Verify it opens cleanly again
        assert!(SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).is_ok());

        // 2. Corrupt the Bloom filter version in the header (byte 4) and recompute CRC
        // Read the bloom payload
        let bloom_payload_len = (footer.bloom_len - 4) as usize;
        file.seek(SeekFrom::Start(footer.bloom_offset)).unwrap();
        let mut bloom_buf = vec![0u8; bloom_payload_len];
        file.read_exact(&mut bloom_buf).unwrap();

        // Modify version to 99
        bloom_buf[4] = 99;
        let new_crc = crc32c(&bloom_buf);

        file.seek(SeekFrom::Start(footer.bloom_offset)).unwrap();
        file.write_all(&bloom_buf).unwrap();
        file.write_all(&new_crc.to_le_bytes()).unwrap();
        file.sync_all().unwrap();

        let ver_err =
            SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).unwrap_err();
        match ver_err {
            StorageError::SstableCorrupted { reason, .. } => {
                assert!(
                    reason.contains("version") || reason.contains("Bloom"),
                    "Expected corruption error describing unsupported version, got: {}",
                    reason
                );
            }
            other => panic!(
                "Expected SstableCorrupted for bad Bloom version, got {:?}",
                other
            ),
        }

        // 3. Corrupt num_hashes to 0
        bloom_buf[4] = BLOOM_VERSION;
        bloom_buf[5] = 0; // invalid num_hashes
        let new_crc2 = crc32c(&bloom_buf);
        file.seek(SeekFrom::Start(footer.bloom_offset)).unwrap();
        file.write_all(&bloom_buf).unwrap();
        file.write_all(&new_crc2.to_le_bytes()).unwrap();
        file.sync_all().unwrap();

        let hash_err =
            SstableReader::open(sst_file_name(meta.table_id), engine.scratch()).unwrap_err();
        match hash_err {
            StorageError::SstableCorrupted { reason, .. } => {
                assert!(
                    reason.contains("num_hashes") || reason.contains("Bloom"),
                    "Expected corruption error describing invalid num_hashes, got: {}",
                    reason
                );
            }
            other => panic!(
                "Expected SstableCorrupted for num_hashes=0, got {:?}",
                other
            ),
        }

        let _ = fs::remove_dir_all(dir);
    }
}

mod manifest_flush {
    // Comprehensive tests for Phase 3 Manifest persistence, atomic Memtable flush,
    // crash-stage atomicity (old state vs new state, never mixed), and orphan cleanup.

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stratum_lsm::testing::Memtable;
    use stratum_lsm::testing::SENTINEL_FILE_NAME;
    use stratum_lsm::testing::{
        flush_memtable_atomic, Manifest, DEFAULT_NUM_LEVELS, MANIFEST_FILE_NAME,
        MANIFEST_TEMP_FILE_NAME,
    };
    use stratum_lsm::testing::{sst_file_name, sst_temp_file_name, SstableReader, SstableWriter};
    use stratum_lsm::testing::{wal_file_name, WalRecordKind, WalRecovery, WalWriter};
    use stratum_lsm::ScratchDir;
    use stratum_lsm::SstableMeta;
    use stratum_lsm::StorageError;

    static MANIFEST_TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn unique_manifest_scratch(name: &str) -> (PathBuf, ScratchDir) {
        let id = MANIFEST_TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stratum_manifest_test_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        let scratch = ScratchDir::create(&p).expect("scratch creation must succeed");
        (p, scratch)
    }

    #[test]
    fn test_manifest_encode_decode_save_and_crc_verification() {
        let (dir, scratch) = unique_manifest_scratch("save_load");

        let mut manifest = Manifest::load_or_create(&scratch).expect("create initial manifest");
        assert_eq!(manifest.last_seq, 0);
        assert_eq!(manifest.next_table_id, 1);
        assert_eq!(manifest.active_wal_segment, 1);
        assert_eq!(manifest.levels.len(), DEFAULT_NUM_LEVELS);
        assert_eq!(manifest.total_tables(), 0);

        // Ensure MANIFEST.tmp was renamed away and MANIFEST exists
        assert!(!scratch
            .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
            .unwrap()
            .exists());
        assert!(scratch
            .resolve_and_validate(MANIFEST_FILE_NAME)
            .unwrap()
            .exists());

        // Record 2 flushed tables in L0 and 1 table in L1
        let meta1 = SstableMeta {
            table_id: 1,
            level: 0,
            file_size: 4096,
            entry_count: 50,
            min_seq: 1,
            max_seq: 50,
            min_key: b"a".to_vec(),
            max_key: b"m".to_vec(),
        };
        manifest.record_flush(meta1.clone(), 2, &scratch).unwrap();

        let meta2 = SstableMeta {
            table_id: 2,
            level: 0,
            file_size: 8192,
            entry_count: 100,
            min_seq: 51,
            max_seq: 150,
            min_key: b"b".to_vec(),
            max_key: b"z".to_vec(),
        };
        manifest.record_flush(meta2.clone(), 3, &scratch).unwrap();

        // Reload from disk and verify identical state
        let loaded = Manifest::load(&scratch).expect("load manifest from disk");
        assert_eq!(loaded, manifest);
        assert_eq!(loaded.last_seq, 150);
        assert_eq!(loaded.next_table_id, 3);
        assert_eq!(loaded.active_wal_segment, 3);
        assert_eq!(loaded.levels[0], vec![meta1, meta2]);
        assert!(loaded.live_table_ids().contains(&1));
        assert!(loaded.live_table_ids().contains(&2));

        // Flip 1 bit in MANIFEST on disk and verify CRC32C rejection
        let manifest_path = scratch.resolve_and_validate(MANIFEST_FILE_NAME).unwrap();
        let mut raw = fs::read(&manifest_path).unwrap();
        raw[10] ^= 0x01;
        fs::write(&manifest_path, &raw).unwrap();

        let err = Manifest::load(&scratch).unwrap_err();
        assert!(matches!(err, StorageError::CrcMismatch { .. }));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_atomic_memtable_flush_end_to_end_multi_cycle() {
        let (dir, scratch) = unique_manifest_scratch("atomic_flush_cycles");

        let mut manifest = Manifest::load_or_create(&scratch).unwrap();
        let mut wal =
            WalWriter::open(wal_file_name(manifest.active_wal_segment), &scratch, true).unwrap();
        let mut memtable = Memtable::new();

        // Flush on empty memtable is a clean no-op
        assert_eq!(
            flush_memtable_atomic(&mut memtable, &mut wal, &mut manifest, &scratch).unwrap(),
            None
        );

        // Cycle 1: Write 30 keys to WAL + Memtable, then flush
        for i in 1..=30u64 {
            let k = format!("k_{:03}", i).into_bytes();
            let v = format!("v_c1_{:03}", i).into_bytes();
            wal.append(i, WalRecordKind::Put, &k, &v).unwrap();
            memtable.put_with_seq(k, v, i).unwrap();
        }

        let meta1 = flush_memtable_atomic(&mut memtable, &mut wal, &mut manifest, &scratch)
            .unwrap()
            .expect("flush 1 must produce SstableMeta");

        assert_eq!(meta1.table_id, 1);
        assert_eq!(meta1.max_seq, 30);
        assert!(memtable.is_empty());
        assert_eq!(memtable.next_seq(), 31);
        assert_eq!(wal.segment_num(), 2);
        assert_eq!(manifest.active_wal_segment, 2);
        assert_eq!(manifest.last_seq, 30);
        // Old WAL segment 000001.wal must be deleted after manifest commit
        assert!(!scratch.resolve_and_validate("000001.wal").unwrap().exists());
        assert!(scratch.resolve_and_validate("000002.wal").unwrap().exists());
        assert!(scratch.resolve_and_validate("000001.sst").unwrap().exists());

        // Cycle 2: Write 20 more ops (including deletes), then flush
        for i in 31..=50u64 {
            let k = format!("k_{:03}", i - 30).into_bytes();
            if i % 2 == 0 {
                wal.append(i, WalRecordKind::Delete, &k, b"").unwrap();
                memtable.delete_with_seq(k, i).unwrap();
            } else {
                let v = format!("v_c2_{:03}", i).into_bytes();
                wal.append(i, WalRecordKind::Put, &k, &v).unwrap();
                memtable.put_with_seq(k, v, i).unwrap();
            }
        }

        let meta2 = flush_memtable_atomic(&mut memtable, &mut wal, &mut manifest, &scratch)
            .unwrap()
            .expect("flush 2 must produce SstableMeta");

        assert_eq!(meta2.table_id, 2);
        assert_eq!(meta2.min_seq, 31);
        assert_eq!(meta2.max_seq, 50);
        assert_eq!(memtable.next_seq(), 51);
        assert_eq!(wal.segment_num(), 3);
        assert!(!scratch.resolve_and_validate("000002.wal").unwrap().exists());
        assert!(scratch.resolve_and_validate("000003.wal").unwrap().exists());
        assert!(scratch.resolve_and_validate("000002.sst").unwrap().exists());

        // Verify both SSTables on disk can be opened and read cleanly
        let mut r1 = SstableReader::open(sst_file_name(1), &scratch).unwrap();
        let mut r2 = SstableReader::open(sst_file_name(2), &scratch).unwrap();
        assert_eq!(r1.get_value(b"k_002").unwrap(), Some(b"v_c1_002".to_vec()));
        // In table 2 (seq 32), k_002 was deleted (tombstone)
        assert!(r2.get_entry(b"k_002").unwrap().unwrap().is_tombstone());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_crash_at_every_flush_stage_preserves_old_or_new_state_and_cleans_orphans() {
        let (dir, scratch) = unique_manifest_scratch("crash_stages");

        // Initialize Manifest (state 0: active_wal_segment = 1, no SSTables)
        let mut manifest = Manifest::load_or_create(&scratch).unwrap();
        let mut wal = WalWriter::open("000001.wal", &scratch, true).unwrap();
        let mut memtable = Memtable::new();

        for seq in 1..=10u64 {
            let k = format!("key_{:02}", seq).into_bytes();
            let v = format!("val_{:02}", seq).into_bytes();
            wal.append(seq, WalRecordKind::Put, &k, &v).unwrap();
            memtable.put_with_seq(k, v, seq).unwrap();
        }
        drop(wal);

        // =========================================================================
        // Stage A Crash: Crash while writing 000001.sst.tmp (before rename to .sst)
        // =========================================================================
        let partial_tmp = scratch.resolve_and_validate(sst_temp_file_name(1)).unwrap();
        fs::write(&partial_tmp, b"partial_uncommitted_sstable_bytes").unwrap();

        // Restart & Recover:
        let recovered_manifest_a = Manifest::load(&scratch).unwrap();
        assert_eq!(recovered_manifest_a.total_tables(), 0);
        let cleanup_a = recovered_manifest_a.cleanup_orphans(&scratch).unwrap();
        assert_eq!(cleanup_a.temp_files_removed.len(), 1);
        assert!(!partial_tmp.exists());

        // WAL 000001.wal is untouched and recovers all 10 records into Memtable
        let mut rec_mem_a = Memtable::new();
        let wal_sum_a = WalRecovery::recover("000001.wal", &scratch, &mut rec_mem_a).unwrap();
        assert_eq!(wal_sum_a.records_replayed, 10);
        assert_eq!(rec_mem_a.get(b"key_10"), Some(&b"val_10"[..]));

        // =========================================================================
        // Stage B Crash: 000001.sst was written & renamed, and MANIFEST.tmp was
        // partially written, but MANIFEST was NOT renamed yet!
        // =========================================================================
        SstableWriter::write_from_memtable(&memtable, 1, 0, &scratch).unwrap();
        let manifest_tmp = scratch
            .resolve_and_validate(MANIFEST_TEMP_FILE_NAME)
            .unwrap();
        fs::write(&manifest_tmp, b"partial_manifest_tmp").unwrap();

        // Restart & Recover:
        // Old MANIFEST is still authoritative (0 tables, active_wal_segment = 1).
        let recovered_manifest_b = Manifest::load(&scratch).unwrap();
        assert_eq!(recovered_manifest_b.total_tables(), 0);
        assert_eq!(recovered_manifest_b.active_wal_segment, 1);

        let cleanup_b = recovered_manifest_b.cleanup_orphans(&scratch).unwrap();
        // Both MANIFEST.tmp and unreferenced 000001.sst must be removed as orphans!
        assert_eq!(cleanup_b.temp_files_removed.len(), 1);
        assert_eq!(cleanup_b.orphan_ssts_removed.len(), 1);
        assert!(!manifest_tmp.exists());
        assert!(!scratch.resolve_and_validate("000001.sst").unwrap().exists());

        // And 000001.wal still recovers all 10 acknowledged writes (pure OLD state, zero mix!)
        let mut rec_mem_b = Memtable::new();
        let wal_sum_b = WalRecovery::recover("000001.wal", &scratch, &mut rec_mem_b).unwrap();
        assert_eq!(wal_sum_b.records_replayed, 10);
        assert_eq!(rec_mem_b.get(b"key_01"), Some(&b"val_01"[..]));

        // =========================================================================
        // Stage C Crash: 000001.sst written, 000002.wal created, MANIFEST atomically
        // renamed, but crash happened BEFORE obsolete 000001.wal was deleted!
        // =========================================================================
        let meta = SstableWriter::write_from_memtable(&memtable, 1, 0, &scratch).unwrap();
        let _wal2 = WalWriter::open("000002.wal", &scratch, true).unwrap();
        manifest.record_flush(meta, 2, &scratch).unwrap();
        // Notice 000001.wal still exists on disk right now!
        assert!(scratch.resolve_and_validate("000001.wal").unwrap().exists());

        // Restart & Recover:
        // New MANIFEST is authoritative (1 table in L0, active_wal_segment = 2).
        let recovered_manifest_c = Manifest::load(&scratch).unwrap();
        assert_eq!(recovered_manifest_c.total_tables(), 1);
        assert_eq!(recovered_manifest_c.active_wal_segment, 2);

        let cleanup_c = recovered_manifest_c.cleanup_orphans(&scratch).unwrap();
        // Obsolete 000001.wal (< active_wal_segment 2) is cleaned up!
        assert_eq!(cleanup_c.obsolete_wals_removed.len(), 1);
        assert!(!scratch.resolve_and_validate("000001.wal").unwrap().exists());
        // Live 000001.sst, active 000002.wal, MANIFEST, and .lsm-scratch sentinel remain intact!
        assert!(scratch.resolve_and_validate("000001.sst").unwrap().exists());
        assert!(scratch.resolve_and_validate("000002.wal").unwrap().exists());
        assert!(scratch
            .resolve_and_validate(MANIFEST_FILE_NAME)
            .unwrap()
            .exists());
        assert!(scratch
            .resolve_and_validate(SENTINEL_FILE_NAME)
            .unwrap()
            .exists());

        let _ = fs::remove_dir_all(dir);
    }
}
