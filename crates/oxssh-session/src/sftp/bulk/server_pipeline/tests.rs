use super::*;

#[test]
fn append_uses_actual_file_size_for_lease_limit() {
    assert_eq!(append_offset(7, 3, 10).unwrap(), 7);
    assert!(append_offset(8, 3, 10).is_err());
    assert!(append_offset(u64::MAX, 1, 0).is_err());
    assert_eq!(append_offset(8, 3, 0).unwrap(), 8);
}

#[test]
fn only_disjoint_writes_to_the_same_non_append_handle_may_overtake() {
    let open = || Arc::new(std::fs::File::open(std::env::current_exe().unwrap()).unwrap());
    let range = |offset| Range {
        id: 1,
        offset,
        len: 8,
    };
    let active = Active {
        file: open(),
        writes: vec![range(0), range(16)],
    };
    let mut batch = Batch {
        file: active.file.clone(),
        token: [0; SFTP_BULK_TOKEN_LEN],
        ranges: vec![range(8), range(24)],
        total: 16,
        append: false,
        expected_size: 0,
        max_read: MAX_SFTP_READ_LEN,
        upload: true,
    };
    assert!(!active.conflicts(&batch));
    batch.ranges[1] = range(23);
    assert!(active.conflicts(&batch));
    batch.ranges[1] = range(24);
    batch.append = true;
    assert!(active.conflicts(&batch));
    batch.append = false;
    batch.file = open();
    assert!(active.conflicts(&batch));
}
