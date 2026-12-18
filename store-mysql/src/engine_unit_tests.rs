// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::records::{record_size, Reply, Writer};
use busbar_plugin_sdk::store as wire;

fn read_request(budget: usize, with_address: bool) -> Result<ReadReq> {
    let mut buf = Reply::new();
    buf.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: [1; 16],
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    if with_address {
        buf.put_pod_tail(
            wire::tag::ADDRESS,
            &wire::AddressRec { namespace: [2; 16] },
            b"key",
        )
        .unwrap();
    }
    ReadReq::decode(buf.as_bytes(), budget)
}

#[test]
fn a_read_decodes_to_owned_addresses_and_the_budget_refuses_a_large_request() {
    let req = read_request(usize::MAX, true).unwrap();
    assert_eq!(req.dataset, [1; 16]);
    assert_eq!(req.addresses.len(), 1);
    assert_eq!(req.addresses[0].0, [2; 16]);
    assert_eq!(req.addresses[0].1.as_slice(), b"key");
    let e = read_request(8, true).err().unwrap();
    assert_eq!(e.code(), refused::R_INVALID);
}

#[test]
fn a_request_for_another_dataset_is_refused() {
    let facts = Facts {
        dataset: [9; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: 3,
    };
    assert_eq!(
        bind(&facts, [1; 16]).unwrap_err().code(),
        refused::R_INVALID
    );
    assert!(bind(&facts, [9; 16]).is_ok());
}

#[test]
fn a_time_guard_bounds_are_half_open_and_unknown_flags_are_malformed() {
    let guard = |flags, not_before, before| wire::TimeGuard {
        flags,
        _r: 0,
        not_before,
        before,
    };
    let both = guard(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE, 10, 20);
    assert_eq!(
        [9, 10, 19, 20].map(|now| permits(&both, now).unwrap()),
        [false, true, true, false]
    );
    assert!(permits(&guard(0, 0, 0), 0).unwrap());
    assert!(permits(&guard(8, 0, 0), 0).is_err());
}

fn scan_request(max_rows: usize, max_bytes: usize) -> ScanReq {
    ScanReq {
        dataset: [1; 16],
        namespace: [2; 16],
        max_rows,
        max_bytes,
        generation: 0,
        allow_change: false,
        pinned: false,
        prefix: SecureVec::new(),
        after: None,
    }
}

#[test]
fn scan_selection_keeps_only_the_earliest_byte_bounded_prefix() {
    let req = scan_request(100, 4);
    let mut selected = Selection::new();
    for key in [b"dddd", b"cccc", b"bbbb", b"aaaa"] {
        selected.insert(key.to_vec(), 0, &req).unwrap();
    }
    assert_eq!(
        selected.keys.into_keys().collect::<Vec<_>>(),
        vec![b"aaaa".to_vec()]
    );
}

#[test]
fn scan_selection_preserves_empty_keys_and_byte_order() {
    let req = scan_request(3, 100);
    let mut selected = Selection::new();
    for key in [b"b".as_slice(), b"", b"a", b"c"] {
        selected.insert(key.to_vec(), 0, &req).unwrap();
    }
    assert_eq!(
        selected.keys.into_keys().collect::<Vec<_>>(),
        vec![b"".to_vec(), b"a".to_vec(), b"b".to_vec()]
    );
}

#[test]
fn scan_selection_retains_an_unfit_first_key_for_page_refusal() {
    let req = scan_request(100, 1);
    let mut selected = Selection::new();
    for key in [b"zz", b"aa", b"bb"] {
        selected.insert(key.to_vec(), 0, &req).unwrap();
    }
    assert_eq!(
        selected.keys.into_keys().collect::<Vec<_>>(),
        vec![b"aa".to_vec()]
    );
}

#[test]
fn read_retention_accounts_for_framing_and_discards_the_entire_prefix() {
    let mut expected = Reply::new();
    expected
        .put_pod_tail(wire::tag::VALUE, &wire::ValueRec { found: 1, _r: 0 }, b"a")
        .unwrap();
    expected
        .put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })
        .unwrap();
    let bound = expected.len();
    let sv = |b: &[u8]| Some(SecureVec::from(b));
    let mut retained = Some(Retained {
        used: 0,
        values: Vec::new(),
    });
    retain_read_value(&mut retained, sv(b"a"), bound);
    retain_read_value(&mut retained, None, bound);
    assert_eq!(retained.as_ref().unwrap().used, expected.len());
    retain_read_value(&mut retained, sv(b""), bound);
    assert!(retained.is_none());
    retain_read_value(&mut retained, None, bound);
    assert!(
        retained.is_none(),
        "overflow is sticky for subsequent reads"
    );
}

#[test]
fn scan_selection_preserves_the_first_unfit_boundary_after_earlier_insertions() {
    let req = scan_request(100, 4);
    let mut selected = Selection::new();
    selected.insert(b"b".to_vec(), 4, &req).unwrap();
    selected.insert(b"c".to_vec(), 0, &req).unwrap();
    selected.insert(b"a".to_vec(), 0, &req).unwrap();
    selected.insert(b"d".to_vec(), 0, &req).unwrap();
    assert_eq!(
        selected.keys.into_keys().collect::<Vec<_>>(),
        vec![b"a".to_vec()]
    );
    assert!(selected.more);
}

#[test]
fn scan_selection_counts_value_bytes_and_retains_empty_rows() {
    let req = scan_request(100, 4);
    let mut selected = Selection::new();
    selected.insert(b"".to_vec(), 0, &req).unwrap();
    selected.insert(b"a".to_vec(), 3, &req).unwrap();
    selected.insert(b"b".to_vec(), 0, &req).unwrap();
    assert_eq!(
        selected.keys.into_keys().collect::<Vec<_>>(),
        vec![b"".to_vec(), b"a".to_vec()]
    );
    assert!(selected.more);
}

#[test]
fn scan_row_accounting_matches_abi_padding_even_for_empty_rows() {
    for (key, value) in [(b"".as_slice(), b"".as_slice()), (b"k", b"value")] {
        let mut reply = Reply::new();
        slot::write_row(&mut reply, &mut SecureVec::new(), key, value).unwrap();
        assert_eq!(
            row_size((key.len() + value.len()) as u64),
            reply.len() as u64
        );
        assert!(reply.len() > key.len() + value.len());
    }
}

#[test]
fn scan_value_batches_bound_metadata_bytes_and_preserve_small_row_batching() {
    let small = (0..100).map(|_| (b"k".to_vec(), 4)).collect::<Vec<_>>();
    assert_eq!(value_batch_end(&small, 0), VALUE_BATCH);
    let large = vec![
        (b"a".to_vec(), BATCH_BYTES / 2),
        (b"b".to_vec(), BATCH_BYTES / 2),
        (b"c".to_vec(), 0),
    ];
    assert_eq!(value_batch_end(&large, 0), 1);
    assert_eq!(value_batch_end(&large, 1), 3);
}

#[test]
fn scan_selection_refuses_impossible_longblob_length_metadata() {
    let req = scan_request(10, 64);
    let mut selected = Selection::new();
    let error = selected
        .insert(b"key".to_vec(), u64::from(u32::MAX) + 1, &req)
        .unwrap_err();
    assert_eq!(error.code(), failed::F_INTERNAL);
    assert!(selected.keys.is_empty());
}

#[test]
fn scan_reply_capacity_accounting_checks_boundaries_without_allocating_payloads() {
    assert!(scan_reply_fits(16, 32, 16, 64));
    assert!(!scan_reply_fits(16, 33, 16, 64));
    assert!(!scan_reply_fits(16, u64::MAX, 16, 64));
    assert!(!scan_reply_fits(1, u64::MAX, 0, u64::MAX));
    assert!(!scan_reply_fits(0, u64::MAX, 1, u64::MAX));
    assert!(check_blob_length(u64::from(u32::MAX)).is_ok());
    assert!(check_blob_length(u64::from(u32::MAX) + 1).is_err());
    assert_eq!(row_size(u64::MAX), u64::MAX);
}

/// m3 (designer 1A 22:06, STORE-ATOMIC-K1): the packet floor is the largest packet a max_out commit really
/// sends, from the encoder's own rules. The worst case is one put whose key and value fill max_out, every byte
/// a value no escaping shortens (0xff): built here with the encoder `put` sends, plus its `COM_QUERY` byte.
#[test]
fn the_packet_floor_is_the_largest_packet_a_max_out_commit_sends() {
    let key = vec![0xffu8; 1024];
    let value = vec![0xffu8; REPLY_BYTES - key.len()];
    let statement = crate::wire::render_statement(
        PUT,
        (
            [0x5au8; 16].as_slice(),
            [0xa5u8; 32].as_slice(),
            key.as_slice(),
            value.as_slice(),
        )
            .into(),
    )
    .unwrap();
    let sent = 1 + statement.len() as u64;
    assert!(
        sent > REPLY_BYTES as u64,
        "a max_out commit's packet is larger than max_out"
    );
    assert_eq!(
        commit_packet_floor(REPLY_BYTES).unwrap(),
        sent,
        "the packet floor is the length of the packet a worst-case max_out commit sends"
    );
    let split = crate::wire::render_statement(
        PUT,
        (
            [0u8; 16].as_slice(),
            [0u8; 32].as_slice(),
            value.as_slice(),
            key.as_slice(),
        )
            .into(),
    )
    .unwrap();
    assert_eq!(
        1 + split.len() as u64,
        sent,
        "how the payload splits between key and value does not change the packet"
    );
}

#[test]
fn a_dataset_is_exactly_sixteen_bytes() {
    assert!(decode_dataset(&[0; 16], usize::MAX).is_ok());
    assert!(decode_dataset(&[0; 15], usize::MAX).is_err());
}

#[test]
fn the_input_budget_admits_exactly_its_size_on_every_entry() {
    assert!(admit(16, 16).is_ok());
    assert_eq!(admit(16, 15).unwrap_err().code(), refused::R_INVALID);
    assert!(decode_dataset(&[0; 16], 16).is_ok());
    assert_eq!(
        decode_dataset(&[0; 16], 15).unwrap_err().code(),
        refused::R_INVALID
    );
    let size = {
        let mut buf = Reply::new();
        buf.put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: [1; 16],
                guard: wire::TimeGuard {
                    flags: 0,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
            },
        )
        .unwrap();
        buf.len()
    };
    assert!(read_request(size, false).is_ok());
    assert_eq!(
        read_request(size - 1, false).err().unwrap().code(),
        refused::R_INVALID
    );
}

#[test]
fn a_read_with_unknown_guard_flags_is_refused_at_decode() {
    let mut buf = Reply::new();
    buf.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: [1; 16],
            guard: wire::TimeGuard {
                flags: 8,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    assert!(ReadReq::decode(buf.as_bytes(), usize::MAX).is_err());
    let known = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE | wire::TIME_BEFORE,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    assert!(guard_flags(&known).is_ok());
}

#[test]
fn a_keyset_cursor_only_moves_forward() {
    let mut cursor = None;
    advance(&mut cursor, vec![1; 32]).unwrap();
    advance(&mut cursor, vec![2; 32]).unwrap();
    assert_eq!(cursor.as_deref(), Some([2u8; 32].as_slice()));
    let same = advance(&mut cursor, vec![2; 32]).unwrap_err();
    assert_eq!(same.code(), failed::F_INTERNAL);
    let back = advance(&mut cursor, vec![1; 32]).unwrap_err();
    assert_eq!(back.code(), failed::F_INTERNAL);
    assert_eq!(cursor.as_deref(), Some([2u8; 32].as_slice()));
}

/// The page plus its SCAN_DONE must fit the reply: rows filling it exactly to the ceiling less SCAN_DONE stay,
/// one 8-byte step more trims the last row.
#[test]
fn scan_selection_leaves_room_for_scan_done_at_the_exact_boundary() {
    let overhead = record_size(std::mem::size_of::<wire::ScanDone>()).unwrap() as u64;
    let ceiling = REPLY_BYTES as u64 - overhead;
    let small = row_size(1);
    // The largest value length whose row is at most `target` bytes (row sizes step by 8).
    let fit = |target: u64| {
        let (mut low, mut high) = (0u64, REPLY_BYTES as u64);
        while low < high {
            let mid = (low + high).div_ceil(2);
            if row_size(1 + mid) <= target {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    };
    let exact = fit(ceiling - small);
    assert_eq!(
        row_size(1 + exact) + small,
        ceiling,
        "the rows fill the page exactly"
    );
    let req = scan_request(100, usize::MAX);
    let mut kept = Selection::new();
    kept.insert(b"a".to_vec(), exact, &req).unwrap();
    kept.insert(b"b".to_vec(), 0, &req).unwrap();
    assert_eq!(kept.keys.len(), 2, "rows that fit with SCAN_DONE are kept");
    assert!(!kept.more);
    let over = fit(ceiling - small + 8);
    assert_eq!(row_size(1 + over) + small, ceiling + 8);
    let mut trimmed = Selection::new();
    trimmed.insert(b"a".to_vec(), over, &req).unwrap();
    trimmed.insert(b"b".to_vec(), 0, &req).unwrap();
    assert_eq!(
        trimmed.keys.into_keys().collect::<Vec<_>>(),
        vec![b"a".to_vec()],
        "no room is left for SCAN_DONE"
    );
    assert!(trimmed.more);
}

#[test]
fn every_decode_refuses_a_request_over_its_budget() {
    // The bytes are malformed too: only the budget's own words prove the budget refused them first.
    let bytes = [0u8; 64];
    let budget = "request exceeds the configured input_budget";
    for refusal in [
        ScanReq::decode(&bytes, 63).err().unwrap(),
        CommitReq::decode(&bytes, [0; 32], 63).err().unwrap(),
        ReadReq::decode(&bytes, 63).err().unwrap(),
    ] {
        assert_eq!(refusal.code(), refused::R_INVALID);
        assert_eq!(refusal.text(), budget);
    }
}

#[test]
fn a_key_batch_must_answer_the_lengths_it_listed() {
    let lengths = vec![(vec![1u8; 32], 1u64), (vec![2u8; 32], 2u64)];
    let row = |d: u8, key: &[u8]| (vec![d; 32], SecureVec::from(key));
    let both = vec![row(1, b"a"), row(2, b"bb")];
    assert!(keys_answer_lengths(&both, &lengths, 2).is_ok());
    // A short answer is inconsistent, never the namespace's end.
    let short = vec![row(1, b"a")];
    assert!(keys_answer_lengths(&short, &lengths, 2).is_err());
    assert!(keys_answer_lengths(&[], &lengths, 2).is_err());
    // A different digest or key length is inconsistent too.
    assert!(keys_answer_lengths(&[row(1, b"a"), row(3, b"bb")], &lengths, 2).is_err());
    assert!(keys_answer_lengths(&[row(1, b"a"), row(2, b"b")], &lengths, 2).is_err());
    // A batch may fetch fewer rows than were listed.
    assert!(keys_answer_lengths(&both[..1], &lengths, 1).is_ok());
}

#[test]
fn scan_selection_trims_to_the_reply_ceiling_when_the_page_bounds_do_not() {
    let req = scan_request(100, usize::MAX);
    let mut selected = Selection::new();
    let half = (REPLY_BYTES / 2) as u64;
    selected.insert(b"b".to_vec(), half, &req).unwrap();
    selected.insert(b"a".to_vec(), half, &req).unwrap();
    assert_eq!(
        selected.keys.into_keys().collect::<Vec<_>>(),
        vec![b"a".to_vec()]
    );
    assert!(selected.more);
}

/// Test support: the request decoders as the SDK's store adapter runs them (admit, decode, copy).
impl ReadReq {
    pub(crate) fn decode(req: &[u8], budget: usize) -> Result<Self> {
        admit(req.len(), budget)?;
        Self::of(&Read::parse(req)?)
    }
}

impl ScanReq {
    pub(crate) fn decode(req: &[u8], budget: usize) -> Result<Self> {
        admit(req.len(), budget)?;
        Self::of(&Scan::parse(req)?)
    }
}

impl CommitReq {
    pub(crate) fn decode(req: &[u8], fp: [u8; 32], budget: usize) -> Result<Self> {
        admit(req.len(), budget)?;
        let c = slot::try_decode_commit(busbar_plugin_sdk::records::Records::new(req)).map_err(
            |e| match e {
                slot::PrepareErr::Commit(slot::CommitErr::Fault(_)) => Bad::Malformed.fail(),
                slot::PrepareErr::Commit(slot::CommitErr::Refused) => Bad::Slot.fail(),
                slot::PrepareErr::Allocation => limit(),
            },
        )?;
        Self::of(&c, fp)
    }
}

pub(crate) fn decode_dataset(req: &[u8], budget: usize) -> Result<[u8; 16]> {
    admit(req.len(), budget)?;
    req.try_into().map_err(|_| Bad::Dataset.fail())
}

/// A scripted MySQL server for driving the engine over a real socket (this file's tests only).
mod scripted {
    use super::{Crypto, SecureVec};
    use busbar_plugin_sdk::host::Hash;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) use crate::mock_mysql::{accept, packet, read_packet, text_row, OK};

    pub(super) const BLOB: (u8, u16) = (0xfc, 0);
    pub(super) const LONGLONG: (u8, u16) = (0x08, 0);

    /// The host's crypto as the engine sees it, counting SHA-256 digests.
    pub(super) struct CountingCrypto {
        pub(super) sha256: AtomicUsize,
    }

    impl Crypto for CountingCrypto {
        fn digest(&self, hash: Hash, data: &[u8]) -> crate::wire::Result<SecureVec> {
            match hash {
                Hash::Sha256 => {
                    self.sha256.fetch_add(1, Ordering::Relaxed);
                    Ok(SecureVec::from(crate::local_crypto::sha256(data).to_vec()))
                }
                _ => panic!("unexpected hash {hash:?}"),
            }
        }
        fn rsa_oaep_sha1(&self, _: &[u8], _: &[u8]) -> crate::wire::Result<Vec<u8>> {
            panic!("unexpected rsa")
        }
        fn random(&self, buf: &mut [u8]) -> crate::wire::Result<()> {
            buf.fill(1);
            Ok(())
        }
    }

    pub(super) fn send_result(
        sock: &mut std::net::TcpStream,
        cols: &[(u8, u16)],
        rows: &[Vec<u8>],
    ) {
        crate::mock_mysql::write_result(sock, cols, rows).unwrap();
    }
}

#[test]
fn scan_reuses_verified_address_hashes_when_fetching_values() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) use crate::mock_mysql::{accept, packet, read_packet, text_row, OK};

    let ns = [2u8; 16];
    let mut entries = vec![
        (b"k1".to_vec(), b"val-1".to_vec()),
        (b"k2".to_vec(), b"val-2".to_vec()),
    ];
    let mut hashed: Vec<([u8; 32], Vec<u8>, Vec<u8>)> = entries
        .drain(..)
        .map(|(k, v)| {
            let mut cat = ns.to_vec();
            cat.extend_from_slice(&k);
            let h: [u8; 32] = crate::local_crypto::sha256(&cat);
            (h, k, v)
        })
        .collect();
    hashed.sort_by_key(|(h, _, _)| *h);
    let server_rows = hashed.clone();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        // SET ISOLATION, START TRANSACTION
        for _ in 0..2 {
            let _ = read_packet(&mut sock).unwrap();
            sock.write_all(&packet(1, &OK)).unwrap();
        }
        // generation lookup -> 0 rows
        let _ = read_packet(&mut sock).unwrap();
        send_result(&mut sock, &[BLOB, BLOB], &[]);
        // head_statement lengths (4 cols: digest, key_head, key_len, value_len)
        let _ = read_packet(&mut sock).unwrap();
        let len_rows: Vec<Vec<u8>> = server_rows
            .iter()
            .map(|(h, k, v)| {
                let kl = k.len().to_string();
                let vl = v.len().to_string();
                text_row(&[
                    Some(h.as_slice()),
                    Some(crate::schema::key_head(k)),
                    Some(kl.as_bytes()),
                    Some(vl.as_bytes()),
                ])
            })
            .collect();
        send_result(&mut sock, &[BLOB, BLOB, LONGLONG, LONGLONG], &len_rows);
        // READ_KEYS raw-key verification
        let _ = read_packet(&mut sock).unwrap();
        let key_rows: Vec<Vec<u8>> = server_rows
            .iter()
            .map(|(h, k, _)| text_row(&[Some(h.as_slice()), Some(k.as_slice())]))
            .collect();
        send_result(&mut sock, &[BLOB, BLOB], &key_rows);
        // value fetch
        let _ = read_packet(&mut sock).unwrap();
        let val_rows: Vec<Vec<u8>> = server_rows
            .iter()
            .map(|(_, k, v)| text_row(&[Some(k.as_slice()), Some(v.as_slice())]))
            .collect();
        send_result(&mut sock, &[BLOB, BLOB], &val_rows);
        // COMMIT
        let _ = read_packet(&mut sock).unwrap();
        sock.write_all(&packet(1, &OK)).unwrap();
    });

    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let req = ScanReq {
        dataset: [1; 16],
        namespace: ns,
        prefix: SecureVec::new(),
        after: None,
        pinned: false,
        allow_change: true,
        generation: 0,
        max_rows: 10,
        max_bytes: 1024,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let mut out = Rows::new();
        scan(&mut conn, &crypto, &facts, &req, &mut out)
            .await
            .expect("scan succeeds");
        assert_eq!(
            crypto.sha256.load(Ordering::Relaxed),
            1 + 2,
            "generation (1) + check_key per row (2), with no redundant re-hash during value fetch"
        );
    });
    server.join().unwrap();
}

/// A range delete binds as many hashes per statement as the explicit client packet ceiling admits (all of a key
/// batch without one), and the batched statement it sends fits that ceiling.
#[test]
fn a_range_delete_batches_its_hashes_within_the_packet_bound() {
    assert_eq!(delete_rows(None).unwrap(), FETCH_ROWS);
    for bound in [1024, 4096, 1 << 20] {
        let rows = delete_rows(Some(bound)).unwrap();
        assert!((1..=FETCH_ROWS).contains(&rows), "{bound}: {rows}");
        assert!(
            !slot::capacity_exceeded([1, delete_len(rows).unwrap()], bound),
            "{bound}: {rows}"
        );
        let next = delete_len(rows + 1).unwrap();
        assert!(
            rows == FETCH_ROWS || slot::capacity_exceeded([1, next], bound),
            "{bound}: {rows}"
        );
    }
    assert_eq!(delete_rows(Some(1 << 20)).unwrap(), FETCH_ROWS);
}

/// A range delete sends one batched DELETE per key batch, not one round trip per matching key, while the
/// namespace's exclusive lock is held; only the matching keys' hashes are in it.
#[test]
fn a_range_delete_sends_one_delete_per_key_batch() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let ns = [2u8; 16];
    let hex = |h: &[u8; 32]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let keys: [&[u8]; 5] = [b"pa", b"pb", b"pc", b"pzz", b"qa"];
    let mut rows: Vec<([u8; 32], Vec<u8>)> = keys
        .iter()
        .map(|k| {
            let mut cat = ns.to_vec();
            cat.extend_from_slice(k);
            (crate::local_crypto::sha256(&cat), k.to_vec())
        })
        .collect();
    rows.sort_by_key(|(h, _)| *h);
    let server_rows = rows.clone();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        // key batch 1: lengths, then keys
        let _ = read_packet(&mut sock).unwrap();
        let len_rows: Vec<Vec<u8>> = server_rows
            .iter()
            .map(|(h, k)| {
                let kl = k.len().to_string();
                text_row(&[Some(h.as_slice()), Some(kl.as_bytes())])
            })
            .collect();
        send_result(&mut sock, &[BLOB, LONGLONG], &len_rows);
        let _ = read_packet(&mut sock).unwrap();
        let key_rows: Vec<Vec<u8>> = server_rows
            .iter()
            .map(|(h, k)| text_row(&[Some(h.as_slice()), Some(k.as_slice())]))
            .collect();
        send_result(&mut sock, &[BLOB, BLOB], &key_rows);
        // every DELETE until key batch 2's lengths, which answer no rows
        let mut deletes = Vec::new();
        loop {
            let (_, body) = read_packet(&mut sock).unwrap();
            let text = String::from_utf8_lossy(&body[1..]).into_owned();
            if !text.starts_with("DELETE") {
                send_result(&mut sock, &[BLOB, LONGLONG], &[]);
                return deletes;
            }
            deletes.push(text);
            sock.write_all(&packet(1, &OK)).unwrap();
        }
    });

    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let m = Mutn {
        ns,
        tag: busbar_plugin_sdk::typed::store::MUTATION_DELETE_RANGE,
        key: SecureVec::from(b"p".to_vec()),
        value: SecureVec::new(),
        exact_length: 2,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        delete_range(&mut conn, &crypto, &m)
            .await
            .expect("range delete succeeds");
    });
    let deletes = server.join().unwrap();
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    assert!(deletes[0].contains("address_hash IN ("), "{}", deletes[0]);
    for (h, k) in &rows {
        let doomed = k.len() == 2 && k.starts_with(b"p");
        assert_eq!(deletes[0].contains(&hex(h)), doomed, "{k:?}");
    }
}

/// A read batch's statements close their `IN (` list with exactly one placeholder per address, so one length
/// statement and one value statement bind a whole batch of hashes after the namespace.
#[test]
fn a_read_batch_statement_binds_one_placeholder_per_address() {
    assert_eq!(in_statement(READ_LENGTHS, 1), format!("{READ_LENGTHS}?)"));
    let sql = in_statement(READ_VALUES, VALUE_BATCH);
    assert!(sql.starts_with(READ_VALUES) && sql.ends_with("?)"), "{sql}");
    assert_eq!(sql.matches('?').count(), 1 + VALUE_BATCH, "{sql}");
}

#[test]
fn hash_batch_rows_bounds_read_and_scan_in_statements_to_request_limit() {
    for template in [READ_LENGTHS, READ_VALUES, READ_KEYS, SCAN_VALUES] {
        for bound in [1024, 4096] {
            let rows = hash_batch_rows(template, VALUE_BATCH, Some(bound)).unwrap();
            assert!((1..VALUE_BATCH).contains(&rows), "{bound}: {rows}");
            assert!(
                !slot::capacity_exceeded([1, hash_batch_len(template, rows).unwrap()], bound),
                "{bound}: {rows}"
            );
            assert!(
                slot::capacity_exceeded([1, hash_batch_len(template, rows + 1).unwrap()], bound),
                "{bound}: {rows}"
            );
        }
    }
}

#[test]
fn read_stops_fetching_values_on_probed_overflow_and_refuses_length_mismatch() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let ns = [2u8; 16];
    let hash_of = |k: &[u8]| -> [u8; 32] {
        let mut cat = ns.to_vec();
        cat.extend_from_slice(k);
        crate::local_crypto::sha256(&cat)
    };
    let h1 = hash_of(b"k1");
    let h2 = hash_of(b"k2");

    // Case A: probed sizes > REPLY_BYTES -> client uses READ_KEYS and never READ_VALUES.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        let mut seen = Vec::new();
        // READ COMMITTED, START TRANSACTION, LOCK_S
        for _ in 0..3 {
            let (_, body) = read_packet(&mut sock).unwrap();
            seen.push(String::from_utf8_lossy(&body[1..]).into_owned());
            if seen.last().unwrap().starts_with("SELECT ns FROM") {
                send_result(&mut sock, &[BLOB], &[text_row(&[Some(ns.as_slice())])]);
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
            }
        }
        // READ_LENGTHS -> two 9 MiB rows
        let (_, body) = read_packet(&mut sock).unwrap();
        let sql = String::from_utf8_lossy(&body[1..]).into_owned();
        assert!(sql.contains("OCTET_LENGTH(value)"), "{sql}");
        seen.push(sql);
        let len_9m = (9 * 1024 * 1024).to_string();
        send_result(
            &mut sock,
            &[BLOB, LONGLONG, LONGLONG],
            &[
                text_row(&[Some(h1.as_slice()), Some(b"2"), Some(len_9m.as_bytes())]),
                text_row(&[Some(h2.as_slice()), Some(b"2"), Some(len_9m.as_bytes())]),
            ],
        );
        // Must be READ_KEYS, NOT READ_VALUES.
        let (_, body) = read_packet(&mut sock).unwrap();
        let sql = String::from_utf8_lossy(&body[1..]).into_owned();
        assert!(sql.starts_with("SELECT address_hash,raw_key FROM"), "{sql}");
        seen.push(sql);
        send_result(
            &mut sock,
            &[BLOB, BLOB],
            &[
                text_row(&[Some(h1.as_slice()), Some(b"k1")]),
                text_row(&[Some(h2.as_slice()), Some(b"k2")]),
            ],
        );
        // CLOCK + COMMIT
        let _ = read_packet(&mut sock).unwrap();
        send_result(&mut sock, &[LONGLONG], &[text_row(&[Some(b"1700000000")])]);
        let _ = read_packet(&mut sock).unwrap();
        sock.write_all(&packet(1, &OK)).unwrap();
        seen
    });

    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let req = ReadReq {
        dataset: [1; 16],
        guard: wire::TimeGuard {
            flags: 0,
            _r: 0,
            not_before: 0,
            before: 0,
        },
        addresses: vec![
            (ns, SecureVec::from(b"k1".as_slice())),
            (ns, SecureVec::from(b"k2".as_slice())),
        ],
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let mut out = Values::new();
        let err = read(&mut conn, &crypto, &facts, &req, &mut out)
            .await
            .unwrap_err();
        assert_eq!(err.code(), failed::F_LIMIT);
    });
    let seen = server.join().unwrap();
    assert!(!seen
        .iter()
        .any(|s| s.contains("address_hash,raw_key,value")));

    // Case B: probed value length differs from fetched value length -> F_INTERNAL.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        for _ in 0..3 {
            let (_, body) = read_packet(&mut sock).unwrap();
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            if sql.starts_with("SELECT ns FROM") {
                send_result(&mut sock, &[BLOB], &[text_row(&[Some(ns.as_slice())])]);
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
            }
        }
        // READ_LENGTHS reports value_len = 5.
        let _ = read_packet(&mut sock).unwrap();
        send_result(
            &mut sock,
            &[BLOB, LONGLONG, LONGLONG],
            &[text_row(&[Some(h1.as_slice()), Some(b"2"), Some(b"5")])],
        );
        // READ_VALUES returns value of length 6 ("tamper").
        let _ = read_packet(&mut sock).unwrap();
        send_result(
            &mut sock,
            &[BLOB, BLOB, BLOB],
            &[text_row(&[
                Some(h1.as_slice()),
                Some(b"k1"),
                Some(b"tamper"),
            ])],
        );
    });
    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let mut out = Values::new();
        let err = read(
            &mut conn,
            &crypto,
            &facts,
            &ReadReq {
                dataset: [1; 16],
                guard: wire::TimeGuard {
                    flags: 0,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
                addresses: vec![(ns, SecureVec::from(b"k1".as_slice()))],
            },
            &mut out,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), failed::F_INTERNAL);
    });
    server.join().unwrap();
}

#[test]
fn scan_pushes_prefix_and_after_into_server_queries() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let ns = [2u8; 16];
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        // SET ISOLATION, START TRANSACTION
        for _ in 0..2 {
            let _ = read_packet(&mut sock).unwrap();
            sock.write_all(&packet(1, &OK)).unwrap();
        }
        // generation lookup -> empty
        let _ = read_packet(&mut sock).unwrap();
        send_result(&mut sock, &[BLOB, BLOB], &[]);
        // scan_key_batch lengths -> empty
        let (_, body) = read_packet(&mut sock).unwrap();
        let sql = String::from_utf8_lossy(&body[1..]).into_owned();
        send_result(&mut sock, &[BLOB, LONGLONG, LONGLONG], &[]);
        // COMMIT
        let _ = read_packet(&mut sock).unwrap();
        sock.write_all(&packet(1, &OK)).unwrap();
        sql
    });
    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let req = ScanReq {
        dataset: [1; 16],
        namespace: ns,
        max_rows: 10,
        max_bytes: 1024,
        generation: 0,
        allow_change: true,
        pinned: false,
        prefix: SecureVec::from(b"p".as_slice()),
        after: Some(SecureVec::from(b"pa".as_slice())),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let mut out = Rows::new();
        scan(&mut conn, &crypto, &facts, &req, &mut out)
            .await
            .unwrap();
    });
    let sql = server.join().unwrap();
    assert!(sql.contains("FORCE INDEX (idx_key_head)"), "{sql}");
    assert!(sql.contains("key_head>X'7061'"), "{sql}");
    assert!(sql.contains("key_head<X'71'"), "{sql}");
}

#[test]
fn delete_range_pushes_length_and_prefix_and_candidate_fits_measures_prefix() {
    let ns = [2u8; 16];
    let prefix = vec![b'p'; 512];
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: [1; 16],
                writer: [7; 16],
                operation: [8; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: 0,
            seq: 1,
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    out.put_pod_tail(
        wire::tag::MUTATION,
        &wire::MutationRec {
            namespace: ns,
            tag: wire::MUTATION_DELETE_RANGE,
            key_len: prefix.len() as u32,
            exact_length: 600,
        },
        &prefix,
    )
    .unwrap();
    out.put(wire::tag::RESULT, b"result").unwrap();
    let req = CommitReq::decode(out.as_bytes(), [9; 32], usize::MAX).unwrap();
    // 512-byte prefix hex-expands to > 1024 bytes in DELETE_KEYS/DELETE_LENGTHS, so bound=1024 must refuse.
    assert!(!candidate_fits(&req, 1024).unwrap());
    assert!(candidate_fits(&req, 4096).unwrap());
}

#[test]
fn commit_batches_predicate_and_mutation_collision_reads_in_in_clauses() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let ns = [4u8; 16];
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: [1; 16],
                writer: [7; 16],
                operation: [8; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: 0,
            seq: 1,
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    for k in [b"p1".as_slice(), b"p2"] {
        out.put_pod_tail(
            wire::tag::PREDICATE,
            &wire::PredicateRec {
                namespace: ns,
                tag: wire::PREDICATE_ABSENT,
                key_len: k.len() as u32,
            },
            k,
        )
        .unwrap();
    }
    for (k, v) in [(b"m1".as_slice(), b"v1".as_slice()), (b"m2", b"v2")] {
        out.put_pod_tail(
            wire::tag::MUTATION,
            &wire::MutationRec {
                namespace: ns,
                tag: wire::MUTATION_PUT,
                key_len: k.len() as u32,
                exact_length: 0,
            },
            &[k, v].concat(),
        )
        .unwrap();
    }
    out.put(wire::tag::RESULT, b"result").unwrap();
    let req = CommitReq::decode(out.as_bytes(), [9; 32], usize::MAX).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        let mut queries = Vec::new();
        while let Some((_, body)) = read_packet(&mut sock) {
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            queries.push(sql.clone());
            if sql.starts_with("SELECT TIMESTAMPDIFF") {
                send_result(&mut sock, &[LONGLONG], &[text_row(&[Some(b"1700000000")])]);
            } else if sql.starts_with("SELECT seq,fp,verdict,observed") {
                send_result(
                    &mut sock,
                    &[LONGLONG, BLOB, LONGLONG, LONGLONG],
                    &[text_row(&[
                        Some(b"0"),
                        Some(&[0u8; 32]),
                        Some(b"0"),
                        Some(b"0"),
                    ])],
                );
            } else if sql.starts_with("SELECT address_hash,OCTET_LENGTH") {
                // Predicates absent.
                send_result(&mut sock, &[BLOB, LONGLONG, LONGLONG], &[]);
            } else if sql.starts_with("SELECT address_hash,raw_key")
                || sql.starts_with("SELECT raw_key,value")
            {
                // Both mutation pre-read keys and the generation are absent.
                send_result(&mut sock, &[BLOB, BLOB], &[]);
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
                if sql == "COMMIT" {
                    break;
                }
            }
        }
        queries
    });

    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let res = commit(&mut conn, &crypto, &facts, &req).await.unwrap();
        assert_eq!(res.code, wire::COMMIT_APPLIED);
    });
    let queries = server.join().unwrap();
    // 1 batched READ_KEYS for 2 PREDICATE_ABSENT predicates (2 hashes in IN) + 1 batched READ_KEYS for 2 PUTs (2 hashes in IN).
    let read_keys_queries: Vec<&String> = queries
        .iter()
        .filter(|q| {
            q.starts_with("SELECT address_hash,raw_key FROM")
                && q.contains("address_hash IN (X'")
                && q.matches("X'").count() == 3
        })
        .collect();
    assert_eq!(read_keys_queries.len(), 2, "{queries:?}");
    assert!(
        !queries
            .iter()
            .any(|q| q.starts_with("SELECT address_hash,OCTET_LENGTH")),
        "PREDICATE_ABSENT must use key-only queries: {queries:?}"
    );
}

#[test]
fn record_fits_accounts_for_read_and_scan_framing() {
    assert!(!record_fits(b"large".len(), REPLY_BYTES - b"large".len()));
    let (mut lo, mut hi) = (0usize, REPLY_BYTES);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if record_fits(b"large".len(), mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    assert!(lo < REPLY_BYTES - b"large".len());
    assert!(record_fits(b"large".len(), lo));
    assert!(!record_fits(b"large".len(), lo + 1));
    assert!(read_entry_fits(lo));
    assert!(scan_row_fits(b"large".len(), lo));
}

#[test]
fn conditions_hold_streams_values_and_rejects_missing_row_in_value_fetch() {
    use self::scripted::*;
    use std::sync::atomic::AtomicUsize;

    let ns = [4u8; 16];
    let h1 = crate::local_crypto::sha256(&[ns.as_slice(), b"c1"].concat());
    let h2 = crate::local_crypto::sha256(&[ns.as_slice(), b"c2"].concat());
    let conds = vec![
        Cond {
            ns,
            tag: wire::PREDICATE_ABSENT,
            key: SecureVec::from(b"absent".as_slice()),
            expected: SecureVec::new(),
        },
        Cond {
            ns,
            tag: wire::PREDICATE_EXACT,
            key: SecureVec::from(b"c1".as_slice()),
            expected: SecureVec::from(b"v1".as_slice()),
        },
        Cond {
            ns,
            tag: wire::PREDICATE_EXACT,
            key: SecureVec::from(b"c2".as_slice()),
            expected: SecureVec::from(b"v2".as_slice()),
        },
    ];

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        while let Some((_, body)) = read_packet(&mut sock) {
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            if sql.starts_with("SELECT address_hash,raw_key FROM") {
                send_result(&mut sock, &[BLOB, BLOB], &[]);
            } else if sql.starts_with("SELECT address_hash,OCTET_LENGTH") {
                send_result(
                    &mut sock,
                    &[BLOB, LONGLONG, LONGLONG],
                    &[
                        text_row(&[Some(&h1), Some(b"2"), Some(b"2")]),
                        text_row(&[Some(&h2), Some(b"2"), Some(b"2")]),
                    ],
                );
            } else if sql.starts_with("SELECT address_hash,raw_key,value") {
                // Omit h2 even though READ_LENGTHS reported both hashes present.
                send_result(
                    &mut sock,
                    &[BLOB, BLOB, BLOB],
                    &[text_row(&[Some(&h1), Some(b"c1"), Some(b"v1")])],
                );
                break;
            }
        }
    });
    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let err = conditions_hold(&mut conn, &crypto, &conds)
            .await
            .expect_err("missing row in READ_VALUES must return F_INTERNAL");
        assert_eq!(err.code(), failed::F_INTERNAL);
    });
    server.join().unwrap();
}

#[test]
fn check_mutation_keys_handles_many_distinct_and_duplicate_keys() {
    use self::scripted::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ns = [5u8; 16];
    let mut mutations = Vec::with_capacity(1024);
    for i in 0..1024usize {
        let key = format!("k/{:04}", i % 900);
        mutations.push(Mutn {
            ns,
            tag: wire::MUTATION_PUT,
            key: SecureVec::from(key.as_bytes()),
            value: SecureVec::from(b"v".as_slice()),
            exact_length: 0,
        });
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        let mut batches = 0usize;
        while let Some((_, _)) = read_packet(&mut sock) {
            batches += 1;
            send_result(&mut sock, &[BLOB, BLOB], &[]);
        }
        batches
    });
    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let out = check_mutation_keys(&mut conn, &crypto, &mutations)
            .await
            .unwrap();
        assert_eq!(out.len(), 1024);
        assert_eq!(crypto.sha256.load(Ordering::Relaxed), 1024);
    });
    let batches = server.join().unwrap();
    assert!(batches >= 1);
}

#[test]
fn scan_paginates_via_key_head_index_including_long_shared_prefix_buckets() {
    use self::scripted::*;
    use busbar_plugin_sdk::records::Records;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ns = [9u8; 16];
    let shared_prefix = vec![b'x'; crate::schema::KEY_HEAD_LEN];
    let k_short = b"a".to_vec();
    let k_long_1 = [shared_prefix.as_slice(), b"1"].concat();
    let k_long_2 = [shared_prefix.as_slice(), b"2"].concat();
    let k_tail = b"z".to_vec();
    let all_keys = [
        (k_short.clone(), b"v0".to_vec()),
        (k_long_1.clone(), b"v1".to_vec()),
        (k_long_2.clone(), b"v2".to_vec()),
        (k_tail.clone(), b"v3".to_vec()),
    ];
    let hashed: Vec<([u8; 32], Vec<u8>, Vec<u8>)> = all_keys
        .iter()
        .map(|(k, v)| {
            let mut cat = ns.to_vec();
            cat.extend_from_slice(k);
            (crate::local_crypto::sha256(&cat), k.clone(), v.clone())
        })
        .collect();
    let server_rows = hashed.clone();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        let mut head_scans = 0usize;
        while let Some((_, body)) = read_packet(&mut sock) {
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            if sql.starts_with("SET TRANSACTION") || sql.starts_with("START TRANSACTION") {
                sock.write_all(&packet(1, &OK)).unwrap();
            } else if sql == "COMMIT" {
                sock.write_all(&packet(1, &OK)).unwrap();
                break;
            } else if sql
                .starts_with("SELECT raw_key,value FROM busbar_v4_records WHERE namespace=")
                && sql.contains("AND address_hash=")
            {
                send_result(&mut sock, &[BLOB, BLOB], &[]);
            } else if sql.contains("ORDER BY key_head,address_hash") {
                head_scans += 1;
                let len_rows: Vec<Vec<u8>> = server_rows
                    .iter()
                    .map(|(h, k, v)| {
                        let kl = k.len().to_string();
                        let vl = v.len().to_string();
                        text_row(&[
                            Some(h.as_slice()),
                            Some(crate::schema::key_head(k)),
                            Some(kl.as_bytes()),
                            Some(vl.as_bytes()),
                        ])
                    })
                    .collect();
                send_result(&mut sock, &[BLOB, BLOB, LONGLONG, LONGLONG], &len_rows);
            } else if sql
                .starts_with("SELECT address_hash,raw_key FROM busbar_v4_records WHERE namespace=")
                && sql.contains("AND address_hash IN")
            {
                let lower = sql.to_ascii_lowercase();
                let mut rows = Vec::new();
                for (h, k, _) in &server_rows {
                    let hex_h: String = h.iter().map(|b| format!("{b:02x}")).collect();
                    if lower.contains(&hex_h) {
                        rows.push(text_row(&[Some(h.as_slice()), Some(k.as_slice())]));
                    }
                }
                send_result(&mut sock, &[BLOB, BLOB], &rows);
            } else if sql.contains("AND key_head=") && sql.contains("ORDER BY raw_key") {
                let long_rows: Vec<&([u8; 32], Vec<u8>, Vec<u8>)> = server_rows
                    .iter()
                    .filter(|(_, k, _)| k.len() >= crate::schema::KEY_HEAD_LEN)
                    .collect();
                if sql.contains("OCTET_LENGTH") {
                    let rows: Vec<Vec<u8>> = long_rows
                        .iter()
                        .map(|(h, k, v)| {
                            let kl = k.len().to_string();
                            let vl = v.len().to_string();
                            text_row(&[
                                Some(h.as_slice()),
                                Some(kl.as_bytes()),
                                Some(vl.as_bytes()),
                            ])
                        })
                        .collect();
                    send_result(&mut sock, &[BLOB, LONGLONG, LONGLONG], &rows);
                } else {
                    let rows: Vec<Vec<u8>> = long_rows
                        .iter()
                        .map(|(h, k, _)| text_row(&[Some(h.as_slice()), Some(k.as_slice())]))
                        .collect();
                    send_result(&mut sock, &[BLOB, BLOB], &rows);
                }
            } else if sql
                .starts_with("SELECT raw_key,value FROM busbar_v4_records WHERE namespace=")
                && sql.contains("AND address_hash IN")
            {
                let lower = sql.to_ascii_lowercase();
                let mut rows = Vec::new();
                for (h, k, v) in &server_rows {
                    let hex_h: String = h.iter().map(|b| format!("{b:02x}")).collect();
                    if lower.contains(&hex_h) {
                        rows.push(text_row(&[Some(k.as_slice()), Some(v.as_slice())]));
                    }
                }
                send_result(&mut sock, &[BLOB, BLOB], &rows);
            } else {
                panic!("unexpected sql in scan_paginates_via_key_head_index mock: {sql}");
            }
        }
        head_scans
    });

    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let req = ScanReq {
        dataset: [1; 16],
        namespace: ns,
        prefix: SecureVec::new(),
        after: None,
        pinned: false,
        allow_change: true,
        generation: 0,
        max_rows: 2,
        max_bytes: 1024 * 1024,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let mut out = Rows::new();
        scan(&mut conn, &crypto, &facts, &req, &mut out)
            .await
            .unwrap();
        let mut recs = Records::new(out.bytes());
        let done = recs
            .next_rec()
            .unwrap()
            .unwrap()
            .pod::<wire::ScanDone>()
            .unwrap();
        assert_eq!(done.code, wire::SCAN_PAGE);
        assert_eq!(done.continuation, wire::SCAN_CONTINUE);
        let r0 = recs.next_rec().unwrap().unwrap();
        let (h0, b0) = r0.pod_tail::<wire::RowRec>().unwrap();
        assert_eq!(&b0[..h0.key_len as usize], k_short.as_slice());
        let r1 = recs.next_rec().unwrap().unwrap();
        let (h1, b1) = r1.pod_tail::<wire::RowRec>().unwrap();
        assert_eq!(&b1[..h1.key_len as usize], k_long_1.as_slice());
        let next = recs.next_rec().unwrap().unwrap();
        assert_eq!(next.tag, wire::tag::NEXT);
        assert_eq!(next.body, k_long_1.as_slice());
        assert!(recs.next_rec().is_none());
        // generation (1) + 3 rows checked (k_short, k_long_1, k_long_2 stops page) = 4, never k_tail!
        assert_eq!(crypto.sha256.load(Ordering::Relaxed), 4);
    });
    assert_eq!(server.join().unwrap(), 1);
}

#[test]
fn slotted_commit_replays_when_retried_under_smaller_packet_limit() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let mut cand = Reply::new();
    cand.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: [1; 16],
                writer: [7; 16],
                operation: [8; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: 0,
            seq: 1,
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    let payload = vec![0xAB; 1024];
    cand.put_pod_tail(
        wire::tag::MUTATION,
        &wire::MutationRec {
            namespace: [4; 16],
            tag: wire::MUTATION_PUT,
            key_len: 1,
            exact_length: 0,
        },
        &[b"k".as_slice(), &payload[..]].concat(),
    )
    .unwrap();
    cand.put(wire::tag::RESULT, b"result").unwrap();
    let fp = [9; 32];
    let req = CommitReq::decode(cand.as_bytes(), fp, usize::MAX).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        while let Some((_, body)) = read_packet(&mut sock) {
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            if sql.starts_with("SET TRANSACTION") {
                sock.write_all(&packet(1, &OK)).unwrap();
            } else if sql.starts_with("SELECT seq,fp,verdict,observed") {
                send_result(
                    &mut sock,
                    &[LONGLONG, BLOB, LONGLONG, LONGLONG],
                    &[text_row(&[
                        Some(b"1"),
                        Some(&fp),
                        Some(Verdict::Applied.to_u8().to_string().as_bytes()),
                        Some(b"1700000000"),
                    ])],
                );
                break;
            } else if sql.starts_with("SELECT TIMESTAMPDIFF") {
                send_result(&mut sock, &[LONGLONG], &[text_row(&[Some(b"1700000001")])]);
                break;
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
            }
        }
    });

    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED&max_allowed_packet=1024",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let committed = commit(&mut conn, &crypto, &facts, &req).await.unwrap();
        assert_eq!(committed.code, wire::COMMIT_APPLIED);
        assert_eq!(committed.observed_at, 1700000000);
    });
    server.join().unwrap();
}

#[test]
fn read_rejects_missing_row_from_value_fetch_with_internal_error() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let ns = [4u8; 16];
    let h1 = crate::local_crypto::sha256(&[ns.as_slice(), b"k1"].concat());
    let h2 = crate::local_crypto::sha256(&[ns.as_slice(), b"k2"].concat());
    let mut buf = Reply::new();
    buf.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: [1; 16],
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    for k in [b"k1".as_slice(), b"k2"] {
        buf.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: ns }, k)
            .unwrap();
    }
    let req = ReadReq::decode(buf.as_bytes(), usize::MAX).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        while let Some((_, body)) = read_packet(&mut sock) {
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            if sql.starts_with("SELECT ns FROM busbar_v4_locks") {
                send_result(&mut sock, &[BLOB], &[text_row(&[Some(ns.as_slice())])]);
            } else if sql.starts_with("SELECT address_hash,OCTET_LENGTH") {
                send_result(
                    &mut sock,
                    &[BLOB, LONGLONG, LONGLONG],
                    &[
                        text_row(&[Some(&h1), Some(b"2"), Some(b"2")]),
                        text_row(&[Some(&h2), Some(b"2"), Some(b"2")]),
                    ],
                );
            } else if sql.starts_with("SELECT address_hash,raw_key,value") {
                // Omit h2 even though READ_LENGTHS reported both rows present.
                send_result(
                    &mut sock,
                    &[BLOB, BLOB, BLOB],
                    &[text_row(&[Some(&h1), Some(b"k1"), Some(b"v1")])],
                );
                break;
            } else if sql.starts_with("SELECT TIMESTAMPDIFF") {
                send_result(&mut sock, &[LONGLONG], &[text_row(&[Some(b"1700000000")])]);
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
                if sql == "COMMIT" || sql == "ROLLBACK" {
                    break;
                }
            }
        }
    });
    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let mut out = Values::new();
        let err = read(&mut conn, &crypto, &facts, &req, &mut out)
            .await
            .expect_err("missing row in READ_VALUES must fail as F_INTERNAL");
        assert_eq!(err.code(), failed::F_INTERNAL);
    });
    server.join().unwrap();
}

#[test]
fn commit_batches_consecutive_independent_puts_into_single_insert() {
    use self::scripted::*;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    let ns = [4u8; 16];
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: [1; 16],
                writer: [7; 16],
                operation: [8; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: 0,
            seq: 1,
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    for (k, v) in [
        (b"k1".as_slice(), b"v1".as_slice()),
        (b"k2", b"v2"),
        (b"k3", b"v3"),
    ] {
        out.put_pod_tail(
            wire::tag::MUTATION,
            &wire::MutationRec {
                namespace: ns,
                tag: wire::MUTATION_PUT,
                key_len: k.len() as u32,
                exact_length: 0,
            },
            &[k, v].concat(),
        )
        .unwrap();
    }
    out.put(wire::tag::RESULT, b"result").unwrap();
    let req = CommitReq::decode(out.as_bytes(), [9; 32], usize::MAX).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        let mut data_inserts = 0usize;
        while let Some((_, body)) = read_packet(&mut sock) {
            let sql = String::from_utf8_lossy(&body[1..]).into_owned();
            if sql.starts_with("INSERT INTO busbar_v4_records") {
                data_inserts += 1;
            }
            if sql.starts_with("SELECT TIMESTAMPDIFF") {
                send_result(&mut sock, &[LONGLONG], &[text_row(&[Some(b"1700000000")])]);
            } else if sql.starts_with("SELECT seq,fp,verdict,observed") {
                send_result(
                    &mut sock,
                    &[LONGLONG, BLOB, LONGLONG, LONGLONG],
                    &[text_row(&[
                        Some(b"0"),
                        Some(&[0u8; 32]),
                        Some(b"0"),
                        Some(b"0"),
                    ])],
                );
            } else if sql.starts_with("SELECT address_hash,raw_key")
                || sql.starts_with("SELECT raw_key,value")
            {
                send_result(&mut sock, &[BLOB, BLOB], &[]);
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
                if sql == "COMMIT" {
                    break;
                }
            }
        }
        data_inserts
    });
    let opts = crate::opts::Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let crypto = CountingCrypto {
        sha256: AtomicUsize::new(0),
    };
    let facts = Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: crate::schema::PHYSICAL_VERSION,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&crypto, &opts, stream).await.unwrap();
        let res = commit(&mut conn, &crypto, &facts, &req).await.unwrap();
        assert_eq!(res.code, wire::COMMIT_APPLIED);
    });
    let data_inserts = server.join().unwrap();
    // 1 batched INSERT for the 3 PUTs + 1 generation INSERT = 2 total INSERTs.
    assert_eq!(data_inserts, 2);
}
