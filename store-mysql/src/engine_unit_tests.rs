// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::records::{record_size, Records, Reply, Writer};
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
    assert!(admit(&[0; 16], 16).is_ok());
    assert_eq!(admit(&[0; 16], 15).unwrap_err().code(), refused::R_INVALID);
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
