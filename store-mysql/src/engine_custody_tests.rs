// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_abi::secure::SecureVec;

// Q24 (T4d): the scan's positive control needs freed pages to stay mapped, as on the shipped allocator.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn candidate() -> Reply {
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: [1; 16],
                writer: [7; 16],
                operation: [3; 16],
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
    out
}

fn condition(out: &mut Reply, space: [u8; 16], key: &[u8], expected: &[u8]) {
    out.put_pod_tail(
        wire::tag::PREDICATE,
        &wire::PredicateRec {
            namespace: space,
            tag: wire::PREDICATE_EXACT,
            key_len: key.len() as u32,
        },
        &[key, expected].concat(),
    )
    .unwrap();
}

fn mutation(out: &mut Reply, space: [u8; 16], key: &[u8], value: &[u8]) {
    out.put_pod_tail(
        wire::tag::MUTATION,
        &wire::MutationRec {
            namespace: space,
            tag: wire::MUTATION_PUT,
            key_len: key.len() as u32,
            exact_length: 0,
        },
        &[key, value].concat(),
    )
    .unwrap();
}

fn finish(mut out: Reply) -> Vec<u8> {
    out.put(wire::tag::RESULT, b"result").unwrap();
    out.as_bytes().to_vec()
}

fn guarded(value: &SecureVec, expected: &[u8]) {
    assert_eq!(value.as_slice(), expected);
}

#[test]
fn decoded_payloads_keep_independent_shared_custody_after_request_release() {
    let mut out = candidate();
    condition(&mut out, [4; 16], b"predicate", b"expected secret");
    mutation(&mut out, [5; 16], b"mutation", b"value secret");
    let mut bytes = finish(out);
    let req = CommitReq::decode(&bytes, [8; 32], usize::MAX).unwrap();
    bytes.fill(0);
    drop(bytes);
    guarded(&req.predicates[0].key, b"predicate");
    guarded(&req.predicates[0].expected, b"expected secret");
    guarded(&req.mutations[0].key, b"mutation");
    guarded(&req.mutations[0].value, b"value secret");
    assert_eq!(req.fp, [8; 32]);
}

#[test]
fn one_stored_plan_separates_conditions_from_mutation_generations() {
    let (read, write) = ([4; 16], [2; 16]);
    let mut out = candidate();
    condition(&mut out, wire::GENERATION_NS, &read, &3u64.to_le_bytes());
    condition(&mut out, write, b"predicate", b"expected");
    mutation(&mut out, write, b"second", b"2");
    mutation(&mut out, write, b"first", b"1");
    let req = CommitReq::decode(&finish(out), [0; 32], usize::MAX).unwrap();
    assert_eq!(req.namespace_plan, vec![(write, true), (read, false)]);
    assert_eq!(
        req.namespace_plan
            .iter()
            .filter_map(|(ns, x)| x.then_some(*ns))
            .collect::<Vec<_>>(),
        vec![write]
    );
    assert_eq!(
        req.mutations
            .iter()
            .map(|m| m.key.as_slice())
            .collect::<Vec<_>>(),
        vec![b"second".as_slice(), b"first".as_slice()]
    );
}

#[test]
fn a_condition_only_candidate_has_no_generation_targets() {
    let mut out = candidate();
    condition(&mut out, wire::GENERATION_NS, &[4; 16], &3u64.to_le_bytes());
    let req = CommitReq::decode(&finish(out), [0; 32], usize::MAX).unwrap();
    assert_eq!(req.namespace_plan, vec![([4; 16], false)]);
    assert!(req.namespace_plan.iter().all(|(_, exclusive)| !exclusive));
}

#[test]
fn malformed_late_records_still_refuse_before_owned_preparation() {
    let mut out = candidate();
    mutation(&mut out, [2; 16], b"key", b"value");
    out.put(wire::tag::MUTATION, b"short").unwrap();
    let bytes = finish(out);
    let legacy = slot::decode_commit(Records::new(&bytes)).err().unwrap();
    let expected = match legacy {
        CommitErr::Fault(e) => Fail::from(e),
        CommitErr::Refused => invalid("invalid"),
    };
    assert_eq!(
        CommitReq::decode(&bytes, [0; 32], usize::MAX)
            .err()
            .unwrap()
            .code(),
        expected.code()
    );
}

#[test]
fn writer_closure_keeps_slot_namespace_in_the_mutation_generation_plan() {
    let mut out = candidate();
    condition(&mut out, wire::GENERATION_NS, &[4; 16], &3u64.to_le_bytes());
    out.put_pod_tail(
        wire::tag::MUTATION,
        &wire::MutationRec {
            namespace: wire::SLOT_NS,
            tag: wire::MUTATION_DELETE_RANGE,
            key_len: 16,
            exact_length: 20,
        },
        &[7; 16],
    )
    .unwrap();
    let req = CommitReq::decode(&finish(out), [0; 32], usize::MAX).unwrap();
    assert_eq!(
        req.namespace_plan
            .iter()
            .filter_map(|(ns, exclusive)| exclusive.then_some(*ns))
            .collect::<Vec<_>>(),
        vec![wire::SLOT_NS]
    );
    assert_eq!(req.mutations[0].tag, wire::MUTATION_DELETE_RANGE);
    assert_eq!(req.mutations[0].exact_length, 20);
}

/// A fetched row as the driver hands it: key and value bytes.
type RawRow = (Vec<u8>, Vec<u8>);
/// A fetched row adopted into SDK owners: key and value.
type Row = (SecureVec, SecureVec);

/// DES-store-zeroizing-residual T2 (#24): a fetched row's key and value, for `get` and for a scan
/// page, are adopted into SDK `SecureVec`s (no `zeroize::Zeroizing`, no hash map of plain keys).
#[test]
fn fetched_rows_are_adopted_into_sdk_owners() {
    let _: fn(Vec<u8>, Vec<u8>) -> (SecureVec, SecureVec) = adopt_row;
    let _: fn(Vec<RawRow>) -> Result<Vec<Row>> = adopt_rows;
    let _: fn(&mut Vec<Row>, &[u8]) -> Option<Row> = take_row;
}

/// DES-store-zeroizing-residual T4(d) (#24), scoped to the adoption step: value cells move out of
/// the canary's staging buffer without a copy (`into_vec`), so after `adopt_rows`, `take_row` for
/// every key and one direct `adopt_row` (the `get` path) are dropped, no copy of the canary is left
/// in memory. No `Url`, `mysql_common` or socket is on this path.
#[test]
fn adopted_row_values_leave_no_copy_after_the_drop() {
    use busbar_plugin_test::canary_scan::WipeProof;
    let proof = WipeProof::new();
    {
        let rows = vec![
            (b"k1".to_vec(), proof.payload().into_vec()),
            (b"k2".to_vec(), proof.payload().into_vec()),
            (b"k3".to_vec(), proof.payload().into_vec()),
        ];
        let mut adopted = adopt_rows(rows).unwrap();
        for key in [&b"k2"[..], b"k1", b"k3"] {
            let (stored, value) =
                take_row(&mut adopted, key).expect("every fetched key is present");
            assert_eq!(stored.as_slice(), key);
            assert_eq!(value.len(), proof.payload().len());
        }
        assert!(
            take_row(&mut adopted, b"k1").is_none(),
            "a row is taken once"
        );
        let (stored, value) = adopt_row(b"k".to_vec(), proof.payload().into_vec());
        assert_eq!(stored.as_slice(), b"k");
        drop(value);
    }
    proof.assert_absent("mysql adopted row values");
}

/// A stored key a scan walks but does not return (cut from the page) is in wiping custody too: once the
/// selection drops, no copy of it is left in memory.
#[test]
fn scan_keys_cut_from_the_page_leave_no_copy_after_the_drop() {
    use busbar_plugin_test::canary_scan::WipeProof;
    let proof = WipeProof::new();
    {
        let req = ScanReq {
            dataset: [1; 16],
            namespace: [2; 16],
            max_rows: 1,
            max_bytes: usize::MAX,
            generation: 0,
            allow_change: false,
            pinned: false,
            prefix: SecureVec::new(),
            after: None,
        };
        let mut selected = Selection::new();
        selected.insert(Vec::<u8>::new(), 0, &req).unwrap();
        selected
            .insert(proof.payload().into_vec(), 0, &req)
            .unwrap();
        assert_eq!(
            selected.keys.len(),
            1,
            "the canary key is cut from the page"
        );
        assert!(selected.more);
    }
    proof.assert_absent("mysql scan keys");
}
