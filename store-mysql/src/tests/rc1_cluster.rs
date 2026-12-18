// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PROM-3e82de1c6a9cb154 (forge.example/plugins/stores/mysql): "A durable, cluster-shared store on the MySQL or
//! MariaDB you run." Live against the CI service (BUSBAR_TEST_MYSQL_URL; ci-mysql and ci-mariadb), on a new database:
//! each node is its own connection running the store's own open (the server posture `open` checks for durability,
//! the data step, the native marker) and the store's own `commit` and `read`. Two nodes open the same dataset, each
//! reads what the other committed, and a node started after both went away opens the same dataset and reads it all.

use super::*;
use crate::engine::{self, CommitReq, ReadReq};
use busbar_plugin_sdk::fail::failed;
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::Values;

/// One node's open on its own connection, by the store's own open sequence (`door::open_store`, which `door::start`
/// runs with the host's crypto, gate and log): the durability posture, the data step, then the native marker's facts.
async fn node(url: &str) -> (Conn, Facts) {
    let opts = Opts::parse(url).unwrap_or_else(|_| panic!("the test URL parses"));
    let stream = plain_stream(&opts);
    let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
        .await
        .unwrap_or_else(|e| panic!("the test MySQL session handshakes: {e}"));
    let facts = crate::door::open_store(&mut conn, &LocalCrypto, &|n, _| never(n), &|_: &Done| {})
        .await
        .unwrap_or_else(|e| panic!("the store's own open sequence opens a native store: {e:?}"));
    (conn, facts)
}

const UNGUARDED: wire::TimeGuard = wire::TimeGuard {
    flags: 0,
    _r: 0,
    not_before: 0,
    before: 0,
};

/// A one-put commit candidate from `writer` (its `seq`-th on slot 0).
fn put(
    facts: &Facts,
    writer: u8,
    seq: u64,
    namespace: [u8; 16],
    key: &[u8],
    value: &[u8],
) -> CommitReq {
    puts(facts, writer, seq, &[(namespace, key, value)])
}

/// A commit candidate from `writer` (its `seq`-th on slot 0) putting each (namespace, key, value) of `records`.
fn puts(facts: &Facts, writer: u8, seq: u64, records: &[([u8; 16], &[u8], &[u8])]) -> CommitReq {
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: facts.dataset,
                writer: [writer; 16],
                operation: [u8::try_from(seq).unwrap_or(u8::MAX); 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: 0,
            seq,
            guard: UNGUARDED,
        },
    )
    .unwrap();
    for &(namespace, key, value) in records {
        out.put_pod_tail(
            wire::tag::MUTATION,
            &wire::MutationRec {
                namespace,
                tag: wire::MUTATION_PUT,
                key_len: u32::try_from(key.len()).unwrap(),
                exact_length: 0,
            },
            &[key, value].concat(),
        )
        .unwrap();
    }
    out.put(wire::tag::RESULT, b"result").unwrap();
    CommitReq::decode(out.as_bytes(), [writer; 32], usize::MAX).unwrap()
}

async fn commit(conn: &mut Conn, facts: &Facts, req: &CommitReq) {
    let answer = engine::commit(conn, &LocalCrypto, facts, req)
        .await
        .unwrap();
    assert_eq!(answer.code, wire::COMMIT_APPLIED, "the commit applied");
}

/// The value this node reads at (`namespace`, `key`), or `None`.
async fn read(conn: &mut Conn, facts: &Facts, namespace: [u8; 16], key: &[u8]) -> Option<Vec<u8>> {
    let mut request = Reply::new();
    request
        .put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: facts.dataset,
                guard: UNGUARDED,
            },
        )
        .unwrap();
    request
        .put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace }, key)
        .unwrap();
    let request = ReadReq::decode(request.as_bytes(), usize::MAX).unwrap();
    let mut out = Values::new();
    engine::read(conn, &LocalCrypto, facts, &request, &mut out)
        .await
        .unwrap();
    let mut records = Records::new(out.bytes());
    let record = records.next_rec().unwrap().unwrap();
    assert_eq!(record.tag, wire::tag::READ_DONE);
    let done = record.pod::<wire::ReadDone>().unwrap();
    assert_eq!(done.code, wire::READ_VALUES);
    let record = records.next_rec().unwrap().unwrap();
    assert_eq!(record.tag, wire::tag::VALUE);
    let (value, bytes) = record.pod_tail::<wire::ValueRec>().unwrap();
    (value.found == 1).then(|| bytes.to_vec())
}

/// One record: namespace, key, value, and whether node A (not B) writes it.
type Record = ([u8; 16], &'static [u8], &'static [u8], bool);

/// Three records the way core keeps keys, usage and audit: each in its own namespace, each written by one node.
const RECORDS: [Record; 3] = [
    ([0x4b; 16], b"vk_rc1_cluster", b"a virtual key record", true),
    (
        [0x55; 16],
        b"usage/vk_rc1_cluster/2026-12",
        b"a usage record",
        false,
    ),
    ([0x41; 16], b"audit/0001", b"an audit record", true),
];

#[test]
fn promise_mysql_store_is_durable_and_cluster_shared_every_node_reads_what_any_node_committed() {
    let Some(url) = server() else { return };
    let db = database(&url, "rc1_cluster");
    run(async {
        let (mut a, facts_a) = node(&db).await;
        let (mut b, facts_b) = node(&db).await;
        assert_eq!(
            facts_a, facts_b,
            "two nodes on one database open one dataset"
        );
        let (mut seq_a, mut seq_b) = (0, 0);
        for (namespace, key, value, on_a) in RECORDS {
            assert_eq!(read(&mut a, &facts_a, namespace, key).await, None);
            assert_eq!(read(&mut b, &facts_b, namespace, key).await, None);
            if on_a {
                seq_a += 1;
                commit(
                    &mut a,
                    &facts_a,
                    &put(&facts_a, 0xa1, seq_a, namespace, key, value),
                )
                .await;
            } else {
                seq_b += 1;
                commit(
                    &mut b,
                    &facts_b,
                    &put(&facts_b, 0xb2, seq_b, namespace, key, value),
                )
                .await;
            }
            // The other node, on its own connection, reads what this one committed.
            assert_eq!(
                read(&mut b, &facts_b, namespace, key).await.as_deref(),
                Some(value),
                "node b reads it"
            );
            assert_eq!(
                read(&mut a, &facts_a, namespace, key).await.as_deref(),
                Some(value),
                "node a reads it"
            );
        }
        a.discard().await;
        b.discard().await;
        // Durable: a node that starts after both are gone (a restart, or a new cluster member) opens the same dataset
        // and reads every record.
        let (mut c, facts_c) = node(&db).await;
        assert_eq!(facts_c, facts_a, "a later node opens the same dataset");
        for (namespace, key, value, _) in RECORDS {
            assert_eq!(
                read(&mut c, &facts_c, namespace, key).await.as_deref(),
                Some(value),
                "a later node reads every record"
            );
        }
        c.discard().await;
    });
}

/// M17 `ATOMIC_COMMIT` (the claim `door`'s describe makes to core), live: a real two-namespace commit is cut by the
/// engine's crash injection (`engine::cut`) after each of its native writes in turn, its connection is lost as a
/// crashed process loses it, and a node reopened on the dataset reads none of the commit or all of it. Every cut
/// before COMMIT leaves nothing, the one after COMMIT loses only the answer, and a cut past every write lets the
/// commit run whole.
#[test]
fn a_commit_cut_after_any_native_write_is_all_or_nothing() {
    const NS_A: [u8; 16] = [0x61; 16];
    const NS_B: [u8; 16] = [0x62; 16];
    let Some(url) = server() else { return };
    let db = database(&url, "rc1_cut");
    run(async {
        let (mut conn, facts) = node(&db).await;
        let (mut nothing, mut everything) = (0_usize, 0_usize);
        let mut whole = false;
        let mut gen_count = 0_u64;
        for writes in 0..64_usize {
            let seq = u64::try_from(writes).unwrap() + 1;
            let key_a = [b"cut/a/".as_slice(), &writes.to_le_bytes()].concat();
            let key_b = [b"cut/b/".as_slice(), &writes.to_le_bytes()].concat();
            let request = puts(
                &facts,
                0xc3,
                seq,
                &[
                    (NS_A, key_a.as_slice(), b"value a".as_slice()),
                    (NS_B, key_b.as_slice(), b"value b".as_slice()),
                ],
            );
            engine::cut::arm(facts.dataset, writes);
            let answer = engine::commit(&mut conn, &LocalCrypto, &facts, &request).await;
            let mut slot_count_before_read = None;
            if let Err(err) = &answer {
                assert_eq!(err.code(), failed::F_UNAVAILABLE, "{err:?}");
                assert_eq!(
                    err.text(),
                    "the commit was cut by the test's crash injection",
                    "{err:?}"
                );
                // Check rolled-back locks/slots BEFORE read() runs (read() populates missing lock rows).
                let mut check = raw(&db);
                if writes == 0 {
                    let lock_count: u64 = check
                        .exec_first(
                            "SELECT COUNT(*) FROM busbar_v4_locks WHERE ns IN (?, ?)",
                            (NS_A.as_slice(), NS_B.as_slice()),
                        )
                        .unwrap()
                        .unwrap();
                    assert_eq!(lock_count, 0, "rolled-back commit left lock rows");
                }
                let slot_count: u64 = check
                    .exec_first(
                        "SELECT COUNT(*) FROM busbar_v4_slots WHERE writer = ? AND slot = 0",
                        ([0xc3_u8; 16].as_slice(),),
                    )
                    .unwrap()
                    .unwrap();
                slot_count_before_read = Some(slot_count);
                drop(check);
                // The cut is a lost connection: the server rolls back whatever it had not committed.
                conn.discard().await;
                let (fresh, reopened) = node(&db).await;
                assert_eq!(
                    reopened, facts,
                    "a reopen after a cut opens the same dataset"
                );
                conn = fresh;
            }
            let a = read(&mut conn, &facts, NS_A, &key_a).await;
            let b = read(&mut conn, &facts, NS_B, &key_b).await;
            assert_eq!(
                a.is_some(),
                b.is_some(),
                "a commit cut after {writes} native writes is all or nothing"
            );
            if let Some(slot_count) = slot_count_before_read {
                let expected_slots = u64::from(a.is_some());
                assert_eq!(
                    slot_count, expected_slots,
                    "slot row visibility must match commit outcome at cut {writes}"
                );
            }
            if a.is_some() {
                gen_count += 1;
                assert_eq!(a.as_deref(), Some(b"value a".as_slice()));
                assert_eq!(b.as_deref(), Some(b"value b".as_slice()));
            }
            let want_gen = (gen_count > 0).then(|| gen_count.to_le_bytes().to_vec());
            assert_eq!(
                read(&mut conn, &facts, wire::GENERATION_NS, &NS_A).await,
                want_gen,
                "NS_A generation matches commit visibility"
            );
            assert_eq!(
                read(&mut conn, &facts, wire::GENERATION_NS, &NS_B).await,
                want_gen,
                "NS_B generation matches commit visibility"
            );
            match answer {
                Ok(committed) => {
                    assert_eq!(
                        committed.code,
                        wire::COMMIT_APPLIED,
                        "the uncut commit applied"
                    );
                    assert!(a.is_some(), "the uncut commit is visible");
                    whole = true;
                    break;
                }
                Err(_) if a.is_some() => {
                    let slot_seq: Option<u64> = raw(&db)
                        .exec_first(
                            "SELECT seq FROM busbar_v4_slots WHERE writer = ? AND slot = 0",
                            ([0xc3_u8; 16].as_slice(),),
                        )
                        .unwrap();
                    assert_eq!(slot_seq, Some(seq));
                    let replay = engine::commit(&mut conn, &LocalCrypto, &facts, &request)
                        .await
                        .unwrap();
                    assert_eq!(replay.code, wire::COMMIT_APPLIED);
                    assert_eq!(
                        read(&mut conn, &facts, wire::GENERATION_NS, &NS_A).await,
                        want_gen,
                        "replay preserves NS_A generation"
                    );
                    everything += 1;
                }
                Err(_) => {
                    let slot_seq: Option<u64> = raw(&db)
                        .exec_first(
                            "SELECT seq FROM busbar_v4_slots WHERE writer = ? AND slot = 0",
                            ([0xc3_u8; 16].as_slice(),),
                        )
                        .unwrap();
                    assert!(
                        slot_seq.is_none_or(|s| s < seq),
                        "rolled-back commit left slot seq {slot_seq:?} < {seq}"
                    );
                    nothing += 1;
                }
            }
        }
        conn.discard().await;
        assert!(
            whole,
            "a cut armed past every native write lets the commit run whole"
        );
        // 2 LOCK_X + 1 SLOT_FIRST_USE + 1 batched PUT + 2 GEN PUTs + 1 record_slot + 1 COMMIT = 8 pre-commit cuts.
        assert_eq!(
            nothing, 8,
            "every native write and COMMIT must precede a cut boundary ({nothing})"
        );
        assert_eq!(
            everything, 1,
            "only the cut after COMMIT leaves the commit whole"
        );

        // Verify LOCK_X and SLOT_FIRST_USE rollback cleanly on fresh namespaces/writer across cuts 0..=2.
        const NS_LA: [u8; 16] = [0x71; 16];
        const NS_LB: [u8; 16] = [0x72; 16];
        for cut_idx in 0..=2_usize {
            let req = puts(
                &facts,
                0xc4,
                u64::try_from(cut_idx).unwrap() + 1,
                &[(NS_LA, b"la", b"va"), (NS_LB, b"lb", b"vb")],
            );
            let mut c = node(&db).await.0;
            engine::cut::arm(facts.dataset, cut_idx);
            assert!(engine::commit(&mut c, &LocalCrypto, &facts, &req)
                .await
                .is_err());
            c.discard().await;
            let mut check = raw(&db);
            let locks: u64 = check
                .exec_first(
                    "SELECT COUNT(*) FROM busbar_v4_locks WHERE ns IN (?, ?)",
                    (NS_LA.as_slice(), NS_LB.as_slice()),
                )
                .unwrap()
                .unwrap();
            let slots: u64 = check
                .exec_first(
                    "SELECT COUNT(*) FROM busbar_v4_slots WHERE writer = ?",
                    ([0xc4_u8; 16].as_slice(),),
                )
                .unwrap()
                .unwrap();
            assert_eq!(locks, 0, "cut {cut_idx} leaked lock rows");
            assert_eq!(slots, 0, "cut {cut_idx} leaked slot rows");
        }
    });
}
