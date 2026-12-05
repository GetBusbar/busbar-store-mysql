// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PROM-3e82de1c6a9cb154 (forge.example/plugins/stores/mysql): "A durable, cluster-shared store on the MySQL or
//! MariaDB you run." Live against the CI service (BUSBAR_TEST_MYSQL_URL; ci-mysql and ci-mariadb), on a new database:
//! each node is its own connection running the store's own open (the server posture `open` checks for durability,
//! the data step, the native marker) and the store's own `commit` and `read`. Two nodes open the same dataset, each
//! reads what the other committed, and a node started after both went away opens the same dataset and reads it all.

use super::*;
use crate::engine::{self, CommitReq, ReadReq};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::Values;

/// One node's open on its own connection, as `door::start` runs it: the durability posture, the data step, then the
/// native marker's facts.
async fn node(url: &str) -> (Conn, Facts) {
    let opts = Opts::parse(url).unwrap_or_else(|_| panic!("the test URL parses"));
    let stream = plain_stream(&opts);
    let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
        .await
        .unwrap_or_else(|e| panic!("the test MySQL session handshakes: {e}"));
    schema::posture(&mut conn)
        .await
        .unwrap_or_else(|e| panic!("the server meets the store's durability posture: {e}"));
    data(&mut conn, &LocalCrypto, &never)
        .await
        .unwrap_or_else(|e| panic!("the data step leaves a native store: {e}"));
    let facts = schema::inspect_current(&mut conn)
        .await
        .unwrap_or_else(|e| panic!("the native marker reads: {e}"));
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
