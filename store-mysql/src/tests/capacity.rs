// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::engine::{self, CommitReq};
use busbar_plugin_sdk::records::{Appender, Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::typed::store::{Rows, Values};

async fn connection(url: &str, client_limit: Option<usize>) -> Conn {
    let mut opts = Opts::parse(url).unwrap();
    opts.max_allowed_packet = client_limit;
    let stream = super::plain_stream(&opts);
    Conn::open_socket(&LocalCrypto, &opts, stream)
        .await
        .unwrap()
}

fn facts() -> Facts {
    Facts {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: schema::PHYSICAL_VERSION,
    }
}

fn candidate(value: &[u8], late: bool, seq: u64) -> CommitReq {
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: facts().dataset,
                writer: [7; 16],
                operation: [8; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: wire::CODEC_VERSION,
            slot: 0,
            seq,
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    // Candidate input can exceed Reply's 16 MiB output cap. Keep the normal SDK record framing while
    // extending the mutation body in an owned request buffer (the real engine decoder still consumes it).
    let mut request = out.as_bytes().to_vec();
    for (key, bytes) in [
        (b"first".as_slice(), b"small".as_slice()),
        (b"large".as_slice(), value),
    ] {
        if key == b"first" && !late {
            continue;
        }
        let mut record = Reply::new();
        record
            .put_pod_tail(
                wire::tag::MUTATION,
                &wire::MutationRec {
                    namespace: [4; 16],
                    tag: wire::MUTATION_PUT,
                    key_len: key.len() as u32,
                    exact_length: 0,
                },
                key,
            )
            .unwrap();
        let prefix_len = 8 + std::mem::size_of::<wire::MutationRec>() + key.len();
        let mut encoded = record.as_bytes()[..prefix_len].to_vec();
        let body_len = u32::try_from(prefix_len - 8 + bytes.len()).unwrap();
        encoded[4..8].copy_from_slice(&body_len.to_le_bytes());
        encoded.extend_from_slice(bytes);
        encoded.resize((encoded.len() + 7) & !7, 0);
        request.extend_from_slice(&encoded);
    }
    let mut out = Reply::new();
    out.put(wire::tag::RESULT, b"result").unwrap();
    request.extend_from_slice(out.as_bytes());
    CommitReq::decode(&request, [9; 32], usize::MAX).unwrap()
}

fn rendered_put_len(value: &[u8]) -> usize {
    let params = crate::wire::Params::from((
        [4u8; 16].as_slice(),
        [0u8; 32].as_slice(),
        b"large".as_slice(),
        value,
    ));
    crate::sql::render("INSERT INTO busbar_v4_records(namespace,address_hash,raw_key,value) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)", &params).unwrap().len() + 1
}

async fn answer(conn: &mut Conn, req: &CommitReq) -> wire::Committed {
    let answer = engine::commit(conn, &LocalCrypto, &facts(), req)
        .await
        .unwrap();
    assert_eq!(answer.authority, facts().clock_authority);
    assert!(answer.observed_at > 0);
    answer
}

async fn write_commands(conn: &mut Conn) -> Vec<(String, String)> {
    conn.query("SHOW SESSION STATUS WHERE Variable_name IN ('Com_begin','Com_insert','Com_update','Com_delete','Com_commit','Com_rollback')").await.unwrap()
}

fn empty_database(url: &str, tag: &str) -> TempDb {
    let db = database(url, tag);
    let mut native = raw(&db);
    for ddl in schema::NATIVE_DDL {
        native.query_drop(ddl).unwrap();
    }
    db
}

#[test]
fn exact_rendered_client_boundary_and_late_hex_expansion_leave_all_native_rows_unchanged() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "capacity_client");
    let value = vec![0xff; 1024];
    let bound = rendered_put_len(&value);
    run(async {
        let mut conn = connection(&db, Some(bound - 1)).await;
        let before = image(&db);
        let commands = write_commands(&mut conn).await;
        assert_eq!(answer(&mut conn, &candidate(&value, true, 1)).await.code, 7);
        assert_eq!(
            image(&db),
            before,
            "records, generations, slot and first-use locks must all be unchanged"
        );
        assert_eq!(
            write_commands(&mut conn).await,
            commands,
            "no BEGIN or mutation/rollback commands may run"
        );
        drop(conn);
        let mut conn = connection(&db, Some(bound)).await;
        assert_eq!(
            answer(&mut conn, &candidate(&value, false, 1)).await.code,
            wire::COMMIT_APPLIED
        );
        let applied = image(&db);
        assert_ne!(applied, before);
        assert_eq!(
            answer(&mut conn, &candidate(&vec![0; 1025], true, 2))
                .await
                .code,
            7
        );
        assert_eq!(
            image(&db),
            applied,
            "a refusal must preserve existing slot, generation and data"
        );
    });
}

/// m3 (designer 1A 22:06, STORE-ATOMIC-K1) + H2: live at the readable bound. A record filling
/// `REPLY_BYTES` without leaving room for READ_DONE/VALUE/SCAN_DONE/ROW/NEXT framing is refused before
/// storage, while the maximum readable `(key, value)` record applies at the floor and round-trips through
/// both `read` and `scan`.
#[test]
fn a_commit_of_max_out_worst_case_bytes_applies_live_at_the_packet_floor() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "packet_floor");
    let floor = engine::commit_packet_floor(engine::REPLY_BYTES).unwrap();
    let oversized = vec![0xff; engine::REPLY_BYTES - b"large".len()];
    assert_eq!(
        rendered_put_len(&oversized) as u64,
        floor,
        "a max_out commit's largest packet is the floor"
    );
    let (mut lo, mut hi) = (0usize, oversized.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if engine::record_fits(b"large".len(), mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let value = vec![0xff; lo];
    assert!(engine::record_fits(b"large".len(), value.len()));
    assert!(!engine::record_fits(b"large".len(), value.len() + 1));

    run(async {
        let mut conn = connection(&db, None).await;
        let packet: u64 = conn
            .query_first("SELECT @@SESSION.max_allowed_packet")
            .await
            .unwrap()
            .unwrap();
        assert!(
            crate::schema::packet_floor(packet).is_ok(),
            "the live server's max_allowed_packet {packet} meets the floor {floor}, so open admits it"
        );
        let before = image(&db);
        assert_eq!(
            answer(&mut conn, &candidate(&oversized, false, 1))
                .await
                .code,
            wire::COMMIT_CAPACITY_REFUSED,
            "an unreadable record leaving no room for response framing must be refused"
        );
        assert_eq!(
            image(&db),
            before,
            "refusing an unreadable record leaves native rows unchanged"
        );
        assert_eq!(
            answer(&mut conn, &candidate(&value, false, 1)).await.code,
            wire::COMMIT_APPLIED,
            "the maximum readable record applies"
        );
        assert_ne!(image(&db), before, "the max readable commit wrote its row");

        let mut out = Values::new();
        engine::read(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &read_req_for(&[([4; 16], b"large")]),
            &mut out,
        )
        .await
        .expect("maximum readable record reads back");
        assert_eq!(decode_read_values(&out), vec![Some(value.clone())]);

        let mut scan_req = Reply::new();
        scan_req
            .put_pod(
                wire::tag::SCAN_HEAD,
                &wire::ScanHead {
                    dataset: facts().dataset,
                    namespace: [4; 16],
                    flags: 0,
                    max_rows: 10,
                    max_bytes: u64::MAX,
                    generation: 0,
                },
            )
            .unwrap();
        scan_req.put(wire::tag::SCAN_PREFIX, b"").unwrap();
        let scan_req = engine::ScanReq::decode(scan_req.as_bytes(), usize::MAX).unwrap();
        let mut rows = Rows::new();
        engine::scan(&mut conn, &LocalCrypto, &facts(), &scan_req, &mut rows)
            .await
            .expect("maximum readable record scans back");
        let mut recs = Records::new(rows.bytes());
        let done = recs.next_rec().unwrap().unwrap();
        assert_eq!(done.tag, wire::tag::SCAN_DONE);
        let done = done.pod::<wire::ScanDone>().unwrap();
        assert_eq!(done.code, wire::SCAN_PAGE);
        assert_eq!(done.continuation, wire::SCAN_EXHAUSTED);
        let row = recs.next_rec().unwrap().unwrap();
        assert_eq!(row.tag, wire::tag::ROW);
        let (hdr, body) = row.pod_tail::<wire::RowRec>().unwrap();
        let key_len = usize::try_from(hdr.key_len).unwrap();
        assert_eq!(&body[..key_len], b"large");
        assert_eq!(&body[key_len..], value.as_slice());
        assert!(recs.next_rec().is_none());
    });
}

#[test]
fn committed_slotted_candidate_replays_live_under_smaller_client_limit() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "replay_small_limit");
    let value = vec![0xCD; 2048];
    let req = candidate(&value, false, 1);
    run(async {
        let mut full = connection(&db, None).await;
        let first = answer(&mut full, &req).await;
        assert_eq!(first.code, wire::COMMIT_APPLIED);

        let mut small = connection(&db, Some(512)).await;
        let replay = answer(&mut small, &req).await;
        assert_eq!(replay.code, wire::COMMIT_APPLIED);
        assert_eq!(replay.observed_at, first.observed_at);
    });
}

#[test]
fn unqualified_native_server_packet_failure_remains_unknown() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "capacity_server");
    run(async {
        let mut conn = connection(&db, None).await;
        let server: u64 = conn
            .query_first(
                "SELECT GREATEST(@@SESSION.max_allowed_packet,@@SESSION.net_buffer_length)",
            )
            .await
            .unwrap()
            .unwrap();
        let server = usize::try_from(server).unwrap();
        // This deliberately overshoots both reported settings and the native buffer rounding. These
        // settings do not establish an exact preflight ceiling; a server-side error stays unknown.
        let value = vec![0xff; server / 2 + 4096];
        assert!(rendered_put_len(&value) > server);
        let req = if engine::record_fits(b"large".len(), value.len()) {
            candidate(&value, true, 1)
        } else {
            // When the server packet limit exceeds twice REPLY_BYTES, a single PUT above REPLY_BYTES
            // is refused before storage as COMMIT_CAPACITY_REFUSED; use an oversized DELETE_RANGE
            // prefix to still overshoot the live server's packet limit.
            let cap = engine::commit(
                &mut conn,
                &LocalCrypto,
                &facts(),
                &candidate(&value, true, 1),
            )
            .await
            .unwrap();
            assert_eq!(cap.code, wire::COMMIT_CAPACITY_REFUSED);
            let mut head = Reply::new();
            head.put_pod(
                wire::tag::CAND_HEAD,
                &wire::CandHead {
                    id: wire::AttemptId {
                        dataset: facts().dataset,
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
            let mut request = head.as_bytes().to_vec();
            let mut rec = Reply::new();
            rec.put_pod_tail(
                wire::tag::MUTATION,
                &wire::MutationRec {
                    namespace: [4; 16],
                    tag: wire::MUTATION_DELETE_RANGE,
                    key_len: u32::try_from(value.len()).unwrap(),
                    exact_length: u32::try_from(value.len()).unwrap(),
                },
                &[],
            )
            .unwrap();
            let prefix_len = 8 + std::mem::size_of::<wire::MutationRec>();
            let mut encoded = rec.as_bytes()[..prefix_len].to_vec();
            let body_len = u32::try_from(prefix_len - 8 + value.len()).unwrap();
            encoded[4..8].copy_from_slice(&body_len.to_le_bytes());
            encoded.extend_from_slice(&value);
            encoded.resize((encoded.len() + 7) & !7, 0);
            request.extend_from_slice(&encoded);
            let mut tail = Reply::new();
            tail.put(wire::tag::RESULT, b"result").unwrap();
            request.extend_from_slice(tail.as_bytes());
            CommitReq::decode(&request, [10; 32], usize::MAX).unwrap()
        };
        assert!(
            engine::commit(&mut conn, &LocalCrypto, &facts(), &req)
                .await
                .is_err(),
            "a native packet failure is never a typed COMMITTED verdict"
        );
    });
}

#[test]
fn server_packet_and_pressure_errors_are_not_typed_capacity() {
    use busbar_plugin_sdk::fail::failed;
    for code in [1153, 1205, 1213, 1041] {
        let error = crate::wire::Error::MySql(crate::wire::MySqlError {
            state: *b"HY000",
            message: "fixture",
            code,
        })
        .into_fail();
        assert_eq!(
            error.code(),
            if matches!(code, 1205 | 1213) {
                failed::F_BUSY
            } else {
                failed::F_UPSTREAM
            }
        );
    }
}

#[test]
fn a_verdict_lost_after_native_effect_replays_applied() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "capacity_reply");
    run(async {
        let mut conn = connection(&db, None).await;
        let req = candidate(b"committed", false, 1);
        let before = image(&db);
        // The SDK adapter writes the verdict after `commit` returns; drop it, as a reply that cannot be written
        // loses it after the native effect.
        let _lost = engine::commit(&mut conn, &LocalCrypto, &facts(), &req)
            .await
            .unwrap();
        let after = image(&db);
        assert_ne!(after, before);
        assert_eq!(answer(&mut conn, &req).await.code, wire::COMMIT_APPLIED);
        assert_eq!(image(&db), after);
    });
}

#[test]
fn failed_session_stays_unknown_without_candidate_effect() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "capacity_observation");
    run(async {
        let mut conn = connection(&db, None).await;
        let id: u64 = conn
            .query_first("SELECT CONNECTION_ID()")
            .await
            .unwrap()
            .unwrap();
        observer(&db)
            .query_drop(format!("KILL CONNECTION {id}"))
            .unwrap();
        let before = image(&db);
        assert!(engine::commit(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &candidate(b"small", true, 1)
        )
        .await
        .is_err());
        assert_eq!(image(&db), before);
    });
}

#[test]
fn ordinary_commit_read_clock_and_scan_pages_agree() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "ordinary_engine");
    run(async {
        let mut conn = connection(&db, None).await;
        let committed = answer(&mut conn, &candidate(b"payload", true, 1)).await;
        assert_eq!(committed.code, wire::COMMIT_APPLIED);

        let clock = engine::clock(&mut conn, &facts(), facts().dataset)
            .await
            .unwrap();
        assert_eq!(clock.authority, facts().clock_authority);
        assert!(clock.observed_at > 0);

        let mut request = Reply::new();
        request
            .put_pod(
                wire::tag::READ_HEAD,
                &wire::ReadHead {
                    dataset: facts().dataset,
                    guard: wire::TimeGuard {
                        flags: 0,
                        _r: 0,
                        not_before: 0,
                        before: 0,
                    },
                },
            )
            .unwrap();
        for key in [b"large".as_slice(), b"absent", b"first", b"large"] {
            request
                .put_pod_tail(
                    wire::tag::ADDRESS,
                    &wire::AddressRec { namespace: [4; 16] },
                    key,
                )
                .unwrap();
        }
        let request = engine::ReadReq::decode(request.as_bytes(), usize::MAX).unwrap();
        let mut out = Values::new();
        engine::read(&mut conn, &LocalCrypto, &facts(), &request, &mut out)
            .await
            .unwrap();
        let mut records = Records::new(out.bytes());
        let record = records.next_rec().unwrap().unwrap();
        assert_eq!(record.tag, wire::tag::READ_DONE);
        let done = record.pod::<wire::ReadDone>().unwrap();
        assert_eq!(done.code, wire::READ_VALUES);
        assert_eq!(done.authority, facts().clock_authority);
        assert!(done.observed_at > 0);
        for expected in [
            Some(b"payload".as_slice()),
            None,
            Some(b"small".as_slice()),
            Some(b"payload".as_slice()),
        ] {
            let record = records.next_rec().unwrap().unwrap();
            assert_eq!(record.tag, wire::tag::VALUE);
            let (value, bytes) = record.pod_tail::<wire::ValueRec>().unwrap();
            assert_eq!(value.found, u32::from(expected.is_some()));
            assert_eq!(bytes, expected.unwrap_or_default());
        }
        assert!(records.next_rec().is_none());

        let mut generation = 0;
        let mut after: Option<Vec<u8>> = None;
        for (index, (key, value)) in [
            (b"first".as_slice(), b"small".as_slice()),
            (b"large".as_slice(), b"payload".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = Reply::new();
            request
                .put_pod(
                    wire::tag::SCAN_HEAD,
                    &wire::ScanHead {
                        dataset: facts().dataset,
                        namespace: [4; 16],
                        flags: if after.is_some() {
                            wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION
                        } else {
                            0
                        },
                        max_rows: 1,
                        max_bytes: 1024,
                        generation,
                    },
                )
                .unwrap();
            request.put(wire::tag::SCAN_PREFIX, b"").unwrap();
            if let Some(after) = &after {
                request.put(wire::tag::SCAN_AFTER, after).unwrap();
            }
            let request = engine::ScanReq::decode(request.as_bytes(), usize::MAX).unwrap();
            let mut out = Rows::new();
            engine::scan(&mut conn, &LocalCrypto, &facts(), &request, &mut out)
                .await
                .unwrap();
            let mut records = Records::new(out.bytes());
            let record = records.next_rec().unwrap().unwrap();
            assert_eq!(record.tag, wire::tag::SCAN_DONE);
            let done = record.pod::<wire::ScanDone>().unwrap();
            assert_eq!(done.code, wire::SCAN_PAGE);
            if index == 0 {
                generation = done.generation;
            } else {
                assert_eq!(done.generation, generation);
            }
            assert_eq!(
                done.continuation,
                if index == 0 {
                    wire::SCAN_CONTINUE
                } else {
                    wire::SCAN_EXHAUSTED
                }
            );
            let record = records.next_rec().unwrap().unwrap();
            assert_eq!(record.tag, wire::tag::ROW);
            let (row, bytes) = record.pod_tail::<wire::RowRec>().unwrap();
            assert_eq!(row.key_len as usize, key.len());
            assert_eq!(&bytes[..key.len()], key);
            assert_eq!(&bytes[key.len()..], value);
            if index == 0 {
                let next = records.next_rec().unwrap().unwrap();
                assert_eq!(next.tag, wire::tag::NEXT);
                assert_eq!(next.body, key);
                after = Some(next.body.to_vec());
            }
            assert!(records.next_rec().is_none());
        }
    });
}

#[test]
fn point_mutation_refuses_mismatched_stored_identity_without_changing_rows() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "ordinary_identity");
    run(async {
        let mut conn = connection(&db, None).await;
        assert_eq!(
            answer(&mut conn, &candidate(b"original", false, 1))
                .await
                .code,
            wire::COMMIT_APPLIED
        );
        // Model an accidentally corrupted key while retaining the original address index.
        raw(&db)
            .query_drop(
                "UPDATE busbar_v4_records SET raw_key=X'6f74686572' WHERE raw_key=X'6c61726765'",
            )
            .unwrap();
        let before = image(&db);
        assert!(engine::commit(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &candidate(b"replacement", true, 2)
        )
        .await
        .is_err());
        // Drain the transaction's deferred rollback before inspecting through another connection.
        let ready: Option<u64> = conn.query_first("SELECT 1").await.unwrap();
        assert_eq!(ready, Some(1));
        assert_eq!(
            image(&db),
            before,
            "the corrupt row and all preceding candidate effects must remain unchanged"
        );
    });
}

/// Counts the host SHA-256 digests a commit asks for (the digest is a host call: an allocation plus a hash).
struct CountingCrypto(std::sync::atomic::AtomicUsize);

impl crate::wire::Crypto for CountingCrypto {
    fn digest(
        &self,
        hash: busbar_plugin_sdk::host::Hash,
        data: &[u8],
    ) -> crate::wire::Result<busbar_plugin_sdk::secure::SecureVec> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        LocalCrypto.digest(hash, data)
    }

    fn rsa_oaep_sha1(&self, spki_der: &[u8], plain: &[u8]) -> crate::wire::Result<Vec<u8>> {
        LocalCrypto.rsa_oaep_sha1(spki_der, plain)
    }

    fn random(&self, buf: &mut [u8]) -> crate::wire::Result<()> {
        LocalCrypto.random(buf)
    }
}

fn many_namespaces_candidate(namespaces: u8) -> CommitReq {
    let mut out = Reply::new();
    out.put_pod(
        wire::tag::CAND_HEAD,
        &wire::CandHead {
            id: wire::AttemptId {
                dataset: facts().dataset,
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
    for n in 1..=namespaces {
        out.put_pod_tail(
            wire::tag::MUTATION,
            &wire::MutationRec {
                namespace: [0x40 + n; 16],
                tag: wire::MUTATION_PUT,
                key_len: 1,
                exact_length: 0,
            },
            b"kv",
        )
        .unwrap();
    }
    out.put(wire::tag::RESULT, b"result").unwrap();
    CommitReq::decode(out.as_bytes(), [9; 32], usize::MAX).unwrap()
}

#[test]
fn commit_hashes_each_address_once_per_exclusive_namespace() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "capacity_digests");
    const N: usize = 4;
    run(async {
        let mut conn = connection(&db, None).await;
        let crypto = CountingCrypto(std::sync::atomic::AtomicUsize::new(0));
        let req = many_namespaces_candidate(N as u8);
        let answer = engine::commit(&mut conn, &crypto, &facts(), &req)
            .await
            .unwrap();
        let digests = crypto.0.load(std::sync::atomic::Ordering::Relaxed);
        println!(
            "commit digests: {digests} for {N} exclusive namespaces (mutation + generation address each)"
        );
        assert_eq!(answer.code, wire::COMMIT_APPLIED);
        let generations: Option<u64> = raw(&db)
            .query_first("SELECT COUNT(*) FROM busbar_v4_records WHERE value = X'0100000000000000'")
            .unwrap();
        assert_eq!(generations, Some(N as u64));
        assert!(
            digests <= 2 * N,
            "one digest per mutation and one per generation record: {digests} > {}",
            2 * N
        );
    });
}

fn read_req_for(addresses: &[([u8; 16], &[u8])]) -> engine::ReadReq {
    let mut request = Reply::new();
    request
        .put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: facts().dataset,
                guard: wire::TimeGuard {
                    flags: 0,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
            },
        )
        .unwrap();
    for &(ns, key) in addresses {
        request
            .put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: ns }, key)
            .unwrap();
    }
    engine::ReadReq::decode(request.as_bytes(), usize::MAX).unwrap()
}

fn decode_read_values(out: &Values) -> Vec<Option<Vec<u8>>> {
    let mut records = Records::new(out.bytes());
    let done = records.next_rec().unwrap().unwrap();
    assert_eq!(done.tag, wire::tag::READ_DONE);
    assert_eq!(
        done.pod::<wire::ReadDone>().unwrap().code,
        wire::READ_VALUES
    );
    let mut values = Vec::new();
    while let Some(rec) = records.next_rec() {
        let rec = rec.unwrap();
        assert_eq!(rec.tag, wire::tag::VALUE);
        let (hdr, body) = rec.pod_tail::<wire::ValueRec>().unwrap();
        values.push((hdr.found == 1).then(|| body.to_vec()));
    }
    values
}

#[test]
fn read_refuses_mismatched_stored_identity_even_after_reply_limit_overflow() {
    use busbar_plugin_sdk::fail::failed;
    let Some(url) = server() else { return };
    let db = empty_database(&url, "read_identity");
    run(async {
        let mut conn = connection(&db, None).await;
        assert_eq!(
            answer(&mut conn, &candidate(b"original", false, 1))
                .await
                .code,
            wire::COMMIT_APPLIED
        );
        // Frame the 18 MiB request without applying Reply's 16 MiB cap until the read.
        let big = vec![b'b'; 9 * 1024 * 1024];
        let mut out_cand = Appender::adopt(Vec::new());
        out_cand
            .put_pod(
                wire::tag::CAND_HEAD,
                &wire::CandHead {
                    id: wire::AttemptId {
                        dataset: facts().dataset,
                        writer: [7; 16],
                        operation: [9; 16],
                        writer_epoch: 1,
                        execution_epoch: 1,
                    },
                    codec: wire::CODEC_VERSION,
                    slot: 0,
                    seq: 2,
                    guard: wire::TimeGuard {
                        flags: 0,
                        _r: 0,
                        not_before: 0,
                        before: 0,
                    },
                },
            )
            .unwrap();
        for (k, v) in [(b"big1".as_slice(), &big), (b"big2".as_slice(), &big)] {
            out_cand
                .put_pod_tail(
                    wire::tag::MUTATION,
                    &wire::MutationRec {
                        namespace: [4; 16],
                        tag: wire::MUTATION_PUT,
                        key_len: k.len() as u32,
                        exact_length: 0,
                    },
                    &[k, v.as_slice()].concat(),
                )
                .unwrap();
        }
        out_cand.put(wire::tag::RESULT, b"result").unwrap();
        let big_req = CommitReq::decode(out_cand.as_bytes(), [10; 32], usize::MAX).unwrap();
        assert_eq!(answer(&mut conn, &big_req).await.code, wire::COMMIT_APPLIED);

        // Corrupt the stored raw_key of `large`.
        raw(&db)
            .query_drop(
                "UPDATE busbar_v4_records SET raw_key=X'6f74686572' WHERE raw_key=X'6c61726765'",
            )
            .unwrap();

        // Direct read of the corrupted key returns F_INTERNAL.
        let mut out = Values::new();
        let err = engine::read(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &read_req_for(&[([4; 16], b"large")]),
            &mut out,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), failed::F_INTERNAL, "{}", err.text());

        // Overflowing REPLY_BYTES first without corruption yields F_LIMIT.
        let mut out = Values::new();
        let err = engine::read(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &read_req_for(&[([4; 16], b"big1"), ([4; 16], b"big2")]),
            &mut out,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), failed::F_LIMIT, "{}", err.text());

        // Overflowing REPLY_BYTES before reaching the corrupted key still detects F_INTERNAL.
        let mut out = Values::new();
        let err = engine::read(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &read_req_for(&[([4; 16], b"big1"), ([4; 16], b"big2"), ([4; 16], b"large")]),
            &mut out,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), failed::F_INTERNAL, "{}", err.text());
    });
}

#[test]
fn read_interleaved_two_namespaces_over_64_addresses_preserves_exact_order() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "read_interleaved");
    let ns_a = [0x11; 16];
    let ns_b = [0x22; 16];
    run(async {
        let mut conn = connection(&db, Some(4096)).await;
        let mut cand = Reply::new();
        cand.put_pod(
            wire::tag::CAND_HEAD,
            &wire::CandHead {
                id: wire::AttemptId {
                    dataset: facts().dataset,
                    writer: [7; 16],
                    operation: [11; 16],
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
        for i in 0..20u8 {
            let ka = format!("a-{i:02}");
            let va = format!("va-{i:02}");
            let kb = format!("b-{i:02}");
            let vb = format!("vb-{i:02}");
            for (ns, k, v) in [(ns_a, ka, va), (ns_b, kb, vb)] {
                cand.put_pod_tail(
                    wire::tag::MUTATION,
                    &wire::MutationRec {
                        namespace: ns,
                        tag: wire::MUTATION_PUT,
                        key_len: k.len() as u32,
                        exact_length: 0,
                    },
                    &[k.as_bytes(), v.as_bytes()].concat(),
                )
                .unwrap();
            }
        }
        cand.put(wire::tag::RESULT, b"result").unwrap();
        let req = CommitReq::decode(cand.as_bytes(), [12; 32], usize::MAX).unwrap();
        assert_eq!(answer(&mut conn, &req).await.code, wire::COMMIT_APPLIED);

        // 70 addresses (> VALUE_BATCH 64) interleaved across ns_a and ns_b, with duplicates and absent keys.
        let mut specs = Vec::new();
        for idx in 0..70usize {
            let ns = if idx % 2 == 0 { ns_a } else { ns_b };
            let tag = if idx % 2 == 0 { 'a' } else { 'b' };
            if idx % 7 == 0 {
                specs.push((ns, format!("missing-{idx}").into_bytes(), None));
            } else {
                // Repeat some indices (idx % 10) to exercise duplicates across batches.
                let k_idx = idx % 15;
                let key = format!("{tag}-{k_idx:02}").into_bytes();
                let val = format!("v{tag}-{k_idx:02}").into_bytes();
                specs.push((ns, key, Some(val)));
            }
        }
        let addrs: Vec<([u8; 16], &[u8])> =
            specs.iter().map(|(ns, k, _)| (*ns, k.as_slice())).collect();
        let mut out = Values::new();
        engine::read(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &read_req_for(&addrs),
            &mut out,
        )
        .await
        .unwrap();
        let expected: Vec<Option<Vec<u8>>> = specs.into_iter().map(|(_, _, v)| v).collect();
        assert_eq!(decode_read_values(&out), expected);
    });
}
