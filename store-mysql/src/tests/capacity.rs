// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::engine::{self, CommitReq};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_abi::store as wire;

async fn connection(url: &str, client_limit: Option<usize>) -> Conn {
    let mut opts = Opts::parse(url).unwrap();
    opts.max_allowed_packet = client_limit;
    let mut targets = SocketTargets::new(Limits {
        connect: Duration::from_secs(10),
        io: Duration::from_secs(30),
        live: 1,
        idle: 1,
        idle_lifetime: Duration::from_secs(1),
        read: 64 * 1024,
    })
    .unwrap();
    let security = if opts.tls {
        let path = std::env::var_os("BUSBAR_TEST_MYSQL_CA_FILE").unwrap();
        Security::Tls(TlsProfile {
            server_name: opts.sni.clone(),
            alpn: Vec::new(),
            trust: TrustSource::Explicit {
                roots_pem: std::fs::read_to_string(path).unwrap(),
            },
            client: None,
        })
    } else {
        Security::Plaintext
    };
    targets
        .allow("capacity", opts.dial.parse().unwrap(), security)
        .unwrap();
    let session = SocketSession::open(
        targets,
        SocketCaller {
            plugin: crate::NAME.into(),
            kind: KindCode::Store,
            name: "capacity".into(),
            limits: InstanceLimits::default(),
        },
        Instant::now() + Duration::from_secs(120),
        OpenNeed {
            dest: &opts.dial,
            tls: if opts.tls {
                TlsMode::Inband {
                    sni: &opts.sni,
                    alpn: "",
                    trust: 0,
                    cert: None,
                }
            } else {
                TlsMode::None
            },
            egress: 2,
        },
    )
    .await
    .unwrap();
    Conn::open_socket(&LocalCrypto, &opts, session)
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
    let mut out = Reply::new();
    engine::commit(conn, &LocalCrypto, &facts(), req, &mut out)
        .await
        .unwrap();
    let mut records = Records::new(out.as_bytes());
    let record = records.next_rec().unwrap().unwrap();
    assert_eq!(record.tag, wire::tag::COMMITTED);
    let answer = record.pod::<wire::Committed>().unwrap();
    assert!(records.next_rec().is_none());
    assert_eq!(answer.authority, facts().clock_authority);
    assert!(answer.observed_at > 0);
    answer
}

async fn write_commands(conn: &mut Conn) -> Vec<(String, String)> {
    conn.query("SHOW SESSION STATUS WHERE Variable_name IN ('Com_begin','Com_insert','Com_update','Com_delete','Com_commit','Com_rollback')").await.unwrap()
}

fn empty_database(url: &str, tag: &str) -> String {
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
        let mut out = Reply::new();
        assert!(engine::commit(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &candidate(&value, true, 1),
            &mut out
        )
        .await
        .is_err());
        assert!(
            out.as_bytes().is_empty(),
            "a native packet failure is never a typed COMMITTED verdict"
        );
    });
}

#[test]
fn server_packet_and_pressure_errors_are_not_typed_capacity() {
    use busbar_plugin_abi::fail::failed;
    for code in [1153, 1205, 1213, 1041] {
        let error = crate::wire::Error::MySql(crate::wire::MySqlError {
            state: *b"HY000",
            message: "fixture".into(),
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
fn reply_allocation_failure_after_native_effect_remains_unknown_and_replay_applied() {
    let Some(url) = server() else { return };
    let db = empty_database(&url, "capacity_reply");
    run(async {
        let mut conn = connection(&db, None).await;
        let req = candidate(b"committed", false, 1);
        let mut full = Reply::new();
        full.put(wire::tag::RESULT, &vec![0; (16 << 20) - 8])
            .unwrap();
        let before = image(&db);
        assert!(
            engine::commit(&mut conn, &LocalCrypto, &facts(), &req, &mut full)
                .await
                .is_err()
        );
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
        let mut out = Reply::new();
        assert!(engine::commit(
            &mut conn,
            &LocalCrypto,
            &facts(),
            &candidate(b"small", true, 1),
            &mut out
        )
        .await
        .is_err());
        assert!(out.as_bytes().is_empty());
        assert_eq!(image(&db), before);
    });
}
