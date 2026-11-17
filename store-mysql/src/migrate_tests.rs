// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A9 item 6 (P3), this store's reds. The settings and marker cases are pure.
//! The data-step cases run the store's own driver against a live server, one new database per
//! case (BUSBAR_TEST_MYSQL_V4_URL names a dedicated one; its siblings are made by the root
//! observer and granted to the store's scoped user). The 1.5.5 store is the recorded dump of a
//! busbar v1.5.5 + store-mysql v1.0.6 run (`tests/fixtures/1.5.5`, MANIFEST.tsv), loaded as
//! recorded; the one credential row a case adds goes in through v1.0.6's own CHECKs.

use super::{data, verdict, Arm, Done, POISON, SKIP, STOP, TAMPER};
use crate::opts::Opts;
use crate::schema::{self, Facts};
use crate::wire::Conn;
use busbar_plugin_test::host_target::{
    InstanceLimits, KindCode, Limits, OpenNeed, Security, SocketCaller, SocketSession,
    SocketTargets, TlsMode, TlsProfile, TrustSource,
};
use mysql::prelude::Queryable;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[path = "tests/schema_fixtures.rs"]
mod schema_fixtures;

const DUMP: &str = include_str!("../tests/fixtures/1.5.5/dump.sql");
/// A key the recorded 1.5.5 store holds.
const KEY: &str = "vk_55cb1808aabb09e6e14e517d91ce0c13";
/// A recoverable SigV4 credential, as v1.0.6 stores one (`v1:plain:` envelope).
const RECOVERABLE: &str = "INSERT INTO credentials (id, key_id, kind, slot, public_id, secret, \
     secret_form, created_at, updated_at, expires_at, revoked_at, revoke_reason, revision) VALUES \
     ('cred_fixture_1', 'vk_55cb1808aabb09e6e14e517d91ce0c13', 'sigv4', 0, 'AKIAFIXTURE0000001', \
     'v1:plain:fixture-secret-key', 'recoverable', 1791956529, 1791956529, NULL, NULL, NULL, 3)";

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

// ---- The host crypto, in this crate's tests ----

#[path = "tests/local_crypto.rs"]
mod local_crypto;
use local_crypto::LocalCrypto;

// ---- The marker verdict (3)-(5) ----

fn facts(physical_version: u32) -> Vec<u8> {
    Facts {
        dataset: [7; 16],
        atomic_domain: [8; 16],
        clock_authority: [9; 16],
        physical_version,
    }
    .encode()
    .unwrap()
    .to_vec()
}

/// (3)(4)(5) The one marker read decides: this build's format is current; a newer one is NEWER;
/// an older (pre-release) one is UNSUPPORTED; an unreadable one is UNKNOWN; none is absent.
#[test]
fn the_marker_verdict_answers_current_newer_unsupported_unknown_and_absent() {
    let p = schema::PHYSICAL_VERSION;
    assert_eq!(verdict(&[(facts(p), vec![1])]), Ok(true));
    assert_eq!(verdict(&[]), Ok(false));
    let newer = verdict(&[(facts(p + 1), vec![1])]).unwrap_err();
    assert!(newer.starts_with("NEWER: "), "{newer}");
    assert!(
        newer.contains(&format!("store format {}", p + 1)),
        "{newer}"
    );
    let older = verdict(&[(facts(1), vec![1])]).unwrap_err();
    assert!(older.starts_with("UNSUPPORTED: "), "{older}");
    let unknown = verdict(&[(vec![0xEE; 64], vec![1])]).unwrap_err();
    assert!(unknown.starts_with("UNKNOWN: "), "{unknown}");
    assert!(unknown.contains("busbar_v4_meta"), "{unknown}");
}

// ---- Live witnesses ----

fn server() -> Option<String> {
    match std::env::var("BUSBAR_TEST_MYSQL_V4_URL") {
        Ok(url) => Some(url),
        Err(_) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI must provide BUSBAR_TEST_MYSQL_V4_URL for the self-migration witnesses"
            );
            eprintln!("self-migration witness skipped: BUSBAR_TEST_MYSQL_V4_URL is unset");
            None
        }
    }
}

fn raw_options(url: &str) -> mysql::Opts {
    // The independent SQL driver does not implement the SDK's RSA pin option.
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let query = query
        .split('&')
        .filter(|pair| {
            !pair.is_empty() && pair.split('=').next() != Some("server_public_key_sha256")
        })
        .collect::<Vec<_>>()
        .join("&");
    let url = if query.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{query}")
    };
    mysql::Opts::from_url(&url).unwrap()
}

/// The store's own user, through the independent driver (a 1.5.5 node's connection).
fn raw(url: &str) -> mysql::Conn {
    mysql::Conn::new(raw_options(url)).unwrap()
}

/// Root, for fixtures only.
fn observer(url: &str) -> mysql::Conn {
    let password =
        std::env::var("BUSBAR_TEST_MYSQL_ROOT_PASSWORD").unwrap_or_else(|_| "busbar".into());
    let opts = mysql::OptsBuilder::from_opts(raw_options(url))
        .user(Some("root"))
        .pass(Some(password));
    mysql::Conn::new(opts).unwrap()
}

/// A new empty database beside the dedicated one, granted to the store's user; its URL.
fn database(url: &str, tag: &str) -> String {
    let name = format!("busbar_mig_{tag}_{}", std::process::id());
    let user = raw_options(url)
        .get_user()
        .unwrap_or("busbar")
        .replace('\'', "''");
    let mut admin = observer(url);
    admin
        .query_drop(format!("DROP DATABASE IF EXISTS {name}"))
        .unwrap();
    admin.query_drop(format!("CREATE DATABASE {name}")).unwrap();
    admin
        .query_drop(format!("GRANT ALL PRIVILEGES ON {name}.* TO '{user}'@'%'"))
        .unwrap();
    let (base, query) = url
        .split_once('?')
        .map_or((url, None), |(b, q)| (b, Some(q)));
    let (server, _) = base.rsplit_once('/').expect("the URL names its database");
    match query {
        Some(query) => format!("{server}/{name}?{query}"),
        None => format!("{server}/{name}"),
    }
}

/// A database holding the recorded 1.5.5 store, with `extra` statements run after it.
fn store_1_5_5(url: &str, tag: &str, extra: &[&str]) -> String {
    let db = database(url, tag);
    let password =
        std::env::var("BUSBAR_TEST_MYSQL_ROOT_PASSWORD").unwrap_or_else(|_| "busbar".into());
    let opts = mysql::OptsBuilder::from_opts(raw_options(&db))
        .user(Some("root"))
        .pass(Some(password));
    let mut root = mysql::Conn::new(opts).unwrap();
    for statement in DUMP.split(";\n").map(str::trim) {
        let body: String = statement
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        if !body.trim().is_empty() {
            root.query_drop(body).unwrap();
        }
    }
    root.query_drop("SET FOREIGN_KEY_CHECKS = 1").unwrap();
    for statement in extra {
        root.query_drop(*statement).unwrap();
    }
    db
}

/// One boot's data step, on its own connection (a crash drops the connection, so the server
/// rolls back and releases the lock, as for a killed process).
fn step(url: &str, gate: &(dyn Fn(u64) -> Result<(), String> + Sync)) -> Result<Done, String> {
    let opts = Opts::parse(url).unwrap_or_else(|_| panic!("the test URL parses"));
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
        let path = std::env::var_os("BUSBAR_TEST_MYSQL_CA_FILE")
            .expect("TLS migration fixtures require BUSBAR_TEST_MYSQL_CA_FILE");
        let roots_pem =
            std::fs::read_to_string(path).expect("the test MySQL CA file is readable PEM");
        Security::Tls(TlsProfile {
            server_name: opts.sni.clone(),
            alpn: Vec::new(),
            trust: TrustSource::Explicit { roots_pem },
            client: None,
        })
    } else {
        // Only an explicitly plaintext URL reaches this arm; never retry TLS in plaintext.
        Security::Plaintext
    };
    targets
        .allow(
            "migration",
            opts.dial.parse().expect("a loopback socket address"),
            security,
        )
        .unwrap();
    run(async {
        let session = SocketSession::open(
            targets,
            SocketCaller {
                plugin: crate::NAME.into(),
                kind: KindCode::Store,
                name: "migration".into(),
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
        .expect("the shared socket fixture opens");
        let report = session.report();
        let opened = Conn::open_socket(&LocalCrypto, &opts, session).await;
        let result = match opened {
            Ok(mut c) => data(&mut c, &LocalCrypto, gate).await,
            Err(e) => panic!("the test MySQL session handshakes: {e}"),
        };
        report
            .finish()
            .expect("the migration session closes without leaks");
        result
    })
}

fn admit(_: u64) -> Result<(), String> {
    Ok(())
}

fn never(_: u64) -> Result<(), String> {
    panic!("the recoverable gate is never called when no recoverable row exists")
}

fn tables(raw: &mut mysql::Conn) -> Vec<String> {
    raw.query(
        "SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA = DATABASE() \
         ORDER BY TABLE_NAME",
    )
    .unwrap()
}

/// Every table's definition and row checksum: "the store is byte-identical".
fn image(url: &str) -> Vec<(String, String, Option<u64>)> {
    let mut raw = raw(url);
    tables(&mut raw)
        .into_iter()
        .map(|t| {
            let (_, ddl): (String, String) = raw
                .query_first(format!("SHOW CREATE TABLE `{t}`"))
                .unwrap()
                .unwrap();
            let (_, sum): (String, Option<u64>) = raw
                .query_first(format!("CHECKSUM TABLE `{t}` EXTENDED"))
                .unwrap()
                .unwrap();
            (t, ddl, sum)
        })
        .collect()
}

/// The 1.5.5 tables' image, by their 1.5.5 names, from wherever they now are (`prefix`).
fn image_of(url: &str, prefix: &str) -> Vec<(String, Option<u64>)> {
    let mut raw = raw(url);
    super::OLD
        .iter()
        .filter(|t| **t != "store_meta" || !prefix.is_empty())
        .map(|t| {
            let (_, sum): (String, Option<u64>) = raw
                .query_first(format!("CHECKSUM TABLE `{prefix}{t}` EXTENDED"))
                .unwrap()
                .unwrap();
            ((*t).to_owned(), sum)
        })
        .collect()
}

/// The R0 rows the data step left under IMPORT, in key order.
fn imports(url: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    raw(url)
        .query(
            "SELECT raw_key, value FROM busbar_v4_records WHERE namespace = 'busbar.import.r0' \
             ORDER BY raw_key",
        )
        .unwrap()
}

fn marker_rows(url: &str) -> u64 {
    raw(url)
        .query_first("SELECT COUNT(*) FROM busbar_v4_meta")
        .unwrap()
        .unwrap_or(0)
}

/// (19)(22)(34)(2) A 1.5.5 store migrates in place: its tables are renamed, never changed; the
/// stub stands under `store_meta`; IMPORT holds one R0 row per source row (one per usage read
/// key) plus SUMMARY; the report names the store, the arm and the per-table counts; the next
/// boot is current and reads nothing else.
#[test]
fn a_1_5_5_store_migrates_in_place_and_its_report_names_the_arm_and_the_counts() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "migrate", &[]);
    let before = image_of(&db, "");
    let done = step(&db, &never).expect("the 1.5.5 store migrates");
    assert_eq!(done.arm, Arm::Migrate);
    let report = done.report();
    for part in [
        "busbar-store-mysql",
        "arm migrate",
        "KEY: emitted 2, source 2",
        "CREDENTIAL: emitted 0, source 0",
        "REVISION: emitted 1, source 1",
        "DENY: emitted 0, source 0",
        "USAGE: emitted 3, source 9",
        "METERING: emitted 4, source 4",
        "AUDIT: emitted 2, source 2",
    ] {
        assert!(report.contains(part), "{part} in {report}");
    }
    // Renamed, never changed: the rollback source.
    let after: Vec<_> = image_of(&db, super::SAVED)
        .into_iter()
        .filter(|(t, _)| t != "store_meta")
        .collect();
    let before: Vec<_> = before
        .into_iter()
        .filter(|(t, _)| t != "store_meta")
        .collect();
    assert_eq!(after, before);
    let mut raw = raw(&db);
    let saved: Option<String> = raw
        .query_first("SELECT v FROM busbar155_store_meta WHERE k = 'schema_version'")
        .unwrap();
    assert_eq!(saved.as_deref(), Some("3"));
    let stub: Option<String> = raw
        .query_first("SELECT v FROM store_meta WHERE k = 'schema_version'")
        .unwrap();
    assert_eq!(stub.as_deref(), Some(POISON));
    // 2 KEY + 1 REVISION + 3 USAGE + 4 METERING + 2 AUDIT + SUMMARY.
    assert_eq!(imports(&db).len(), 13);
    assert_eq!(marker_rows(&db), 1);
    // (2) The next boot is current: the marker read, nothing else, nothing written.
    let seen = image(&db);
    assert_eq!(step(&db, &never).unwrap().arm, Arm::Current);
    assert_eq!(seen, image(&db));
}

/// (22) After a migration, 1.5.5's own open fails at the stub and changes nothing: its
/// `schema_version` read is not a number, and its upsert of `'3'` fails the CHECK.
#[test]
fn the_stub_fails_1_5_5s_own_open_and_its_upsert() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "stub", &[]);
    step(&db, &never).unwrap();
    let mut old = raw(&db);
    old.query_drop(schema_fixtures::V1_0_6_SCHEMA[0]).unwrap();
    let read: Option<String> = old
        .query_first("SELECT v FROM store_meta WHERE k = 'schema_version'")
        .unwrap();
    assert!(read.as_deref().is_some_and(|v| v.parse::<u32>().is_err()));
    assert!(old
        .query_drop(
            "INSERT INTO store_meta (k, v) VALUES ('schema_version', '3') \
             ON DUPLICATE KEY UPDATE v = '3'"
        )
        .is_err());
    let after: Option<String> = old
        .query_first("SELECT v FROM store_meta WHERE k = 'schema_version'")
        .unwrap();
    assert_eq!(after.as_deref(), Some(POISON));
}

/// Fresh (§A5): an empty database becomes a native store with the stub under `store_meta`, and
/// 1.5.5's open fails on it too.
#[test]
fn an_empty_database_becomes_a_fresh_native_store_behind_the_stub() {
    let Some(url) = server() else { return };
    let db = database(&url, "fresh");
    let done = step(&db, &never).unwrap();
    assert_eq!(done.arm, Arm::Fresh);
    assert!(done.report().contains("arm fresh"), "{}", done.report());
    let mut raw = raw(&db);
    assert_eq!(
        tables(&mut raw),
        [
            "busbar_v4_locks",
            "busbar_v4_meta",
            "busbar_v4_records",
            "busbar_v4_slots",
            "store_meta"
        ]
    );
    let stub: Option<String> = raw
        .query_first("SELECT v FROM store_meta WHERE k = 'schema_version'")
        .unwrap();
    assert_eq!(stub.as_deref(), Some(POISON));
    assert!(imports(&db).is_empty());
    assert_eq!(step(&db, &never).unwrap().arm, Arm::Current);
}

/// (7) A store older than 1.5.5 (schema < 3) is UNSUPPORTED, and nothing is written.
#[test]
fn a_store_older_than_1_5_5_is_unsupported_and_left_byte_identical() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(
        &url,
        "older",
        &["UPDATE store_meta SET v = '2' WHERE k = 'schema_version'"],
    );
    let before = image(&db);
    let refused = step(&db, &never).unwrap_err();
    assert!(refused.starts_with("UNSUPPORTED: "), "{refused}");
    assert!(refused.contains("1.5.5"), "{refused}");
    assert_eq!(image(&db), before);
}

/// (13) An idle 1.5.5 connection on the schema (`Sleep`) is a live writer: refused, listed,
/// nothing written.
#[test]
fn an_idle_1_5_5_connection_is_a_live_writer() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "writer", &[]);
    let mut idle = raw(&db);
    let id: Option<u64> = idle.query_first("SELECT CONNECTION_ID()").unwrap();
    let before = image(&db);
    let refused = step(&db, &never).unwrap_err();
    assert!(refused.starts_with("LIVE_WRITER: "), "{refused}");
    assert!(
        refused.contains(&format!("id {}", id.unwrap())),
        "{refused}"
    );
    assert_eq!(image(&db), before);
    drop(idle);
    assert_eq!(step(&db, &never).unwrap().arm, Arm::Migrate);
}

/// (rg1) Recoverable rows and no key: the gate's refusal comes back unchanged, nothing is
/// written (no stub, no `busbar155_*`, no native table) and the migration lock is released.
#[test]
fn recoverable_rows_without_a_key_refuse_with_nothing_written() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "nokey", &[RECOVERABLE]);
    let before = image(&db);
    let asked = AtomicU64::new(0);
    let refuse = |n: u64| -> Result<(), String> {
        asked.store(n, Ordering::SeqCst);
        Err("CONFIG: add an at-rest key".to_owned())
    };
    assert_eq!(
        step(&db, &refuse).unwrap_err(),
        "CONFIG: add an at-rest key"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(image(&db), before);
    let free: Option<i64> = raw(&db)
        .query_first(
            "SELECT IS_FREE_LOCK(CONCAT('busbar.migrate:', LEFT(SHA2(DATABASE(), 256), 40)))",
        )
        .unwrap();
    assert_eq!(free, Some(1));
    // The same store migrates once the key is there.
    assert_eq!(step(&db, &admit).unwrap().arm, Arm::Migrate);
}

/// (rg2) No recoverable rows: the gate is never asked (it panics if it is).
#[test]
fn zero_recoverable_rows_never_ask_the_gate() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "nogate", &[]);
    assert_eq!(step(&db, &never).unwrap().arm, Arm::Migrate);
}

/// (33)(27) A kill at each step boundary converges on the next boot to the uninterrupted result:
/// the same R0 rows, the same renamed 1.5.5 tables, one marker. Before the RENAME the next boot
/// migrates again; after it, it resumes from `busbar155_*` and converts once.
#[test]
fn a_kill_at_each_step_boundary_converges_on_the_uninterrupted_result() {
    let Some(url) = server() else { return };
    let reference = store_1_5_5(&url, "ref", &[]);
    let source = image_of(&reference, "");
    step(&reference, &never).unwrap();
    let want = imports(&reference);
    for (at, next) in [
        ("locked", Arm::Migrate),
        ("preflight", Arm::Migrate),
        ("stub", Arm::Migrate),
        ("rename", Arm::Resume),
        ("native", Arm::Resume),
        ("rows", Arm::Resume),
        ("commit", Arm::Resume),
    ] {
        let db = store_1_5_5(&url, &format!("kill_{at}"), &[]);
        STOP.with(|s| s.set(Some(at)));
        let crashed = step(&db, &never);
        STOP.with(|s| s.set(None));
        assert_eq!(crashed.unwrap_err(), format!("test crash at {at}"));
        assert_eq!(marker_rows_or_none(&db), 0, "{at}: no marker before COMMIT");
        let done = step(&db, &never).unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(done.arm, next, "{at}");
        assert_eq!(imports(&db), want, "{at}: the same R0 rows");
        let saved: Vec<_> = image_of(&db, super::SAVED)
            .into_iter()
            .filter(|(t, _)| t != "store_meta")
            .collect();
        let source: Vec<_> = source
            .iter()
            .filter(|(t, _)| t != "store_meta")
            .cloned()
            .collect();
        assert_eq!(
            saved, source,
            "{at}: the 1.5.5 tables are moved, never changed"
        );
        assert_eq!(marker_rows(&db), 1, "{at}");
        assert_eq!(step(&db, &never).unwrap().arm, Arm::Current, "{at}");
    }
    // Fresh: a kill before the stub's RENAME is fresh again; after it, fresh-resume.
    for (at, next) in [
        ("locked", Arm::Fresh),
        ("stub", Arm::Fresh),
        ("rename", Arm::FreshResume),
        ("native", Arm::FreshResume),
    ] {
        let db = database(&url, &format!("fresh_kill_{at}"));
        STOP.with(|s| s.set(Some(at)));
        let crashed = step(&db, &never);
        STOP.with(|s| s.set(None));
        assert_eq!(crashed.unwrap_err(), format!("test crash at {at}"));
        assert_eq!(step(&db, &never).unwrap().arm, next, "fresh {at}");
        assert_eq!(marker_rows(&db), 1, "fresh {at}");
        assert!(imports(&db).is_empty(), "fresh {at}");
    }
}

fn marker_rows_or_none(url: &str) -> u64 {
    let mut raw = raw(url);
    if tables(&mut raw).iter().any(|t| t == "busbar_v4_meta") {
        marker_rows(url)
    } else {
        0
    }
}

/// (rg4) Resume with the key removed in between: refused, and the store stays as the earlier
/// attempt left it; with the gate admitting, the same store completes.
#[test]
fn a_resume_whose_key_was_removed_is_refused_and_completes_once_it_is_back() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "resume_gate", &[RECOVERABLE]);
    STOP.with(|s| s.set(Some("rename")));
    let crashed = step(&db, &admit);
    STOP.with(|s| s.set(None));
    assert_eq!(crashed.unwrap_err(), "test crash at rename");
    let left = image(&db);
    let refused = step(&db, &|_: u64| -> Result<(), String> {
        Err("CONFIG: the key is gone".to_owned())
    })
    .unwrap_err();
    assert_eq!(refused, "CONFIG: the key is gone");
    assert_eq!(image(&db), left);
    let done = step(&db, &admit).unwrap();
    assert_eq!(done.arm, Arm::Resume);
    assert!(done.report().contains("CREDENTIAL: emitted 1, source 1"));
}

/// (20) Nothing invented: an IMPORT row altered after it is written is VERIFY, rolled back.
/// (21) Nothing dropped: a skipped source row is VERIFY, rolled back.
#[test]
fn verify_refuses_an_invented_or_a_dropped_row_and_rolls_back() {
    let Some(url) = server() else { return };
    for (case, hook) in [("invented", &TAMPER), ("dropped", &SKIP)] {
        let db = store_1_5_5(&url, case, &[]);
        hook.with(|h| h.set(true));
        let refused = step(&db, &never);
        hook.with(|h| h.set(false));
        let refused = refused.unwrap_err();
        assert!(refused.starts_with("VERIFY: "), "{case}: {refused}");
        assert!(imports(&db).is_empty(), "{case}: rolled back");
        assert_eq!(marker_rows(&db), 0, "{case}");
        assert_eq!(step(&db, &never).unwrap().arm, Arm::Resume, "{case}");
    }
}

/// (26) The recreated-table rule on resume: a 1.5.5 open after the RENAME recreates its tables;
/// seed-only ones are dropped; one with a user row refuses LIVE_WRITER every boot and is kept.
#[test]
fn recreated_1_5_5_tables_are_quarantined_and_dropped_only_when_seed_only() {
    let Some(url) = server() else { return };
    let ddl = schema_fixtures::V1_0_6_SCHEMA;
    // The later pre-release shapes are not this case's; the module is shared.
    let _ = (
        schema_fixtures::V6_PLANE_TABLES,
        schema_fixtures::V10_SCHEMA,
    );
    for (case, row, refused) in [
        ("seed", "INSERT INTO store_sequence (id, revision) VALUES (1, 0)", false),
        (
            "user",
            "INSERT INTO denylist (sub, reason, revoked_at, expires_at) VALUES ('alice', 'x', 1, 2)",
            true,
        ),
    ] {
        let db = store_1_5_5(&url, &format!("orphan_{case}"), &[]);
        STOP.with(|s| s.set(Some("rename")));
        let _ = step(&db, &never);
        STOP.with(|s| s.set(None));
        let mut old = raw(&db);
        for statement in ddl.iter().skip(1).filter(|s| s.starts_with("CREATE TABLE")) {
            old.query_drop(*statement).unwrap();
        }
        old.query_drop(row).unwrap();
        drop(old);
        let result = step(&db, &never);
        let names = tables(&mut raw(&db));
        if refused {
            let text = result.unwrap_err();
            assert!(text.starts_with("LIVE_WRITER: "), "{text}");
            assert!(text.contains("busbar16_orphan_denylist_"), "{text}");
            assert!(names.iter().any(|t| t.starts_with("busbar16_orphan_denylist_")));
            assert_eq!(step(&db, &never).unwrap_err().split(';').next(), text.split(';').next());
        } else {
            assert_eq!(result.unwrap().arm, Arm::Resume);
            assert!(!names.iter().any(|t| t.starts_with("busbar16_orphan_")), "{names:?}");
        }
    }
}

/// (17) Two rows that differ only by `bucket_scope` are UNKNOWN naming the read key and model;
/// the source is untouched.
#[test]
fn a_model_repeated_across_bucket_scopes_is_unknown_and_nothing_is_written() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(
        &url,
        "scope",
        &[
            "INSERT INTO usage_windows (window_start, bucket_scope, bucket_id, model, requests) \
           VALUES (0, 'group', 'vk_55cb1808aabb09e6e14e517d91ce0c13', 'm-chat', 1)",
        ],
    );
    let before = image(&db);
    let refused = step(&db, &never).unwrap_err();
    assert!(refused.starts_with("UNKNOWN: "), "{refused}");
    assert!(
        refused.contains(KEY) && refused.contains("m-chat"),
        "{refused}"
    );
    assert_eq!(image(&db), before);
}
