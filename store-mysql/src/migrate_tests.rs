// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A9 item 6 (P3), this store's reds. The settings and marker cases are pure.
//! The data-step cases run the store's own driver against a live server, one new database per
//! case (BUSBAR_TEST_MYSQL_URL names a dedicated one; its siblings are made by the root
//! observer and granted to the store's scoped user). The 1.5.5 store is the recorded dump of a
//! busbar v1.5.5 + store-mysql v1.0.6 run (`tests/fixtures/1.5.5`, MANIFEST.tsv), loaded as
//! recorded; the one credential row a case adds goes in through v1.0.6's own CHECKs.

use super::{data, verdict, Arm, Done, POISON, SKIP, STOP, TAMPER};
use crate::opts::Opts;
use crate::schema::{self, Facts};
use crate::wire::{Conn, Value};
use mysql::prelude::Queryable;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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

use crate::local_crypto::LocalCrypto;

#[path = "tests/capacity.rs"]
mod capacity;

// The rc1 promise suite: a durable, cluster-shared store (PROM-3e82de1c6a9cb154), live.
#[path = "tests/rc1_cluster.rs"]
mod rc1_cluster;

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
    live_url(
        std::env::var("BUSBAR_TEST_MYSQL_URL").ok(),
        std::env::var_os("CI").is_some(),
    )
}

/// The live witnesses' URL. m2 (a) (designer 1, STORE-ATOMIC-POINTS 21:44): in CI (any `CI` variable: GitLab sets
/// `CI=true` in every job) a missing URL fails the live case instead of skipping it; off CI it is skipped with a line.
fn live_url(url: Option<String>, ci: bool) -> Option<String> {
    match url {
        Some(url) => Some(url),
        None => {
            assert!(
                !ci,
                "CI must provide BUSBAR_TEST_MYSQL_URL for the self-migration witnesses"
            );
            eprintln!("self-migration witness skipped: BUSBAR_TEST_MYSQL_URL is unset");
            None
        }
    }
}

/// m2 (a): in CI a missing BUSBAR_TEST_MYSQL_URL fails a live case instead of skipping it (the live cases read the
/// URL through [`server`], which panics in CI without it).
#[test]
fn in_ci_a_missing_url_fails_both_live_cases() {
    assert!(
        std::panic::catch_unwind(|| live_url(None, true)).is_err(),
        "in CI a missing URL fails the live case"
    );
    assert_eq!(live_url(None, false), None, "off CI it is skipped");
    assert_eq!(live_url(Some("u".to_owned()), true).as_deref(), Some("u"));
}

/// The independent mysql driver has no TLS backend in this fixture. Its plaintext
/// connection is restricted to literal loopback IPs. Omitted mode retains the existing
/// local fixture convention; the plugin connection still uses its own verified TLS.
/// Explicit plugin verification requires a separately opted-in plaintext observer URL.
fn fixture_options(url: &str, observer: Option<&str>) -> Result<mysql::Opts, &'static str> {
    const INVALID: &str = "invalid MySQL fixture configuration";
    let plugin = url::Url::parse(url).map_err(|_| INVALID)?;
    let mut selected = url::Url::parse(observer.unwrap_or(url)).map_err(|_| INVALID)?;
    let loopback = selected
        .host_str()
        .and_then(|host| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .ok()
        })
        .is_some_and(|ip| ip.is_loopback());
    if !loopback {
        return Err("the plaintext MySQL fixture observer requires a literal loopback IP");
    }
    let mut disabled = false;
    let mut kept = Vec::new();
    for (key, value) in selected.query_pairs() {
        if ["ssl-mode", "ssl_mode", "sslmode"]
            .iter()
            .any(|mode| key.eq_ignore_ascii_case(mode))
        {
            if !value.eq_ignore_ascii_case("DISABLED") {
                return Err("verified plugin fixtures require a separate explicitly DISABLED BUSBAR_TEST_MYSQL_OBSERVER_URL");
            }
            disabled = true;
        } else if [
            "socket", "host", "port", "user", "pass", "password", "db_name",
        ]
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
        {
            return Err("MySQL fixture address, identity and database must be set in the URL authority and path");
        } else if key != "server_public_key_sha256" {
            kept.push((key.into_owned(), value.into_owned()));
        }
    }
    if observer.is_some() && !disabled {
        return Err("BUSBAR_TEST_MYSQL_OBSERVER_URL must explicitly set ssl-mode=DISABLED");
    }
    selected.set_path(plugin.path());
    selected.set_query(None);
    if !kept.is_empty() {
        selected.query_pairs_mut().extend_pairs(kept);
    }
    let options = mysql::Opts::from_url(selected.as_str()).map_err(|_| INVALID)?;
    if options.get_socket().is_some()
        || !options
            .get_ip_or_hostname()
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Err("the plaintext MySQL fixture observer requires loopback TCP");
    }
    Ok(mysql::OptsBuilder::from_opts(options)
        .prefer_socket(false)
        .into())
}

fn raw_options(url: &str) -> mysql::Opts {
    let observer = std::env::var("BUSBAR_TEST_MYSQL_OBSERVER_URL").ok();
    fixture_options(url, observer.as_deref()).unwrap_or_else(|message| panic!("{message}"))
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

struct TempDb {
    url: String,
    admin_url: String,
    name: String,
}

impl std::ops::Deref for TempDb {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.url
    }
}

impl AsRef<str> for TempDb {
    fn as_ref(&self) -> &str {
        &self.url
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let password =
            std::env::var("BUSBAR_TEST_MYSQL_ROOT_PASSWORD").unwrap_or_else(|_| "busbar".into());
        let opts = mysql::OptsBuilder::from_opts(raw_options(&self.admin_url))
            .user(Some("root"))
            .pass(Some(password));
        if let Ok(mut admin) = mysql::Conn::new(opts) {
            let _ = admin.query_drop(format!("DROP DATABASE IF EXISTS {}", self.name));
        }
    }
}

/// A new empty database beside the dedicated one, granted to the store's user; dropped when the guard leaves scope.
fn database(url: &str, tag: &str) -> TempDb {
    let name = format!("busbar_mig_{tag}_{}", std::process::id());
    let user = Opts::parse(url)
        .unwrap_or_else(|_| panic!("invalid plugin fixture configuration"))
        .user
        .unwrap_or_else(|| "busbar".into())
        .replace('\'', "''");
    let mut admin = observer(url);
    admin
        .query_drop(format!("DROP DATABASE IF EXISTS {name}"))
        .unwrap();
    admin.query_drop(format!("CREATE DATABASE {name}")).unwrap();
    admin
        .query_drop(format!("GRANT ALL PRIVILEGES ON {name}.* TO '{user}'@'%'"))
        .unwrap();
    admin
        .query_drop(format!("GRANT PROCESS ON *.* TO '{user}'@'%'"))
        .unwrap();
    let (base, query) = url
        .split_once('?')
        .map_or((url, None), |(b, q)| (b, Some(q)));
    let (server, _) = base.rsplit_once('/').expect("the URL names its database");
    let db_url = match query {
        Some(query) => format!("{server}/{name}?{query}"),
        None => format!("{server}/{name}"),
    };
    TempDb {
        url: db_url,
        admin_url: url.to_owned(),
        name,
    }
}

/// A database holding the recorded 1.5.5 store, with `extra` statements run after it.
fn store_1_5_5(url: &str, tag: &str, extra: &[&str]) -> TempDb {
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
/// A plain, blocking loopback connection to the test server (no TLS: the shared socket targets of the old test host
/// are not available to plain unit tests, so a TLS URL is refused here).
pub(crate) fn plain_stream(opts: &Opts) -> std::net::TcpStream {
    assert!(
        !opts.tls,
        "the live fixtures run over a plain connection: give the test URL ssl-mode=DISABLED"
    );
    let stream =
        std::net::TcpStream::connect(&opts.dial).expect("the test server accepts a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .expect("a write timeout");
    stream
}

fn step(url: &str, gate: &(dyn Fn(u64) -> Result<(), String> + Sync)) -> Result<Done, String> {
    let opts = Opts::parse(url).unwrap_or_else(|_| panic!("the test URL parses"));
    let stream = plain_stream(&opts);
    run(async {
        let opened = Conn::open_socket(&LocalCrypto, &opts, stream).await;
        match opened {
            Ok(mut c) => data(&mut c, &LocalCrypto, &|n, _| gate(n)).await,
            Err(e) => panic!("the test MySQL session handshakes: {e}"),
        }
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
        "CREDENTIAL: emitted 0, source 0",
        "REVISION: emitted 1, source 1",
        "DENY: emitted 0, source 0",
        "AUDIT: emitted 2, source 2",
        // Legacy rows: 2 api_keys + 6 usage_windows + 4 usage_metering, one each, nothing grouped.
        "ROW: emitted 12, source 12",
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
    // 1 REVISION + 2 AUDIT + 3 legacy heads + 12 legacy rows + SUMMARY.
    assert_eq!(imports(&db).len(), 19);
    assert!(
        !report.contains("KEY:") && !report.contains("USAGE:") && !report.contains("METERING:")
    );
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
            "SELECT IS_FREE_LOCK(CONCAT('busbar.migrate:', LEFT(SHA2(LOWER(DATABASE()), 256), 40)))",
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
/// On MariaDB, CHECK names are per table but InnoDB foreign key names are per schema: 1.5.5's
/// recreate makes `store_sequence` and `api_keys`, then stops at `credentials` (its `fk_cred_key`
/// is still held by the renamed `busbar155_credentials`, ER 1005 errno 121). On MySQL 8 the
/// recreate is refused at its first table (CHECK names per schema) and the store is unchanged.
#[test]
fn recreated_1_5_5_tables_are_quarantined_and_dropped_only_when_seed_only() {
    let Some(url) = server() else { return };
    let ddl = schema_fixtures::V1_0_6_SCHEMA;
    for (case, row, refused) in [
        ("seed", "INSERT INTO store_sequence (id, revision) VALUES (1, 0)", false),
        (
            "user",
            "INSERT INTO api_keys (id, labels, created_at, updated_at) VALUES ('k_user', '{}', 1, 1)",
            true,
        ),
    ] {
        let db = store_1_5_5(&url, &format!("orphan_{case}"), &[]);
        STOP.with(|s| s.set(Some("rename")));
        let _ = step(&db, &never);
        STOP.with(|s| s.set(None));
        let mut old = raw(&db);
        let version: Option<String> = old.query_first("SELECT VERSION()").unwrap();
        if !version.unwrap_or_default().contains("MariaDB") {
            // MySQL 8 scopes CHECK constraint names to the schema: the renamed (never altered)
            // `busbar155_store_sequence` still holds `ck_seq_singleton`, so 1.5.5's own recreate
            // is refused at its first table (ER 3822) and nothing is recreated or changed.
            let before = image(&db);
            let first = ddl.iter().skip(1).find(|s| s.starts_with("CREATE TABLE")).unwrap();
            let refused = old.query_drop(*first).unwrap_err();
            assert!(
                matches!(&refused, mysql::Error::MySqlError(e) if e.code == 3822),
                "{refused}"
            );
            drop(old);
            assert_eq!(image(&db), before, "{case}: the refused recreate changed nothing");
            assert_eq!(step(&db, &never).unwrap().arm, Arm::Resume, "{case}");
            let names = tables(&mut raw(&db));
            assert!(!names.iter().any(|t| t.starts_with("busbar16_orphan_")), "{names:?}");
            continue;
        }
        // 1.0.6 runs its DDL in order and stops at the first refusal, as its open does.
        let mut recreated = 0;
        for statement in ddl.iter().skip(1).filter(|s| s.starts_with("CREATE TABLE")) {
            match old.query_drop(*statement) {
                Ok(()) => recreated += 1,
                Err(refused) => {
                    assert!(
                        matches!(&refused, mysql::Error::MySqlError(e) if e.code == 1005),
                        "{case}: {refused}"
                    );
                    assert!(
                        statement.starts_with("CREATE TABLE IF NOT EXISTS credentials ("),
                        "{case}: the recreate stops at the first foreign key: {statement}"
                    );
                    break;
                }
            }
        }
        assert_eq!(recreated, 2, "{case}: store_sequence and api_keys are recreated");
        old.query_drop(row).unwrap();
        drop(old);
        let result = step(&db, &never);
        let names = tables(&mut raw(&db));
        if refused {
            let text = result.unwrap_err();
            assert!(text.starts_with("LIVE_WRITER: "), "{text}");
            assert!(text.contains("busbar16_orphan_api_keys_"), "{text}");
            assert!(names.iter().any(|t| t.starts_with("busbar16_orphan_api_keys_")));
            assert_eq!(step(&db, &never).unwrap_err().split(';').next(), text.split(';').next());
        } else {
            assert_eq!(result.unwrap().arm, Arm::Resume);
            assert!(!names.iter().any(|t| t.starts_with("busbar16_orphan_")), "{names:?}");
        }
    }
}

/// (17, OP-S1) Two rows that differ only by `bucket_scope` are two legacy rows, cell for cell: the store merges,
/// groups and refuses nothing by column meaning (what the rows mean is core's migrate's to judge).
#[test]
fn a_model_repeated_across_bucket_scopes_is_two_legacy_rows() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(
        &url,
        "scope",
        &[
            "INSERT INTO usage_windows (window_start, bucket_scope, bucket_id, model, requests) \
           VALUES (0, 'group', 'vk_55cb1808aabb09e6e14e517d91ce0c13', 'm-chat', 1)",
        ],
    );
    let done = step(&db, &never).expect("the store migrates");
    assert!(
        done.report().contains("ROW: emitted 13, source 13"),
        "{}",
        done.report()
    );
    let rows = imports(&db);
    let copies = rows
        .iter()
        .filter(|(key, _)| {
            key.first() == Some(&crate::cells::table::ROW)
                && crate::cells::decode(&key[1..]).is_ok_and(|cells| {
                    cells.contains(&crate::cells::Cell::Text("usage_windows"))
                        && cells.contains(&crate::cells::Cell::Text(KEY))
                        && cells.contains(&crate::cells::Cell::Text("m-chat"))
                })
        })
        .count();
    assert_eq!(copies, 2, "one legacy row per scope");
}

/// DESIGN-REFINE R2: every legacy table has a role (the retired tag its 1.5.5 records held; `api_keys` holds keys,
/// role 1), and its head is the tag and the TEXT table id, then the table id, the role, `pk_cells` and one TEXT
/// name per cell that follows the table id in its rows.
#[test]
fn r0_rows_head_names_every_cell() {
    use crate::cells::{decode, table, Cell};
    use busbar_plugin_sdk::store::{R0_HEAD, R0_KEY, R0_METERING, R0_USAGE};
    assert_eq!(table::HEAD, R0_HEAD);
    assert_eq!(super::role_of("api_keys"), Some(R0_KEY));
    assert_eq!(super::role_of("usage_windows"), Some(R0_USAGE));
    assert_eq!(super::role_of("usage_metering"), Some(R0_METERING));
    for name in super::legacy_names() {
        assert!(super::role_of(name).is_some(), "`{name}` has a role");
    }
    let (key, value) = super::head_row("api_keys", R0_KEY, 1, &["id", "name"]);
    assert_eq!(key[0], R0_HEAD);
    assert_eq!(decode(&key[1..]).unwrap(), vec![Cell::Text("api_keys")]);
    assert_eq!(
        decode(&value).unwrap(),
        vec![
            Cell::Text("api_keys"),
            Cell::Int(i64::from(R0_KEY)),
            Cell::Int(1),
            Cell::Text("id"),
            Cell::Text("name"),
        ]
    );
}

/// DESIGN-REFINE R2 on a live server (CI's mysql service, like every data-step case here): one head per legacy table, naming every cell of each of its rows.
#[test]
fn a_migrated_store_heads_every_legacy_table() {
    use crate::cells::{decode, table, Cell};
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "heads", &[]);
    step(&db, &never).expect("the 1.5.5 store migrates");
    let rows = imports(&db);
    let mut heads = std::collections::BTreeMap::new();
    for (key, value) in rows.iter().filter(|(k, _)| k[0] == table::HEAD) {
        let cells = decode(value).unwrap();
        let (Some(Cell::Text(name)), Some(Cell::Int(role)), Some(Cell::Int(pk))) =
            (cells.first(), cells.get(1), cells.get(2))
        else {
            panic!("a head is TEXT table id, INT role, INT pk_cells");
        };
        assert_eq!(decode(&key[1..]).unwrap(), vec![Cell::Text(name)]);
        assert_eq!(super::role_of(name).map(i64::from), Some(*role));
        let names: Vec<String> = cells[3..]
            .iter()
            .map(|c| match c {
                Cell::Text(t) => (*t).to_owned(),
                other => panic!("a name is TEXT: {other:?}"),
            })
            .collect();
        let physical: Vec<String> = raw(&db)
            .exec(
                "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() \
                 AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
                (format!("busbar155_{name}"),),
            )
            .unwrap();
        assert_eq!(names, physical, "`{name}` names every column, in row order");
        assert!(heads
            .insert((*name).to_owned(), (names.len(), *pk))
            .is_none());
    }
    assert_eq!(
        heads.keys().map(String::as_str).collect::<Vec<_>>(),
        ["api_keys", "usage_metering", "usage_windows"]
    );
    let mut seen = 0;
    for (key, value) in rows.iter().filter(|(k, _)| k[0] == table::ROW) {
        let row = decode(value).unwrap();
        let Some(Cell::Text(name)) = row.first() else {
            panic!("a legacy row starts with its table id");
        };
        let (width, pk) = heads[*name];
        assert_eq!(row.len() - 1, width, "`{name}`: the head names every cell");
        assert_eq!(decode(&key[1..]).unwrap().len() - 1, pk as usize);
        seen += 1;
    }
    assert_eq!(seen, 12);
}

/// The counter columns of the 1.5.5 usage and metering tables (the reference names).
const COUNTERS: [&str; 6] = [
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];

/// OP-S1..S3 (ARCH X08, money), server-free: the legacy row encoder copies every value exactly as the server
/// returns it (a count stays whole up to i64::MAX; nothing is clamped, grouped or dropped), a row's key is the table
/// id and its primary-key cells, and every counter column's total over the copied rows equals its total over the
/// rows the server returned. A count above i64::MAX is refused naming the table, never truncated.
#[test]
fn r0_rows_round_trip_totals_exact() {
    use crate::cells::{decode, table, Cell};
    use crate::wire::Value;
    use busbar_plugin_sdk::store::R0_USAGE;
    let names = [
        "window_start",
        "bucket_scope",
        "bucket_id",
        "model",
        "requests",
        "billable_requests",
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_write",
    ];
    let columns: Vec<String> = names.into_iter().map(str::to_owned).collect();
    let primary = columns[..4].to_vec();
    let legacy = super::Legacy::new("usage_windows", R0_USAGE, columns, &primary);
    let text = |t: &str| Value::Bytes(t.as_bytes().to_vec());
    let max = u64::try_from(i64::MAX).unwrap();
    // Each 1.5.5 row: its columns in table order, as the binary protocol returns them.
    let source: Vec<Vec<Value>> = vec![
        vec![
            Value::UInt(1_700_000_000),
            text("key"),
            text(KEY),
            text(""),
            Value::UInt(5),
            Value::UInt(4),
            Value::UInt(0),
            Value::UInt(0),
            Value::UInt(0),
            Value::UInt(0),
        ],
        vec![
            Value::UInt(1_700_000_000),
            text("key"),
            text(KEY),
            text("m-x08"),
            Value::UInt(0),
            Value::UInt(0),
            Value::UInt(max),
            Value::UInt(7),
            Value::UInt(13),
            Value::UInt(17),
        ],
        vec![
            Value::UInt(1_700_000_000),
            text("group"),
            text(KEY),
            text("m-x08"),
            Value::UInt(0),
            Value::UInt(0),
            Value::UInt(11),
            Value::UInt(0),
            Value::UInt(0),
            Value::Int(1),
        ],
    ];
    let (mut copied, mut want) = ([0_i128; 6], [0_i128; 6]);
    for row in &source {
        let mut select = row[..4].to_vec();
        select.extend_from_slice(row);
        let (key, value) = legacy.encode(&select).expect("a 1.5.5 row copies");
        assert_eq!(key[0], table::ROW);
        let key_cells = decode(&key[1..]).unwrap();
        let cells = decode(&value).unwrap();
        assert_eq!(cells[0], Cell::Text("usage_windows"));
        assert_eq!(key_cells[0], Cell::Text("usage_windows"));
        assert_eq!(
            key_cells[1..],
            cells[1..5],
            "the key is the primary-key cells"
        );
        assert_eq!(cells.len() - 1, names.len(), "every column, one cell each");
        for (i, (copy, stored)) in cells[1..].iter().zip(row).enumerate() {
            let (expect, whole) = match stored {
                Value::UInt(u) => (Cell::Int(i64::try_from(*u).unwrap()), i128::from(*u)),
                Value::Int(v) => (Cell::Int(*v), i128::from(*v)),
                Value::Bytes(b) => (Cell::Text(std::str::from_utf8(b).unwrap()), 0),
                other => panic!("no 1.5.5 column holds {other:?}"),
            };
            assert_eq!(*copy, expect, "`{}` copied as stored", names[i]);
            if let Some(at) = COUNTERS.iter().position(|c| *c == names[i]) {
                let Cell::Int(v) = copy else {
                    panic!("a count is an INT cell")
                };
                copied[at] += i128::from(*v);
                want[at] += whole;
            }
        }
    }
    assert_eq!(copied, want, "every counter column's total, exactly");
    assert_eq!(
        copied[2],
        i128::from(i64::MAX) + 11,
        "the largest counter stays whole"
    );
    let mut over = source[1][..4].to_vec();
    over.extend_from_slice(&source[1]);
    over[4 + 6] = Value::UInt(max + 1);
    let refused = legacy.encode(&over).expect_err("a count above i64::MAX");
    assert!(
        refused.starts_with("UNKNOWN") && refused.contains("usage_windows"),
        "{refused}"
    );
}

/// OP-S1..S3 on a live server (CI's mysql service, like every data-step case here): after the data step, per legacy
/// table, IMPORT holds exactly as many legacy rows as the 1.5.5 table holds, and every counter column's total over
/// those rows (read by the head's names) equals the table's own `SUM`, exactly; the largest count stays whole.
#[test]
fn r0_rows_round_trip_totals_exact_on_a_live_server() {
    use crate::cells::{decode, table, Cell};
    let Some(url) = server() else { return };
    let db = store_1_5_5(
        &url,
        "totals",
        &[
            "INSERT INTO usage_windows (window_start, bucket_scope, bucket_id, model, requests, \
             tokens_input, tokens_cache_write) VALUES (60, 'key', \
             'vk_55cb1808aabb09e6e14e517d91ce0c13', 'm-x08', 3, 9223372036854775807, 17)",
            "INSERT INTO usage_metering (bucket, key_id, provider, model, requests, tokens_output) \
             VALUES ('0000020409', 'vk_55cb1808aabb09e6e14e517d91ce0c13', 'p-x08', 'm-x08', 2, \
             9223372036854775807)",
        ],
    );
    step(&db, &never).expect("the 1.5.5 store migrates");
    let rows = imports(&db);
    let mut raw = raw(&db);
    for name in ["usage_windows", "usage_metering"] {
        let head = rows
            .iter()
            .filter(|(k, _)| k[0] == table::HEAD)
            .map(|(_, v)| decode(v).unwrap())
            .find(|cells| cells[0] == Cell::Text(name))
            .expect("the table's head");
        let names: Vec<&str> = head[3..]
            .iter()
            .map(|c| match c {
                Cell::Text(t) => *t,
                other => panic!("a name is TEXT: {other:?}"),
            })
            .collect();
        let copied: Vec<Vec<Cell<'_>>> = rows
            .iter()
            .filter(|(k, _)| k[0] == table::ROW)
            .map(|(_, v)| decode(v).unwrap())
            .filter(|cells| cells[0] == Cell::Text(name))
            .collect();
        let held: u64 = raw
            .query_first(format!("SELECT COUNT(*) FROM busbar155_{name}"))
            .unwrap()
            .unwrap();
        assert_eq!(
            copied.len() as u64,
            held,
            "`{name}`: one legacy row per row"
        );
        for column in COUNTERS {
            let at = 1 + names.iter().position(|n| *n == column).expect("a counter");
            let total: i128 = copied
                .iter()
                .map(|cells| match cells[at] {
                    Cell::Int(v) => i128::from(v),
                    other => panic!("`{name}.{column}` is an INT cell: {other:?}"),
                })
                .sum();
            let sum: String = raw
                .query_first(format!(
                    "SELECT CAST(COALESCE(SUM(`{column}`), 0) AS CHAR) FROM busbar155_{name}"
                ))
                .unwrap()
                .unwrap();
            assert_eq!(
                total,
                sum.parse::<i128>().unwrap(),
                "`{name}.{column}` total, exactly"
            );
        }
        assert!(
            copied.iter().any(|c| c.contains(&Cell::Int(i64::MAX))),
            "`{name}`: the largest counter stays whole"
        );
    }
}

#[test]
fn core_row_conversion_requires_the_exact_selected_width() {
    for spec in &super::SPECS {
        let width = spec.select.split(',').count();
        for length in [0, width - 1, width + 1] {
            let values = vec![super::Value::Null; length];
            let result = super::encode(spec, &values);
            assert!(result.is_err(), "{} width {length}", spec.table);
            assert!(result.unwrap_err().starts_with("UNKNOWN:"));
        }
    }
}

#[test]
fn legacy_row_conversion_requires_primary_keys_plus_exact_column_width() {
    let legacy = super::Legacy::new(
        "api_keys",
        1,
        vec!["id".into(), "name".into()],
        &["id".into()],
    );
    for length in [0, 1, 2, 4] {
        let values = vec![super::Value::Null; length];
        let result = legacy.encode(&values);
        assert!(result.is_err(), "legacy width {length}");
        assert!(result.unwrap_err().starts_with("UNKNOWN:"));
    }
    assert!(legacy.encode(&vec![super::Value::Null; 3]).is_ok());
}

#[test]
fn an_unrelated_orphan_prefix_table_is_refused_and_preserved() {
    let Some(url) = server() else { return };
    let db = database(&url, "unrelated_orphan");
    raw(&db)
        .query_drop("CREATE TABLE busbar16_orphan_notes (id INT PRIMARY KEY)")
        .unwrap();
    let before = image(&db);
    let refused = step(&db, &never).unwrap_err();
    assert!(refused.starts_with("UNKNOWN:"), "{refused}");
    assert_eq!(image(&db), before);
}

#[test]
fn quarantine_names_and_authoritative_counts_are_exact() {
    for base in &super::OLD[1..] {
        assert_eq!(
            super::orphan_base(&format!("busbar16_orphan_{base}_1791956529")),
            Some(*base)
        );
    }
    for name in [
        "busbar16_orphan_notes",
        "busbar16_orphan_store_meta_1",
        "busbar16_orphan_api_keys_",
        "busbar16_orphan_api_keys_backup",
    ] {
        assert_eq!(super::orphan_base(name), None);
    }
    assert_eq!(super::authoritative(Some(0u64)).unwrap(), 0);
    assert!(super::authoritative::<u64>(None)
        .unwrap_err()
        .starts_with("UNKNOWN:"));
    assert_eq!(super::quote_identifier("display`name"), "`display``name`");
}

#[test]
fn raw_fixture_options_accept_explicit_disabled_without_forwarding_plugin_modes() {
    for mode in ["ssl-mode", "ssl_mode", "sslmode"] {
        assert!(
            fixture_options(&format!("mysql://u:p@127.0.0.1/db?{mode}=DISABLED"), None).is_ok()
        );
    }
    assert!(fixture_options("mysql://u:p@127.0.0.1/db", None).is_ok());
}

#[test]
fn raw_fixture_options_do_not_downgrade_explicit_verification() {
    for mode in ["REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY"] {
        assert!(
            fixture_options(&format!("mysql://u:p@127.0.0.1/db?ssl-mode={mode}"), None).is_err()
        );
    }
    assert!(fixture_options("mysql://u:p@192.0.2.1/db?ssl-mode=DISABLED", None).is_err());
    assert!(fixture_options("mysql://u:p@localhost/db?ssl-mode=DISABLED", None).is_err());
}

#[test]
fn a_separate_plaintext_observer_preserves_the_selected_plugin_database() {
    let options = fixture_options(
        "mysql://u:p@127.0.0.1/derived_database?ssl-mode=VERIFY_IDENTITY",
        Some("mysql://u:p@127.0.0.1:3307/base_database?ssl-mode=DISABLED"),
    )
    .unwrap();
    assert_eq!(options.get_db_name(), Some("derived_database"));
    assert_eq!(options.get_tcp_port(), 3307);
    assert!(fixture_options(
        "mysql://u:p@127.0.0.1/db?ssl-mode=VERIFY_IDENTITY",
        Some("mysql://u:p@127.0.0.1/db"),
    )
    .is_err());
    assert!(fixture_options(
        "mysql://u:p@127.0.0.1/db?ssl-mode=VERIFY_IDENTITY",
        Some("mysql://u:p@127.0.0.1/db?ssl-mode=REQUIRED"),
    )
    .is_err());
}

#[test]
fn raw_fixture_rejects_query_overrides_of_connection_identity_and_database() {
    for parameter in [
        "host=192.0.2.1",
        "port=3308",
        "user=other",
        "socket=%2Ftmp%2Fmysql.sock",
        "db_name=other",
    ] {
        assert!(fixture_options(
            &format!("mysql://u:p@127.0.0.1/db?ssl-mode=DISABLED&{parameter}"),
            None
        )
        .is_err());
    }
}

// ---- Refusal words ----

/// A client-side failure during the data step is named, not reported as a lost connection; both stay FAILED
/// (unavailable, the next start resumes).
#[test]
fn a_client_side_failure_is_named_and_not_blamed_on_the_connection() {
    use crate::wire::Error as Wire;
    let gone = super::lost(Wire::Io("server disconnected"));
    assert!(gone.contains("lost its server connection"), "{gone}");
    let protocol = super::lost(Wire::Protocol("a malformed result row"));
    assert!(protocol.contains("a malformed result row"), "{protocol}");
    assert!(
        !protocol.contains("lost its server connection"),
        "{protocol}"
    );
    for text in [gone, protocol] {
        assert_eq!(
            super::fail_of(text).code(),
            busbar_plugin_sdk::fail::failed::F_UNAVAILABLE
        );
    }
}

/// Text a 1.5.5 row carries reaches a refusal escaped: no raw control byte (a terminal escape) is printed.
#[test]
fn a_refusal_quoting_a_row_id_escapes_its_control_bytes() {
    use crate::wire::Value;
    let spec = &super::SPECS[0];
    let mut values = vec![Value::Bytes(b"id\x1b]0;x\x07\nnext".to_vec())];
    values.resize(spec.select.split(',').count(), Value::Float(1.0));
    let text = super::encode(spec, &values).unwrap_err();
    assert!(!text.contains('\x1b') && !text.contains('\n'), "{text:?}");
    assert!(text.contains("\\u{1b}"), "{text:?}");
}

/// GET_LOCK's three answers: taken, a peer held it (LIVE_WRITER, a conflict), or NULL, a server error that names
/// no peer (FAILED unavailable, the next start tries again).
#[test]
fn the_migration_lock_answer_names_its_cause() {
    use busbar_plugin_sdk::fail::{failed, refused};
    assert!(super::lock_taken(Some(1)).is_ok());
    let held = super::lock_taken(Some(0)).unwrap_err();
    assert!(held.starts_with("LIVE_WRITER: "), "{held}");
    assert_eq!(super::fail_of(held).code(), refused::R_CONFLICT);
    let error = super::lock_taken(None).unwrap_err();
    assert!(!error.contains("LIVE_WRITER"), "{error}");
    assert_eq!(super::fail_of(error).code(), failed::F_UNAVAILABLE);
}

/// (rg) A recoverable credential a 1.5.5 client writes after the preflight asked the gate is asked for too:
/// the gate sees the count the RENAME moved.
#[test]
fn a_recoverable_row_written_after_the_preflight_is_asked_for() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "reask", &[RECOVERABLE]);
    let asked = std::sync::Mutex::new(Vec::new());
    let gate = |n: u64| -> Result<(), String> {
        let mut calls = asked.lock().unwrap();
        if calls.is_empty() {
            // The preflight's ask: a 1.5.5 client then adds a second recoverable credential and leaves.
            let mut writer = raw(&db);
            writer
                .query_drop(
                    "INSERT INTO credentials (id, key_id, kind, slot, public_id, secret, secret_form, \
                     created_at, updated_at, expires_at, revoked_at, revoke_reason, revision) VALUES \
                     ('cred_fixture_2', 'vk_55cb1808aabb09e6e14e517d91ce0c13', 'sigv4', 1, \
                     'AKIAFIXTURE0000002', 'v1:plain:fixture-secret-key-2', 'recoverable', 1791956529, \
                     1791956529, NULL, NULL, NULL, 3)",
                )
                .unwrap();
            drop(writer);
        }
        calls.push(n);
        Ok(())
    };
    assert_eq!(step(&db, &gate).unwrap().arm, Arm::Migrate);
    assert_eq!(*asked.lock().unwrap(), vec![1, 2]);
}

/// A keyset page that does not move past the cursor it was asked after (a server ignoring the filter) stops the
/// step, FAILED unavailable, instead of looping.
#[test]
fn a_keyset_page_that_does_not_move_is_refused() {
    use crate::wire::Value;
    let last = [Value::Bytes(b"id-512".to_vec())];
    assert_eq!(super::next_page(None, &last).unwrap(), last.to_vec());
    let next = [Value::Bytes(b"id-1024".to_vec())];
    assert_eq!(super::next_page(Some(&last), &next).unwrap(), next.to_vec());
    let stalled = super::next_page(Some(&last), &last).unwrap_err();
    assert_eq!(
        super::fail_of(stalled).code(),
        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE
    );
}

/// A missing PROCESS grant is the operator's to fix (CONFIG), never a data version this build cannot convert;
/// only the four version words answer R_VERSION.
#[test]
fn a_missing_process_grant_is_a_config_refusal_not_a_version() {
    use busbar_plugin_sdk::fail::refused;
    assert!(super::NO_PROCESS_PRIVILEGE.starts_with("PERMISSION: "));
    assert_eq!(
        super::fail_of(super::NO_PROCESS_PRIVILEGE.to_owned()).code(),
        refused::R_CONFIG
    );
    assert_eq!(
        super::fail_of(super::NO_CHECK_ENFORCEMENT.to_owned()).code(),
        refused::R_CONFIG
    );
    for word in ["NEWER", "UNSUPPORTED", "UNKNOWN", "VERIFY"] {
        assert_eq!(
            super::fail_of(format!("{word}: a data version")).code(),
            refused::R_VERSION,
            "{word}"
        );
    }
}

/// A live-writer refusal lists the server's session text escaped.
#[test]
fn a_listed_session_escapes_the_servers_text() {
    let line = super::session_line(7, Some("u\x1b[2J"), Some("h\nforged"), None);
    assert!(!line.contains('\x1b') && !line.contains('\n'), "{line:?}");
    assert!(
        line.starts_with("id 7 user u\\u{1b}[2J host h\\nforged ("),
        "{line:?}"
    );
}

#[test]
fn pass_emit_refuses_oversized_row_exceeding_scan_reply_with_continuation() {
    use crate::mock_mysql::{accept, read_packet};
    use busbar_plugin_sdk::secure::SecureVec;
    use busbar_plugin_sdk::typed::store::{self as wire, room};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sock = accept(&listener);
        // No INSERT should arrive after write-pass refusal.
        assert!(
            read_packet(&mut sock).is_none(),
            "refused oversized row must not issue an INSERT"
        );
    });

    let opts = Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    let key_bytes = vec![super::table::ROW; 48];
    let done = room(std::mem::size_of::<wire::ScanDone>());
    let next = room(key_bytes.len());
    // Fits one row without NEXT, but overflows once NEXT continuation space is included.
    let val_len = crate::engine::REPLY_BYTES
        - done
        - 8
        - std::mem::size_of::<wire::RowRec>()
        - key_bytes.len();
    let row = room(std::mem::size_of::<wire::RowRec>() + key_bytes.len() + val_len);
    assert!(done + row <= crate::engine::REPLY_BYTES);
    assert!(done + row + next > crate::engine::REPLY_BYTES);

    run(async {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        for write in [false, true] {
            let mut pass = super::Pass::new(&LocalCrypto, write, 0);
            let err = pass
                .emit(
                    &mut conn,
                    SecureVec::from(key_bytes.as_slice()),
                    SecureVec::from(vec![b'x'; val_len]),
                )
                .await
                .expect_err("oversized row must be refused in both passes");
            assert!(err.starts_with("UNKNOWN:"), "write={write}: {err}");
        }
        drop(conn);
    });
    server.join().unwrap();
}

// ---- #27: pages bounded by bytes, not only by rows ----

/// The rows the byte-budget cases serve: together over the client's 256 MiB per-statement reply limit, each far
/// under it (and under the 16 MiB scan reply an ordinary native write fits).
const BIG_ROWS: usize = 65;
const BIG_VALUE: usize = 4 * 1024 * 1024;
const _: () = assert!(BIG_ROWS * BIG_VALUE > 256 * 1024 * 1024);
/// A reply column the scripted server names: its type and its flags (u16, little-endian on the wire).
type ReplyColumn = (u8, u16);
/// `UNSIGNED_FLAG`: real MySQL and MariaDB set it on every `UNSIGNED` integer column, and `wire` reads such a
/// column as `Value::UInt`.
const UNSIGNED: u16 = 0x0020;
/// The reply columns the scripted server names.
const TINY: ReplyColumn = (0x01, 0);
const LONGLONG: ReplyColumn = (0x08, 0);
/// A `BIGINT UNSIGNED` column.
const ULONGLONG: ReplyColumn = (0x08, UNSIGNED);
const JSON: ReplyColumn = (0xf5, 0);
const BLOB: ReplyColumn = (0xfc, 0);
const VAR_STRING: ReplyColumn = (0xfd, 0);
/// How long the scripted server waits on a stalled socket before it hangs up (the client then fails at once).
const SOCKET_DEADLINE: Duration = Duration::from_secs(30);

type Bytes = std::sync::Arc<[u8]>;
/// One text-protocol field: `None` is SQL NULL.
type Field = Option<Bytes>;
/// One scripted answer: the columns, then each row's fields.
type Answer = (Vec<ReplyColumn>, Vec<Vec<Field>>);

/// A scripted server: after the handshake and INIT_BATCH it answers every COM_QUERY with `answer(sql)` until the
/// client goes away (a client that refuses a reply mid-stream just closes the socket) or stalls past
/// [`SOCKET_DEADLINE`].
fn page_server(
    answer: impl Fn(&str) -> Answer + Send + 'static,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use crate::mock_mysql::{handshake, read_packet, text_row, write_result};

    fn reply(sock: &mut std::net::TcpStream, (columns, rows): Answer) -> std::io::Result<()> {
        let rows = rows
            .into_iter()
            .map(|row| text_row(&row.iter().map(Option::as_deref).collect::<Vec<_>>()));
        write_result(sock, &columns, rows)
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(SOCKET_DEADLINE)).unwrap();
        sock.set_write_timeout(Some(SOCKET_DEADLINE)).unwrap();
        handshake(&mut sock);
        while let Some((_, command)) = read_packet(&mut sock) {
            if command.first() != Some(&0x03) {
                return;
            }
            let sql = std::str::from_utf8(&command[1..]).unwrap();
            if reply(&mut sock, answer(sql)).is_err() {
                return;
            }
        }
    });
    (addr, server)
}

/// The bytes of the hex literal a rendered statement holds right after `marker` (`X'..'`), if any.
fn hex_after(sql: &str, marker: &str) -> Option<Vec<u8>> {
    let at = sql.find(marker)? + marker.len();
    let hex = &sql[at..at + sql[at..].find('\'').unwrap()];
    Some(
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect(),
    )
}

/// Every hex literal (`X'..'`) a rendered statement holds, in order.
fn hex_literals(sql: &str) -> Vec<Vec<u8>> {
    sql.match_indices("X'")
        .filter_map(|(at, _)| hex_after(&sql[at..], "X'"))
        .collect()
}

/// The keyset cursor a rendered statement pages after (`> X'..'` or `> (X'..')`), if any.
fn page_cursor(sql: &str) -> Option<Vec<u8>> {
    hex_after(sql, "> (X'").or_else(|| hex_after(sql, "> X'"))
}

/// The row count a statement asks for (its trailing `LIMIT n`).
fn page_limit(sql: &str) -> usize {
    let tail = sql.rsplit("LIMIT ").next().unwrap();
    tail.trim().parse().unwrap()
}

/// A row-size probe statement (`OCTET_LENGTH` sums) rather than a fetch.
fn is_probe(sql: &str) -> bool {
    sql.contains("OCTET_LENGTH(")
}

/// A probe's one-column answer for a row: the sum of its fields' byte lengths.
fn probe_row(fields: &[Field]) -> Vec<Field> {
    let n: usize = fields.iter().flatten().map(|f| f.len()).sum();
    vec![Some(n.to_string().into_bytes().into())]
}

fn page_connect(addr: std::net::SocketAddr) -> (Opts, std::net::TcpStream) {
    let opts = Opts::parse(&format!(
        "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
        addr.port()
    ))
    .unwrap();
    (opts, std::net::TcpStream::connect(addr).unwrap())
}

/// `case` on its own current-thread runtime (this crate's `tokio` carries only `rt`: no `tokio::time`). It cannot
/// hang CI: the scripted server's socket read and write timeouts ([`SOCKET_DEADLINE`]) hang up on a stalled
/// exchange, and the client then fails at once.
fn run_bounded<F: std::future::Future>(case: F) -> F::Output {
    run(case)
}

/// Real SHA-256 for small inputs (keyset cursors), a constant for the multi-MiB rows (the source digest is not
/// what these cases witness).
struct CheapCrypto;
impl crate::wire::Crypto for CheapCrypto {
    fn digest(
        &self,
        hash: busbar_plugin_sdk::host::Hash,
        data: &[u8],
    ) -> crate::wire::Result<busbar_plugin_sdk::secure::SecureVec> {
        if data.len() > 64 * 1024 {
            return Ok(busbar_plugin_sdk::secure::SecureVec::zeroed(32));
        }
        crate::wire::Crypto::digest(&LocalCrypto, hash, data)
    }
    fn rsa_oaep_sha1(&self, spki_der: &[u8], plain: &[u8]) -> crate::wire::Result<Vec<u8>> {
        crate::wire::Crypto::rsa_oaep_sha1(&LocalCrypto, spki_der, plain)
    }
    fn random(&self, buf: &mut [u8]) -> crate::wire::Result<()> {
        crate::wire::Crypto::random(&LocalCrypto, buf)
    }
}

/// The 1.5.5 `api_keys` columns in table order (`tests/schema_fixtures.rs`) and the column each replies as: the
/// four `BIGINT UNSIGNED` timestamps carry `UNSIGNED_FLAG`, as real MySQL and MariaDB send them.
const API_KEYS: [(&str, ReplyColumn); 12] = [
    ("id", VAR_STRING),
    ("name", VAR_STRING),
    ("key_group", VAR_STRING),
    ("allowed_pools", JSON),
    ("labels", JSON),
    ("enabled", TINY),
    ("generation_hash", VAR_STRING),
    ("created_at", ULONGLONG),
    ("updated_at", ULONGLONG),
    ("expires_at", ULONGLONG),
    ("deleted_at", ULONGLONG),
    ("revision", LONGLONG),
];

/// The 1.5.5 `api_keys` table as the catalog describes it (primary key `id`, ascii_bin).
fn api_keys_table() -> super::Legacy {
    super::Legacy::new(
        "api_keys",
        super::role_of("api_keys").unwrap(),
        API_KEYS
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
        &["id".to_owned()],
    )
}

/// The reply types of an `api_keys` `select` row: the primary key, then every column.
fn api_key_types() -> Vec<ReplyColumn> {
    std::iter::once(VAR_STRING)
        .chain(API_KEYS.iter().map(|(_, ty)| *ty))
        .collect()
}

/// A `labels` JSON document of [`BIG_VALUE`] bytes.
fn big_labels() -> Bytes {
    let mut labels = b"{\"note\":\"".to_vec();
    labels.resize(BIG_VALUE - 2, b'x');
    labels.extend_from_slice(b"\"}");
    labels.into()
}

/// The `id` of `api_keys` row `i` (ascending in `i`, byte for byte).
fn api_key_id(i: usize) -> String {
    format!("vk_{i:032x}")
}

/// `api_keys` row `i` as its `select` fields: the primary key, then every column; `labels` is its JSON.
fn api_key_row(i: usize, labels: &Bytes) -> Vec<Field> {
    let text = |s: &str| Some(Bytes::from(s.as_bytes()));
    let id = text(&api_key_id(i));
    vec![
        id.clone(),
        id,
        text(&format!("key {i}")),
        text("default"),
        None,
        Some(labels.clone()),
        text("1"),
        text(""),
        text("1791956529"),
        text("1791956529"),
        None,
        None,
        text(&i.to_string()),
    ]
}

/// `api_keys` row `i`'s legacy R0 key and value, as the write pass encodes them from its `select` values.
fn api_key_import(table: &super::Legacy, i: usize, labels: &Bytes) -> (Vec<u8>, Vec<u8>) {
    use crate::wire::Value;
    let values: Vec<Value> = api_key_row(i, labels)
        .iter()
        .zip(api_key_types())
        .map(|(field, ty)| match field {
            None => Value::Null,
            Some(b) if ty == TINY || ty == LONGLONG => {
                Value::Int(std::str::from_utf8(b).unwrap().parse().unwrap())
            }
            Some(b) if ty == ULONGLONG => {
                Value::UInt(std::str::from_utf8(b).unwrap().parse().unwrap())
            }
            Some(b) => Value::Bytes(b.to_vec()),
        })
        .collect();
    let (key, value) = table.encode(&values).unwrap();
    (key.as_slice().to_vec(), value.as_slice().to_vec())
}

/// #27 (RED): a 1.5.5 `api_keys` table whose first 512 rows each fit an ordinary native write (their `labels` JSON
/// is 4 MiB) but together cross the client's 256 MiB per-statement reply limit converts: its rows are fetched in
/// pages bounded by bytes, never one page that the client refuses (that refusal ends the connection, so every
/// boot would retry the same page and fail).
#[test]
fn a_page_of_rows_over_the_client_reply_limit_converts_in_byte_bounded_pages() {
    let labels = big_labels();
    let (addr, server) = page_server(move |sql| {
        assert!(sql.contains("FROM api_keys "), "{sql}");
        let after = page_cursor(sql);
        let rows = (0..BIG_ROWS)
            .filter(|&i| {
                after
                    .as_deref()
                    .is_none_or(|a| api_key_id(i).as_bytes() > a)
            })
            .take(page_limit(sql))
            .map(|i| api_key_row(i, &labels));
        if is_probe(sql) {
            (vec![LONGLONG], rows.map(|row| probe_row(&row)).collect())
        } else {
            (api_key_types(), rows.collect())
        }
    });
    run_bounded(async {
        let (opts, stream) = page_connect(addr);
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let table = api_keys_table();
        let mut pass = super::Pass::new(&CheapCrypto, false, 1);
        let done = pass.legacy(&mut conn, "", 0, &table).await;
        assert_eq!(done, Ok(()), "every row converts");
        assert_eq!(pass.per_table[0], BIG_ROWS as u64);
        assert_eq!(
            pass.emitted[usize::from(super::table::ROW)],
            BIG_ROWS as u64
        );
        assert_eq!(pass.heads, 1);
        drop(conn);
    });
    server.join().unwrap();
}

/// #27 (RED): VERIFY re-reads IMPORT rows whose first 512 together cross the client's 256 MiB per-statement reply
/// limit in pages bounded by bytes, and re-derives every one from its own source row: the `api_keys` head and one
/// legacy row per distinct `api_keys` row, each under its real address hash.
#[test]
fn verify_reads_import_rows_over_the_client_reply_limit_in_byte_bounded_pages() {
    use busbar_plugin_sdk::typed::store::IMPORT_NS;
    let labels = big_labels();
    let source = api_keys_table();
    // Every IMPORT row the write pass leaves, in address-hash order: (hash, row; `None` is the head, key and
    // value lengths).
    let address = |key: &[u8]| -> [u8; 32] {
        let mut address = IMPORT_NS.to_vec();
        address.extend_from_slice(key);
        let hash = crate::wire::Crypto::digest(
            &LocalCrypto,
            busbar_plugin_sdk::host::Hash::Sha256,
            &address,
        )
        .unwrap();
        hash.as_slice().try_into().unwrap()
    };
    let mut import: Vec<([u8; 32], Option<usize>, usize)> = std::iter::once(None)
        .chain((0..BIG_ROWS).map(Some))
        .map(|row| {
            let (key, value) = match row {
                None => source.head(),
                Some(i) => api_key_import(&source, i, &labels),
            };
            (address(&key), row, key.len() + value.len())
        })
        .collect();
    import.sort();
    let (addr, server) = page_server(move |sql| {
        if sql.contains("COUNT(*)") {
            let n = if sql.contains("busbar155_api_keys") {
                BIG_ROWS
            } else {
                0
            };
            return (
                vec![LONGLONG],
                vec![vec![Some(n.to_string().into_bytes().into())]],
            );
        }
        if sql.contains("FROM busbar155_api_keys WHERE") {
            // The batched lookup re-deriving a page's legacy rows by their primary keys (one statement per page).
            let ids = hex_literals(sql);
            assert!(!ids.is_empty(), "{sql}");
            let rows = (0..BIG_ROWS)
                .filter(|&i| {
                    ids.iter()
                        .any(|id| api_key_id(i).as_bytes() == id.as_slice())
                })
                .map(|i| api_key_row(i, &labels))
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), ids.len(), "{sql}");
            return (api_key_types(), rows);
        }
        assert!(sql.contains("busbar_v4_records"), "{sql}");
        let after = page_cursor(sql);
        let rows = import
            .iter()
            .filter(|(hash, ..)| after.as_deref().is_none_or(|a| hash.as_slice() > a))
            .take(page_limit(sql));
        if is_probe(sql) {
            let lengths = rows
                .map(|(hash, _, len)| {
                    vec![Some((hash.len() + len).to_string().into_bytes().into())]
                })
                .collect();
            (vec![LONGLONG], lengths)
        } else {
            let full = rows
                .map(|(hash, row, _)| {
                    let (key, value) = match row {
                        None => source.head(),
                        Some(i) => api_key_import(&source, *i, &labels),
                    };
                    vec![
                        Some(Bytes::from(hash.as_slice())),
                        Some(key.into()),
                        Some(value.into()),
                    ]
                })
                .collect();
            (vec![BLOB, BLOB, BLOB], full)
        }
    });
    run_bounded(async {
        let (opts, stream) = page_connect(addr);
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let table = api_keys_table();
        // What the write pass counted: the `api_keys` head and its 65 rows.
        let mut pass = super::Pass::new(&LocalCrypto, true, 1);
        pass.per_table[0] = BIG_ROWS as u64;
        pass.emitted[usize::from(super::table::ROW)] = BIG_ROWS as u64;
        pass.heads = 1;
        let source = super::verify(&mut conn, &pass, std::slice::from_ref(&table))
            .await
            .expect("every IMPORT row is read and verified");
        assert_eq!(source[usize::from(super::table::ROW)], BIG_ROWS as u64);
        drop(conn);
    });
    server.join().unwrap();
}

/// #27: a probed page is fetched as the longest prefix whose worst-case reply fits the byte budget, never as
/// nothing while rows remain (a lone row over the budget is fetched alone), and a first row the client could never
/// read is refused before any fetch asks for it.
#[test]
fn a_page_fetch_is_the_longest_prefix_within_the_byte_budget() {
    use super::{page_fetch, PAGE_BYTES};
    use crate::wire::MAX_RESULT_BYTES;
    let limit = MAX_RESULT_BYTES as u64;
    assert_eq!(page_fetch(&[], 3), Ok(0));
    assert_eq!(page_fetch(&[10; 512], 3), Ok(512));
    // Each row's worst case is a quarter of the budget plus its three length prefixes: three fit, four do not.
    assert_eq!(page_fetch(&[PAGE_BYTES / 16; 8], 3), Ok(3));
    // Over the paging budget but readable: fetched alone.
    assert_eq!(page_fetch(&[PAGE_BYTES; 2], 3), Ok(1));
    // Its stored bytes and a nine-byte worst-case length prefix per column fit the client's limit exactly.
    assert_eq!(page_fetch(&[limit - 27, 1], 3), Ok(1));
    // Its stored bytes plus the worst-case prefixes could cross the client's limit: refused unfetched. At
    // `limit - 3` over three columns (a 32-byte hash, a 1-byte key and a value of `limit - 36` bytes) one length
    // byte per column would sum to exactly the limit, yet the value's prefix alone is nine bytes, so the reply is
    // `limit + 8`.
    for first in [limit - 26, limit - 3, limit - 2, limit, limit + 1, u64::MAX] {
        let refused = page_fetch(&[first, 1], 3).expect_err("an unreadable row is refused");
        assert!(refused.starts_with("UNKNOWN:"), "{refused}");
    }
    // Only the first row decides: a later one that large ends the page before it.
    assert_eq!(page_fetch(&[10, u64::MAX], 3), Ok(1));
}

#[test]
fn migration_lock_normalizes_database_case_and_bounds_page_size() {
    assert!(
        super::LOCK.contains("LOWER(DATABASE())"),
        "LOCK must normalize DATABASE() case for lower_case_table_names=2: {}",
        super::LOCK
    );
    assert!(
        super::UNLOCK.contains("LOWER(DATABASE())"),
        "UNLOCK must normalize DATABASE() case for lower_case_table_names=2: {}",
        super::UNLOCK
    );
    const {
        assert!(super::PAGE <= 64);
    }
}

#[test]
fn process_privilege_check_requires_global_process_or_all_grant() {
    let g = |rows: &[&str]| rows.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(super::grants_include_process(&g(&[
        "GRANT PROCESS ON *.* TO `busbar`@`%`",
    ])));
    assert!(super::grants_include_process(&g(&[
        "GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO 'u'@'%'",
    ])));
    assert!(super::grants_include_process(&g(&[
        "GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` WITH GRANT OPTION",
    ])));
    assert!(!super::grants_include_process(&g(&[
        "GRANT USAGE ON *.* TO `busbar`@`%`",
        "GRANT ALL PRIVILEGES ON `busbar_store`.* TO `busbar`@`%`",
    ])));
    assert!(!super::grants_include_process(&g(&[
        "GRANT SELECT ON `process`.* TO `busbar`@`%`",
    ])));
    assert!(!super::grants_include_process(&[]));
}

#[test]
fn later_boot_quarantine_detects_recreated_tables_and_orphans() {
    let s = |rows: &[&str]| rows.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        super::needs_quarantine(&s(&[
            "busbar_v4_meta",
            "busbar_v4_records",
            "busbar_v4_slots",
            "store_meta",
            "busbar155_api_keys",
        ])),
        Ok(false)
    );
    assert_eq!(
        super::needs_quarantine(&s(&["busbar_v4_meta", "store_meta", "api_keys"])),
        Ok(true)
    );
    assert_eq!(
        super::needs_quarantine(&s(&[
            "busbar_v4_meta",
            "store_meta",
            "busbar16_orphan_api_keys_1700000000",
        ])),
        Ok(true)
    );
    assert!(
        super::needs_quarantine(&s(&["busbar_v4_meta", "busbar16_orphan_unrelated",])).is_err()
    );
}

#[test]
fn validated_page_and_count_queries_enforce_table_and_fragment_allowlists() {
    let mut query = String::new();
    super::write_page_query(
        &mut query,
        "`id`, `display``name`, COALESCE(OCTET_LENGTH(`a-b`), 0)",
        super::SAVED,
        "api_keys",
        &["`id`", "`model`"],
        Some(&["?", "CONVERT(? USING utf8mb4) COLLATE utf8mb4_0900_ai_ci"]),
        64,
    )
    .expect("allowlisted table and valid quoted fragments");
    assert_eq!(
        query,
        "SELECT `id`, `display``name`, COALESCE(OCTET_LENGTH(`a-b`), 0) FROM busbar155_api_keys \
         WHERE `id` > ? OR (`id` = ? AND `model` > CONVERT(? USING utf8mb4) COLLATE utf8mb4_0900_ai_ci) \
         ORDER BY `id`, `model` LIMIT 64"
    );
    super::write_page_query(
        &mut query,
        "`a`, `b`, `c`",
        super::SAVED,
        "usage_windows",
        &["`a`", "`b`", "`c`"],
        Some(&["?", "?", "?"]),
        16,
    )
    .unwrap();
    assert_eq!(
        query,
        "SELECT `a`, `b`, `c` FROM busbar155_usage_windows \
         WHERE `a` > ? OR (`a` = ? AND (`b` > ? OR (`b` = ? AND `c` > ?))) \
         ORDER BY `a`, `b`, `c` LIMIT 16"
    );
    let crate::wire::Params::Positional(expanded) =
        super::expanded_cursor_params(&[Value::Bytes(b"k".to_vec()), Value::Int(7)])
    else {
        panic!("expected positional cursor params");
    };
    assert_eq!(
        expanded,
        vec![
            Value::Bytes(b"k".to_vec()),
            Value::Bytes(b"k".to_vec()),
            Value::Int(7)
        ]
    );
    assert_eq!(
        super::count_query("", "credentials").expect("allowlisted count"),
        "SELECT COUNT(*) FROM credentials"
    );
    assert!(super::count_query("evil_", "api_keys").is_err());
    assert!(super::count_query("", "api_keys; DROP TABLE api_keys").is_err());
    assert!(super::write_page_query(
        &mut query,
        "id; DROP TABLE api_keys",
        "",
        "api_keys",
        &["`id`"],
        None,
        10
    )
    .is_err());
    assert!(
        super::write_page_query(&mut query, "`unclosed", "", "api_keys", &["`id`"], None, 10)
            .is_err()
    );
    assert!(super::write_page_query(
        &mut query,
        "`id`",
        "",
        "api_keys",
        &["`id`"],
        Some(&["1=1; DROP TABLE api_keys"]),
        10
    )
    .is_err());
}

#[test]
fn specs_and_legacy_collations_page_in_native_pk_order_and_type_lookup_params() {
    assert_eq!(super::SPECS[0].order, "id");
    assert_eq!(super::SPECS[2].order, "sub");
    let uw = super::Legacy::with_collations(
        "usage_windows",
        busbar_plugin_sdk::typed::store::R0_USAGE,
        vec![
            "window_start".into(),
            "bucket_scope".into(),
            "bucket_id".into(),
            "model".into(),
        ],
        &[
            "window_start".into(),
            "bucket_scope".into(),
            "bucket_id".into(),
            "model".into(),
        ],
        &[
            ("window_start".into(), None, None),
            (
                "bucket_scope".into(),
                Some("utf8mb4".into()),
                Some("utf8mb4_0900_ai_ci".into()),
            ),
            (
                "bucket_id".into(),
                Some("ascii".into()),
                Some("ascii_bin".into()),
            ),
            (
                "model".into(),
                Some("utf8mb4".into()),
                Some("utf8mb4_0900_ai_ci".into()),
            ),
        ],
    )
    .unwrap();
    assert_eq!(
        uw.order,
        "`window_start`, `bucket_scope`, `bucket_id`, `model`"
    );
    assert_eq!(
        uw.cursor_rhs,
        [
            "?",
            "CONVERT(? USING utf8mb4) COLLATE utf8mb4_0900_ai_ci",
            "?",
            "CONVERT(? USING utf8mb4) COLLATE utf8mb4_0900_ai_ci",
        ]
    );
    assert_eq!(
        uw.lookup_rhs,
        [
            "?",
            "CONVERT(? USING utf8mb4) COLLATE utf8mb4_0900_ai_ci",
            "CONVERT(? USING ascii) COLLATE ascii_bin",
            "CONVERT(? USING utf8mb4) COLLATE utf8mb4_0900_ai_ci",
        ]
    );
    assert_eq!(
        uw.exact.as_deref(),
        Some(
            "`window_start`, CAST(CONVERT(`bucket_scope` USING utf8mb4) AS BINARY), `bucket_id`, CAST(CONVERT(`model` USING utf8mb4) AS BINARY)"
        )
    );

    let ak = super::Legacy::with_collations(
        "api_keys",
        busbar_plugin_sdk::typed::store::R0_KEY,
        vec!["id".into()],
        &["id".into()],
        &[("id".into(), Some("ascii".into()), Some("ascii_bin".into()))],
    )
    .unwrap();
    assert_eq!(ak.cursor_rhs, ["?"]);
    assert_eq!(ak.lookup_rhs, ["CONVERT(? USING ascii) COLLATE ascii_bin"]);
    assert_eq!(ak.exact, None);
}

#[test]
fn verify_lookup_splits_batches_to_fit_request_limit_and_preflight_refuses_oversized_rows() {
    let table = api_keys_table();
    let labels: Bytes = b"{}".to_vec().into();
    let seen_selects = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = seen_selects.clone();
    let (addr, server) = page_server(move |sql| {
        if sql.contains("FROM busbar155_api_keys WHERE") {
            seen_clone.lock().unwrap().push(sql.to_owned());
            let ids = hex_literals(sql);
            let rows = (0..32)
                .filter(|&i| {
                    ids.iter()
                        .any(|id| api_key_id(i).as_bytes() == id.as_slice())
                })
                .map(|i| api_key_row(i, &labels))
                .collect::<Vec<_>>();
            return (api_key_types(), rows);
        }
        panic!("unexpected query: {sql}");
    });
    run_bounded(async {
        let mut opts = Opts::parse(&format!(
            "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED&max_allowed_packet=1024",
            addr.port()
        ))
        .unwrap();
        opts.max_allowed_packet = Some(1024);
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let id_strings: Vec<String> = (0..32).map(api_key_id).collect();
        let cell_storage: Vec<[super::Cell<'_>; 1]> = id_strings
            .iter()
            .map(|id| [super::Cell::Text(id.as_str())])
            .collect();
        let key_refs: Vec<&[super::Cell<'_>]> = cell_storage.iter().map(|k| k.as_slice()).collect();
        let lookup_rhs: Vec<&str> = table.lookup_rhs.iter().map(String::as_str).collect();
        let rows = super::lookup(
            &mut conn,
            &table.select,
            table.name,
            &table.order,
            &lookup_rhs,
            table.exact.as_deref(),
            &key_refs,
        )
        .await
        .expect("chunked lookup fits max_allowed_packet=1024");
        assert_eq!(rows.0.len(), 32);
        drop(conn);
    });
    server.join().unwrap();
    let batches = seen_selects.lock().unwrap();
    assert!(
        batches.len() > 1,
        "expected split lookup batches: {batches:?}"
    );
    for sql in batches.iter() {
        assert!(sql.len() < 1024, "batch exceeded 1024 bytes: {}", sql.len());
    }

    // Preflight refuses as CONFIG naming max_allowed_packet when a single row's INSERT exceeds it.
    let big_labels: Bytes = vec![b'x'; 600].into();
    let (addr2, server2) = page_server(move |sql| {
        if sql.contains("FROM api_keys") && is_probe(sql) {
            return (
                vec![LONGLONG],
                vec![probe_row(&api_key_row(0, &big_labels))],
            );
        }
        if sql.contains("FROM api_keys") {
            return (api_key_types(), vec![api_key_row(0, &big_labels)]);
        }
        panic!("unexpected query: {sql}");
    });
    run_bounded(async {
        let opts = Opts::parse(&format!(
            "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED&max_allowed_packet=1024",
            addr2.port()
        ))
        .unwrap();
        let stream = std::net::TcpStream::connect(addr2).unwrap();
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let mut pass = super::Pass::new(&CheapCrypto, false, 1);
        let err = pass.legacy(&mut conn, "", 0, &table).await.unwrap_err();
        assert!(err.starts_with("CONFIG:"), "{err}");
        assert!(err.contains("max_allowed_packet"), "{err}");
        assert_eq!(
            super::fail_of(err).code(),
            busbar_plugin_sdk::fail::refused::R_CONFIG
        );
        drop(conn);
    });
    server2.join().unwrap();
}

#[test]
fn rolled_back_database_with_marker_left_in_place_is_refused_without_changes() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "rollback_marker", &[]);
    step(&db, &never).expect("initial migration succeeds");
    // Simulate a rollback where the operator ran the recipe except `DROP TABLE busbar_v4_meta`.
    let mut old = raw(&db);
    old.query_drop("DROP TABLE busbar_v4_records, busbar_v4_slots, busbar_v4_locks")
        .unwrap();
    old.query_drop("DROP TABLE store_meta").unwrap();
    old.query_drop(
        "RENAME TABLE busbar155_store_meta TO store_meta, \
         busbar155_store_sequence TO store_sequence, \
         busbar155_api_keys TO api_keys, \
         busbar155_credentials TO credentials, \
         busbar155_usage_windows TO usage_windows, \
         busbar155_usage_metering TO usage_metering, \
         busbar155_audit_log TO audit_log, \
         busbar155_denylist TO denylist",
    )
    .unwrap();
    drop(old);

    let before = image(&db);
    let err = step(&db, &never).unwrap_err();
    assert!(err.starts_with("UNKNOWN:"), "{err}");
    assert!(err.contains("rolled back"), "{err}");
    assert!(err.contains("busbar_v4_meta"), "{err}");
    assert_eq!(
        image(&db),
        before,
        "rolled-back database must remain untouched"
    );
}

#[test]
fn recreated_table_after_marker_is_quarantined_and_advises_recreate_not_import() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "orphan_current", &[]);
    step(&db, &never).expect("initial migration succeeds");
    let ddl = schema_fixtures::V1_0_6_SCHEMA
        .iter()
        .find(|s| s.contains("CREATE TABLE IF NOT EXISTS denylist"))
        .unwrap();
    let mut old = raw(&db);
    old.query_drop(*ddl).unwrap();
    old.query_drop(
        "INSERT INTO denylist (sub, reason, revoked_at, expires_at, revision) \
         VALUES ('sub_late', 'test', 1, 2, 1)",
    )
    .unwrap();
    drop(old);

    let err = step(&db, &never).unwrap_err();
    assert!(err.starts_with("LIVE_WRITER: "), "{err}");
    assert!(err.contains("busbar16_orphan_denylist_"), "{err}");
    assert!(err.contains("re-create them through 1.6.0"), "{err}");
    assert!(!err.contains("busbar155_"), "{err}");
    let names = tables(&mut raw(&db));
    assert!(names
        .iter()
        .any(|t| t.starts_with("busbar16_orphan_denylist_")));
}

#[test]
fn migration_pages_over_130_usage_rows_with_mixed_case_and_accents() {
    let Some(url) = server() else { return };
    let prefixes = [
        "alpha", "Beta", "café", "Delta", "Élan", "gamma", "Zeta", "omega",
    ];
    let providers = ["Provider-À", "provider-b", "PROVIDER-C", "próvider-d"];
    let mut statements = Vec::with_capacity(260);
    for i in 0..130usize {
        let p = prefixes[i % prefixes.len()];
        let scope = if i % 2 == 0 { "key" } else { "group" };
        statements.push(format!(
            "INSERT INTO usage_windows (window_start, bucket_scope, bucket_id, model, requests) \
             VALUES (1791936000, '{scope}', 'vk_55cb1808aabb09e6e14e517d91ce0c13', '{p}-{i:03}', 1)"
        ));
        let prov = providers[i % providers.len()];
        let key_id = if i % 2 == 0 {
            "vk_55cb1808aabb09e6e14e517d91ce0c13"
        } else {
            "vk_c178b4fe1d02f68e5583171e0dc5b7c2"
        };
        statements.push(format!(
            "INSERT INTO usage_metering (bucket, key_id, provider, model, requests) \
             VALUES ('1791936000', '{key_id}', '{prov}-{i:03}', '{p}-m-{i:03}', 1)"
        ));
    }
    let refs: Vec<&str> = statements.iter().map(String::as_str).collect();
    let db = store_1_5_5(&url, "paged_collation", &refs);
    let done = step(&db, &never).expect("migration succeeds across multiple non-binary pages");
    assert_eq!(done.arm, Arm::Migrate);
    // 12 fixture legacy rows + 130 usage_windows + 130 usage_metering = 272.
    assert!(
        done.report().contains("ROW: emitted 272, source 272"),
        "{}",
        done.report()
    );
    // 1 REVISION + 2 AUDIT + 3 heads + 272 legacy rows + 1 SUMMARY = 279.
    assert_eq!(imports(&db).len(), 279);
    assert_eq!(step(&db, &never).unwrap().arm, Arm::Current);
}

#[test]
fn migration_without_process_privilege_is_refused_and_leaves_database_unchanged() {
    let Some(url) = server() else { return };
    let db = store_1_5_5(&url, "no_process", &[]);
    let before = image(&db);
    let mut parsed = url::Url::parse(&db).unwrap();
    let db_name = parsed.path().trim_start_matches('/').to_owned();
    let no_proc_user = format!("busbar_noproc_{}", std::process::id());

    let mut admin = observer(&db);
    admin
        .query_drop(format!("DROP USER IF EXISTS '{no_proc_user}'@'%'"))
        .unwrap();
    admin
        .query_drop(format!("CREATE USER '{no_proc_user}'@'%'"))
        .unwrap();
    admin
        .query_drop(format!(
            "GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{no_proc_user}'@'%'"
        ))
        .unwrap();

    parsed.set_username(&no_proc_user).unwrap();
    parsed.set_password(None).unwrap();
    let res = step(parsed.as_str(), &never);
    let _ = admin.query_drop(format!("DROP USER IF EXISTS '{no_proc_user}'@'%'"));

    let err = res.unwrap_err();
    assert!(err.starts_with("PERMISSION: "), "{err}");
    assert!(err.contains("PROCESS"), "{err}");
    assert_eq!(
        super::fail_of(err).code(),
        busbar_plugin_sdk::fail::refused::R_CONFIG
    );
    assert_eq!(image(&db), before);
}

#[test]
fn marker_rejects_non_01_key_before_writes() {
    use crate::mock_mysql::{handshake, packet, read_packet, text_row, write_result};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(SOCKET_DEADLINE)).unwrap();
        sock.set_write_timeout(Some(SOCKET_DEADLINE)).unwrap();
        handshake(&mut sock);
        let (_, command) = read_packet(&mut sock).unwrap();
        let sql = std::str::from_utf8(&command[1..]).unwrap();
        if sql.contains("WHERE k = X'01'") {
            write_result(&mut sock, &[BLOB, BLOB], std::iter::empty::<Vec<u8>>()).unwrap();
        } else {
            let f = facts(schema::PHYSICAL_VERSION);
            let rows = [text_row(&[
                Some(b"\x02".as_slice()),
                Some(f.as_slice()),
                Some(b"\x01".as_slice()),
            ])];
            write_result(&mut sock, &[BLOB, BLOB, BLOB], rows).unwrap();
        }
        let _ = packet(0, &[]);
    });
    run_bounded(async {
        let (opts, stream) = page_connect(addr);
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let err = super::marker(&mut conn)
            .await
            .expect_err("non-0x01 marker row must be refused before writes");
        assert!(err.starts_with("UNKNOWN: "), "{err}");
    });
    server.join().unwrap();
}

#[test]
fn preflight_rejects_limit_below_summary_packet() {
    use crate::mock_mysql::{handshake, packet, read_packet, text_row, write_result, OK};
    use std::io::Write as _;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(SOCKET_DEADLINE)).unwrap();
        sock.set_write_timeout(Some(SOCKET_DEADLINE)).unwrap();
        handshake(&mut sock);
        while let Some((_, command)) = read_packet(&mut sock) {
            if command.first() != Some(&0x03) {
                return;
            }
            let sql = std::str::from_utf8(&command[1..]).unwrap();
            if sql.starts_with("SET TRANSACTION")
                || sql.starts_with("START TRANSACTION")
                || sql == "COMMIT"
                || sql == "ROLLBACK"
            {
                sock.write_all(&packet(1, &OK)).unwrap();
                if sql == "COMMIT" || sql == "ROLLBACK" {
                    return;
                }
            } else if sql.contains("information_schema.COLUMNS") {
                let row = text_row(&[
                    Some(b"id".as_slice()),
                    Some(b"ascii".as_slice()),
                    Some(b"ascii_bin".as_slice()),
                ]);
                write_result(&mut sock, &[VAR_STRING, VAR_STRING, VAR_STRING], [row]).unwrap();
            } else if sql.contains("information_schema.KEY_COLUMN_USAGE") {
                let row = text_row(&[Some(b"id".as_slice())]);
                write_result(&mut sock, &[VAR_STRING], [row]).unwrap();
            } else if sql.contains("COUNT(*)") {
                let row = text_row(&[Some(b"0".as_slice())]);
                write_result(&mut sock, &[LONGLONG], [row]).unwrap();
            } else {
                write_result(&mut sock, &[LONGLONG], std::iter::empty::<Vec<u8>>()).unwrap();
            }
        }
    });
    run_bounded(async {
        let opts = Opts::parse(&format!(
            "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED&max_allowed_packet=1500",
            addr.port()
        ))
        .unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let err = super::preflight(&mut conn, &LocalCrypto, &|_, _| Ok(()))
            .await
            .expect_err("1500-byte packet limit cannot write SUMMARY");
        assert!(err.starts_with("CONFIG:"), "{err}");
        assert_eq!(
            super::fail_of(err).code(),
            busbar_plugin_sdk::fail::refused::R_CONFIG
        );
    });
    server.join().unwrap();
}

#[test]
fn verify_rejects_import_row_with_mismatched_address_hash() {
    let labels = big_labels();
    let source = api_keys_table();
    let (head_key, head_val) = source.head();
    let (row_key, row_val) = api_key_import(&source, 0, &labels);
    let real_head_hash = super::import_hash(&LocalCrypto, &head_key).unwrap();

    let (addr, server) = page_server(move |sql| {
        if sql.contains("COUNT(*)") {
            let n = if sql.contains("busbar155_api_keys") {
                "1"
            } else {
                "0"
            };
            return (vec![LONGLONG], vec![vec![Some(n.as_bytes().into())]]);
        }
        if sql.contains("FROM busbar155_api_keys WHERE") {
            return (api_key_types(), vec![api_key_row(0, &labels)]);
        }
        assert!(sql.contains("busbar_v4_records"), "{sql}");
        let entries = [
            (real_head_hash.as_slice().to_vec(), None),
            (vec![0xFF; 32], Some(())),
        ];
        if is_probe(sql) {
            let rows = entries
                .iter()
                .map(|(h, kind)| {
                    let len = match kind {
                        None => h.len() + head_key.len() + head_val.len(),
                        Some(()) => h.len() + row_key.len() + row_val.len(),
                    };
                    vec![Some(len.to_string().into_bytes().into())]
                })
                .collect();
            (vec![LONGLONG], rows)
        } else {
            let rows = entries
                .iter()
                .map(|(h, kind)| match kind {
                    None => vec![
                        Some(Bytes::from(h.as_slice())),
                        Some(Bytes::from(head_key.as_slice())),
                        Some(Bytes::from(head_val.as_slice())),
                    ],
                    Some(()) => vec![
                        Some(Bytes::from(h.as_slice())),
                        Some(Bytes::from(row_key.as_slice())),
                        Some(Bytes::from(row_val.as_slice())),
                    ],
                })
                .collect();
            (vec![BLOB, BLOB, BLOB], rows)
        }
    });
    run_bounded(async {
        let (opts, stream) = page_connect(addr);
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let table = api_keys_table();
        let mut pass = super::Pass::new(&LocalCrypto, true, 1);
        pass.per_table[0] = 1;
        pass.emitted[usize::from(super::table::ROW)] = 1;
        pass.heads = 1;
        let err = super::verify(&mut conn, &pass, std::slice::from_ref(&table))
            .await
            .expect_err("wrong address_hash in IMPORT must fail verify");
        assert_eq!(
            super::fail_of(err).code(),
            busbar_plugin_sdk::fail::refused::R_VERSION
        );
    });
    server.join().unwrap();
}

#[test]
fn preflight_and_native_preserve_permission_and_transient_errors() {
    use crate::mock_mysql::{handshake, packet, read_packet, write_result, OK};
    use busbar_plugin_sdk::fail::{failed, refused};
    use std::io::Write as _;

    fn mysql_err(code: u16, msg: &str) -> Vec<u8> {
        let [lo, hi] = code.to_le_bytes();
        let mut payload = vec![0xff, lo, hi, b'#'];
        payload.extend_from_slice(b"HY000");
        payload.extend_from_slice(msg.as_bytes());
        packet(1, &payload)
    }

    // 1) preflight: 1044 permission error in check_source_counts stays R_CONFIG (not wrapped as VERIFY R_VERSION).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(SOCKET_DEADLINE)).unwrap();
        sock.set_write_timeout(Some(SOCKET_DEADLINE)).unwrap();
        handshake(&mut sock);
        while let Some((_, command)) = read_packet(&mut sock) {
            if command.first() != Some(&0x03) {
                return;
            }
            let sql = std::str::from_utf8(&command[1..]).unwrap();
            if sql.starts_with("SET TRANSACTION") || sql.starts_with("START TRANSACTION") {
                sock.write_all(&packet(1, &OK)).unwrap();
            } else if sql.contains("information_schema.COLUMNS") {
                let row = crate::mock_mysql::text_row(&[
                    Some(b"id".as_slice()),
                    Some(b"ascii".as_slice()),
                    Some(b"ascii_bin".as_slice()),
                ]);
                write_result(&mut sock, &[VAR_STRING, VAR_STRING, VAR_STRING], [row]).unwrap();
            } else if sql.contains("information_schema.KEY_COLUMN_USAGE") {
                let row = crate::mock_mysql::text_row(&[Some(b"id".as_slice())]);
                write_result(&mut sock, &[VAR_STRING], [row]).unwrap();
            } else if sql.contains("COUNT(*)") {
                sock.write_all(&mysql_err(1044, "access denied")).unwrap();
                return;
            } else if sql.starts_with("SELECT ") {
                write_result(&mut sock, &[LONGLONG], std::iter::empty::<Vec<u8>>()).unwrap();
            } else {
                sock.write_all(&packet(1, &OK)).unwrap();
            }
        }
    });
    run_bounded(async {
        let (opts, stream) = page_connect(addr);
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let err = super::preflight(&mut conn, &LocalCrypto, &|_, _| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(super::fail_of(err).code(), refused::R_CONFIG);
    });
    server.join().unwrap();

    // 2) native: transient 1213 deadlock during schema::inspect_tables stays F_UNAVAILABLE (not R_CONFIG).
    let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = std::thread::spawn(move || {
        let (mut sock, _) = listener2.accept().unwrap();
        sock.set_read_timeout(Some(SOCKET_DEADLINE)).unwrap();
        sock.set_write_timeout(Some(SOCKET_DEADLINE)).unwrap();
        handshake(&mut sock);
        while let Some((_, command)) = read_packet(&mut sock) {
            if command.first() != Some(&0x03) {
                return;
            }
            let sql = std::str::from_utf8(&command[1..]).unwrap();
            if sql.starts_with("CREATE TABLE") {
                sock.write_all(&packet(1, &OK)).unwrap();
            } else {
                sock.write_all(&mysql_err(1213, "deadlock")).unwrap();
                return;
            }
        }
    });
    run_bounded(async {
        let (opts, stream) = page_connect(addr2);
        let mut conn = Conn::open_socket(&LocalCrypto, &opts, stream)
            .await
            .unwrap();
        let err = super::native(&mut conn).await.unwrap_err();
        assert_eq!(super::fail_of(err).code(), failed::F_UNAVAILABLE);
    });
    server2.join().unwrap();
}
