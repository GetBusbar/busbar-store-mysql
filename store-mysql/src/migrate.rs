// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THIS STORE'S OWN UPGRADE (MIGRATE-ON-BOOT §5, §A5 mysql): the settings bag rule, and the data
//! step its open runs first. Detect (one marker read; a current store returns at once) → lock →
//! live-writer check → preflight and the recoverable gate → native DDL, the 1.5.5 stub and its
//! CHECK probe → the second live-writer check → one atomic RENAME → the recreated-table rule → one
//! InnoDB transaction: the R0 rows under IMPORT, verified both ways, SUMMARY and the marker.
//!
//! MySQL DDL commits on its own, so every step before the transaction is idempotent and every
//! interrupted state is a detect arm of its own (fresh-resume, resume): a kill at any step
//! boundary converges on the next boot to the uninterrupted result (§A9 item 6 (33)). The 1.5.5
//! tables are renamed to `busbar155_*`, never dropped: they are the rollback source.

use crate::mysqlwire::{Conn, Error as Wire, Params, Row, Value};
use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::migrate::{Migrate, Migrated};
use busbar_contract::abi::sdk::store::cells::{self, table, Cell, IMPORT_NS};
use busbar_contract::abi::sdk::store::v4::{metadata, slot};
use busbar_contract::crypto::{sha256_parts, Sha256};
use busbar_contract::persistence::{BackendInfo, DatasetId, Durability};
use busbar_contract::plugin::markers::StoreKind;
use std::fmt::Write as _;

/// The recoverable gate (§5): `Ok` when core can seal `n` recoverable credentials, else its text.
pub(crate) type Gate<'a> = &'a (dyn Fn(u64) -> Result<(), String> + Sync);

/// The gate on today's ABI: the host's `migrate.admit` through the SDK wrapper. With no host
/// (a validate-only instance) only "nothing to seal" is admitted: fail closed.
pub(crate) fn admit(host: Option<&Host<StoreKind>>, n: u64) -> Result<(), String> {
    match host {
        Some(host) => busbar_contract::abi::sdk::store::admit_recoverable(host, n)
            .map_err(|refusal| refusal.to_string()),
        None if n == 0 => Ok(()),
        None => Err(format!(
            "CONFIG: this store holds {n} recoverable credentials and no host admitted them for \
             sealing; nothing was written"
        )),
    }
}

/// The 1.5.5 settings bag rule (§A5 settings): bag' keeps `url`, the one key 1.5.5 read; every
/// other key is dropped with a report line; `input_budget` is added. A current bag is echoed.
pub(crate) struct Settings;

/// The input budget a 1.5.5 bag gains (64 MiB).
pub(crate) const INPUT_BUDGET: u64 = 67_108_864;

impl Migrate for Settings {
    type Kind = StoreKind;
    fn migrate(settings: serde_json::Value, from: &str) -> Migrated {
        if from != "1.5.5" {
            return Migrated::unchanged(settings);
        }
        let mut kept = serde_json::Map::new();
        let mut dropped = Vec::new();
        if let serde_json::Value::Object(bag) = settings {
            for (key, value) in bag {
                if key == "url" {
                    kept.insert(key, value);
                } else {
                    dropped.push(key);
                }
            }
        }
        dropped.sort();
        let mut report: Vec<String> = dropped
            .iter()
            .map(|key| format!("removed settings.{key}: busbar 1.5.5's mysql store never read it"))
            .collect();
        kept.insert("input_budget".into(), INPUT_BUDGET.into());
        report.push(format!(
            "added settings.input_budget: {INPUT_BUDGET} (1.6.0 requires an explicit input budget)"
        ));
        Migrated::new(serde_json::Value::Object(kept), report, Vec::new())
    }
}

/// The eight 1.5.5 tables (v1.0.6), `store_meta` first.
pub(crate) const OLD: [&str; 8] = [
    "store_meta",
    "store_sequence",
    "api_keys",
    "credentials",
    "usage_windows",
    "usage_metering",
    "audit_log",
    "denylist",
];
const NATIVE: [&str; 3] = ["busbar_v4_meta", "busbar_v4_records", "busbar_v4_slots"];
/// The renamed 1.5.5 tables' prefix (the rollback source).
pub(crate) const SAVED: &str = "busbar155_";
const ORPHAN: &str = "busbar16_orphan_";
/// The stub's one value: 1.5.5's `read_prior_version` cannot parse it, and the CHECK refuses
/// 1.5.5's `ON DUPLICATE KEY UPDATE v = '3'`.
pub(crate) const POISON: &str = "busbar-1.6: migrated; see docs/migration-1.6";
const POISON_DDL: &str = "CREATE TABLE IF NOT EXISTS busbar16_poison (k VARCHAR(191) PRIMARY KEY, \
     v TEXT NOT NULL, CONSTRAINT busbar_migrated_to_1_6 CHECK (v = 'busbar-1.6: migrated; see \
     docs/migration-1.6')) ENGINE=InnoDB";
const POISON_ROW: &str = "INSERT INTO busbar16_poison (k, v) VALUES ('schema_version', \
     'busbar-1.6: migrated; see docs/migration-1.6') ON DUPLICATE KEY UPDATE v = VALUES(v)";
/// One lock per database, so stores that share a server never wait on each other. A peer
/// waiting on it is not a live writer.
const LOCK: &str =
    "SELECT GET_LOCK(CONCAT('busbar.migrate:', LEFT(SHA2(DATABASE(), 256), 40)), 10)";
const UNLOCK: &str = "DO RELEASE_LOCK(CONCAT('busbar.migrate:', LEFT(SHA2(DATABASE(), 256), 40)))";
const WRITERS: &str = "SELECT ID, USER, HOST, COMMAND FROM information_schema.PROCESSLIST \
     WHERE DB = DATABASE() AND ID <> CONNECTION_ID() AND COMMAND NOT IN ('Daemon', 'Binlog Dump', \
     'Binlog Dump GTID') AND COALESCE(INFO, '') NOT LIKE 'SELECT GET_LOCK(CONCAT(''busbar.migrate:%' \
     ORDER BY ID";
const PUT: &str =
    "INSERT INTO busbar_v4_records (namespace, address_hash, raw_key, value) VALUES (?, ?, ?, ?)";
const MARK: &str = "INSERT INTO busbar_v4_meta (k, facts, ready) VALUES (X'01', ?, X'01')";
const PAGE: usize = 512;
/// The R0 tables' names, by tag (the report's words).
const TAGS: [&str; 8] = [
    "SUMMARY",
    "KEY",
    "CREDENTIAL",
    "REVISION",
    "DENY",
    "USAGE",
    "METERING",
    "AUDIT",
];

/// Which arm the data step took (§A9 item 6 (34): the report names it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arm {
    /// The marker is this build's: nothing else was read.
    Current,
    /// An empty database became an empty native store.
    Fresh,
    /// An interrupted fresh create finished.
    FreshResume,
    /// A 1.5.5 store was converted.
    Migrate,
    /// An interrupted conversion finished from the `busbar155_*` tables.
    Resume,
}

impl Arm {
    fn word(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Fresh => "fresh",
            Self::FreshResume => "fresh-resume",
            Self::Migrate => "migrate",
            Self::Resume => "resume",
        }
    }
}

/// What the data step did: its arm and, on a converting arm, SUMMARY's per-tag counts (the IMPORT
/// rows written, and the source rows counted by the verify pass).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Done {
    pub(crate) arm: Arm,
    pub(crate) emitted: [u64; 8],
    pub(crate) source: [u64; 8],
}

impl Done {
    const fn bare(arm: Arm) -> Self {
        Self {
            arm,
            emitted: [0; 8],
            source: [0; 8],
        }
    }

    /// The migration report (34): the store, the arm and, on a converting arm, the per-tag
    /// counts of SUMMARY.
    pub(crate) fn report(&self) -> String {
        let mut line = format!("{} data step: arm {}", crate::NAME, self.arm.word());
        if matches!(self.arm, Arm::Migrate | Arm::Resume) {
            for (tag, name) in TAGS.iter().enumerate().skip(1) {
                let _ = write!(
                    line,
                    "; {name}: emitted {}, source {}",
                    self.emitted[tag], self.source[tag]
                );
            }
        }
        line
    }
}

/// A server statement failed: its error code only (a server message can quote row values).
fn lost(error: Wire) -> String {
    match error {
        Wire::MySql(e) => format!(
            "the mysql store's upgrade stopped on server error {}; every completed step is kept \
             and the next start resumes from it",
            e.code
        ),
        _ => "the mysql store's upgrade lost its server connection; every completed step is kept \
              and the next start resumes from it"
            .to_owned(),
    }
}

/// The open's first act on today's ABI (§4): the data step, gated by the host's `migrate.admit`.
/// A converting or creating arm logs its report (34); a refusal's text is the open's refusal.
pub(crate) async fn on_open(c: &mut Conn, host: Option<&Host<StoreKind>>) -> Result<(), String> {
    let gate = |n: u64| admit(host, n);
    let done = data(c, &gate).await?;
    if done.arm != Arm::Current {
        tracing::info!("{}", done.report());
    }
    Ok(())
}

/// THE DATA STEP (§5): the first thing this store's open does. A current store costs the one
/// marker read. Every refusal starts with its word and leaves the store as a later boot resumes it.
pub(crate) async fn data(c: &mut Conn, gate: Gate<'_>) -> Result<Done, String> {
    if marker(c).await? {
        return Ok(Done::bare(Arm::Current));
    }
    detect(c).await?;
    let locked_now = c
        .query_first::<Option<i64>>(LOCK)
        .await
        .map_err(lost)?
        .flatten();
    if locked_now != Some(1) {
        return Err(
            "LIVE_WRITER: another busbar 1.6 node held this store's migration lock for 10 s; \
             start this node again once it has finished"
                .into(),
        );
    }
    let done = locked(c, gate).await;
    let _ = c.query_drop(UNLOCK).await;
    done
}

/// The marker verdict (§A5): `true` when this build's native marker is present (current).
async fn marker(c: &mut Conn) -> Result<bool, String> {
    match c
        .query::<(Vec<u8>, Vec<u8>)>("SELECT facts, ready FROM busbar_v4_meta WHERE k = X'01'")
        .await
    {
        Ok(rows) => verdict(&rows),
        // ER_NO_SUCH_TABLE: no marker table, so no marker.
        Err(Wire::MySql(e)) if e.code == 1146 => Ok(false),
        Err(e) => Err(lost(e)),
    }
}

/// The marker's answers (`P_FORMAT` = [`slot::PHYSICAL_VERSION`]); no row = absent.
pub(crate) fn verdict(rows: &[(Vec<u8>, Vec<u8>)]) -> Result<bool, String> {
    let [(facts, ready)] = rows else {
        return match rows {
            [] => Ok(false),
            _ => Err(
                "UNKNOWN: the native marker busbar_v4_meta holds more than one row; \
                      restore the backup taken before the upgrade"
                    .into(),
            ),
        };
    };
    let p = slot::PHYSICAL_VERSION;
    match metadata::decode(facts).map(|info| info.physical_version) {
        Ok(n) if n > p => Err(format!(
            "NEWER: this store was written by a newer busbar (store format {n}, this build \
             reads {p}); start that busbar, or restore the backup taken before it"
        )),
        Ok(n) if n == slot::RECEIPT_ERA_VERSION => {
            Err(format!("UNSUPPORTED: {}", slot::RECEIPT_ERA_REFUSAL))
        }
        Ok(n) if n < p => Err(format!(
            "UNSUPPORTED: store format {n} is from a pre-release busbar 1.6 build; restore the \
             1.5.5 backup and upgrade again"
        )),
        Ok(_) if ready.as_slice() != [1] => Err(
            "UNKNOWN: the native marker busbar_v4_meta is not complete; restore the backup \
             taken before the upgrade"
                .into(),
        ),
        Ok(_) => Ok(true),
        Err(_) => Err(
            "UNKNOWN: the native marker busbar_v4_meta cannot be read; restore the backup taken \
             before the upgrade"
                .into(),
        ),
    }
}

/// The arm a marker-less database is in (§A5 mysql detect), read-only.
async fn detect(c: &mut Conn) -> Result<Arm, String> {
    let names = catalog(c).await?;
    let has = |t: &str| names.iter().any(|n| n == t);
    let saved = OLD.iter().filter(|t| has(&format!("{SAVED}{t}"))).count();
    let old = OLD.iter().filter(|t| has(t)).count();
    if let Some(other) = names.iter().find(|n| {
        !OLD.contains(&n.as_str())
            && !NATIVE.contains(&n.as_str())
            && n.as_str() != "busbar16_poison"
            && !n.starts_with(ORPHAN)
            && !n.strip_prefix(SAVED).is_some_and(|t| OLD.contains(&t))
    }) {
        return Err(format!(
            "UNKNOWN: this database holds `{other}`, which is neither busbar 1.5.5's nor busbar \
             1.6's; give the store its own database. Nothing was written"
        ));
    }
    // Native tables before the marker are this step's own leftovers: created empty, and filled
    // only in the transaction that writes the marker.
    for t in NATIVE[1..].iter().filter(|t| has(t)) {
        let rows: Option<u64> = c
            .query_first(format!("SELECT COUNT(*) FROM {t}"))
            .await
            .map_err(lost)?;
        if rows != Some(0) {
            return Err(format!(
                "UNKNOWN: {t} holds rows but this database has no native marker; restore the \
                 backup taken before the upgrade. Nothing was written"
            ));
        }
    }
    if !has("store_meta") {
        return match (old, saved) {
            (0, 0) => Ok(Arm::Fresh),
            _ => Err(format!(
                "UNKNOWN: this database holds {old} busbar 1.5.5 tables and {saved} renamed ones \
                 but no store_meta; restore the backup taken before the upgrade. Nothing was \
                 written"
            )),
        };
    }
    let version: Option<String> = c
        .query_first::<Option<String>>("SELECT v FROM store_meta WHERE k = 'schema_version'")
        .await
        .map_err(lost)?
        .flatten();
    match (version.as_deref(), saved) {
        (Some(POISON), 0) => Ok(Arm::FreshResume),
        (Some(POISON), 8) => Ok(Arm::Resume),
        (Some("3"), 0) if old == 8 => Ok(Arm::Migrate),
        (Some(v), 0) if v.parse::<u32>().is_ok_and(|v| v < 3) => Err(format!(
            "UNSUPPORTED: this mysql store is schema {v}, from before busbar 1.5.5 (schema 3): \
             start busbar 1.5.5 once on this database, stop it, then start 1.6.0. Nothing was \
             written"
        )),
        (v, _) => Err(format!(
            "UNKNOWN: store_meta.schema_version is {v:?} beside {old} busbar 1.5.5 tables and \
             {saved} renamed ones; this is not a store busbar 1.6 can upgrade. Nothing was written"
        )),
    }
}

async fn catalog(c: &mut Conn) -> Result<Vec<String>, String> {
    c.query(
        "SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA = DATABASE() \
         ORDER BY TABLE_NAME",
    )
    .await
    .map_err(lost)
}

/// A kill point for the convergence reds (33); a no-op outside this crate's tests.
fn boundary(_at: &'static str) -> Result<(), String> {
    #[cfg(test)]
    if STOP.with(|stop| stop.get() == Some(_at)) {
        return Err(format!("test crash at {_at}"));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(crate) static STOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    pub(crate) static TAMPER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static SKIP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Every arm under the lock: re-detect (a peer may have finished), then the arm's steps.
async fn locked(c: &mut Conn, gate: Gate<'_>) -> Result<Done, String> {
    if marker(c).await? {
        return Ok(Done::bare(Arm::Current));
    }
    let arm = detect(c).await?;
    // The live-writer check guards the arms that read 1.5.5 data. A fresh arm reads none: a
    // 1.5.5 starting beside it loses the stub's RENAME or meets the stub.
    if matches!(arm, Arm::Migrate | Arm::Resume) {
        writers(c).await?;
    }
    boundary("locked")?;
    match arm {
        Arm::Fresh => {
            stub(c).await?;
            boundary("stub")?;
            c.query_drop("RENAME TABLE busbar16_poison TO store_meta")
                .await
                .map_err(lost)?;
            boundary("rename")?;
        }
        Arm::Migrate => {
            preflight(c, gate).await?;
            boundary("preflight")?;
            native(c).await?;
            stub(c).await?;
            boundary("stub")?;
            writers(c).await?;
            rename(c).await?;
            boundary("rename")?;
        }
        Arm::Resume => {
            // The earlier attempt passed the gate; a key removed since is refused here, and the
            // store stays as that attempt left it (§5).
            gate(count_recoverable(c, SAVED).await?)?;
        }
        Arm::FreshResume | Arm::Current => {}
    }
    quarantine(c).await?;
    native(c).await?;
    boundary("native")?;
    if matches!(arm, Arm::Fresh | Arm::FreshResume) {
        c.exec_drop(MARK, (facts()?,)).await.map_err(lost)?;
        return Ok(Done::bare(arm));
    }
    let (emitted, source) = convert(c).await?;
    Ok(Done {
        arm,
        emitted,
        source,
    })
}

/// The live-writer check (§A5): no other connection on this schema, retried each second for 10 s.
async fn writers(c: &mut Conn) -> Result<(), String> {
    type Session = (u64, Option<String>, Option<String>, Option<String>);
    for attempt in 0..=10 {
        let found: Vec<Session> = c.query(WRITERS).await.map_err(lost)?;
        if found.is_empty() {
            return Ok(());
        }
        if attempt == 10 {
            let list: Vec<String> = found
                .iter()
                .map(|(id, user, host, command)| {
                    let [user, host, command] =
                        [user, host, command].map(|v| v.as_deref().unwrap_or(""));
                    format!("id {id} user {user} host {host} ({command})")
                })
                .collect();
            return Err(format!(
                "LIVE_WRITER: stop every 1.5.5 instance and close the listed sessions on this \
                 database: {}. Nothing was written",
                list.join("; ")
            ));
        }
        c.query_drop("DO SLEEP(1)").await.map_err(lost)?;
    }
    Ok(())
}

async fn count_recoverable(c: &mut Conn, prefix: &str) -> Result<u64, String> {
    c.query_first::<u64>(format!(
        "SELECT COUNT(*) FROM {prefix}credentials WHERE secret_form = 'recoverable'"
    ))
    .await
    .map_err(lost)
    .map(Option::unwrap_or_default)
}

/// The preflight (§A5): the whole conversion read-only in one snapshot, so every refusal the
/// data can cause fires with the source untouched; then the recoverable gate, before any write.
async fn preflight(c: &mut Conn, gate: Gate<'_>) -> Result<(), String> {
    let mut snapshot = c.start_snapshot().await.map_err(lost)?;
    let mut pass = Pass::new(false);
    for spec in &SPECS {
        pass.table(&mut snapshot, "", spec).await?;
    }
    pass.usage(&mut snapshot, "").await?;
    let n0 = count_recoverable(&mut snapshot, "").await?;
    snapshot.commit().await.map_err(lost)?;
    gate(n0)
}

/// The native tables, empty and idempotent (the DDL the open admits).
async fn native(c: &mut Conn) -> Result<(), String> {
    for ddl in crate::v4::NATIVE_DDL {
        c.query_drop(ddl).await.map_err(lost)?;
    }
    Ok(())
}

/// The stub and its CHECK probe: a server that does not refuse the probe cannot hold the stub.
async fn stub(c: &mut Conn) -> Result<(), String> {
    c.query_drop(POISON_DDL).await.map_err(lost)?;
    c.query_drop(POISON_ROW).await.map_err(lost)?;
    match c
        .query_drop("INSERT INTO busbar16_poison VALUES ('probe', 'x')")
        .await
    {
        // ER_CHECK_CONSTRAINT_VIOLATED (MySQL), ER_CONSTRAINT_FAILED (MariaDB).
        Err(Wire::MySql(e)) if e.code == 3819 || e.code == 4025 => Ok(()),
        Err(e) => Err(lost(e)),
        Ok(()) => {
            let _ = c
                .query_drop("DELETE FROM busbar16_poison WHERE k = 'probe'")
                .await;
            Err(
                "CONFIG: this server does not enforce CHECK constraints, so the 1.5.5 stub \
                 cannot be made; busbar 1.6 needs MySQL 8.0.16+ or MariaDB 10.2.1+"
                    .into(),
            )
        }
    }
}

/// The point of no return: the eight 1.5.5 tables move to `busbar155_*` and the stub becomes
/// `store_meta` in one atomic statement, so 1.5.5 never sees the database without the stub.
async fn rename(c: &mut Conn) -> Result<(), String> {
    let mut sql =
        format!("RENAME TABLE store_meta TO {SAVED}store_meta, busbar16_poison TO store_meta");
    for t in &OLD[1..] {
        let _ = write!(sql, ", {t} TO {SAVED}{t}");
    }
    c.query_drop("SET SESSION lock_wait_timeout = 10")
        .await
        .map_err(lost)?;
    let renamed = c.query_drop(sql).await;
    let _ = c
        .query_drop("SET SESSION lock_wait_timeout = DEFAULT")
        .await;
    match renamed {
        Ok(()) => Ok(()),
        // ER_LOCK_WAIT_TIMEOUT: a running statement holds a 1.5.5 table's metadata lock.
        Err(Wire::MySql(e)) if e.code == 1205 => Err(
            "LIVE_WRITER: a running statement held the 1.5.5 tables for 10 s; stop every 1.5.5 \
             instance. Nothing was written"
                .into(),
        ),
        Err(e) => Err(lost(e)),
    }
}

/// The recreated-table rule (§A5 mysql): a 1.5.5 open that read `schema_version` before the
/// RENAME may recreate its tables later. Quarantine first (one RENAME each), count second: a
/// seed-only orphan is dropped; one with any other row refuses, every boot, and is kept.
async fn quarantine(c: &mut Conn) -> Result<(), String> {
    let now: u64 = c
        .query_first("SELECT UNIX_TIMESTAMP()")
        .await
        .map_err(lost)?
        .unwrap_or_default();
    let names = catalog(c).await?;
    for t in OLD[1..].iter().filter(|t| names.iter().any(|n| n == *t)) {
        c.query_drop("SET SESSION lock_wait_timeout = 10")
            .await
            .map_err(lost)?;
        let moved = c
            .query_drop(format!("RENAME TABLE {t} TO {ORPHAN}{t}_{now}"))
            .await;
        let _ = c
            .query_drop("SET SESSION lock_wait_timeout = DEFAULT")
            .await;
        match moved {
            Ok(()) => {}
            Err(Wire::MySql(e)) if e.code == 1205 => {
                return Err(format!(
                    "LIVE_WRITER: a running statement held a recreated 1.5.5 table `{t}` for \
                     10 s; stop every 1.5.5 instance"
                ))
            }
            Err(e) => return Err(lost(e)),
        }
    }
    let mut orphans: Vec<String> = catalog(c).await?;
    orphans.retain(|n| n.starts_with(ORPHAN));
    // `api_keys` last: the recreated `credentials` and `usage_metering` name it in their
    // foreign keys, so it can be dropped only after them.
    orphans.sort_by_key(|n| n.starts_with(&format!("{ORPHAN}api_keys_")));
    for orphan in &orphans {
        // Seed only: `store_sequence` empty or exactly (1, 0); every other table empty.
        let seed = if orphan.starts_with(&format!("{ORPHAN}store_sequence_")) {
            "COALESCE(SUM(id = 1 AND revision = 0), 0)"
        } else {
            "0"
        };
        let (rows, seed): (u64, u64) = c
            .query_first(format!("SELECT COUNT(*), {seed} FROM `{orphan}`"))
            .await
            .map_err(lost)?
            .unwrap_or_default();
        if rows > seed {
            return Err(format!(
                "LIVE_WRITER: a client wrote {rows} rows into a 1.5.5 table after the upgrade \
                 renamed it; they are kept in `{orphan}`; stop every 1.5.5 instance, then \
                 reconcile them with the migration guide's export statement for that table and \
                 DROP TABLE `{orphan}`, and start 1.6.0 again"
            ));
        }
        c.query_drop(format!("DROP TABLE `{orphan}`"))
            .await
            .map_err(lost)?;
    }
    Ok(())
}

/// The native marker's facts: a new dataset identity, this build's format, durable.
fn facts() -> Result<Vec<u8>, String> {
    let mut ids = [0u8; 48];
    getrandom::fill(&mut ids)
        .map_err(|_| "the mysql store could not draw a dataset identity".to_owned())?;
    let part = |at: usize| -> [u8; 16] {
        let mut out = [0; 16];
        out.copy_from_slice(&ids[at..at + 16]);
        out
    };
    let info = BackendInfo {
        dataset: DatasetId(part(0)),
        atomic_domain: part(16),
        clock_authority: part(32),
        physical_version: slot::PHYSICAL_VERSION,
        durability: Durability::Local,
    };
    metadata::encode(info)
        .map(|b| b.to_vec())
        .map_err(|_| "the mysql store drew an invalid dataset identity".into())
}

/// One R0 table read from a 1.5.5 table (§A4): `order` is its primary key (keyset pages; the
/// first `keys` of them are the R0 key cells); `select` begins with the `order` columns, then
/// the R0 value cells in the table's order.
struct Spec {
    tag: u8,
    table: &'static str,
    order: &'static str,
    keys: usize,
    select: &'static str,
}

static SPECS: [Spec; 6] = [
    Spec {
        tag: table::KEY,
        table: "api_keys",
        order: "id",
        keys: 1,
        // v1.0.6 stores "no group" as ''; its read returns none.
        select: "id, id, name, NULLIF(key_group, ''), allowed_pools, labels, enabled, \
                 generation_hash, created_at, updated_at, expires_at, deleted_at, revision",
    },
    Spec {
        tag: table::CREDENTIAL,
        table: "credentials",
        order: "id",
        keys: 1,
        select: "id, id, key_id, kind, slot, public_id, secret, secret_form, created_at, \
                 updated_at, expires_at, revoked_at, revoke_reason, revision",
    },
    Spec {
        tag: table::REVISION,
        table: "store_sequence",
        order: "id",
        keys: 0,
        select: "id, revision",
    },
    Spec {
        tag: table::DENY,
        table: "denylist",
        order: "sub",
        keys: 1,
        select: "sub, sub, reason, revoked_at",
    },
    Spec {
        tag: table::METERING,
        table: "usage_metering",
        order: "key_id, bucket, model, provider",
        keys: 4,
        select: "key_id, bucket, model, provider, bucket, key_id, provider, model, \
                 key_group_at_use, pricing_version, requests, billable_requests, tokens_input, \
                 tokens_output, tokens_cache_read, tokens_cache_write",
    },
    Spec {
        tag: table::AUDIT,
        table: "audit_log",
        order: "seq",
        keys: 1,
        select: "seq, seq, ts, action, resource, outcome, principal, prev_hash, hash",
    },
];

impl Spec {
    fn order_len(&self) -> usize {
        self.order.split(',').count()
    }
}

/// One value as the cell 1.5.5's read returns (binary protocol: integers typed, text as bytes);
/// `None` for one it does not read (a counter above `i64::MAX`, text that is not UTF-8).
fn cell(v: &Value) -> Option<Cell<'_>> {
    match v {
        Value::NULL => Some(Cell::Null),
        Value::Int(i) => Some(Cell::Int(*i)),
        Value::UInt(u) => i64::try_from(*u).ok().map(Cell::Int),
        Value::Bytes(b) => std::str::from_utf8(b).ok().map(Cell::Text),
        _ => None,
    }
}

fn param(cell: Cell<'_>) -> Value {
    match cell {
        Cell::Int(i) => Value::Int(i),
        Cell::Text(t) => Value::Bytes(t.as_bytes().to_vec()),
        Cell::Blob(b) => Value::Bytes(b.to_vec()),
        Cell::Null | Cell::Real(_) => Value::NULL,
    }
}

/// One usage read key's rows: model, requests, billable, the four token counts.
type UsageRow = (Vec<u8>, u64, u64, u64, u64, u64, u64);

/// One conversion pass: what it emitted and folded per tag, the usage heads and the digest.
struct Pass {
    write: bool,
    emitted: [u64; 8],
    fold: [u64; 8],
    heads: [u64; 2],
    digest: Sha256,
}

impl Pass {
    fn new(write: bool) -> Self {
        Self {
            write,
            emitted: [0; 8],
            fold: [0; 8],
            heads: [0; 2],
            digest: Sha256::new(),
        }
    }

    async fn emit(
        &mut self,
        c: &mut Conn,
        key: Vec<u8>,
        value: Vec<u8>,
        fold: u64,
    ) -> Result<(), String> {
        #[cfg(test)]
        if self.write && SKIP.with(|s| s.replace(false)) {
            return Ok(());
        }
        let tag = usize::from(key[0]);
        self.emitted[tag] += 1;
        self.fold[tag] += fold;
        for part in [&key, &value] {
            self.digest.update(&(part.len() as u64).to_le_bytes());
            self.digest.update(part);
        }
        if self.write {
            let hash = sha256_parts(&[IMPORT_NS.0.as_slice(), key.as_slice()]);
            c.exec_drop(PUT, (IMPORT_NS.0.to_vec(), hash.to_vec(), key, value))
                .await
                .map_err(lost)?;
        }
        Ok(())
    }

    /// Every row of one table, in keyset pages.
    async fn table(&mut self, c: &mut Conn, prefix: &str, spec: &Spec) -> Result<(), String> {
        let n = spec.order_len();
        let mut after: Option<Vec<Value>> = None;
        loop {
            let (filter, params) = match after.take() {
                None => (String::new(), Params::Empty),
                Some(last) => (
                    format!("WHERE ({}) > ({})", spec.order, vec!["?"; n].join(", ")),
                    Params::Positional(last),
                ),
            };
            let sql = format!(
                "SELECT {} FROM {prefix}{} {filter} ORDER BY {} LIMIT {PAGE}",
                spec.select, spec.table, spec.order
            );
            let rows: Vec<Row> = c.exec(sql, params).await.map_err(lost)?;
            let full = rows.len() == PAGE;
            for row in rows {
                let values = row.unwrap();
                let (key, value) = encode(spec, &values)?;
                after = Some(values[..n].to_vec());
                self.emit(c, key, value, 1).await?;
            }
            if !full {
                return Ok(());
            }
        }
    }

    /// Every usage read key (`bucket_id`, `window_start`), as 1.5.5's `get_usage` reads it.
    async fn usage(&mut self, c: &mut Conn, prefix: &str) -> Result<(), String> {
        let mut after: Option<Vec<Value>> = None;
        loop {
            let (filter, params) = match after.take() {
                None => ("", Params::Empty),
                Some(last) => (
                    "WHERE (bucket_id, window_start) > (?, ?)",
                    Params::Positional(last),
                ),
            };
            let sql = format!(
                "SELECT DISTINCT bucket_id, window_start FROM {prefix}usage_windows {filter} \
                 ORDER BY bucket_id, window_start LIMIT {PAGE}"
            );
            let keys: Vec<(Vec<u8>, u64)> = c.exec(sql, params).await.map_err(lost)?;
            let full = keys.len() == PAGE;
            for (bucket, window) in keys {
                // usage_cell refuses a bucket that is not text, or a window above i64::MAX.
                let (value, fold, heads) = usage_cell(c, prefix, &bucket, window).await?;
                let text = std::str::from_utf8(&bucket).unwrap_or_default();
                let start = i64::try_from(window).unwrap_or(i64::MAX);
                let key = cells::key(table::USAGE, &[Cell::Text(text), Cell::Int(start)]);
                self.heads[0] = self.heads[0].saturating_add(heads[0]);
                self.heads[1] = self.heads[1].saturating_add(heads[1]);
                after = Some(vec![Value::Bytes(bucket), Value::UInt(window)]);
                self.emit(c, key, value, fold).await?;
            }
            if !full {
                return Ok(());
            }
        }
    }
}

/// One table row's R0 key and value.
fn encode(spec: &Spec, values: &[Value]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let n = spec.order_len();
    let unknown = || {
        // The row's first key column (an id, a sub or a seq; never a secret).
        let id = match values.first() {
            Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
            Some(Value::Int(i)) => i.to_string(),
            Some(Value::UInt(u)) => u.to_string(),
            _ => String::new(),
        };
        format!(
            "UNKNOWN: a {} row ({id}) holds a value 1.5.5 does not read; fix that row. Nothing \
             was written",
            spec.table
        )
    };
    let key_cells: Option<Vec<Cell<'_>>> = values[..spec.keys.min(n)].iter().map(cell).collect();
    let value_cells: Option<Vec<Cell<'_>>> = values[n..].iter().map(cell).collect();
    let (Some(key_cells), Some(value_cells)) = (key_cells, value_cells) else {
        return Err(unknown());
    };
    Ok((cells::key(spec.tag, &key_cells), cells::value(&value_cells)))
}

/// One usage cell (§A4): flags, bucket, window, the summed head, then per row its model and
/// tokens (requests 0: mysql's head is the sum, v1.0.6 `get_usage`). Two rows for one model in
/// one read key (they differ only by `bucket_scope`) → UNKNOWN, never a silent merge.
async fn usage_cell(
    c: &mut Conn,
    prefix: &str,
    bucket: &[u8],
    window: u64,
) -> Result<(Vec<u8>, u64, [u64; 2]), String> {
    let rows: Vec<UsageRow> = c
        .exec(
            format!(
                "SELECT model, requests, billable_requests, tokens_input, tokens_output, \
                 tokens_cache_read, tokens_cache_write FROM {prefix}usage_windows WHERE \
                 bucket_id = ? AND window_start = ? ORDER BY model"
            ),
            (bucket.to_vec(), window),
        )
        .await
        .map_err(lost)?;
    let name = std::str::from_utf8(bucket)
        .map_err(|_| "UNKNOWN: a usage bucket_id is not text. Nothing was written".to_owned())?;
    let at = format!("usage read key ({name}, {window})");
    let mut head = [0u64; 2];
    let mut models: Vec<Cell<'_>> = Vec::new();
    for (i, (model, requests, billable, input, output, read, write)) in rows.iter().enumerate() {
        if i > 0 && rows[i - 1].0 == *model {
            return Err(format!(
                "UNKNOWN: two rows for model {} in {at} differ only by bucket_scope; 1.5.5 \
                 never writes this; delete one. Nothing was written",
                String::from_utf8_lossy(model)
            ));
        }
        let over = || format!("UNKNOWN: the summed requests of {at} exceed i64::MAX");
        head[0] = head[0].checked_add(*requests).ok_or_else(over)?;
        head[1] = head[1].checked_add(*billable).ok_or_else(over)?;
        models.push(Cell::Text(std::str::from_utf8(model).map_err(|_| {
            format!("UNKNOWN: a model in {at} is not text. Nothing was written")
        })?));
        models.extend([Cell::Int(0), Cell::Int(0)]);
        for count in [input, output, read, write] {
            models.push(Cell::Int(i64::try_from(*count).map_err(|_| {
                format!("UNKNOWN: a token count in {at} exceeds i64::MAX. Nothing was written")
            })?));
        }
    }
    let int = |v: u64| {
        i64::try_from(v).map_err(|_| {
            format!("UNKNOWN: the summed head of {at} exceeds i64::MAX. Nothing was written")
        })
    };
    let mut out = vec![
        Cell::Int(0),
        Cell::Text(name),
        Cell::Int(int(window)?),
        Cell::Int(int(head[0])?),
        Cell::Int(int(head[1])?),
    ];
    out.extend(models);
    Ok((cells::value(&out), 1 + rows.len() as u64, head))
}

/// The one InnoDB transaction (§A5 resume): leftover IMPORT rows go, every `busbar155_*` row
/// becomes its R0 row, both directions are verified, then SUMMARY and the native marker; COMMIT.
async fn convert(c: &mut Conn) -> Result<([u64; 8], [u64; 8]), String> {
    let mut tx = c.start_transaction().await.map_err(lost)?;
    tx.exec_drop(
        "DELETE FROM busbar_v4_records WHERE namespace = ?",
        (IMPORT_NS.0.to_vec(),),
    )
    .await
    .map_err(lost)?;
    let mut pass = Pass::new(true);
    for spec in &SPECS {
        pass.table(&mut tx, SAVED, spec).await?;
    }
    pass.usage(&mut tx, SAVED).await?;
    boundary("rows")?;
    #[cfg(test)]
    if TAMPER.with(|t| t.replace(false)) {
        let _ = tx
            .query_drop(
                "UPDATE busbar_v4_records SET value = CONCAT(value, X'00') \
                 WHERE namespace = 'busbar.import.r0' LIMIT 1",
            )
            .await;
    }
    let source = verify(&mut tx, &pass).await?;
    let digest = pass.digest.finish();
    let mut summary = vec![Cell::Int(3), Cell::Int(i64::from(slot::PHYSICAL_VERSION))];
    let int = |v: u64| Cell::Int(i64::try_from(v).unwrap_or(i64::MAX));
    for tag in 1..=usize::from(table::LAST) {
        summary.extend([int(source[tag]), int(pass.emitted[tag]), Cell::Int(0)]);
    }
    summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
    let value = cells::value(&summary);
    drop(summary);
    let key = cells::key(table::SUMMARY, &[]);
    let hash = sha256_parts(&[IMPORT_NS.0.as_slice(), key.as_slice()]);
    tx.exec_drop(PUT, (IMPORT_NS.0.to_vec(), hash.to_vec(), key, value))
        .await
        .map_err(lost)?;
    tx.exec_drop(MARK, (facts()?,)).await.map_err(lost)?;
    boundary("commit")?;
    tx.commit().await.map_err(lost)?;
    Ok((pass.emitted, source))
}

/// VERIFY both ways (§A5): (i) nothing invented, every IMPORT row re-derived from its source row
/// by a keyed point query, byte for byte; (ii) nothing dropped, per tag the folds equal the
/// source's own count, and the usage heads equal its sums. Returns `source_rows` per tag.
async fn verify(c: &mut Conn, pass: &Pass) -> Result<[u64; 8], String> {
    let refuse = |what: String| {
        format!("VERIFY: {what}; the upgrade was rolled back, and the next start converts again")
    };
    let mut source = [0u64; 8];
    for spec in &SPECS {
        let rows: Option<u64> = c
            .query_first(format!("SELECT COUNT(*) FROM {SAVED}{}", spec.table))
            .await
            .map_err(lost)?;
        source[usize::from(spec.tag)] = rows.unwrap_or_default();
    }
    let (rows, keys, requests, billable): (u64, u64, u64, u64) = c
        .query_first(format!(
            "SELECT COUNT(*), COUNT(DISTINCT bucket_id, window_start), \
             COALESCE(SUM(requests), 0), COALESCE(SUM(billable_requests), 0) \
             FROM {SAVED}usage_windows"
        ))
        .await
        .map_err(lost)?
        .unwrap_or_default();
    source[usize::from(table::USAGE)] = rows + keys;
    for tag in 1..=usize::from(table::LAST) {
        if pass.fold[tag] != source[tag] {
            return Err(refuse(format!(
                "R0 table {}: the source holds {} rows and {} were converted",
                TAGS[tag], source[tag], pass.fold[tag]
            )));
        }
    }
    if pass.emitted[usize::from(table::USAGE)] != keys || pass.heads != [requests, billable] {
        return Err(refuse(
            "the usage cells do not carry the source's read keys and request sums".into(),
        ));
    }
    let mut after: Option<Vec<u8>> = None;
    let mut seen = 0u64;
    loop {
        let ns = Value::Bytes(IMPORT_NS.0.to_vec());
        let (filter, params) = match after.take() {
            None => ("", Params::Positional(vec![ns])),
            Some(last) => (
                "AND address_hash > ?",
                Params::Positional(vec![ns, Value::Bytes(last)]),
            ),
        };
        let page: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = c
            .exec(
                format!(
                    "SELECT address_hash, raw_key, value FROM busbar_v4_records \
                     WHERE namespace = ? {filter} ORDER BY address_hash LIMIT {PAGE}"
                ),
                params,
            )
            .await
            .map_err(lost)?;
        let full = page.len() == PAGE;
        for (hash, key, value) in page {
            seen += 1;
            if derive(c, &key).await?.as_deref() != Some(value.as_slice()) {
                let tag = usize::from(key.first().copied().unwrap_or(0));
                return Err(refuse(format!(
                    "an IMPORT row of R0 table {} is not what its source row reads",
                    TAGS.get(tag).copied().unwrap_or("?")
                )));
            }
            after = Some(hash);
        }
        if !full {
            break;
        }
    }
    let written: u64 = pass.emitted.iter().sum();
    if seen != written {
        return Err(refuse(format!(
            "{seen} IMPORT rows were found and {written} written"
        )));
    }
    Ok(source)
}

/// The R0 value of the source row an IMPORT key names (`None`: no such row).
async fn derive(c: &mut Conn, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let tag = key.first().copied().unwrap_or(0);
    let primary = cells::decode(key.get(1..).unwrap_or_default()).map_err(|_| {
        "VERIFY: an IMPORT key is malformed; the upgrade was rolled back".to_owned()
    })?;
    if tag == table::USAGE {
        let [Cell::Text(bucket), Cell::Int(window)] = primary.as_slice() else {
            return Ok(None);
        };
        let Ok(window) = u64::try_from(*window) else {
            return Ok(None);
        };
        return Ok(Some(
            usage_cell(c, SAVED, bucket.as_bytes(), window).await?.0,
        ));
    }
    let Some(spec) = SPECS.iter().find(|s| s.tag == tag) else {
        return Ok(None);
    };
    let n = spec.order_len();
    let (filter, params) = if spec.keys == 0 {
        (String::new(), Params::Empty)
    } else {
        (
            format!(" WHERE ({}) = ({})", spec.order, vec!["?"; n].join(", ")),
            Params::Positional(primary.iter().map(|p| param(*p)).collect()),
        )
    };
    let rows: Vec<Row> = c
        .exec(
            format!("SELECT {} FROM {SAVED}{}{filter}", spec.select, spec.table),
            params,
        )
        .await
        .map_err(lost)?;
    match rows.into_iter().next() {
        Some(row) => Ok(Some(encode(spec, &row.unwrap())?.1)),
        None => Ok(None),
    }
}

#[cfg(test)]
#[path = "migrate_tests.rs"]
mod tests;
