// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THIS STORE'S OWN UPGRADE (MIGRATE-ON-BOOT §5, §A5 mysql): the data step its open runs first (the
//! settings bag rule is `crate::settings`). Detect (one marker read; a current store returns at once) → lock →
//! live-writer check → preflight and the recoverable gate → native DDL, the 1.5.5 stub and its
//! CHECK probe → the second live-writer check → one atomic RENAME → the recreated-table rule → one
//! InnoDB transaction: the R0 rows under IMPORT, verified both ways, SUMMARY and the marker.
//!
//! MySQL DDL commits on its own, so every step before the transaction is idempotent and every
//! interrupted state is a detect arm of its own (fresh-resume, resume): a kill at any step
//! boundary converges on the next boot to the uninterrupted result (§A9 item 6 (33)). The 1.5.5
//! tables are renamed to `busbar155_*`, never dropped: they are the rollback source.

use crate::cells::{self, table, Cell};
use crate::schema::{self, Facts};
use crate::wire::{
    wipe_value, Conn, Crypto, Error as Wire, Params, RawRows, Row, SecureBytes, Value,
    MAX_RESULT_BYTES,
};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::Hash;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::IMPORT_NS;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The recoverable gate (§5): `Ok` when core can seal `n` recoverable credentials, else its text.
/// `after_rename` tells the gate whether the 1.5.5 tables have already been moved to `busbar155_*`.
pub(crate) type Gate<'a> = &'a (dyn Fn(u64, bool) -> Result<(), String> + Sync);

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
    "SELECT GET_LOCK(CONCAT('busbar.migrate:', LEFT(SHA2(LOWER(DATABASE()), 256), 40)), 10)";
const UNLOCK: &str =
    "DO RELEASE_LOCK(CONCAT('busbar.migrate:', LEFT(SHA2(LOWER(DATABASE()), 256), 40)))";
const WRITERS: &str = "SELECT ID, USER, HOST, COMMAND FROM information_schema.PROCESSLIST \
     WHERE DB = DATABASE() AND ID <> CONNECTION_ID() AND COMMAND NOT IN ('Daemon', 'Binlog Dump', \
     'Binlog Dump GTID') AND COALESCE(INFO, '') NOT LIKE 'SELECT GET_LOCK(CONCAT(''busbar.migrate:%' \
     ORDER BY ID";
const PUT: &str =
    "INSERT INTO busbar_v4_records (namespace, address_hash, raw_key, value) VALUES (?, ?, ?, ?)";
const MARK: &str = "INSERT INTO busbar_v4_meta (k, facts, ready) VALUES (X'01', ?, X'01')";
const PAGE: usize = 64;
/// The R0 tables' names, by tag (the report's words; 1, 5 and 6 are retired tags this store never writes).
const TAGS: [&str; TAG_COUNT] = [
    "SUMMARY",
    "KEY",
    "CREDENTIAL",
    "REVISION",
    "DENY",
    "USAGE",
    "METERING",
    "AUDIT",
    "ROW",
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
    pub(crate) emitted: [u64; TAG_COUNT],
    pub(crate) source: [u64; TAG_COUNT],
}

impl Done {
    const fn bare(arm: Arm) -> Self {
        Self {
            arm,
            emitted: [0; TAG_COUNT],
            source: [0; TAG_COUNT],
        }
    }

    /// The migration report (34): the store, the arm and, on a converting arm, the per-tag
    /// counts of SUMMARY.
    pub(crate) fn report(&self) -> String {
        let mut line = format!("{} data step: arm {}", crate::NAME, self.arm.word());
        if matches!(self.arm, Arm::Migrate | Arm::Resume) {
            let written = [
                table::CREDENTIAL,
                table::REVISION,
                table::DENY,
                table::AUDIT,
                table::ROW,
            ];
            for (tag, name) in TAGS
                .iter()
                .enumerate()
                .filter(|(t, _)| written.iter().any(|w| usize::from(*w) == *t))
            {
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

/// The server errors no retry can clear: the account lacks a grant the step needs (ER_DBACCESS_DENIED_ERROR 1044,
/// ER_ACCESS_DENIED_ERROR 1045, ER_TABLEACCESS_DENIED_ERROR 1142, ER_COLUMNACCESS_DENIED_ERROR 1143,
/// ER_SPECIFIC_ACCESS_DENIED_ERROR 1227).
const DENIED: [u16; 5] = [1044, 1045, 1142, 1143, 1227];
/// ER_NO_DB_ERROR: the session has no database selected.
const NO_DATABASE: u16 = 1046;

/// A server statement failed: its error code only (a server message can quote row values). A missing grant or
/// database is the operator's to fix (PERMISSION, CONFIG: refused, never resumed); every other server error is
/// the connection's (FAILED unavailable: the next start resumes).
pub(crate) fn lost(error: Wire) -> String {
    match error {
        Wire::MySql(e) if DENIED.contains(&e.code) => format!(
            "PERMISSION: the server refused the mysql store's upgrade a privilege (server error {}); grant \
             the store's account every privilege on its database (SELECT, INSERT, UPDATE, DELETE, CREATE, \
             DROP, ALTER, INDEX, LOCK TABLES) and start 1.6.0 again. Every completed step is kept",
            e.code
        ),
        Wire::MySql(e) if e.code == NO_DATABASE => "CONFIG: the mysql store's session has no database \
             selected; name the database in the url's path and start 1.6.0 again. Every completed step is \
             kept"
            .to_owned(),
        Wire::MySql(e) => format!(
            "the mysql store's upgrade stopped on server error {}; every completed step is kept \
             and the next start resumes from it",
            e.code
        ),
        Wire::Io(_) | Wire::Need(_) => {
            "the mysql store's upgrade lost its server connection; every completed step is kept \
             and the next start resumes from it"
                .to_owned()
        }
        // The client's own refusal (a malformed packet, a statement over the client limit, a row that does not
        // convert, a host crypto error): its fixed words, which quote no value.
        other => {
            let what = other.to_string();
            let what = if what.is_empty() {
                "a client-side limit"
            } else {
                what.as_str()
            };
            format!(
                "the mysql store's upgrade stopped: {what}; every completed step is kept and the \
                 next start resumes from it"
            )
        }
    }
}

/// THE DATA STEP (§5): the first thing this store's open does. A current store costs the one
/// marker read. Every refusal starts with its word and leaves the store as a later boot resumes it.
pub(crate) async fn data(
    c: &mut Conn,
    crypto: &dyn Crypto,
    gate: Gate<'_>,
) -> Result<Done, String> {
    if marker(c).await? {
        let names = catalog(c).await?;
        if !needs_quarantine(&names)? {
            return Ok(Done::bare(Arm::Current));
        }
    }
    let locked_now = c
        .query_first::<Option<i64>>(LOCK)
        .await
        .map_err(lost)?
        .flatten();
    lock_taken(locked_now)?;
    let done = locked(c, crypto, gate).await;
    let _ = c.query_drop(UNLOCK).await;
    done
}

/// GET_LOCK's answer: 1 taken; 0 a peer held it for the whole wait; NULL an error (no peer is known to hold it).
fn lock_taken(answer: Option<i64>) -> Result<(), String> {
    match answer {
        Some(1) => Ok(()),
        None => Err(
            "the mysql store's upgrade could not take its migration lock (the server answered \
             GET_LOCK with NULL); nothing was written and the next start tries again"
                .into(),
        ),
        Some(_) => Err(
            "LIVE_WRITER: another busbar 1.6 node held this store's migration lock for 10 s; \
             start this node again once it has finished"
                .into(),
        ),
    }
}

/// The marker verdict (§A5): `true` when this build's native marker is present (current).
async fn marker(c: &mut Conn) -> Result<bool, String> {
    match c
        .query::<(Vec<u8>, Vec<u8>, Vec<u8>)>("SELECT k, facts, ready FROM busbar_v4_meta LIMIT 2")
        .await
    {
        Ok(rows) => {
            if rows.len() > 1 {
                return Err(
                    "UNKNOWN: the native marker busbar_v4_meta holds more than one row; \
                     restore the backup taken before the upgrade"
                        .into(),
                );
            }
            if let Some((k, _, _)) = rows.first() {
                if k.as_slice() != [1] {
                    return Err(
                        "UNKNOWN: the native marker busbar_v4_meta holds an unexpected key; \
                         restore the backup taken before the upgrade"
                            .into(),
                    );
                }
            }
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = rows
                .into_iter()
                .map(|(_, facts, ready)| (facts, ready))
                .collect();
            verdict(&pairs)
        }
        // ER_NO_SUCH_TABLE: no marker table, so no marker.
        Err(Wire::MySql(e)) if e.code == 1146 => Ok(false),
        Err(e) => Err(lost(e)),
    }
}

/// The marker's answers (`P_FORMAT` = [`schema::PHYSICAL_VERSION`]); no row = absent.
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
    let p = schema::PHYSICAL_VERSION;
    match Facts::decode(facts).map(|f| f.physical_version) {
        Some(n) if n > p => Err(format!(
            "NEWER: this store was written by a newer busbar (store format {n}, this build \
             reads {p}); start that busbar, or restore the backup taken before it"
        )),
        Some(1) => Err(format!("UNSUPPORTED: {}", schema::RECEIPT_ERA_REFUSAL)),
        Some(n) if n < p => Err(format!("UNSUPPORTED: {}", schema::PRE_RELEASE_REFUSAL)),
        Some(_) if ready.as_slice() != [1] => Err(
            "UNKNOWN: the native marker busbar_v4_meta is not complete; restore the backup \
             taken before the upgrade"
                .into(),
        ),
        Some(_) => Ok(true),
        None => Err(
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
            && !schema::NATIVE_TABLES.contains(&n.as_str())
            && n.as_str() != "busbar16_poison"
            && orphan_base(n).is_none()
            && !n.strip_prefix(SAVED).is_some_and(|t| OLD.contains(&t))
    }) {
        return Err(format!(
            "UNKNOWN: this database holds `{}`, which is neither busbar 1.5.5's nor busbar \
             1.6's; give the store its own database. Nothing was written",
            other.escape_debug()
        ));
    }
    // Native tables before the marker are this step's own leftovers: created empty, and filled
    // only in the transaction that writes the marker.
    // (The lock rows are not records: they exist only once a namespace has been read or written.)
    for t in [schema::RECORDS, schema::SLOTS].iter().filter(|t| has(t)) {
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
         AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME",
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
async fn locked(c: &mut Conn, crypto: &dyn Crypto, gate: Gate<'_>) -> Result<Done, String> {
    if marker(c).await? {
        let names = catalog(c).await?;
        if needs_quarantine(&names)? {
            check_rollback_stub(c, &names).await?;
            quarantine(c, QuarantineRoute::Current).await?;
        }
        return Ok(Done::bare(Arm::Current));
    }
    let arm = detect(c).await?;
    // The live-writer check guards the arms that read 1.5.5 data. A fresh arm reads none: a
    // 1.5.5 starting beside it loses the stub's RENAME or meets the stub.
    if matches!(arm, Arm::Migrate | Arm::Resume) {
        let stage = if arm == Arm::Resume {
            Stage::AfterRename
        } else {
            Stage::BeforeRename
        };
        writers(c, stage).await?;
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
            let admitted = preflight(c, crypto, gate).await?;
            boundary("preflight")?;
            native(c).await?;
            stub(c).await?;
            boundary("stub")?;
            writers(c, Stage::AfterStub).await?;
            rename(c).await?;
            boundary("rename")?;
            // The preflight judged a snapshot; the RENAME moved what the tables held then. A recoverable
            // credential a 1.5.5 client wrote in between is asked for too (a refusal here resumes later).
            let moved = count_recoverable(c, SAVED).await?;
            if moved != admitted {
                ask(gate, moved, true)?;
            }
        }
        Arm::Resume => {
            // The earlier attempt passed the gate; a key removed since is refused here, and the
            // store stays as that attempt left it (§5).
            ask(gate, count_recoverable(c, SAVED).await?, true)?;
        }
        Arm::FreshResume | Arm::Current => {}
    }
    let route = if matches!(arm, Arm::Migrate | Arm::Resume) {
        QuarantineRoute::Imports
    } else {
        QuarantineRoute::Fresh
    };
    quarantine(c, route).await?;
    native(c).await?;
    boundary("native")?;
    if matches!(arm, Arm::Fresh | Arm::FreshResume) {
        let mut tx = c.start_transaction().await.map_err(lost)?;
        tx.exec_drop(MARK, (facts(crypto)?,)).await.map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        return Ok(Done::bare(arm));
    }
    let (emitted, source) = convert(c, crypto).await?;
    Ok(Done {
        arm,
        emitted,
        source,
    })
}

/// One listed session of a live-writer refusal. The text is the server's, escaped: no raw control byte reaches a
/// refusal.
fn session_line(id: u64, user: Option<&str>, host: Option<&str>, command: Option<&str>) -> String {
    let [user, host, command] = [user, host, command].map(|v| v.unwrap_or(""));
    format!(
        "id {id} user {} host {} ({})",
        user.escape_debug(),
        host.escape_debug(),
        command.escape_debug()
    )
}

/// Whether the `SHOW GRANTS FOR CURRENT_USER()` output grants the global `PROCESS` privilege
/// (required to see other database accounts' sessions in `information_schema.PROCESSLIST`).
pub(crate) fn grants_include_process(grants: &[String]) -> bool {
    grants.iter().any(|line| {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .get(..6)
            .filter(|p| p.eq_ignore_ascii_case("GRANT "))
            .map(|_| &trimmed[6..])
        else {
            return false;
        };
        let upper = rest.to_ascii_uppercase();
        let Some(on_idx) = upper.find(" ON ") else {
            return false;
        };
        let target = rest[on_idx + 4..].trim_start();
        if !target.starts_with("*.* ") && target != "*.*" {
            return false;
        }
        rest[..on_idx].split(',').any(|p| {
            let p = p.trim();
            p.eq_ignore_ascii_case("PROCESS")
                || p.eq_ignore_ascii_case("ALL PRIVILEGES")
                || p.eq_ignore_ascii_case("ALL")
        })
    })
}

/// Where in the migration a refusal fires, so its wording accurately reflects what has been written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    BeforeRename,
    AfterStub,
    AfterRename,
}

fn stage_tail(stage: Stage) -> &'static str {
    match stage {
        Stage::BeforeRename => "Nothing was written",
        Stage::AfterStub => {
            "Empty native tables and the upgrade stub were created, and the 1.5.5 tables are untouched"
        }
        Stage::AfterRename => {
            "The 1.5.5 tables are already saved as busbar155_*; fix the cause and restart 1.6.0, \
             or follow the rollback recipe"
        }
    }
}

/// Before quarantining on a marker-present boot, confirm `store_meta` still holds the 1.6 stub so a database
/// rolled back to 1.5.5 with `busbar_v4_meta` left behind is never dismantled.
async fn check_rollback_stub(c: &mut Conn, names: &[String]) -> Result<(), String> {
    if !names.iter().any(|n| n == "store_meta") {
        return Err(
            "UNKNOWN: store_meta is missing while the native marker busbar_v4_meta is present and \
             1.5.5 tables exist; nothing was written"
                .to_owned(),
        );
    }
    let version: Option<String> = c
        .query_first::<Option<String>>("SELECT v FROM store_meta WHERE k = 'schema_version'")
        .await
        .map_err(lost)?
        .flatten();
    if version.as_deref() != Some(POISON) {
        return Err(format!(
            "UNKNOWN: store_meta.schema_version is {version:?} instead of the 1.6 stub while the \
             native marker busbar_v4_meta is present; this database was rolled back to 1.5.5 with \
             the marker left in place (follow the rollback recipe starting with DROP TABLE \
             busbar_v4_meta). Nothing was written"
        ));
    }
    Ok(())
}

/// Refuse migration unless the connection holds the global `PROCESS` privilege; without it,
/// `information_schema.PROCESSLIST` hides sessions owned by other MySQL accounts.
///
/// A direct grant is read from `SHOW GRANTS`. One held through a role (MySQL 8 and MariaDB list only the
/// `GRANT role TO user` line) is not, so the session's effective privilege decides: reading
/// `information_schema.INNODB_TRX` needs `PROCESS` from any source, active roles included, and the server refuses it
/// with ER_SPECIFIC_ACCESS_DENIED_ERROR (1227) otherwise.
async fn require_process_privilege(c: &mut Conn, stage: Stage) -> Result<(), String> {
    let grants: Vec<String> = c
        .query("SHOW GRANTS FOR CURRENT_USER()")
        .await
        .map_err(lost)?;
    if grants_include_process(&grants) {
        return Ok(());
    }
    process_effective_at(c.query_drop(PROCESS_PROBE).await, stage)
}

/// A read only a session holding `PROCESS` (by any grant, a role's included) may make.
const PROCESS_PROBE: &str = "SELECT COUNT(*) FROM information_schema.INNODB_TRX";

/// The effective-privilege probe's verdict: answered, the session holds `PROCESS`; refused for it (1227), it does
/// not; any other failure is the connection's, worded by [`lost`].
#[cfg(test)]
pub(crate) fn process_effective(probe: Result<(), Wire>) -> Result<(), String> {
    process_effective_at(probe, Stage::BeforeRename)
}

pub(crate) fn process_effective_at(probe: Result<(), Wire>, stage: Stage) -> Result<(), String> {
    match probe {
        Ok(()) => Ok(()),
        Err(Wire::MySql(e)) if e.code == 1227 => {
            if stage == Stage::BeforeRename {
                Err(NO_PROCESS_PRIVILEGE.into())
            } else {
                Err(format!(
                    "PERMISSION: the MySQL account running the 1.5.5 -> 1.6.0 migration lacks the \
                     global PROCESS privilege (`GRANT PROCESS ON *.*`), so it cannot verify that \
                     other accounts have no live 1.5.5 sessions on this database. Grant PROCESS \
                     (or run the upgrade as an account that holds PROCESS) and start 1.6.0 again. {}",
                    stage_tail(stage)
                ))
            }
        }
        Err(e) => Err(lost(e)),
    }
}

/// The refusal of a migrating account without the global `PROCESS` privilege: a grant to fix (CONFIG).
pub(crate) const NO_PROCESS_PRIVILEGE: &str =
    "PERMISSION: the MySQL account running the 1.5.5 -> 1.6.0 migration lacks the global \
     PROCESS privilege (`GRANT PROCESS ON *.*`), so it cannot verify that other accounts \
     have no live 1.5.5 sessions on this database. Grant PROCESS (or run the upgrade as \
     an account that holds PROCESS) and start 1.6.0 again. Nothing was written";

/// The live-writer check (§A5): no other connection on this schema, retried each second for 10 s.
async fn writers(c: &mut Conn, stage: Stage) -> Result<(), String> {
    require_process_privilege(c, stage).await?;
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
                    session_line(*id, user.as_deref(), host.as_deref(), command.as_deref())
                })
                .collect();
            return Err(format!(
                "LIVE_WRITER: stop every 1.5.5 instance and close the listed sessions on this \
                 database: {}. {}",
                list.join("; "),
                stage_tail(stage)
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
    .and_then(authoritative)
}

fn wrap_verify_mismatch(what: String, rolled_back: bool) -> String {
    const CLASSIFIED: [&str; 8] = [
        "the mysql store",
        "UNKNOWN:",
        "PERMISSION:",
        "CONFIG:",
        "LIVE_WRITER",
        "NEWER:",
        "UNSUPPORTED:",
        "VERIFY:",
    ];
    if CLASSIFIED.iter().any(|prefix| what.starts_with(prefix)) {
        what
    } else if rolled_back {
        format!("VERIFY: {what}; the upgrade was rolled back, and the next start converts again")
    } else {
        format!("VERIFY: {what}; nothing was written")
    }
}

/// The preflight (§A5): the whole conversion read-only in one snapshot, so every refusal the
/// data can cause fires with the source untouched; then the recoverable gate, before any write.
/// Returns the recoverable count the gate admitted.
async fn preflight(c: &mut Conn, crypto: &dyn Crypto, gate: Gate<'_>) -> Result<u64, String> {
    let mut snapshot = c.start_snapshot().await.map_err(lost)?;
    let tables = legacy(&mut snapshot, "").await?;
    let mut pass = Pass::new(crypto, false, tables.len());
    pass.all(&mut snapshot, "", &tables).await?;
    let source = check_source_counts(&mut snapshot, "", &pass, &tables)
        .await
        .map_err(|what| wrap_verify_mismatch(what, false))?;
    if let Some(limit) = snapshot.request_limit() {
        let (s_key, s_val) = summary_row(&source, &pass.emitted, &pass.digest);
        let rendered = crate::wire::render_statement(
            PUT,
            (
                IMPORT_NS.as_slice(),
                [0u8; 32].as_slice(),
                s_key.as_slice(),
                s_val.as_slice(),
            )
                .into(),
        )
        .map_err(lost)?;
        if rendered.len() >= limit {
            return Err(packet_limit_config(limit, true));
        }
    }
    let n0 = count_recoverable(&mut snapshot, "").await?;
    snapshot.commit().await.map_err(lost)?;
    ask(gate, n0, false)?;
    Ok(n0)
}

/// Asks the recoverable gate for `n` credentials; with none to seal there is nothing to ask (§5).
fn ask(gate: Gate<'_>, n: u64, after_rename: bool) -> Result<(), String> {
    if n == 0 {
        return Ok(());
    }
    gate(n, after_rename)
}

/// The native tables, empty and idempotent (the DDL the open admits), verified against expected DDL
/// before legacy tables are renamed or the completion marker is committed.
async fn native(c: &mut Conn) -> Result<(), String> {
    for ddl in schema::NATIVE_DDL {
        c.query_drop(ddl).await.map_err(lost)?;
    }
    schema::inspect_tables(c).await.map_err(|err| match err {
        Wire::Verdict(fail) => fail.text().to_owned(),
        other => lost(other),
    })
}

/// The stub and its CHECK probe: a server that does not refuse the probe cannot hold the stub.
///
/// A stub the probe got into holds no CHECK (the server stored the table without it), and `CREATE TABLE IF NOT
/// EXISTS` would keep it forever, so it is dropped: the stub is not yet `store_meta` (the RENAME comes after),
/// and nothing else names it. The second attempt makes a stub that a server upgraded in place since an earlier
/// refused boot (which left such a table) enforces; a server that still does not enforce CHECK is refused, with
/// no stub left behind.
async fn stub(c: &mut Conn) -> Result<(), String> {
    for _ in 0..2 {
        c.query_drop(POISON_DDL).await.map_err(lost)?;
        c.query_drop(POISON_ROW).await.map_err(lost)?;
        let _ = c
            .query_drop("DELETE FROM busbar16_poison WHERE k = 'probe'")
            .await;
        let probe = c
            .query_drop("INSERT INTO busbar16_poison VALUES ('probe', 'x')")
            .await;
        if check_enforced(probe)? {
            return Ok(());
        }
        c.query_drop(DROP_STUB).await.map_err(lost)?;
    }
    Err(NO_CHECK_ENFORCEMENT.into())
}

/// Drops a stub its CHECK probe got into (it holds no CHECK); never `store_meta`, which the RENAME makes of it.
pub(crate) const DROP_STUB: &str = "DROP TABLE IF EXISTS busbar16_poison";

/// The refusal of a server that accepted the CHECK probe's row.
pub(crate) const NO_CHECK_ENFORCEMENT: &str =
    "CONFIG: this server does not enforce CHECK constraints, so the 1.5.5 stub \
     cannot be made; busbar 1.6 needs MySQL 8.0.16+ or MariaDB 10.2.1+";

/// The CHECK probe's verdict: `true` when the server refused the probe row as a CHECK violation
/// (`ER_CHECK_CONSTRAINT_VIOLATED` 3819 on MySQL, `ER_CONSTRAINT_FAILED` 4025 on MariaDB), `false` when it
/// accepted the row or rejected it as duplicate key 1062 (an existing probe row proves the stub has no CHECK).
///
/// # Errors
/// Any other failure: the connection's, worded by [`lost`].
pub(crate) fn check_enforced(probe: Result<(), Wire>) -> Result<bool, String> {
    match probe {
        Err(Wire::MySql(e)) if e.code == 3819 || e.code == 4025 => Ok(true),
        Err(Wire::MySql(e)) if e.code == 1062 => Ok(false),
        Err(e) => Err(lost(e)),
        Ok(()) => Ok(false),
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
        Err(Wire::MySql(e)) if e.code == 1205 => Err(format!(
            "LIVE_WRITER: a running statement held the 1.5.5 tables for 10 s; stop every 1.5.5 \
             instance. {}",
            stage_tail(Stage::AfterStub)
        )),
        Err(e) => Err(lost(e)),
    }
}

fn missing_count() -> String {
    "UNKNOWN: the server omitted an authoritative count or timestamp; nothing further was written"
        .into()
}

fn authoritative<T>(value: Option<T>) -> Result<T, String> {
    value.ok_or_else(missing_count)
}

fn quote_identifier(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn placeholders(n: usize) -> String {
    let mut out = String::with_capacity(n.saturating_mul(3));
    for i in 0..n {
        if i > 0 {
            out.push_str(", ");
        }
        out.push('?');
    }
    out
}

/// Only the exact names this plugin creates are eligible for quarantine cleanup.
fn orphan_base(name: &str) -> Option<&'static str> {
    let suffix = name.strip_prefix(ORPHAN)?;
    OLD[1..].iter().copied().find(|base| {
        suffix
            .strip_prefix(base)
            .and_then(|s| s.strip_prefix('_'))
            .is_some_and(|stamp| {
                !stamp.is_empty()
                    && stamp.bytes().all(|b| b.is_ascii_digit())
                    && stamp.parse::<u64>().is_ok()
            })
    })
}

fn validate_orphans(names: &[String]) -> Result<(), String> {
    if names
        .iter()
        .any(|n| n.starts_with(ORPHAN) && orphan_base(n).is_none())
    {
        return Err(
            "UNKNOWN: an unrelated table uses the quarantine prefix; nothing further was written"
                .into(),
        );
    }
    Ok(())
}

/// Whether `names` contains any recreated 1.5.5 table or quarantined orphan that requires
/// `quarantine()` even on a later (`Arm::Current`) boot.
pub(crate) fn needs_quarantine(names: &[String]) -> Result<bool, String> {
    validate_orphans(names)?;
    Ok(OLD[1..].iter().any(|t| names.iter().any(|n| n == *t))
        || names.iter().any(|n| orphan_base(n).is_some()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuarantineRoute {
    Imports,
    Fresh,
    Current,
}

/// The recreated-table rule (§A5 mysql): a 1.5.5 open that read `schema_version` before the
/// RENAME may recreate its tables later. Quarantine first (one RENAME each), count second: a
/// seed-only orphan is dropped; one with any other row refuses, every boot, and is kept.
async fn quarantine(c: &mut Conn, route: QuarantineRoute) -> Result<(), String> {
    let now: u64 = c
        .query_first("SELECT UNIX_TIMESTAMP()")
        .await
        .map_err(lost)?
        .ok_or_else(missing_count)?;
    let names = catalog(c).await?;
    validate_orphans(&names)?;
    for t in OLD[1..].iter().filter(|t| names.iter().any(|n| n == *t)) {
        c.query_drop("SET SESSION lock_wait_timeout = 10")
            .await
            .map_err(lost)?;
        let moved = c
            .query_drop(format!(
                "RENAME TABLE {} TO {}",
                quote_identifier(t),
                quote_identifier(&format!("{ORPHAN}{t}_{now}"))
            ))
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
    validate_orphans(&orphans)?;
    orphans.retain(|n| orphan_base(n).is_some());
    // `api_keys` last: the recreated `credentials` and `usage_metering` name it in their
    // foreign keys, so it can be dropped only after them.
    orphans.sort_by_key(|n| orphan_base(n) == Some("api_keys"));
    for orphan in &orphans {
        // Seed only: `store_sequence` empty or exactly (1, 0); every other table empty.
        let seed = if orphan_base(orphan) == Some("store_sequence") {
            "COALESCE(SUM(id = 1 AND revision = 0), 0)"
        } else {
            "0"
        };
        let quoted = quote_identifier(orphan);
        c.query_drop("SET SESSION lock_wait_timeout = 10")
            .await
            .map_err(lost)?;
        let lock_res = c.query_drop(format!("LOCK TABLES {quoted} WRITE")).await;
        let _ = c
            .query_drop("SET SESSION lock_wait_timeout = DEFAULT")
            .await;
        match lock_res {
            Ok(()) => {}
            Err(Wire::MySql(e)) if e.code == 1205 => {
                return Err(format!(
                    "LIVE_WRITER: a running statement held quarantined 1.5.5 table `{orphan}` for \
                     10 s; stop every 1.5.5 instance"
                ))
            }
            Err(e) => return Err(lost(e)),
        }
        let count_res: Result<Option<(u64, u64)>, Wire> = c
            .query_first(format!("SELECT COUNT(*), {seed} FROM {quoted}"))
            .await;
        let (rows, seed) = match count_res {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                let _ = c.query_drop("UNLOCK TABLES").await;
                return Err(missing_count());
            }
            Err(e) => {
                let _ = c.query_drop("UNLOCK TABLES").await;
                return Err(lost(e));
            }
        };
        if rows > seed {
            let _ = c.query_drop("UNLOCK TABLES").await;
            let route_text = match route {
                QuarantineRoute::Imports => {
                    "copy the rows you keep into the saved 1.5.5 table this upgrade imports from \
                     (`busbar155_<table>`), then"
                }
                QuarantineRoute::Fresh => {
                    "export the rows you keep (nothing imports them: this database started empty), then"
                }
                QuarantineRoute::Current => {
                    "export the rows you keep and re-create them through 1.6.0 (nothing imports \
                     them after the marker is written), then"
                }
            };
            return Err(format!(
                "LIVE_WRITER: a client wrote {rows} rows into a 1.5.5 table after the upgrade \
                 renamed it; they are kept in `{orphan}`; stop every 1.5.5 instance, {route_text} \
                 DROP TABLE `{orphan}`, and start 1.6.0 again"
            ));
        }
        let drop_res = c.query_drop(format!("DROP TABLE {quoted}")).await;
        let _ = c.query_drop("UNLOCK TABLES").await;
        drop_res.map_err(lost)?;
    }
    Ok(())
}

/// The native marker's facts: a new dataset identity, this build's format, durable.
fn facts(crypto: &dyn Crypto) -> Result<Vec<u8>, String> {
    let mut ids = [0u8; 48];
    let drawn =
        |ids: &mut [u8; 48]| crypto.random(ids).is_ok() && ids.chunks(16).all(|id| id != [0; 16]);
    if !drawn(&mut ids) {
        return Err("the mysql store could not draw a dataset identity".to_owned());
    }
    let part = |at: usize| -> [u8; 16] {
        let mut out = [0; 16];
        out.copy_from_slice(&ids[at..at + 16]);
        out
    };
    let facts = Facts {
        dataset: part(0),
        atomic_domain: part(16),
        clock_authority: part(32),
        physical_version: schema::PHYSICAL_VERSION,
    };
    facts
        .encode()
        .map(|b| b.to_vec())
        .ok_or_else(|| "the mysql store drew an invalid dataset identity".into())
}

/// One core-kind R0 table read from a 1.5.5 table (§A4): `order` is its primary key (keyset pages; the
/// first `keys` of them are the R0 key cells); `select` begins with the `order` columns, then the R0 value
/// cells in the table's order. Every core-kind key column is integer or `ascii_bin`, so native PK order is used.
struct Spec {
    tag: u8,
    table: &'static str,
    order: &'static str,
    keys: usize,
    select: &'static str,
}

static SPECS: [Spec; 4] = [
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

    /// Whether VERIFY finds this table's rows by their key cells (every key cell an `order` column), in batches.
    fn keyed(&self) -> bool {
        self.keys > 0 && self.keys == self.order_len()
    }
}

/// The 1.5.5 tables copied as legacy rows: every table of [`OLD`] that no core-kind spec reads and that is not the
/// store's bookkeeping (`store_meta`). The store gives none of their columns a meaning.
pub(crate) fn legacy_names() -> impl Iterator<Item = &'static str> {
    OLD[1..]
        .iter()
        .copied()
        .filter(|t| SPECS.iter().all(|s| s.table != *t))
}

/// One legacy table as the server's catalog describes it: its name, its columns in table order and its primary
/// key, each as a quoted identifier, plus collation-aware cursor and lookup parameter expressions.
struct Legacy {
    name: &'static str,
    /// The retired tag the table's records held in 1.5.5 (its `R0_HEAD` role).
    role: u8,
    /// The column names, unquoted, in table order: the 1.5.5 reference names (this store's columns carry them).
    names: Vec<String>,
    key_columns: usize,
    order: String,
    order_cols: Vec<String>,
    cursor_rhs: Vec<String>,
    lookup_rhs: Vec<String>,
    exact: Option<String>,
    select: String,
    /// The SQL sum of one `select` row's byte lengths (the page probe's one column).
    lengths: String,
}

/// The role of each legacy table (DESIGN-REFINE R2): the retired R0 tag its records held in 1.5.5. The store states
/// which of its own tables held which records; what a column means stays core's.
pub(crate) fn role_of(name: &str) -> Option<u8> {
    use busbar_plugin_sdk::typed::store::{R0_KEY, R0_METERING, R0_USAGE};
    [
        ("api_keys", R0_KEY),
        ("usage_windows", R0_USAGE),
        ("usage_metering", R0_METERING),
    ]
    .iter()
    .find(|r| r.0 == name)
    .map(|r| r.1)
}

/// One legacy table's `R0_HEAD`: key = the tag and the TEXT table id; value = the TEXT table id, INT role, INT
/// `pk_cells`, then the name of every cell that follows the table id in each of its rows.
pub(crate) fn head_row(
    name: &str,
    role: u8,
    pk_cells: usize,
    names: &[&str],
) -> (Vec<u8>, Vec<u8>) {
    let mut value = vec![
        Cell::Text(name),
        Cell::Int(i64::from(role)),
        Cell::Int(i64::try_from(pk_cells).unwrap_or(i64::MAX)),
    ];
    value.extend(names.iter().map(|n| Cell::Text(n)));
    (
        cells::key(table::HEAD, &[Cell::Text(name)]),
        cells::value(&value),
    )
}

/// The catalog of every legacy table (`prefix`: `""` before the RENAME, [`SAVED`] after). A table without a
/// primary key has no stable row identity and is refused.
async fn legacy(c: &mut Conn, prefix: &str) -> Result<Vec<Legacy>, String> {
    let mut out = Vec::new();
    for name in legacy_names() {
        let physical = format!("{prefix}{name}").into_bytes();
        let columns: Vec<(String, Option<String>, Option<String>)> = c
            .exec(
                "SELECT COLUMN_NAME, CHARACTER_SET_NAME, COLLATION_NAME FROM information_schema.COLUMNS \
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
                (physical.clone(),),
            )
            .await
            .map_err(lost)?;
        let primary: Vec<String> = c
            .exec(
                "SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = \
                 DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = 'PRIMARY' ORDER BY ORDINAL_POSITION",
                (physical,),
            )
            .await
            .map_err(lost)?;
        if columns.is_empty() || primary.is_empty() {
            return Err(format!(
                "UNKNOWN: the 1.5.5 table `{name}` has no columns or no primary key; nothing was written"
            ));
        }
        let Some(role) = role_of(name) else {
            return Err(format!(
                "UNKNOWN: the 1.5.5 table `{name}` has no legacy role; nothing was written"
            ));
        };
        let names = columns.iter().map(|(col, _, _)| col.clone()).collect();
        out.push(Legacy::with_collations(
            name, role, names, &primary, &columns,
        )?);
    }
    Ok(out)
}

impl Legacy {
    #[cfg(test)]
    fn new(name: &'static str, role: u8, names: Vec<String>, primary: &[String]) -> Self {
        Self::with_collations(name, role, names, primary, &[]).expect("empty collations are valid")
    }

    fn with_collations(
        name: &'static str,
        role: u8,
        names: Vec<String>,
        primary: &[String],
        collations: &[(String, Option<String>, Option<String>)],
    ) -> Result<Self, String> {
        let order_cols: Vec<String> = primary.iter().map(|p| quote_identifier(p)).collect();
        let order = order_cols.join(", ");
        let mut cursor_rhs = Vec::with_capacity(primary.len());
        let mut lookup_rhs = Vec::with_capacity(primary.len());
        let mut exact_exprs = Vec::with_capacity(primary.len());
        let mut needs_exact = false;
        for (p, quoted) in primary.iter().zip(&order_cols) {
            let meta = collations
                .iter()
                .find(|(col, _, _)| col == p)
                .map(|(_, cs, coll)| (cs.as_deref(), coll.as_deref()));
            let (charset, collation) = meta.unwrap_or((None, None));
            let non_binary_text = match (charset, collation) {
                (cs_opt, Some(coll)) if cs_opt != Some("binary") && coll != "binary" => {
                    let cs = cs_opt.or_else(|| coll.split('_').next()).unwrap_or("");
                    if !is_sql_ident(cs) || !is_sql_ident(coll) {
                        return Err(format!(
                            "UNKNOWN: the 1.5.5 table `{name}` has an unrecognized column collation; \
                             nothing was written"
                        ));
                    }
                    Some((cs, coll))
                }
                _ => None,
            };
            if let Some((cs, coll)) = non_binary_text {
                lookup_rhs.push(format!("CONVERT(? USING {cs}) COLLATE {coll}"));
                if !coll.ends_with("_bin") {
                    needs_exact = true;
                    cursor_rhs.push(format!("CONVERT(? USING {cs}) COLLATE {coll}"));
                    exact_exprs.push(format!("CAST(CONVERT({quoted} USING utf8mb4) AS BINARY)"));
                } else {
                    cursor_rhs.push("?".to_owned());
                    exact_exprs.push(quoted.clone());
                }
            } else {
                cursor_rhs.push("?".to_owned());
                lookup_rhs.push("?".to_owned());
                exact_exprs.push(quoted.clone());
            }
        }
        let exact = needs_exact.then(|| exact_exprs.join(", "));
        let columns = names
            .iter()
            .map(|n| quote_identifier(n))
            .collect::<Vec<_>>()
            .join(", ");
        let select = format!("{order}, {columns}");
        let selected: Vec<String> = primary
            .iter()
            .chain(&names)
            .map(|n| quote_identifier(n))
            .collect();
        let lengths = lengths_expr(selected.iter().map(String::as_str));
        Ok(Self {
            name,
            role,
            names,
            key_columns: primary.len(),
            order,
            order_cols,
            cursor_rhs,
            lookup_rhs,
            exact,
            select,
            lengths,
        })
    }

    /// This table's `R0_HEAD` row.
    fn head(&self) -> (Vec<u8>, Vec<u8>) {
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        head_row(self.name, self.role, self.key_columns, &names)
    }

    /// One row's legacy key and value from its `select` values.
    fn encode(&self, values: &[Value]) -> Result<(SecureVec, SecureVec), String> {
        let n = self.key_columns;
        if values.len() != n + self.names.len() {
            return Err(format!(
                "UNKNOWN: a `{}` row has an unexpected column count",
                self.name
            ));
        }
        let cells: Option<Vec<Cell<'_>>> = values.iter().map(cell).collect();
        let Some(cells) = cells else {
            return Err(format!(
                "UNKNOWN: a 1.5.5 `{}` row holds a value the store cannot copy as a cell (an integer above \
                 i64::MAX, text that is not UTF-8, or a type no 1.5.5 table has); fix that row. Nothing was \
                 written",
                self.name
            ));
        };
        let mut key = Vec::with_capacity(1 + n);
        key.push(Cell::Text(self.name));
        key.extend_from_slice(&cells[..n]);
        let mut value = Vec::with_capacity(1 + (cells.len() - n));
        value.push(Cell::Text(self.name));
        value.extend_from_slice(&cells[n..]);
        Ok((
            SecureVec::from(cells::key(table::ROW, &key)),
            SecureVec::from(cells::value(&value)),
        ))
    }
}

/// One value as a cell (binary protocol: integers typed, text as bytes); `None` for one no cell holds exactly (an
/// unsigned integer above `i64::MAX`, text that is not UTF-8, another type).
fn cell(v: &Value) -> Option<Cell<'_>> {
    match v {
        Value::Null => Some(Cell::Null),
        Value::Int(i) => Some(Cell::Int(*i)),
        Value::UInt(u) => i64::try_from(*u).ok().map(Cell::Int),
        Value::Bytes(b) => std::str::from_utf8(b).ok().map(Cell::Text),
        #[cfg(test)]
        Value::Float(_) => None,
    }
}

fn param(cell: Cell<'_>) -> Value {
    match cell {
        Cell::Int(i) => Value::Int(i),
        Cell::Text(t) => Value::Bytes(t.as_bytes().to_vec()),
        Cell::Blob(b) => Value::Bytes(b.to_vec()),
        Cell::Null | Cell::Real(_) => Value::Null,
    }
}

/// The R0 tags SUMMARY counts, 0 (SUMMARY itself) through [`table::LAST`].
pub(crate) const TAG_COUNT: usize = table::LAST as usize + 1;

/// SDK rows own ordinary byte vectors; adopt every byte value into wiping custody on drop.
struct Values(Vec<Value>);
impl Drop for Values {
    fn drop(&mut self) {
        for value in &mut self.0 {
            wipe_value(value);
        }
    }
}

fn row_values(row: Row) -> Result<Values, String> {
    let mut raw = row.unwrap_raw();
    let mut out = Values(Vec::with_capacity(raw.len()));
    for slot in &mut raw {
        if let Some(val) = slot.take() {
            out.0.push(val);
        } else {
            for rest in raw.iter_mut().flatten() {
                wipe_value(rest);
            }
            return Err(
                "UNKNOWN: a source row is missing a column value; nothing further was written"
                    .to_owned(),
            );
        }
    }
    Ok(out)
}

/// One conversion pass: what it emitted per tag and per legacy table, and the digest.
struct Pass<'a> {
    crypto: &'a dyn Crypto,
    write: bool,
    emitted: [u64; TAG_COUNT],
    /// Legacy rows emitted, per legacy table (the order of [`legacy`]).
    per_table: Vec<u64>,
    /// Legacy heads emitted (`R0_HEAD`, one per legacy table).
    heads: u64,
    /// The running source digest: each row folds into it, `SHA-256(previous || len(key) || key || len(value) || value)`.
    digest: SecureVec,
    /// The write pass's IMPORT rows not yet sent (address hash, key, value): one multi-row INSERT carries them.
    pending: Vec<(SecureVec, SecureVec, SecureVec)>,
    /// The rendered bytes of `pending`'s rows in that INSERT, at their worst case ([`PUT_ROW_TEXT`] each beyond
    /// their hex literals).
    pending_bytes: usize,
}

/// The multi-row IMPORT insert: this head, then one `(?, ?, ?, ?)` tuple per row.
const PUT_ROWS: &str =
    "INSERT INTO busbar_v4_records (namespace, address_hash, raw_key, value) VALUES ";
/// One IMPORT row's rendered bytes in [`PUT_ROWS`] beyond the two hex digits per key and value byte: the 16-byte
/// namespace and 32-byte hash literals, the four `X''` quotes, the tuple's parentheses and separators.
const PUT_ROW_TEXT: usize = 2 * (16 + 32) + 4 * 3 + 16;
/// The most statement bytes one multi-row IMPORT insert is filled to (a lone larger row is sent alone, as one
/// row always was); far under the server packet floor the open's posture requires.
const PUT_BYTES: usize = 8 * 1024 * 1024;

struct PageSpec<'a> {
    table_name: &'a str,
    select: &'a str,
    /// The SQL sum of one `select` row's byte lengths, and how many columns `select` names.
    lengths: &'a str,
    columns: usize,
    order_cols: &'a [&'a str],
    cursor_rhs: &'a [&'a str],
    key_count: usize,
    /// For preflighting a 1-key VERIFY lookup against `max_allowed_packet`: `(columns, col_rhs, exact)`.
    lookup: Option<(&'a str, &'a [&'a str], Option<&'a str>)>,
}

/// The most reply bytes one migration page may carry, counted at its worst case from a length probe before any of
/// its rows are fetched. The client refuses a reply over its per-statement limit (`wire`'s `MAX_RESULT_BYTES`) and
/// that refusal ends the connection, so no page may be asked for that could cross it: [`PAGE`] rows that each fit
/// an ordinary native write can together cross it.
const PAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Worst-case reply bytes per stored byte: text converts to the connection's character set, at most four bytes
/// per character of at least one byte.
const PAGE_WIDEN: u64 = 4;
/// Worst-case reply bytes per column beyond its data: a text-protocol length prefix.
const PAGE_COLUMN: u64 = 9;

/// The SQL sum of a row's column byte lengths (NULL counts 0): the page probe's one column. `OCTET_LENGTH` counts
/// bytes on MySQL 8 and on MariaDB in every `sql_mode` (under MariaDB's `ORACLE` mode `LENGTH` counts characters).
fn lengths_expr<'a>(columns: impl Iterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for (i, column) in columns.enumerate() {
        if i > 0 {
            out.push_str(" + ");
        }
        let _ = write!(out, "COALESCE(OCTET_LENGTH({}), 0)", column.trim());
    }
    out
}

/// How many rows of a probed page one fetch takes: the longest prefix whose worst-case reply fits [`PAGE_BYTES`],
/// never fewer than one (a lone row over the budget is fetched alone, when the client can read it). A first row
/// whose stored bytes plus the worst-case length prefix of every column ([`PAGE_COLUMN`]: up to nine bytes each)
/// could cross the client's per-statement limit (counted over row packet payloads) might never be read, and
/// asking for it would end the connection: it is refused unfetched.
fn page_fetch(lengths: &[u64], columns: usize) -> Result<usize, String> {
    let per_row = (columns as u64).saturating_mul(PAGE_COLUMN);
    if let Some(&first) = lengths.first() {
        if first.saturating_add(per_row) > MAX_RESULT_BYTES as u64 {
            return Err(unreadable());
        }
    }
    let mut bytes = 0u64;
    let mut fetch = 0usize;
    for &len in lengths {
        let row = len.saturating_mul(PAGE_WIDEN).saturating_add(per_row);
        bytes = bytes.saturating_add(row);
        if fetch > 0 && bytes > PAGE_BYTES {
            break;
        }
        fetch += 1;
    }
    Ok(fetch)
}

/// A row larger than the client's per-statement reply limit: no statement can read it.
fn unreadable() -> String {
    "UNKNOWN: a 1.5.5 row exceeds the client's per-statement reply limit and cannot be read; fix that \
     row. Nothing was written"
        .to_owned()
}

/// A page's fetch answered another row count than its length probe (one snapshot answers both alike).
fn shifted() -> String {
    "the mysql store's upgrade stopped: a page's rows changed between its length probe and its \
     fetch; every completed step is kept and the next start resumes from it"
        .to_owned()
}

/// Validates a migration table prefix (`""` or [`SAVED`]) and table name (from [`OLD`]).
fn allowed_table(prefix: &str, table: &str) -> Result<(&'static str, &'static str), String> {
    let prefix = match prefix {
        "" => "",
        SAVED => SAVED,
        _ => return Err("invalid migration table prefix".to_owned()),
    };
    let table = OLD
        .iter()
        .copied()
        .find(|&allowed| allowed == table)
        .ok_or_else(|| "invalid migration table name".to_owned())?;
    Ok((prefix, table))
}

/// Validates that a SQL projection or keyset-order fragment contains only safe column/expression
/// tokens (identifiers, balanced backtick-quoted identifiers, parentheses, commas, whitespace,
/// `+`, and ASCII alphanumerics) with no statement terminators, comments, or string literals.
fn validate_sql_fragment(fragment: &str) -> Result<&str, String> {
    if fragment.is_empty() {
        return Err("invalid migration SQL fragment".to_owned());
    }
    let bytes = fragment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'`' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                if bytes[i] == 0 || bytes[i].is_ascii_control() {
                    return Err("invalid migration SQL fragment".to_owned());
                }
                i += 1;
            }
            if !closed {
                return Err("invalid migration SQL fragment".to_owned());
            }
            continue;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'(' | b')' | b',' | b' ' | b'+')) {
            return Err("invalid migration SQL fragment".to_owned());
        }
        i += 1;
    }
    Ok(fragment)
}

fn is_sql_ident(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_cursor_rhs(rhs: &str) -> Result<&str, String> {
    if rhs == "?" {
        return Ok(rhs);
    }
    if let Some(rest) = rhs.strip_prefix("CONVERT(? USING ") {
        if let Some((cs, coll)) = rest.split_once(") COLLATE ") {
            if is_sql_ident(cs) && is_sql_ident(coll) {
                return Ok(rhs);
            }
        }
    }
    Err("invalid migration SQL fragment".to_owned())
}

fn packet_limit_config(limit: usize, preflight: bool) -> String {
    let tail = if preflight {
        "Nothing was written"
    } else {
        "The 1.5.5 tables are already saved as busbar155_*"
    };
    format!(
        "CONFIG: a 1.5.5 row's migration statement exceeds the URL's max_allowed_packet ({limit} \
         bytes); raise or omit max_allowed_packet in the URL. {tail}"
    )
}

fn one_row_insert_len(key_len: usize, value_len: usize) -> usize {
    PUT_ROWS
        .len()
        .saturating_add(116)
        .saturating_add(key_len.saturating_add(value_len).saturating_mul(2))
}

fn expanded_cursor_params(last: &[Value]) -> Params {
    if last.is_empty() {
        return Params::Empty;
    }
    let mut out = Vec::with_capacity(last.len() * 2 - 1);
    for (i, val) in last.iter().enumerate() {
        out.push(val.clone());
        if i + 1 < last.len() {
            out.push(val.clone());
        }
    }
    Params::Positional(out)
}

/// Writes a validated keyset-paginated `SELECT` statement into `query`, expanding multi-column cursors to
/// `a > rhs_0 OR (a = rhs_0 AND b > rhs_1)` so MySQL uses primary-key range access.
fn write_page_query(
    query: &mut String,
    projection: &str,
    prefix: &str,
    table: &str,
    order_cols: &[&str],
    cursor_rhs: Option<&[&str]>,
    limit: usize,
) -> Result<(), String> {
    let (prefix, table) = allowed_table(prefix, table)?;
    let projection = validate_sql_fragment(projection)?;
    if order_cols.is_empty() {
        return Err("invalid migration SQL fragment".to_owned());
    }
    for col in order_cols {
        validate_sql_fragment(col)?;
    }
    query.clear();
    for part in ["SELECT ", projection, " FROM ", prefix, table] {
        query.push_str(part);
    }
    if let Some(rhs) = cursor_rhs {
        if rhs.len() != order_cols.len() {
            return Err("invalid migration SQL fragment".to_owned());
        }
        query.push_str(" WHERE ");
        let k = order_cols.len();
        for (i, (&col, &r)) in order_cols.iter().zip(rhs).enumerate() {
            validate_cursor_rhs(r)?;
            if i + 2 < k {
                let _ = write!(query, "{col} > {r} OR ({col} = {r} AND (");
            } else if i + 2 == k {
                let _ = write!(query, "{col} > {r} OR ({col} = {r} AND ");
            } else {
                let _ = write!(query, "{col} > {r}");
            }
        }
        if k >= 2 {
            for _ in 0..(2 * k - 3) {
                query.push(')');
            }
        }
    }
    query.push_str(" ORDER BY ");
    for (i, col) in order_cols.iter().enumerate() {
        if i > 0 {
            query.push_str(", ");
        }
        query.push_str(col);
    }
    let _ = write!(query, " LIMIT {limit}");
    Ok(())
}

/// Builds a validated `SELECT COUNT(*) FROM <prefix><table>` statement.
fn count_query(prefix: &str, table: &str) -> Result<String, String> {
    let (prefix, table) = allowed_table(prefix, table)?;
    let mut query = String::with_capacity(24 + prefix.len() + table.len());
    query.push_str("SELECT COUNT(*) FROM ");
    query.push_str(prefix);
    query.push_str(table);
    Ok(query)
}

impl Pass<'_> {
    fn new(crypto: &dyn Crypto, write: bool, tables: usize) -> Pass<'_> {
        Pass {
            crypto,
            write,
            emitted: [0; TAG_COUNT],
            per_table: vec![0; tables],
            heads: 0,
            digest: SecureVec::zeroed(32),
            pending: Vec::new(),
            pending_bytes: 0,
        }
    }

    /// Sends the pending IMPORT rows as one multi-row INSERT (nothing when none are pending).
    async fn flush(&mut self, c: &mut Conn) -> Result<(), String> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        let mut sql = String::with_capacity(PUT_ROWS.len() + rows.len() * 14);
        sql.push_str(PUT_ROWS);
        let mut params = Vec::with_capacity(rows.len() * 4);
        for (at, (hash, key, value)) in rows.iter().enumerate() {
            sql.push_str(if at == 0 {
                "(?, ?, ?, ?)"
            } else {
                ", (?, ?, ?, ?)"
            });
            // The bound copies are wiped once the statement is rendered (`sql::render_owned`).
            params.extend([
                Value::Bytes(IMPORT_NS.to_vec()),
                Value::Bytes(hash.as_slice().to_vec()),
                Value::Bytes(key.as_slice().to_vec()),
                Value::Bytes(value.as_slice().to_vec()),
            ]);
        }
        drop(rows);
        c.exec_drop(sql, Params::Positional(params))
            .await
            .map_err(lost)
    }

    async fn emit(&mut self, c: &mut Conn, key: SecureVec, value: SecureVec) -> Result<(), String> {
        #[cfg(test)]
        if self.write && SKIP.with(|s| s.replace(false)) {
            return Ok(());
        }
        if !crate::engine::record_fits(key.len(), value.len()) {
            let suffix = if self.write {
                "nothing further was written"
            } else {
                "nothing was written"
            };
            return Err(format!(
                "UNKNOWN: a 1.5.5 row exceeds the scan reply limit; {suffix}"
            ));
        }
        if let Some(limit) = c.request_limit() {
            if one_row_insert_len(key.len(), value.len()) >= limit {
                return Err(packet_limit_config(limit, !self.write));
            }
        }
        // A head is no record of its own: SUMMARY counts tags 1..=LAST, never heads.
        match self.emitted.get_mut(usize::from(key[0])) {
            Some(n) => *n += 1,
            None => self.heads += 1,
        }
        let total = self
            .digest
            .len()
            .checked_add(16)
            .and_then(|n| n.checked_add(key.len()))
            .and_then(|n| n.checked_add(value.len()))
            .ok_or_else(digest_lost)?;
        let mut row = SecureVec::with_capacity(total).map_err(|_| digest_lost())?;
        row.extend(&self.digest).map_err(|_| digest_lost())?;
        for part in [key.as_slice(), value.as_slice()] {
            row.extend(&(part.len() as u64).to_le_bytes())
                .map_err(|_| digest_lost())?;
            row.extend(part).map_err(|_| digest_lost())?;
        }
        self.digest = self
            .crypto
            .digest(Hash::Sha256, &row)
            .map_err(|_| digest_lost())?;
        if self.write {
            // One multi-row INSERT per batch, not one round trip per row: a batch holds at most a page of rows and
            // [`PUT_BYTES`] (or the client's own statement ceiling) of statement text.
            let hash = import_hash(self.crypto, &key)?;
            let row = key
                .len()
                .saturating_add(value.len())
                .saturating_mul(2)
                .saturating_add(PUT_ROW_TEXT);
            let bound = c
                .request_limit()
                .map_or(PUT_BYTES, |limit| limit.min(PUT_BYTES));
            let text = (1 + PUT_ROWS.len())
                .saturating_add(self.pending_bytes)
                .saturating_add(row);
            if !self.pending.is_empty() && (self.pending.len() >= PAGE || text > bound) {
                self.flush(c).await?;
            }
            self.pending_bytes = self.pending_bytes.saturating_add(row);
            self.pending.push((hash, key, value));
        }
        Ok(())
    }

    async fn paginate<F>(
        &mut self,
        c: &mut Conn,
        prefix: &str,
        spec: PageSpec<'_>,
        mut on_row: F,
    ) -> Result<(), String>
    where
        F: FnMut(&mut Self, &[Value]) -> Result<(SecureVec, SecureVec), String>,
    {
        let mut after: Option<Values> = None;
        let mut seen = BTreeSet::new();
        let mut query = String::new();
        loop {
            let sent = after.take();
            let cursor_rhs = sent.as_ref().map(|_| spec.cursor_rhs);
            let params = || match &sent {
                None => Params::Empty,
                Some(last) => expanded_cursor_params(&last.0),
            };
            // The page's row sizes first: a reply over the client's limit would end the connection.
            write_page_query(
                &mut query,
                spec.lengths,
                prefix,
                spec.table_name,
                spec.order_cols,
                cursor_rhs,
                PAGE,
            )?;
            if !self.write {
                if let Some(limit) = c.request_limit() {
                    let rendered =
                        crate::wire::render_statement(query.as_str(), params()).map_err(lost)?;
                    if rendered.len() >= limit {
                        return Err(packet_limit_config(limit, true));
                    }
                }
            }
            let lengths: Vec<u64> = c.exec(query.as_str(), params()).await.map_err(lost)?;
            let fetch = page_fetch(&lengths, spec.columns)?;
            if fetch == 0 {
                return Ok(());
            }
            let more = fetch < lengths.len() || lengths.len() == PAGE;
            write_page_query(
                &mut query,
                spec.select,
                prefix,
                spec.table_name,
                spec.order_cols,
                cursor_rhs,
                fetch,
            )?;
            if !self.write {
                if let Some(limit) = c.request_limit() {
                    let rendered =
                        crate::wire::render_statement(query.as_str(), params()).map_err(lost)?;
                    if rendered.len() >= limit {
                        return Err(packet_limit_config(limit, true));
                    }
                }
            }
            let rows: Vec<Row> = c.exec(query.as_str(), params()).await.map_err(lost)?;
            let mut rows = RawRows(rows);
            if rows.0.len() != fetch {
                return Err(shifted());
            }
            rows.0.reverse();
            let mut index = 0;
            while let Some(row) = rows.0.pop() {
                let values = row_values(row)?;
                let (key, value) = on_row(self, &values.0)?;
                if !self.write {
                    if let (Some(limit), Some((columns, col_rhs, exact))) =
                        (c.request_limit(), spec.lookup)
                    {
                        let one_key = [&values.0[..spec.key_count]];
                        let (sql, lparams) = lookup_statement(
                            spec.select,
                            spec.table_name,
                            columns,
                            col_rhs,
                            exact,
                            &one_key,
                        )?;
                        let rendered =
                            crate::wire::render_statement(&sql, lparams).map_err(lost)?;
                        if rendered.len() >= limit {
                            return Err(packet_limit_config(limit, true));
                        }
                    }
                }
                if more && index + 1 == fetch {
                    after = Some(next_page_checked(
                        self.crypto,
                        &mut seen,
                        sent.as_ref(),
                        &values.0[..spec.key_count],
                    )?);
                }
                self.emit(c, key, value).await?;
                index += 1;
            }
            if !more {
                return Ok(());
            }
        }
    }

    /// Every row of one core-kind table, in keyset pages.
    async fn table(&mut self, c: &mut Conn, prefix: &str, spec: &Spec) -> Result<(), String> {
        let lengths = lengths_expr(spec.select.split(','));
        let order_cols: Vec<&str> = spec.order.split(',').map(str::trim).collect();
        let key_count = order_cols.len();
        let cursor_rhs = vec!["?"; key_count];
        let lookup = spec
            .keyed()
            .then_some((spec.order, cursor_rhs.as_slice(), None));
        self.paginate(
            c,
            prefix,
            PageSpec {
                table_name: spec.table,
                select: spec.select,
                lengths: &lengths,
                columns: spec.select.split(',').count(),
                order_cols: &order_cols,
                cursor_rhs: &cursor_rhs,
                key_count,
                lookup,
            },
            |_, values| encode(spec, values),
        )
        .await
    }

    /// Every row of one legacy table, in keyset pages by its primary key, cell for cell.
    async fn legacy(
        &mut self,
        c: &mut Conn,
        prefix: &str,
        at: usize,
        table: &Legacy,
    ) -> Result<(), String> {
        let (key, value) = table.head();
        self.emit(c, SecureVec::from(key), SecureVec::from(value))
            .await?;
        let order_cols: Vec<&str> = table.order_cols.iter().map(String::as_str).collect();
        let cursor_rhs: Vec<&str> = table.cursor_rhs.iter().map(String::as_str).collect();
        let lookup_rhs: Vec<&str> = table.lookup_rhs.iter().map(String::as_str).collect();
        self.paginate(
            c,
            prefix,
            PageSpec {
                table_name: table.name,
                select: &table.select,
                lengths: &table.lengths,
                columns: table.key_columns + table.names.len(),
                order_cols: &order_cols,
                cursor_rhs: &cursor_rhs,
                key_count: table.key_columns,
                lookup: Some((&table.order, &lookup_rhs, table.exact.as_deref())),
            },
            |pass, values| {
                pass.per_table[at] += 1;
                table.encode(values)
            },
        )
        .await
    }

    /// Every R0 row of the 1.5.5 tables under `prefix`.
    async fn all(&mut self, c: &mut Conn, prefix: &str, tables: &[Legacy]) -> Result<(), String> {
        for spec in &SPECS {
            self.table(c, prefix, spec).await?;
        }
        for (at, table) in tables.iter().enumerate() {
            self.legacy(c, prefix, at, table).await?;
        }
        self.flush(c).await
    }
}

/// One core-kind table row's R0 key and value.
fn encode(spec: &Spec, values: &[Value]) -> Result<(SecureVec, SecureVec), String> {
    let n = spec.order_len();
    if values.len() != spec.select.split(',').count() {
        return Err(format!(
            "UNKNOWN: a `{}` row has an unexpected column count",
            spec.table
        ));
    }
    let unknown = || {
        // The row's first key column (an id, a sub or a seq; never a secret).
        let id = match values.first() {
            Some(Value::Bytes(b)) => String::from_utf8_lossy(b).escape_debug().to_string(),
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
    Ok((
        SecureVec::from(cells::key(spec.tag, &key_cells)),
        SecureVec::from(cells::value(&value_cells)),
    ))
}

/// The one InnoDB transaction (§A5 resume): leftover IMPORT rows go, every `busbar155_*` row
/// becomes its R0 row, both directions are verified, then SUMMARY and the native marker; COMMIT.
async fn convert(
    c: &mut Conn,
    crypto: &dyn Crypto,
) -> Result<([u64; TAG_COUNT], [u64; TAG_COUNT]), String> {
    let mut tx = c.start_transaction().await.map_err(lost)?;
    tx.exec_drop(
        "DELETE FROM busbar_v4_records WHERE namespace = ?",
        (IMPORT_NS.to_vec(),),
    )
    .await
    .map_err(lost)?;
    let tables = legacy(&mut tx, SAVED).await?;
    let mut pass = Pass::new(crypto, true, tables.len());
    pass.all(&mut tx, SAVED, &tables).await?;
    boundary("rows")?;
    #[cfg(test)]
    if TAMPER.with(|t| t.replace(false)) {
        let _ = tx
            .exec_drop(
                "UPDATE busbar_v4_records SET value = CONCAT(value, X'00') \
                 WHERE namespace = ? LIMIT 1",
                (IMPORT_NS.to_vec(),),
            )
            .await;
    }
    let source = verify(&mut tx, &pass, &tables).await?;
    let digest = std::mem::take(&mut pass.digest);
    let (key, value) = summary_row(&source, &pass.emitted, &digest);
    put_import(&mut tx, crypto, key, value).await?;
    tx.exec_drop(MARK, (facts(crypto)?,)).await.map_err(lost)?;
    boundary("commit")?;
    tx.commit().await.map_err(lost)?;
    Ok((pass.emitted, source))
}

fn summary_row(
    source: &[u64; TAG_COUNT],
    emitted: &[u64; TAG_COUNT],
    digest: &[u8],
) -> (SecureVec, SecureVec) {
    // SUMMARY: the versions, then per tag 1..=LAST `source_rows`, `emitted`, `consumed` (0); the headless cells
    // (none: the store groups nothing), `ignored` (0) and the digest.
    let mut summary = vec![Cell::Int(3), Cell::Int(i64::from(schema::PHYSICAL_VERSION))];
    let int = |v: u64| Cell::Int(i64::try_from(v).unwrap_or(i64::MAX));
    let tags = 1..=usize::from(table::LAST);
    for (&read, &emitted) in source[tags.clone()].iter().zip(&emitted[tags]) {
        summary.extend([int(read), int(emitted), Cell::Int(0)]);
    }
    summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(digest)]);
    let value = SecureVec::from(cells::value(&summary));
    let key = SecureVec::from(cells::key(table::SUMMARY, &[]));
    (key, value)
}

async fn check_source_counts(
    c: &mut Conn,
    prefix: &str,
    pass: &Pass<'_>,
    tables: &[Legacy],
) -> Result<[u64; TAG_COUNT], String> {
    let mut source = [0u64; TAG_COUNT];
    for spec in &SPECS {
        let rows: Option<u64> = c
            .query_first(count_query(prefix, spec.table)?)
            .await
            .map_err(lost)?;
        source[usize::from(spec.tag)] = authoritative(rows)?;
    }
    for (table, &held) in tables.iter().zip(&pass.per_table) {
        let rows: u64 = c
            .query_first(count_query(prefix, table.name)?)
            .await
            .map_err(lost)?
            .ok_or_else(missing_count)?;
        if rows != held {
            return Err(format!(
                "the 1.5.5 table `{}` holds {rows} rows and {held} were copied",
                table.name
            ));
        }
        source[usize::from(table::ROW)] += rows;
    }
    for tag in 1..=usize::from(table::LAST) {
        if pass.emitted[tag] != source[tag] {
            return Err(format!(
                "R0 table {}: the source holds {} rows and {} were converted",
                TAGS[tag], source[tag], pass.emitted[tag]
            ));
        }
    }
    Ok(source)
}

/// VERIFY both ways (§A5): (i) nothing invented, every IMPORT row re-derived from its source row
/// by a keyed point query, byte for byte; (ii) nothing dropped, per tag the rows written equal the
/// source's own count, and per legacy table its legacy rows equal its row count. Returns `source_rows` per tag.
async fn verify(
    c: &mut Conn,
    pass: &Pass<'_>,
    tables: &[Legacy],
) -> Result<[u64; TAG_COUNT], String> {
    let refuse = |what: String| {
        format!("VERIFY: {what}; the upgrade was rolled back, and the next start converts again")
    };
    let source = check_source_counts(c, SAVED, pass, tables)
        .await
        .map_err(|what| wrap_verify_mismatch(what, true))?;
    let mut after: Option<Vec<u8>> = None;
    let mut seen = 0u64;
    loop {
        let filter = if after.is_some() {
            "AND address_hash > ?"
        } else {
            ""
        };
        let params = || {
            let ns = Value::Bytes(IMPORT_NS.to_vec());
            match &after {
                None => Params::Positional(vec![ns]),
                Some(last) => Params::Positional(vec![ns, Value::Bytes(last.clone())]),
            }
        };
        // The page's row sizes first: a reply over the client's limit would end the connection.
        let lengths: Vec<u64> = c
            .exec(
                format!(
                    "SELECT COALESCE(OCTET_LENGTH(address_hash), 0) + \
                     COALESCE(OCTET_LENGTH(raw_key), 0) + COALESCE(OCTET_LENGTH(value), 0) \
                     FROM busbar_v4_records \
                     WHERE namespace = ? {filter} ORDER BY address_hash LIMIT {PAGE}"
                ),
                params(),
            )
            .await
            .map_err(lost)?;
        let fetch = page_fetch(&lengths, 3)?;
        if fetch == 0 {
            break;
        }
        let more = fetch < lengths.len() || lengths.len() == PAGE;
        let page: Vec<(Vec<u8>, SecureBytes, SecureBytes)> = c
            .exec(
                format!(
                    "SELECT address_hash, raw_key, value FROM busbar_v4_records \
                     WHERE namespace = ? {filter} ORDER BY address_hash LIMIT {fetch}"
                ),
                params(),
            )
            .await
            .map_err(lost)?;
        if page.len() != fetch {
            return Err(shifted());
        }
        let page: Vec<_> = page
            .into_iter()
            .map(|(hash, key, value)| (hash, SecureVec::from(key), SecureVec::from(value)))
            .collect();
        // `address_hash > ?` in hash order: a page that does not move forward is never looped on.
        let mut last = after.take();
        for (hash, ..) in &page {
            if last.as_deref().is_some_and(|l| hash.as_slice() <= l) {
                return Err(stalled());
            }
            last = Some(hash.clone());
        }
        let derived = derive_page(c, &page, tables).await?;
        for ((hash, key, value), derived) in page.iter().zip(derived) {
            seen += 1;
            let expected_hash = import_hash(pass.crypto, key)?;
            if hash.as_slice() != expected_hash.as_slice() {
                return Err(refuse(
                    "an IMPORT row's address_hash does not match its key".to_owned(),
                ));
            }
            if derived.as_deref() != Some(value.as_slice()) {
                let tag = usize::from(key.first().copied().unwrap_or(0));
                return Err(refuse(format!(
                    "an IMPORT row of R0 table {} is not what its source row reads",
                    TAGS.get(tag).copied().unwrap_or("?")
                )));
            }
        }
        after = last;
        if !more {
            break;
        }
    }
    if pass.heads != tables.len() as u64 {
        return Err(refuse(format!(
            "{} legacy heads were written for {} legacy tables",
            pass.heads,
            tables.len()
        )));
    }
    let written: u64 = pass.emitted.iter().sum::<u64>() + pass.heads;
    if seen != written {
        return Err(refuse(format!(
            "{seen} IMPORT rows were found and {written} written"
        )));
    }
    Ok(source)
}

/// The R0 value of the source row an IMPORT key names (`None`: no such row).
async fn derive(c: &mut Conn, key: &[u8], tables: &[Legacy]) -> Result<Option<SecureVec>, String> {
    let tag = key.first().copied().unwrap_or(0);
    let primary = cells::decode(key.get(1..).unwrap_or_default()).map_err(|_| {
        "VERIFY: an IMPORT key is malformed; the upgrade was rolled back".to_owned()
    })?;
    if tag == table::HEAD {
        let [Cell::Text(name)] = primary.as_slice() else {
            return Ok(None);
        };
        return Ok(tables
            .iter()
            .find(|t| t.name == *name)
            .map(|t| SecureVec::from(t.head().1)));
    }
    if tag == table::ROW {
        let Some((Cell::Text(name), primary)) = primary.split_first() else {
            return Ok(None);
        };
        let Some(table) = tables.iter().find(|t| t.name == *name) else {
            return Ok(None);
        };
        if primary.len() != table.key_columns {
            return Ok(None);
        }
        let lookup_rhs: Vec<&str> = table.lookup_rhs.iter().map(String::as_str).collect();
        let mut rows = lookup(
            c,
            &table.select,
            table.name,
            &table.order,
            &lookup_rhs,
            table.exact.as_deref(),
            &[primary],
        )
        .await?;
        return match rows.0.pop() {
            Some(row) => {
                let values = row_values(row)?;
                let (_key, val) = table.encode(&values.0)?;
                Ok(Some(val))
            }
            None => Ok(None),
        };
    }
    let Some(spec) = SPECS.iter().find(|s| s.tag == tag) else {
        return Ok(None);
    };
    if primary.len() != spec.keys {
        return Ok(None);
    }
    let n = spec.order_len();
    let (filter, params) = if spec.keys == 0 {
        (String::new(), Params::Empty)
    } else {
        (
            format!(" WHERE ({}) = ({})", spec.order, placeholders(n)),
            Params::Positional(primary.iter().map(|p| param(*p)).collect()),
        )
    };
    let row: Option<Row> = c
        .exec_first(
            format!("SELECT {} FROM {SAVED}{}{filter}", spec.select, spec.table),
            params,
        )
        .await
        .map_err(lost)?;
    match row {
        Some(row) => {
            let values = row_values(row)?;
            let (_key, val) = encode(spec, &values.0)?;
            Ok(Some(val))
        }
        None => Ok(None),
    }
}

/// The R0 value of the source row each IMPORT row of a VERIFY `page` names (`None`: no such row), in page order:
/// one batched source SELECT per keyed table the page names, not one point query per row. A fetched source row
/// re-derives both its IMPORT key and value; it answers the IMPORT row whose key it derives byte for byte. Heads
/// (no query), the unkeyed `store_sequence` row and unknown tags are read as [`derive`] reads them.
async fn derive_page(
    c: &mut Conn,
    page: &[(Vec<u8>, SecureVec, SecureVec)],
    tables: &[Legacy],
) -> Result<Vec<Option<SecureVec>>, String> {
    let mut out: Vec<Option<SecureVec>> = Vec::with_capacity(page.len());
    out.resize_with(page.len(), || None);
    let mut decoded: Vec<(u8, Vec<Cell<'_>>)> = Vec::with_capacity(page.len());
    for (_, key, _) in page {
        let primary = cells::decode(key.get(1..).unwrap_or_default()).map_err(|_| {
            "VERIFY: an IMPORT key is malformed; the upgrade was rolled back".to_owned()
        })?;
        decoded.push((key.first().copied().unwrap_or(0), primary));
    }
    for (at, (tag, _)) in decoded.iter().enumerate() {
        if *tag != table::ROW && !SPECS.iter().any(|s| s.tag == *tag && s.keyed()) {
            out[at] = derive(c, &page[at].1, tables).await?;
        }
    }
    for spec in SPECS.iter().filter(|s| s.keyed()) {
        let members: Vec<usize> = (0..decoded.len())
            .filter(|&at| decoded[at].0 == spec.tag && decoded[at].1.len() == spec.keys)
            .collect();
        let keys: Vec<&[Cell<'_>]> = members.iter().map(|&at| decoded[at].1.as_slice()).collect();
        let col_rhs = vec!["?"; spec.order_len()];
        let mut rows = lookup(
            c,
            spec.select,
            spec.table,
            spec.order,
            &col_rhs,
            None,
            &keys,
        )
        .await?;
        while let Some(row) = rows.0.pop() {
            let values = row_values(row)?;
            let (key, value) = encode(spec, &values.0)?;
            if let Some(&at) = members
                .iter()
                .find(|&&at| page[at].1.as_slice() == key.as_slice())
            {
                out[at] = Some(value);
            }
        }
    }
    for legacy in tables {
        let members: Vec<usize> = (0..decoded.len())
            .filter(|&at| {
                decoded[at].0 == table::ROW
                    && matches!(decoded[at].1.split_first(),
                        Some((Cell::Text(name), primary)) if *name == legacy.name && primary.len() == legacy.key_columns)
            })
            .collect();
        let keys: Vec<&[Cell<'_>]> = members.iter().map(|&at| &decoded[at].1[1..]).collect();
        let col_rhs: Vec<&str> = legacy.lookup_rhs.iter().map(String::as_str).collect();
        let mut rows = lookup(
            c,
            &legacy.select,
            legacy.name,
            &legacy.order,
            &col_rhs,
            legacy.exact.as_deref(),
            &keys,
        )
        .await?;
        while let Some(row) = rows.0.pop() {
            let values = row_values(row)?;
            let (key, value) = legacy.encode(&values.0)?;
            if let Some(&at) = members
                .iter()
                .find(|&&at| page[at].1.as_slice() == key.as_slice())
            {
                out[at] = Some(value);
            }
        }
    }
    Ok(out)
}

struct KeyRows(Vec<Vec<Value>>);
impl Drop for KeyRows {
    fn drop(&mut self) {
        for row in &mut self.0 {
            for value in row {
                wipe_value(value);
            }
        }
    }
}

fn lookup_statement(
    select: &str,
    table: &str,
    columns: &str,
    col_rhs: &[&str],
    exact: Option<&str>,
    keys: &[&[Value]],
) -> Result<(String, Params), String> {
    let width = col_rhs.len();
    if width == 0 || keys.is_empty() {
        return Err("invalid migration lookup".to_owned());
    }
    let (prefix, table) = allowed_table(SAVED, table)?;
    let select = validate_sql_fragment(select)?;
    let columns = validate_sql_fragment(columns)?;
    for &rhs in col_rhs {
        validate_cursor_rhs(rhs)?;
    }
    let tuple = format!("({})", col_rhs.join(", "));
    let tuples = vec![tuple.as_str(); keys.len()].join(", ");
    let mut sql = format!("SELECT {select} FROM {prefix}{table} WHERE ({columns}) IN ({tuples})");
    let mut params: Vec<Value> = keys.iter().flat_map(|key| key.iter().cloned()).collect();
    if let Some(exact) = exact {
        let exact = validate_sql_fragment(exact)?;
        let exact_tuple = format!("({})", placeholders(width));
        let exact_tuples = vec![exact_tuple.as_str(); keys.len()].join(", ");
        let _ = write!(sql, " AND ({exact}) IN ({exact_tuples})");
        params.extend(keys.iter().flat_map(|key| key.iter().cloned()));
    }
    Ok((sql, Params::Positional(params)))
}

/// One batched VERIFY lookup: every `select` row of the saved `table` whose key `columns` are one of `keys`'s
/// tuples (and, when given, whose byte-exact `exact` key expressions are too: a non-binary collation's equality
/// is not byte equality). Splits batches to fit `c.request_limit()`. No keys, no statement.
async fn lookup(
    c: &mut Conn,
    select: &str,
    table: &str,
    columns: &str,
    col_rhs: &[&str],
    exact: Option<&str>,
    keys: &[&[Cell<'_>]],
) -> Result<RawRows, String> {
    if keys.is_empty() {
        return Ok(RawRows(Vec::new()));
    }
    let key_rows = KeyRows(
        keys.iter()
            .map(|key| key.iter().map(|p| param(*p)).collect())
            .collect(),
    );
    let key_refs: Vec<&[Value]> = key_rows.0.iter().map(Vec::as_slice).collect();
    let mut all_rows = RawRows(Vec::new());
    let mut start = 0;
    while start < key_refs.len() {
        let end = match c.request_limit() {
            None => key_refs.len(),
            Some(limit) => {
                let (one_sql, one_params) = lookup_statement(
                    select,
                    table,
                    columns,
                    col_rhs,
                    exact,
                    &key_refs[start..start + 1],
                )?;
                let one_rendered =
                    crate::wire::render_statement(&one_sql, one_params).map_err(lost)?;
                if one_rendered.len() >= limit {
                    return Err(packet_limit_config(limit, false));
                }
                let mut lo = 1usize;
                let mut hi = key_refs.len() - start;
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    let (sql, params) = lookup_statement(
                        select,
                        table,
                        columns,
                        col_rhs,
                        exact,
                        &key_refs[start..start + mid],
                    )?;
                    let rendered = crate::wire::render_statement(&sql, params).map_err(lost)?;
                    if rendered.len() < limit {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                start + lo
            }
        };
        let (sql, params) = lookup_statement(
            select,
            table,
            columns,
            col_rhs,
            exact,
            &key_refs[start..end],
        )?;
        let mut chunk_rows = RawRows(c.exec(sql, params).await.map_err(lost)?);
        all_rows.0.append(&mut chunk_rows.0);
        start = end;
    }
    Ok(all_rows)
}

/// The digest the step folds its rows into could not be computed (the host refused the hash).
fn digest_lost() -> String {
    "the mysql store's upgrade could not compute its source digest; every completed step is kept and \
     the next start resumes from it"
        .to_owned()
}

fn cursor_hash(crypto: &dyn Crypto, values: &[Value]) -> Result<[u8; 32], String> {
    let mut total = 0usize;
    for v in values {
        let part = match v {
            Value::Null => 1usize,
            Value::Int(_) | Value::UInt(_) => 9usize,
            Value::Bytes(b) => 9usize.checked_add(b.len()).ok_or_else(digest_lost)?,
            #[cfg(test)]
            Value::Float(_) => return Err(digest_lost()),
        };
        total = total.checked_add(part).ok_or_else(digest_lost)?;
    }
    let mut buf = SecureVec::with_capacity(total).map_err(|_| digest_lost())?;
    for v in values {
        match v {
            Value::Null => buf.push(0).map_err(|_| digest_lost())?,
            Value::Int(i) => {
                buf.push(1).map_err(|_| digest_lost())?;
                buf.extend(&i.to_le_bytes()).map_err(|_| digest_lost())?;
            }
            Value::UInt(u) => {
                buf.push(2).map_err(|_| digest_lost())?;
                buf.extend(&u.to_le_bytes()).map_err(|_| digest_lost())?;
            }
            Value::Bytes(b) => {
                buf.push(3).map_err(|_| digest_lost())?;
                buf.extend(&(b.len() as u64).to_le_bytes())
                    .map_err(|_| digest_lost())?;
                buf.extend(b).map_err(|_| digest_lost())?;
            }
            #[cfg(test)]
            Value::Float(_) => return Err(digest_lost()),
        }
    }
    let digest = crypto
        .digest(Hash::Sha256, &buf)
        .map_err(|_| digest_lost())?;
    <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| digest_lost())
}

fn next_page_checked(
    crypto: &dyn Crypto,
    seen: &mut BTreeSet<[u8; 32]>,
    sent: Option<&Values>,
    last: &[Value],
) -> Result<Values, String> {
    let next = Values(next_page(sent.map(|v| v.0.as_slice()), last)?);
    let hash = cursor_hash(crypto, &next.0)?;
    if !seen.insert(hash) {
        return Err(stalled());
    }
    Ok(next)
}

/// The next keyset cursor of a full page: its last row's key cells, which must differ from the cursor the page
/// was asked after (a server that ignores the keyset filter answers the same page again and again).
fn next_page(sent: Option<&[Value]>, last: &[Value]) -> Result<Vec<Value>, String> {
    if sent == Some(last) {
        return Err(stalled());
    }
    Ok(last.to_vec())
}

/// The server answered a keyset page that did not move past the last row it gave.
fn stalled() -> String {
    "the mysql store's upgrade stopped: the server answered a page that does not move past the last \
     row it gave; every completed step is kept and the next start resumes from it"
        .to_owned()
}

/// An IMPORT row's address hash: SHA-256 of the namespace then the key, as every record's is.
fn import_hash(crypto: &dyn Crypto, key: &[u8]) -> Result<SecureVec, String> {
    // The key is record data: the concatenation is sized once and wiped on drop.
    let mut address =
        SecureVec::with_capacity(IMPORT_NS.len() + key.len()).map_err(|_| digest_lost())?;
    address.extend(&IMPORT_NS).map_err(|_| digest_lost())?;
    address.extend(key).map_err(|_| digest_lost())?;
    crypto
        .digest(Hash::Sha256, &address)
        .map_err(|_| digest_lost())
}

/// One row under IMPORT, under its [`import_hash`].
async fn put_import(
    c: &mut Conn,
    crypto: &dyn Crypto,
    key: SecureVec,
    value: SecureVec,
) -> Result<(), String> {
    let hash = import_hash(crypto, &key)?;
    c.exec_drop(
        PUT,
        (
            IMPORT_NS.as_slice(),
            hash.as_slice(),
            key.as_slice(),
            value.as_slice(),
        ),
    )
    .await
    .map_err(lost)
}

/// A refusal of the data step as the plugin answer it is (IF §7.2): its word says which. A lost server is a
/// FAILED fact; a live writer is a conflict; only NEWER, UNSUPPORTED, UNKNOWN and VERIFY name a data version
/// this build does not convert; every other word (CONFIG, a missing PERMISSION grant) is the operator's to fix.
pub(crate) fn fail_of(text: String) -> Fail {
    const VERSION_WORDS: [&str; 4] = ["NEWER:", "UNSUPPORTED:", "UNKNOWN:", "VERIFY:"];
    if text.starts_with("the mysql store") {
        Fail::failed_because(failed::F_UNAVAILABLE, text)
    } else if text.starts_with("LIVE_WRITER") {
        Fail::refused_because(refused::R_CONFLICT, text)
    } else if VERSION_WORDS.iter().any(|word| text.starts_with(word)) {
        Fail::refused_because(refused::R_VERSION, text)
    } else {
        Fail::refused_because(refused::R_CONFIG, text)
    }
}

#[cfg(test)]
#[path = "migrate_tests.rs"]
mod tests;
