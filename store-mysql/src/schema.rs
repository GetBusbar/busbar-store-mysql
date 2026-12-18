// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE TABLES, their marker and their admission (STORE-TRANSACTIONS §2.6, physical_version 3). The
//! store's own data step (`crate::migrate`) creates them, idempotently, before the open admits them here.
//!
//! `busbar_v4_meta` holds the marker: one row whose `facts` are this dataset's identity (dataset,
//! atomic domain, clock authority), its physical version and its durability, written last, in the transaction
//! that completes the data step. `busbar_v4_records` holds the records (the address is hashed to a fixed-size
//! primary key; the raw key rides beside it), `busbar_v4_slots` the per-(writer, slot) rows (G1), and
//! `busbar_v4_locks` one row per namespace: the lock a namespace's readers (shared) and writers (exclusive) take
//! under READ COMMITTED, so there are no gap locks (M1 step 0).

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::typed::store as wire;

use crate::wire::{Conn, Error, Result};

/// `InfoRec.physical_version` of this build's datasets (r39: 3; 4 adds `key_head` scan index on records).
pub(crate) const PHYSICAL_VERSION: u32 = 4;
/// Indexed byte-prefix length stored in `busbar_v4_records.key_head` for order-preserving scans.
pub(crate) const KEY_HEAD_LEN: usize = 512;

pub(crate) fn key_head(key: &[u8]) -> &[u8] {
    &key[..key.len().min(KEY_HEAD_LEN)]
}
/// The receipt-era refusal (`physical_version` 1), the one text every store gives for it.
pub(crate) const RECEIPT_ERA_REFUSAL: &str =
    "pre-release receipt-era dataset; recreate it or re-run the 1.5.5 migration";
/// Any earlier 1.6.0 store format (2: the r7 slot era, without epoch rows).
pub(crate) const PRE_RELEASE_REFUSAL: &str =
    "pre-release dataset from an earlier 1.6.0 store format; recreate it or re-run the 1.5.5 migration";

pub(crate) const META: &str = "busbar_v4_meta";
pub(crate) const RECORDS: &str = "busbar_v4_records";
pub(crate) const SLOTS: &str = "busbar_v4_slots";
pub(crate) const LOCKS: &str = "busbar_v4_locks";
pub(crate) const NATIVE_TABLES: [&str; 4] = [META, RECORDS, SLOTS, LOCKS];

/// The native tables, created empty and idempotently (MySQL DDL commits on its own): the data step's fresh,
/// migrate and resume arms all run them; the marker row is written last.
pub(crate) const NATIVE_DDL: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS busbar_v4_meta (k BINARY(1) NOT NULL PRIMARY KEY, facts BINARY(64) NOT NULL, ready BINARY(1) NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS busbar_v4_records (namespace BINARY(16) NOT NULL, address_hash BINARY(32) NOT NULL, key_head VARBINARY(512) GENERATED ALWAYS AS (LEFT(raw_key, 512)) STORED, raw_key LONGBLOB NOT NULL, value LONGBLOB NOT NULL, PRIMARY KEY(namespace,address_hash), INDEX idx_key_head (namespace,key_head,address_hash)) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS busbar_v4_slots(writer BINARY(16) NOT NULL, slot INT UNSIGNED NOT NULL, seq BIGINT UNSIGNED NOT NULL, fp BINARY(32) NOT NULL, verdict TINYINT UNSIGNED NOT NULL, observed BIGINT NOT NULL, PRIMARY KEY(writer, slot)) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS busbar_v4_locks(ns BINARY(16) NOT NULL PRIMARY KEY) ENGINE=InnoDB",
];

// ---- the marker's facts ----

/// What the marker states about this dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) dataset: [u8; 16],
    pub(crate) atomic_domain: [u8; 16],
    pub(crate) clock_authority: [u8; 16],
    pub(crate) physical_version: u32,
}

/// The fixed size of the encoded facts (the `facts BINARY(64)` column).
const FACTS_SIZE: usize = 64;
const PREFIX: [u8; 8] = [b'B', b'S', b'P', b'4', 1, 0, 0, 0];
/// The durability byte: acknowledged on authoritative local storage (`DUR_LOCAL`).
const DURABLE_LOCAL: u8 = 1;

impl Facts {
    /// `prefix(8) | dataset(16) | atomic_domain(16) | clock_authority(16) | physical_version u32 LE | durability
    /// u8 | 3 zero bytes`. Identities are never all zero (a zero identity reads as absent).
    pub(crate) fn encode(&self) -> Option<[u8; FACTS_SIZE]> {
        if self.dataset == [0; 16]
            || self.atomic_domain == [0; 16]
            || self.clock_authority == [0; 16]
            || self.physical_version == 0
        {
            return None;
        }
        let mut bytes = [0; FACTS_SIZE];
        bytes[..8].copy_from_slice(&PREFIX);
        bytes[8..24].copy_from_slice(&self.dataset);
        bytes[24..40].copy_from_slice(&self.atomic_domain);
        bytes[40..56].copy_from_slice(&self.clock_authority);
        bytes[56..60].copy_from_slice(&self.physical_version.to_le_bytes());
        bytes[60] = DURABLE_LOCAL;
        Some(bytes)
    }

    /// Strict: any other length, prefix, durability or padding is `None`.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Facts> {
        let bytes: &[u8; FACTS_SIZE] = bytes.try_into().ok()?;
        if bytes[..8] != PREFIX || bytes[60] != DURABLE_LOCAL || bytes[61..] != [0; 3] {
            return None;
        }
        let id = |at: usize| -> [u8; 16] {
            let mut out = [0; 16];
            out.copy_from_slice(&bytes[at..at + 16]);
            out
        };
        let facts = Facts {
            dataset: id(8),
            atomic_domain: id(24),
            clock_authority: id(40),
            physical_version: u32::from_le_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]),
        };
        (facts.dataset != [0; 16]
            && facts.atomic_domain != [0; 16]
            && facts.clock_authority != [0; 16]
            && facts.physical_version != 0)
            .then_some(facts)
    }

    /// The `info` answer's record.
    pub(crate) fn info_rec(&self) -> wire::InfoRec {
        wire::InfoRec {
            dataset: self.dataset,
            atomic_domain: self.atomic_domain,
            clock_authority: self.clock_authority,
            physical_version: self.physical_version,
            durability: wire::DUR_LOCAL,
        }
    }
}

fn refuse(text: &'static str) -> Error {
    Error::Verdict(Fail::refused_because(refused::R_CONFIG, text))
}

/// The server posture the store's durability claim rests on (STORE-TRANSACTIONS §2.6 mysql, §8 item 20): strict
/// mode, a durable redo log flush, a synced binlog, and (READ COMMITTED commits) a binlog format InnoDB accepts
/// under it.
pub(crate) async fn posture(conn: &mut Conn) -> Result<()> {
    let (mode, flush, binlog, sync, format, packet): (String, u64, u64, u64, Option<String>, u64) = conn
        .query_first(
            "SELECT @@SESSION.sql_mode, @@GLOBAL.innodb_flush_log_at_trx_commit, @@GLOBAL.log_bin, \
             @@GLOBAL.sync_binlog, @@SESSION.binlog_format, @@SESSION.max_allowed_packet",
        )
        .await?
        .ok_or(Error::Protocol("the server answered no posture row"))?;
    packet_floor(packet)?;
    judge_posture(&mode, flush, binlog, sync, format.as_deref())
}

/// The posture verdict on what `posture` read: the session's `sql_mode`, `innodb_flush_log_at_trx_commit`,
/// `log_bin`, `sync_binlog` and `binlog_format` (`None`: the server names none).
///
/// # Errors
/// REFUSED R_CONFIG: the first requirement the server misses, in fixed words.
pub(crate) fn judge_posture(
    mode: &str,
    flush: u64,
    binlog: u64,
    sync: u64,
    format: Option<&str>,
) -> Result<()> {
    if !mode.split(',').any(|m| m == "STRICT_ALL_TABLES") {
        return Err(refuse(
            "the mysql server is not in a strict sql_mode: busbar sets STRICT_ALL_TABLES per session, \
             so a server that refuses it cannot hold the store",
        ));
    }
    if flush != 1 {
        return Err(refuse(
            "the mysql server does not flush its redo log on every commit: set \
             innodb_flush_log_at_trx_commit=1",
        ));
    }
    if binlog != 0 && sync != 1 {
        return Err(refuse(
            "the mysql server's binary log is not synced on every commit: set sync_binlog=1",
        ));
    }
    if binlog != 0 && format.is_some_and(|f| f.eq_ignore_ascii_case("STATEMENT")) {
        return Err(refuse(
            "the mysql server logs statements (binlog_format=STATEMENT), which InnoDB refuses under READ \
             COMMITTED: use ROW or MIXED",
        ));
    }
    Ok(())
}

/// m2 (designer 1, STORE-ATOMIC-POINTS 21:44) with m3 (designer 1A 22:06, STORE-ATOMIC-K1): `open` refuses a server
/// whose `max_allowed_packet` is below the largest packet a commit of the store's `max_out` (the one commit bound
/// core sizes a commit by) sends, [`crate::engine::commit_packet_floor`]: such a server refuses, for ever, a commit
/// core is entitled to send. Every byte goes out as two hex digits, so that floor is about twice `max_out`.
///
/// # Errors
/// REFUSED R_CONFIG: a `max_allowed_packet` below the floor, naming both numbers.
pub(crate) fn packet_floor(packet: u64) -> Result<()> {
    let max_out = crate::engine::REPLY_BYTES;
    let floor = crate::engine::commit_packet_floor(max_out)?;
    if packet < floor {
        return Err(Error::Verdict(Fail::refused_because(
            refused::R_CONFIG,
            format!(
                "the mysql server's max_allowed_packet {packet} is below {floor}, the largest packet this store \
                 sends (one commit of max_out {max_out} bytes, every byte hex-encoded in its statement): set \
                 max_allowed_packet to at least {floor} on the server"
            ),
        )));
    }
    Ok(())
}

/// Verify every native table's engine, constraints, columns, and primary index match this store's DDL.
pub(crate) async fn inspect_tables(conn: &mut Conn) -> Result<()> {
    for table in NATIVE_TABLES {
        verify(conn, table).await?;
    }
    Ok(())
}

/// The ordinary open, after the data step left a current native store: the native tables and the marker exactly
/// as created.
pub(crate) async fn inspect_current(conn: &mut Conn) -> Result<Facts> {
    inspect_tables(conn).await?;
    let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query("SELECT k,facts,ready FROM busbar_v4_meta LIMIT 2")
        .await?;
    let [(key, facts, ready)] = rows.as_slice() else {
        return Err(refuse(
            "the native marker busbar_v4_meta does not hold exactly one row",
        ));
    };
    if key != &[1] || ready != &[1] {
        return Err(refuse("the native marker busbar_v4_meta is not complete"));
    }
    let facts = Facts::decode(facts)
        .ok_or_else(|| refuse("the native marker busbar_v4_meta cannot be read"))?;
    if facts.physical_version != PHYSICAL_VERSION {
        return Err(refuse(
            "the native marker's physical version is not this build's",
        ));
    }
    Ok(facts)
}

/// One native table is the table this store created, column for column and index for index.
async fn verify(conn: &mut Conn, table: &str) -> Result<()> {
    let engine: Option<String> = conn
        .exec_first(
            "SELECT ENGINE FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND TABLE_TYPE='BASE TABLE'",
            (table,),
        )
        .await?;
    if engine.as_deref() != Some("InnoDB") {
        return Err(refuse("a native table is missing or is not InnoDB"));
    }
    let constraints: Vec<(String, String)> = conn
        .exec(
            "SELECT CONSTRAINT_NAME,CONSTRAINT_TYPE FROM information_schema.table_constraints WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?",
            (table,),
        )
        .await?;
    let bad_constraint = || refuse("a native table carries a constraint this store did not create");
    let [(name, kind)] = constraints.as_slice() else {
        return Err(bad_constraint());
    };
    if name != "PRIMARY" || kind != "PRIMARY KEY" {
        return Err(bad_constraint());
    }
    let columns: Vec<(String, String, String, String, Option<String>, String)> = conn
        .exec(
            "SELECT COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE,COLUMN_KEY,COLUMN_DEFAULT,EXTRA FROM information_schema.columns WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY ORDINAL_POSITION",
            (table,),
        )
        .await?;
    let expected: &[(&str, &str, &str)] = match table {
        META => &[
            ("k", "binary(1)", "PRI"),
            ("facts", "binary(64)", ""),
            ("ready", "binary(1)", ""),
        ],
        RECORDS => &[
            ("namespace", "binary(16)", "PRI"),
            ("address_hash", "binary(32)", "PRI"),
            ("key_head", "varbinary(512)", ""),
            ("raw_key", "longblob", ""),
            ("value", "longblob", ""),
        ],
        SLOTS => &[
            ("writer", "binary(16)", "PRI"),
            ("slot", "int unsigned", "PRI"),
            ("seq", "bigint unsigned", ""),
            ("fp", "binary(32)", ""),
            ("verdict", "tinyint unsigned", ""),
            ("observed", "bigint", ""),
        ],
        LOCKS => &[("ns", "binary(16)", "PRI")],
        _ => return Err(refuse("an unknown native table")),
    };
    if columns.len() != expected.len()
        || columns.iter().zip(expected).any(
            |((name, ty, null, key, default, extra), &(n, t, k))| {
                let null_ok = if table == RECORDS && n == "key_head" {
                    null == "YES"
                } else {
                    null == "NO"
                };
                let default_ok = if table == RECORDS && n == "key_head" {
                    // MariaDB reports literal "NULL" for COLUMN_DEFAULT on nullable generated columns.
                    default.is_none() || default.as_deref() == Some("NULL")
                } else {
                    default.is_none()
                };
                let extra_ok = if table == RECORDS && n == "key_head" {
                    matches!(extra.as_str(), "STORED GENERATED" | "PERSISTENT GENERATED")
                } else {
                    extra.is_empty()
                };
                name != n
                    || integer_type(ty) != t
                    || !null_ok
                    || key != k
                    || !default_ok
                    || !extra_ok
            },
        )
    {
        return Err(refuse(
            "a native table's columns are not the ones this store created",
        ));
    }
    let indexes: Vec<(String, u64, u64, String, Option<u64>, String)> = conn
        .exec(
            "SELECT INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,SUB_PART,INDEX_TYPE FROM information_schema.statistics WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY INDEX_NAME,SEQ_IN_INDEX",
            (table,),
        )
        .await?;
    let expected_indexes: &[(&str, u64, &[&str])] = match table {
        META => &[("PRIMARY", 0, &["k"])],
        RECORDS => &[
            ("PRIMARY", 0, &["namespace", "address_hash"]),
            (
                "idx_key_head",
                1,
                &["namespace", "key_head", "address_hash"],
            ),
        ],
        LOCKS => &[("PRIMARY", 0, &["ns"])],
        _ => &[("PRIMARY", 0, &["writer", "slot"])],
    };
    let expected_rows: usize = expected_indexes.iter().map(|(_, _, cols)| cols.len()).sum();
    if indexes.len() != expected_rows {
        return Err(refuse(
            "a native table's indexes are not the ones this store created",
        ));
    }
    for &(exp_name, exp_nonunique, exp_cols) in expected_indexes {
        let mut matched = indexes
            .iter()
            .filter(|(name, ..)| name == exp_name)
            .enumerate();
        let mut count = 0;
        for (i, (_, nonunique, seq, col, partial, kind)) in &mut matched {
            count += 1;
            let Some(&exp_col) = exp_cols.get(i) else {
                return Err(refuse(
                    "a native table's indexes are not the ones this store created",
                ));
            };
            if *nonunique != exp_nonunique
                || *seq != i as u64 + 1
                || col != exp_col
                || partial.is_some()
                || kind != "BTREE"
            {
                return Err(refuse(
                    "a native table's indexes are not the ones this store created",
                ));
            }
        }
        if count != exp_cols.len() {
            return Err(refuse(
                "a native table's indexes are not the ones this store created",
            ));
        }
    }
    Ok(())
}

/// MySQL before 8.0.19 and MariaDB report integer display widths (`int(10) unsigned`); the width is not part of
/// the type.
fn integer_type(column_type: &str) -> String {
    match (column_type.find('('), column_type.find(')')) {
        (Some(open), Some(close)) if open < close && column_type[..open].ends_with("int") => {
            format!("{}{}", &column_type[..open], &column_type[close + 1..])
        }
        _ => column_type.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// m2 (designer 1, STORE-ATOMIC-POINTS 21:44): `open` refuses a server whose `max_allowed_packet` is below the
    /// store's `max_out` (the one commit bound core sizes a commit by), REFUSED R_CONFIG naming both numbers; the
    /// posture read that `open` runs first calls it on the session's value.
    /// m3 (designer 1A 22:06, STORE-ATOMIC-K1; changed expectation by that ruling): the floor is not `max_out` but the
    /// largest packet a max_out commit sends (`engine::commit_packet_floor`), so a server packet of exactly `max_out`
    /// is refused too, and the refusal names the server's packet and that floor.
    #[test]
    fn a_server_packet_below_max_out_is_refused_naming_both_numbers() {
        let max_out = crate::engine::REPLY_BYTES as u64;
        assert_eq!(max_out, 16 << 20, "the declared max_out");
        assert!(
            packet_floor(max_out).is_err(),
            "a server packet of exactly max_out is refused: a max_out commit's packet is larger"
        );
        let floor =
            crate::engine::commit_packet_floor(crate::engine::REPLY_BYTES).expect("the floor");
        assert_eq!(floor, 33_554_664, "the floor at the default max_out");
        let verdict = match packet_floor(floor - 1) {
            Err(Error::Verdict(fail)) => Some(fail),
            _ => None,
        };
        assert!(
            verdict.is_some(),
            "a server max_allowed_packet one byte under the floor is refused"
        );
        let fail = verdict.expect("asserted above");
        assert_eq!(fail.code(), refused::R_CONFIG);
        assert_eq!(
            fail.text(),
            "the mysql server's max_allowed_packet 33554663 is below 33554664, the largest packet this store sends \
             (one commit of max_out 16777216 bytes, every byte hex-encoded in its statement): set max_allowed_packet \
             to at least 33554664 on the server"
        );
        assert!(
            packet_floor(max_out - 1).is_err(),
            "a server max_allowed_packet one byte under max_out is refused"
        );
        assert!(
            packet_floor(floor).is_ok(),
            "a server packet of the floor opens"
        );
        assert!(packet_floor(64 << 20).is_ok(), "MySQL 8's default opens");
        let posture = include_str!("schema.rs");
        let posture = &posture[posture
            .find("pub(crate) async fn posture")
            .expect("posture")..];
        let posture = &posture[..posture.find("\n}\n").expect("its end")];
        assert!(
            posture.contains("@@SESSION.max_allowed_packet") && posture.contains("packet_floor(packet)?"),
            "open's posture read reads the session's max_allowed_packet and refuses it below max_out"
        );
    }

    #[test]
    fn integer_display_widths_are_not_part_of_the_slot_types() {
        assert_eq!(integer_type("int(10) unsigned"), "int unsigned");
        assert_eq!(integer_type("bigint(20)"), "bigint");
        assert_eq!(integer_type("tinyint unsigned"), "tinyint unsigned");
        assert_eq!(integer_type("binary(16)"), "binary(16)");
    }

    #[test]
    fn the_marker_facts_round_trip_and_are_strict() {
        let facts = Facts {
            dataset: [1; 16],
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: PHYSICAL_VERSION,
        };
        let bytes = facts.encode().unwrap();
        assert_eq!(Facts::decode(&bytes), Some(facts));
        assert_eq!(bytes.len(), 64);
        for at in [0usize, 60, 61, 63] {
            let mut bad = bytes;
            bad[at] ^= 1;
            assert_eq!(Facts::decode(&bad), None, "byte {at}");
        }
        assert_eq!(Facts::decode(&bytes[..63]), None);
        let zero = Facts {
            dataset: [0; 16],
            ..facts
        };
        assert_eq!(zero.encode(), None);
        // A stored marker whose identity or version is zero reads as absent, field by field.
        for (start, end) in [(8usize, 24usize), (24, 40), (40, 56), (56, 60)] {
            let mut zeroed = bytes;
            zeroed[start..end].fill(0);
            assert_eq!(Facts::decode(&zeroed), None, "bytes {start}..{end}");
        }
    }

    #[test]
    fn the_info_record_states_local_durability_and_the_marker_ids() {
        let facts = Facts {
            dataset: [1; 16],
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: 3,
        };
        let rec = facts.info_rec();
        assert_eq!(rec.durability, wire::DUR_LOCAL);
        assert_eq!(
            (
                rec.dataset,
                rec.atomic_domain,
                rec.clock_authority,
                rec.physical_version
            ),
            ([1; 16], [2; 16], [3; 16], 3)
        );
    }

    struct NoopCrypto;
    impl crate::wire::Crypto for NoopCrypto {
        fn digest(
            &self,
            _: busbar_plugin_sdk::host::Hash,
            _: &[u8],
        ) -> Result<busbar_plugin_sdk::secure::SecureVec> {
            Ok(busbar_plugin_sdk::secure::SecureVec::new())
        }
        fn rsa_oaep_sha1(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn random(&self, _: &mut [u8]) -> Result<()> {
            Ok(())
        }
    }

    fn result_set(col_types: &[u8], rows: &[&[Option<&[u8]>]]) -> Vec<u8> {
        use crate::mock_mysql::{text_row, write_result};
        let columns: Vec<(u8, u16)> = col_types.iter().map(|&ty| (ty, 0)).collect();
        let mut out = Vec::new();
        write_result(&mut out, &columns, rows.iter().map(|&row| text_row(row))).unwrap();
        out
    }

    fn valid_table_responses(table: &str) -> [Vec<u8>; 4] {
        let cols: &[(&str, &str, &str)] = match table {
            META => &[
                ("k", "binary(1)", "PRI"),
                ("facts", "binary(64)", ""),
                ("ready", "binary(1)", ""),
            ],
            RECORDS => &[
                ("namespace", "binary(16)", "PRI"),
                ("address_hash", "binary(32)", "PRI"),
                ("key_head", "varbinary(512)", ""),
                ("raw_key", "longblob", ""),
                ("value", "longblob", ""),
            ],
            SLOTS => &[
                ("writer", "binary(16)", "PRI"),
                ("slot", "int unsigned", "PRI"),
                ("seq", "bigint unsigned", ""),
                ("fp", "binary(32)", ""),
                ("verdict", "tinyint unsigned", ""),
                ("observed", "bigint", ""),
            ],
            _ => &[("ns", "binary(16)", "PRI")],
        };
        let pk: &[&str] = match table {
            META => &["k"],
            RECORDS => &["namespace", "address_hash"],
            LOCKS => &["ns"],
            _ => &["writer", "slot"],
        };
        let engine = result_set(&[253], &[&[Some(b"InnoDB")]]);
        let constraints = result_set(&[253, 253], &[&[Some(b"PRIMARY"), Some(b"PRIMARY KEY")]]);
        let col_rows: Vec<[Option<&[u8]>; 6]> = cols
            .iter()
            .map(|(n, t, k)| {
                let nullable: &[u8] = if table == RECORDS && *n == "key_head" {
                    b"YES"
                } else {
                    b"NO"
                };
                let extra: &[u8] = if table == RECORDS && *n == "key_head" {
                    b"STORED GENERATED"
                } else {
                    b""
                };
                [
                    Some(n.as_bytes()),
                    Some(t.as_bytes()),
                    Some(nullable),
                    Some(k.as_bytes()),
                    None,
                    Some(extra),
                ]
            })
            .collect();
        let col_refs: Vec<&[Option<&[u8]>]> = col_rows.iter().map(|r| r.as_slice()).collect();
        let columns = result_set(&[253, 253, 253, 253, 253, 253], &col_refs);
        let mut idx_rows: Vec<[Option<&[u8]>; 6]> = Vec::new();
        let idx_seqs: Vec<String> = (1..=3).map(|i| i.to_string()).collect();
        for (i, col) in pk.iter().enumerate() {
            idx_rows.push([
                Some(b"PRIMARY".as_slice()),
                Some(b"0".as_slice()),
                Some(idx_seqs[i].as_bytes()),
                Some(col.as_bytes()),
                None,
                Some(b"BTREE".as_slice()),
            ]);
        }
        if table == RECORDS {
            for (i, col) in ["namespace", "key_head", "address_hash"].iter().enumerate() {
                idx_rows.push([
                    Some(b"idx_key_head".as_slice()),
                    Some(b"1".as_slice()),
                    Some(idx_seqs[i].as_bytes()),
                    Some(col.as_bytes()),
                    None,
                    Some(b"BTREE".as_slice()),
                ]);
            }
        }
        let idx_refs: Vec<&[Option<&[u8]>]> = idx_rows.iter().map(|r| r.as_slice()).collect();
        let indexes = result_set(&[253, 8, 8, 253, 8, 253], &idx_refs);
        [engine, constraints, columns, indexes]
    }

    fn run_scripted<F, Fut, T>(responses: impl IntoIterator<Item = Vec<u8>>, f: F) -> T
    where
        F: FnOnce(Conn) -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let responses: Vec<Vec<u8>> = responses.into_iter().collect();
        use crate::mock_mysql::{accept, read_packet};
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            for resp in responses {
                if read_packet(&mut socket).is_none() {
                    break;
                }
                let _ = socket.write_all(&resp);
            }
        });
        let opts = crate::opts::Opts::parse(&format!(
            "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
            addr.port()
        ))
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            let conn = Conn::open_socket(&NoopCrypto, &opts, stream).await.unwrap();
            f(conn).await
        });
        server.join().unwrap();
        out
    }

    fn config_err<T>(res: Result<T>) -> String {
        match res {
            Err(Error::Verdict(fail)) => {
                assert_eq!(fail.code(), refused::R_CONFIG);
                fail.text().to_owned()
            }
            Err(other) => panic!("expected CONFIG verdict, got {other:?}"),
            Ok(_) => panic!("expected refusal"),
        }
    }

    #[test]
    fn verify_refuses_tampered_engine_constraints_columns_and_indexes() {
        let non_innodb = [result_set(&[253], &[&[Some(b"MyISAM")]])];
        let text = config_err(run_scripted(non_innodb, |mut c| async move {
            verify(&mut c, LOCKS).await
        }));
        assert!(text.contains("not InnoDB"), "{text}");

        let mut extra_constraint = valid_table_responses(LOCKS);
        extra_constraint[1] = result_set(
            &[253, 253],
            &[
                &[Some(b"PRIMARY"), Some(b"PRIMARY KEY")],
                &[Some(b"uq"), Some(b"UNIQUE")],
            ],
        );
        let text = config_err(run_scripted(extra_constraint, |mut c| async move {
            verify(&mut c, LOCKS).await
        }));
        assert!(text.contains("constraint"), "{text}");

        let mut nullable_col = valid_table_responses(LOCKS);
        nullable_col[2] = result_set(
            &[253, 253, 253, 253, 253, 253],
            &[&[
                Some(b"ns"),
                Some(b"binary(16)"),
                Some(b"YES"),
                Some(b"PRI"),
                None,
                Some(b""),
            ]],
        );
        let text = config_err(run_scripted(nullable_col, |mut c| async move {
            verify(&mut c, LOCKS).await
        }));
        assert!(text.contains("columns"), "{text}");

        let mut bad_idx = valid_table_responses(LOCKS);
        bad_idx[3] = result_set(
            &[253, 8, 8, 253, 8, 253],
            &[&[
                Some(b"PRIMARY"),
                Some(b"0"),
                Some(b"1"),
                Some(b"ns"),
                Some(b"4"),
                Some(b"HASH"),
            ]],
        );
        let text = config_err(run_scripted(bad_idx, |mut c| async move {
            verify(&mut c, LOCKS).await
        }));
        assert!(text.contains("indexes"), "{text}");
    }

    #[test]
    fn inspect_current_admits_valid_marker_and_refuses_tampered_markers() {
        let valid_tables: Vec<Vec<u8>> = NATIVE_TABLES
            .iter()
            .flat_map(|t| valid_table_responses(t))
            .collect();
        let facts = Facts {
            dataset: [1; 16],
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: PHYSICAL_VERSION,
        };
        let encoded = facts.encode().unwrap();

        let mut ok_resps = valid_tables.clone();
        ok_resps.push(result_set(
            &[253, 253, 253],
            &[&[Some(&[1]), Some(&encoded), Some(&[1])]],
        ));
        let got = run_scripted(
            ok_resps,
            |mut c| async move { inspect_current(&mut c).await },
        )
        .unwrap();
        assert_eq!(got, facts);

        let mut empty_meta = valid_tables.clone();
        empty_meta.push(result_set(&[253, 253, 253], &[]));
        let text = config_err(run_scripted(empty_meta, |mut c| async move {
            inspect_current(&mut c).await
        }));
        assert!(text.contains("exactly one row"), "{text}");

        let mut incomplete = valid_tables.clone();
        incomplete.push(result_set(
            &[253, 253, 253],
            &[&[Some(&[1]), Some(&encoded), Some(&[0])]],
        ));
        let text = config_err(run_scripted(incomplete, |mut c| async move {
            inspect_current(&mut c).await
        }));
        assert!(text.contains("not complete"), "{text}");

        let mut corrupt_facts = valid_tables.clone();
        corrupt_facts.push(result_set(
            &[253, 253, 253],
            &[&[Some(&[1]), Some(&[0xff; 64]), Some(&[1])]],
        ));
        let text = config_err(run_scripted(corrupt_facts, |mut c| async move {
            inspect_current(&mut c).await
        }));
        assert!(text.contains("cannot be read"), "{text}");

        let wrong_ver = Facts {
            physical_version: PHYSICAL_VERSION + 1,
            ..facts
        }
        .encode()
        .unwrap();
        let mut bad_ver = valid_tables;
        bad_ver.push(result_set(
            &[253, 253, 253],
            &[&[Some(&[1]), Some(&wrong_ver), Some(&[1])]],
        ));
        let text = config_err(run_scripted(bad_ver, |mut c| async move {
            inspect_current(&mut c).await
        }));
        assert!(text.contains("physical version"), "{text}");
    }
}
