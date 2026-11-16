// SPDX-License-Identifier: Apache-2.0
//! The native tables and their admission. The store's own data step (`crate::migrate`) creates
//! them, idempotently, before the open admits them here.
use crate::mysqlwire::Conn;
use busbar_contract::abi::sdk::store::v4::metadata;
use busbar_contract::persistence::{BackendInfo, Durability, Failure};
use mysql_common::params;

const META: &str = "busbar_v4_meta";
const RECORDS: &str = "busbar_v4_records";
const SLOTS: &str = "busbar_v4_slots";
/// The native tables, created empty and idempotently (MySQL DDL commits on its own): the data
/// step's fresh, migrate and resume arms all run them; the marker row is written last.
pub(crate) const NATIVE_DDL: [&str; 3] = [
    "CREATE TABLE IF NOT EXISTS busbar_v4_meta (k BINARY(1) NOT NULL PRIMARY KEY, facts BINARY(64) NOT NULL, ready BINARY(1) NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS busbar_v4_records (namespace BINARY(16) NOT NULL, address_hash BINARY(32) NOT NULL, raw_key LONGBLOB NOT NULL, value LONGBLOB NOT NULL, PRIMARY KEY(namespace,address_hash)) ENGINE=InnoDB",
    "CREATE TABLE IF NOT EXISTS busbar_v4_slots(writer BINARY(16) NOT NULL, slot INT UNSIGNED NOT NULL, seq BIGINT UNSIGNED NOT NULL, fp BINARY(32) NOT NULL, verdict TINYINT UNSIGNED NOT NULL, observed BIGINT NOT NULL, PRIMARY KEY(writer, slot)) ENGINE=InnoDB",
];
// Physical format 2: records plus per-(writer, slot) rows (STORE-TRANSACTIONS §2.6).
use busbar_contract::abi::sdk::store::v4::slot::{PHYSICAL_VERSION, RECEIPT_ERA_VERSION};

/// Whether a refused dataset's facts name the receipt-era physical format. Read-only.
pub(super) async fn receipt_era(conn: &mut Conn) -> bool {
    let facts: Result<Vec<Vec<u8>>, _> = conn
        .query("SELECT facts FROM busbar_v4_meta WHERE k=X'01' LIMIT 2")
        .await;
    matches!(facts.as_deref(), Ok([facts]) if metadata::decode(facts)
        .is_ok_and(|info| info.physical_version == RECEIPT_ERA_VERSION))
}

pub(super) async fn posture(conn: &mut Conn) -> Result<(), Failure> {
    let (mode, flush, binlog, sync): (String, u64, u64, u64) = conn.query_first(
        "SELECT @@SESSION.sql_mode, @@GLOBAL.innodb_flush_log_at_trx_commit, @@GLOBAL.log_bin, @@GLOBAL.sync_binlog"
    ).await.map_err(|_| Failure::Unavailable)?.ok_or(Failure::Corrupt)?;
    if !mode.split(',').any(|m| m == "STRICT_ALL_TABLES")
        || flush != 1
        || (binlog != 0 && sync != 1)
    {
        return Err(Failure::Refused);
    }
    Ok(())
}

/// The ordinary open, after the data step left a current native store: the server posture, then
/// the native tables and the marker exactly as created.
pub(super) async fn open(conn: &mut Conn) -> Result<BackendInfo, Failure> {
    posture(conn).await?;
    inspect_current(conn).await
}

pub(super) async fn inspect_current(conn: &mut Conn) -> Result<BackendInfo, Failure> {
    for table in [META, RECORDS, SLOTS] {
        verify(conn, table).await?;
    }
    let (info, ready) = inspect_initializing(conn).await?;
    if !ready {
        return Err(Failure::Refused);
    }
    Ok(info)
}

pub(super) async fn inspect_initializing(conn: &mut Conn) -> Result<(BackendInfo, bool), Failure> {
    verify(conn, META).await?;
    let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query("SELECT k,facts,ready FROM busbar_v4_meta LIMIT 2")
        .await
        .map_err(|_| Failure::Unavailable)?;
    let [(key, facts, ready)] = rows.as_slice() else {
        return Err(Failure::Corrupt);
    };
    if key != &[1] || ![vec![0], vec![1]].contains(ready) {
        return Err(Failure::Refused);
    }
    let info = metadata::decode(facts).map_err(|_| Failure::Corrupt)?;
    if info.physical_version != PHYSICAL_VERSION || info.durability != Durability::Local {
        return Err(Failure::Refused);
    }
    Ok((info, ready == &[1]))
}

pub(super) async fn verify(conn: &mut Conn, table: &str) -> Result<(), Failure> {
    let engine: Option<String> = conn.exec_first("SELECT ENGINE FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=:table AND TABLE_TYPE='BASE TABLE'", params! {"table" => table}).await.map_err(|_| Failure::Unavailable)?;
    if engine.as_deref() != Some("InnoDB") {
        return Err(Failure::Refused);
    }
    let constraints:Vec<(String,String)>=conn.exec("SELECT CONSTRAINT_NAME,CONSTRAINT_TYPE FROM information_schema.table_constraints WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=:table",params!{"table"=>table}).await.map_err(|_|Failure::Unavailable)?;
    if constraints != vec![("PRIMARY".into(), "PRIMARY KEY".into())] {
        return Err(Failure::Corrupt);
    }
    let columns: Vec<(String, String, String, String, Option<String>, String)> = conn.exec("SELECT COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE,COLUMN_KEY,COLUMN_DEFAULT,EXTRA FROM information_schema.columns WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=:table ORDER BY ORDINAL_POSITION", params! {"table" => table}).await.map_err(|_| Failure::Unavailable)?;
    let expected = match table {
        META => vec![
            ("k", "binary(1)", "PRI"),
            ("facts", "binary(64)", ""),
            ("ready", "binary(1)", ""),
        ],
        RECORDS => vec![
            ("namespace", "binary(16)", "PRI"),
            ("address_hash", "binary(32)", "PRI"),
            ("raw_key", "longblob", ""),
            ("value", "longblob", ""),
        ],
        SLOTS => vec![
            ("writer", "binary(16)", "PRI"),
            ("slot", "int unsigned", "PRI"),
            ("seq", "bigint unsigned", ""),
            ("fp", "binary(32)", ""),
            ("verdict", "tinyint unsigned", ""),
            ("observed", "bigint", ""),
        ],
        _ => return Err(Failure::Corrupt),
    };
    if columns.len() != expected.len()
        || columns
            .iter()
            .zip(expected)
            .any(|((name, ty, null, key, default, extra), (n, t, k))| {
                name != n
                    || integer_type(ty) != t
                    || null != "NO"
                    || key != k
                    || default.is_some()
                    || !extra.is_empty()
            })
    {
        return Err(Failure::Corrupt);
    }
    let indexes: Vec<(String,u64,u64,String,Option<u64>,String)> = conn.exec("SELECT INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,SUB_PART,INDEX_TYPE FROM information_schema.statistics WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=:table ORDER BY INDEX_NAME,SEQ_IN_INDEX",params!{"table"=>table}).await.map_err(|_|Failure::Unavailable)?;
    let pk = match table {
        META => vec!["k"],
        RECORDS => vec!["namespace", "address_hash"],
        _ => vec!["writer", "slot"],
    };
    if indexes.len() != pk.len()
        || indexes.iter().zip(pk).enumerate().any(
            |(i, ((name, nonunique, seq, col, partial, kind), expected))| {
                name != "PRIMARY"
                    || *nonunique != 0
                    || *seq != i as u64 + 1
                    || col != expected
                    || partial.is_some()
                    || kind != "BTREE"
            },
        )
    {
        return Err(Failure::Corrupt);
    }
    Ok(())
}

/// MySQL before 8.0.19 and MariaDB report integer display widths (`int(10) unsigned`);
/// the width is not part of the type.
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

    #[test]
    fn integer_display_widths_are_not_part_of_the_slot_types() {
        assert_eq!(integer_type("int(10) unsigned"), "int unsigned");
        assert_eq!(integer_type("bigint(20)"), "bigint");
        assert_eq!(integer_type("tinyint unsigned"), "tinyint unsigned");
        assert_eq!(integer_type("binary(16)"), "binary(16)");
    }

    #[test]
    fn receipt_era_refusal_is_explained() {
        assert_eq!(PHYSICAL_VERSION, 2);
        assert_eq!(RECEIPT_ERA_VERSION, 1);
        use busbar_contract::abi::sdk::store::v4::slot::RECEIPT_ERA_REFUSAL;
        assert!(RECEIPT_ERA_REFUSAL.starts_with("pre-release receipt-era dataset"));
    }
}
