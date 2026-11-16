// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The server-native identity a store binds every op to (the anchor). Moved unchanged from the
//! deleted 1.5.5 reader (MIGRATE-ON-BOOT §A7 "Deleted, stores"): the bytes, and so every anchor
//! already bound, are the same.

use crate::mysqlwire::Conn;

/// Content-free errors: server messages never escape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Native,
    UnknownFormat,
    Damaged,
    Budget,
}

/// Canonical server-native identity used by archive export and live fence proof.
/// MySQL's UUID and MariaDB's native UID are intentionally different identity kinds.
pub(crate) async fn native_identity(conn: &mut Conn) -> Result<Vec<u8>, Error> {
    let rows: Vec<(String, Option<String>)> =
        match conn.query(crate::mysqlwire::IDENTITY_QUERY).await {
            Ok(rows) => rows,
            Err(error) if crate::mysqlwire::batching_refused(&error) => {
                return native_identity_compat(conn).await;
            }
            Err(_) => return Err(Error::Native),
        };
    match rows.as_slice() {
        [(instance, Some(database))] => identity_bytes("mysql-server-uuid", instance, database),
        [(_, None)] => Err(Error::UnknownFormat),
        _ => Err(Error::UnknownFormat),
    }
}

/// Preserve MariaDB native UID and managed-server SHOW compatibility exactly.
async fn native_identity_compat(conn: &mut Conn) -> Result<Vec<u8>, Error> {
    let uuid: Vec<(String, String)> = conn
        .query("SHOW GLOBAL VARIABLES LIKE 'server_uuid'")
        .await
        .map_err(|_| Error::Native)?;
    let (kind, instance) = match uuid.as_slice() {
        [(name, value)] if name == "server_uuid" && !value.is_empty() && value.len() <= 256 => {
            ("mysql-server-uuid", value.clone())
        }
        [] => {
            let uid: Vec<(String, String)> = conn
                .query("SHOW GLOBAL VARIABLES LIKE 'server_uid'")
                .await
                .map_err(|_| Error::Native)?;
            match uid.as_slice() {
                [(name, value)]
                    if name == "server_uid" && !value.is_empty() && value.len() <= 256 =>
                {
                    ("mariadb-server-uid", value.clone())
                }
                _ => return Err(Error::UnknownFormat),
            }
        }
        _ => return Err(Error::UnknownFormat),
    };
    let database: Option<String> = conn
        .query_first("SELECT DATABASE()")
        .await
        .map_err(|_| Error::Native)?;
    let database = database
        .filter(|name| !name.is_empty() && name.len() <= 256)
        .ok_or(Error::UnknownFormat)?;
    identity_bytes(kind, &instance, &database)
}

fn identity_bytes(kind: &str, instance: &str, database: &str) -> Result<Vec<u8>, Error> {
    if instance.is_empty() || instance.len() > 256 || database.is_empty() || database.len() > 256 {
        return Err(Error::UnknownFormat);
    }
    #[derive(serde::Serialize)]
    struct Identity<'a> {
        format: &'static str,
        kind: &'a str,
        instance: &'a str,
        database: &'a str,
    }
    let bytes = serde_json::to_vec(&Identity {
        format: "mysql-native-identity-v1",
        kind,
        instance,
        database,
    })
    .map_err(|_| Error::Damaged)?;
    if bytes.len() > 1024 {
        return Err(Error::Budget);
    }
    Ok(bytes)
}
