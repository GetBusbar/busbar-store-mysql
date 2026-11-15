// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD MODULE (LINT-RULES LR-167): the out-of-line, rare work the request-path modules need,
//! outside the request-path marker. Refusal and failure text, the once-per-process connect
//! attribute, settings-time decoding, and the owned copies a cache miss or a long-data statement
//! keeps, and the owned fields of a historical row's interpreted record (the one-time legacy
//! upgrade read). Nothing here loops.

use std::fmt;
use std::sync::Arc;

use mysql_common::packets::Column;

/// A failure's words, as the error that reports it keeps them.
#[cold]
pub(crate) fn failure_text(failure: &dyn fmt::Display) -> String {
    failure.to_string()
}

/// `host:port`, as a failed connect names the address.
#[cold]
pub(crate) fn address_text(host: &dyn fmt::Display, port: u16) -> String {
    format!("{host}:{port}")
}

/// Text owned past its source: a server refusal's message kept by the error past its packet, or
/// a field of a historical row's interpreted record (the one-time legacy upgrade read).
#[cold]
pub(crate) fn owned_text(text: &str) -> String {
    text.to_owned()
}

/// The process id, worded once per process for the connect attributes.
#[cold]
pub(crate) fn pid_text() -> String {
    std::process::id().to_string()
}

/// The URL's user or database, percent-decoded into the text the settings keep.
#[cold]
pub(crate) fn percent_decoded(s: &str) -> String {
    percent_encoding::percent_decode(s.as_bytes())
        .decode_utf8_lossy()
        .into_owned()
}

/// A value handed over by ownership (a cached parse's text, a long-data parameter the generic
/// builder takes, a historical row's interpreted field): its one allocation is the value
/// itself, not a staging copy.
#[cold]
pub(crate) fn owned_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes.to_vec()
}

/// A new shared result-set shape (a column-set cache miss).
#[cold]
pub(crate) fn share_columns(columns: &[Column]) -> Arc<[Column]> {
    Arc::from(columns)
}

/// A query's positional text and, for a named query, its parameter names in order.
pub(crate) type ParsedText = (Vec<u8>, Option<Vec<Vec<u8>>>);

/// A query text's parse, owned by the statement cache entry it fills (a parse-cache miss): the
/// positional text, and the named-parameter order of a named query.
#[cold]
pub(crate) fn parse_query(query: &[u8]) -> Option<ParsedText> {
    let p = mysql_common::named_params::ParsedNamedParams::parse(query).ok()?;
    let named = if p.params().is_empty() {
        None
    } else {
        Some(p.params().iter().map(|name| name.to_vec()).collect())
    };
    Some((p.query().to_vec(), named))
}

/// A statement with a lock clause no caller of this store asks for, spelled as the others are.
#[cold]
pub(crate) fn lock_clause(prefix: &str, lock: &str) -> String {
    format!("{prefix} {lock}")
}
