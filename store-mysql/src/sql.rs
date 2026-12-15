// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STATEMENT RENDERING. The store speaks the text protocol (`COM_QUERY`): a statement's `?` and `:name`
//! parameters are replaced by SQL literals before it is sent. Every byte value is a hex literal (`X'..'`), so a
//! parameter is never parsed as SQL text whatever `sql_mode` (`NO_BACKSLASH_ESCAPES`) or character set the
//! session has, and a value can never end its literal early. The rendered text may hold a stored value, so it
//! is wiped when dropped.

use std::io::Write as _;

use busbar_plugin_sdk::secure::{SecureVec, Tail};

use crate::proto::{Params, Value};

/// A statement and its parameters do not fit together (the statement text, never a value).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Mismatch {
    /// Guarded statement storage could not grow.
    Allocation,
    /// The statement has this many `?` and the call gave a different number.
    Positional { wanted: usize, given: usize },
    /// A `:name` the call did not give.
    MissingName(String),
    /// Named parameters for a statement with `?`, or the reverse.
    Mixed,
    /// A value kind with no literal here (dates and times: the store binds none).
    #[cfg(test)]
    Unsupported,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allocation => f.write_str("statement allocation failed"),
            Self::Positional { wanted, given } => {
                write!(
                    f,
                    "statement takes {wanted} parameters but {given} were given"
                )
            }
            Self::MissingName(name) => write!(f, "missing named parameter `{name}`"),
            Self::Mixed => f.write_str("named and positional parameters mixed in one statement"),
            #[cfg(test)]
            Self::Unsupported => f.write_str("a parameter value of an unsupported kind"),
        }
    }
}

/// The bytes a byte value of `len` bytes takes in the statement: `X'`, two hex digits per byte, `'`. Every byte
/// value costs the same, so this is also the worst case.
pub(crate) fn hex_literal_width(len: usize) -> Result<usize, Mismatch> {
    len.checked_mul(2)
        .and_then(|n| n.checked_add(3))
        .ok_or(Mismatch::Allocation)
}

fn value_capacity(value: &Value) -> Result<usize, Mismatch> {
    match value {
        Value::Null => Ok(4),
        Value::Int(_) | Value::UInt(_) => Ok(20),
        Value::Bytes(bytes) => hex_literal_len(bytes),
        #[cfg(test)]
        Value::Float(_) => Err(Mismatch::Unsupported),
    }
}

fn count_unquoted_questions(sql: &str) -> usize {
    let mut quote: Option<char> = None;
    let mut count = 0usize;
    for c in sql.chars() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
        } else if matches!(c, '\'' | '"' | '`') {
            quote = Some(c);
        } else if c == '?' {
            count += 1;
        }
    }
    count
}

fn render_capacity(sql: &str, params: &Params) -> Result<usize, Mismatch> {
    let mut capacity = sql.len();
    if matches!(params, Params::Empty) {
        return Ok(capacity);
    }
    let mut quote: Option<char> = None;
    let mut next = 0usize;
    let mut chars = sql.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '?' => {
                if let Params::Positional(values) = params {
                    if let Some(v) = values.get(next) {
                        capacity = capacity
                            .checked_add(value_capacity(v)?.saturating_sub(1))
                            .ok_or(Mismatch::Allocation)?;
                    }
                }
                next += 1;
            }
            ':' if chars.peek().is_some_and(|(_, n)| is_name(*n)) => {
                let name_start = at + 1;
                let mut end = name_start;
                while let Some((i, n)) = chars.peek().copied() {
                    if !is_name(n) {
                        break;
                    }
                    end = i + n.len_utf8();
                    chars.next();
                }
                if let Params::Named(map) = params {
                    if let Some(v) = map.get(&sql.as_bytes()[name_start..end]) {
                        let placeholder_len = end - at;
                        capacity = capacity
                            .checked_add(value_capacity(v)?.saturating_sub(placeholder_len))
                            .ok_or(Mismatch::Allocation)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(capacity)
}

fn hex_literal_len(bytes: &[u8]) -> Result<usize, Mismatch> {
    hex_literal_width(bytes.len())
}

fn literal(out: &mut SecureVec, value: &Value) -> Result<(), Mismatch> {
    match value {
        Value::Null => out.extend(b"NULL").map_err(|_| Mismatch::Allocation)?,
        Value::Int(i) => write!(out, "{i}").map_err(|_| Mismatch::Allocation)?,
        Value::UInt(u) => write!(out, "{u}").map_err(|_| Mismatch::Allocation)?,
        Value::Bytes(bytes) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let len = hex_literal_len(bytes)?;
            out.read_into(len, Tail::Wipe, |buf| {
                buf[..2].copy_from_slice(b"X'");
                for (pair, &byte) in buf[2..len - 1].as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
                    pair[0] = HEX[usize::from(byte >> 4)];
                    pair[1] = HEX[usize::from(byte & 0x0f)];
                }
                buf[len - 1] = b'\'';
                Ok(len)
            })
            .map_err(|_| Mismatch::Allocation)?
            .map_err(|_| Mismatch::Allocation)?;
        }
        #[cfg(test)]
        Value::Float(_) => return Err(Mismatch::Unsupported),
    }
    Ok(())
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Bindings retain their original allocations until rendering completes; every byte value,
/// including unused bindings and errors, then passes to the SDK's wiping owner.
struct BoundParams(Params);

impl Drop for BoundParams {
    fn drop(&mut self) {
        match &mut self.0 {
            Params::Empty => {}
            Params::Positional(values) => values.iter_mut().for_each(crate::wire::wipe_value),
            Params::Named(values) => values.values_mut().for_each(crate::wire::wipe_value),
        }
    }
}

pub(crate) fn render_owned(sql: &str, params: Params) -> Result<SecureVec, Mismatch> {
    let params = BoundParams(params);
    render(sql, &params.0)
}

/// Replace every `?` and `:name` outside a quoted run with its literal. A quoted run (`'..'`, `".."` or
/// `` `..` ``) is copied whole; a doubled quote closes and reopens it, which this scan reads the same way.
pub(crate) fn render(sql: &str, params: &Params) -> Result<SecureVec, Mismatch> {
    // Leave room for every literal expansion before writing a large key or value.
    let capacity = render_capacity(sql, params)?;
    let mut out = SecureVec::with_capacity(capacity).map_err(|_| Mismatch::Allocation)?;
    let mut quote: Option<char> = None;
    let mut next = 0usize;
    let mut start = 0;
    let mut chars = sql.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
            }
            '?' => {
                out.extend(&sql.as_bytes()[start..at])
                    .map_err(|_| Mismatch::Allocation)?;
                start = at + 1;
                match params {
                    Params::Positional(values) => match values.get(next) {
                        Some(v) => literal(&mut out, v)?,
                        None => {
                            return Err(Mismatch::Positional {
                                wanted: count_unquoted_questions(sql),
                                given: values.len(),
                            })
                        }
                    },
                    Params::Empty => {
                        return Err(Mismatch::Positional {
                            wanted: count_unquoted_questions(sql),
                            given: 0,
                        })
                    }
                    Params::Named(_) => return Err(Mismatch::Mixed),
                }
                next += 1;
            }
            ':' if chars.peek().is_some_and(|(_, n)| is_name(*n)) => {
                out.extend(&sql.as_bytes()[start..at])
                    .map_err(|_| Mismatch::Allocation)?;
                let name_start = at + 1;
                let mut end = name_start;
                while let Some((i, n)) = chars.peek().copied() {
                    if !is_name(n) {
                        break;
                    }
                    end = i + n.len_utf8();
                    chars.next();
                }
                let name = &sql[name_start..end];
                start = end;
                match params {
                    Params::Named(map) => match map.get(name.as_bytes()) {
                        Some(v) => literal(&mut out, v)?,
                        None => return Err(Mismatch::MissingName(name.to_owned())),
                    },
                    Params::Empty => return Err(Mismatch::MissingName(name.to_owned())),
                    Params::Positional(_) => return Err(Mismatch::Mixed),
                }
            }
            _ => {}
        }
    }
    out.extend(&sql.as_bytes()[start..])
        .map_err(|_| Mismatch::Allocation)?;
    if let Params::Positional(values) = params {
        if values.len() != next {
            return Err(Mismatch::Positional {
                wanted: next,
                given: values.len(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(values: Vec<Value>) -> Params {
        Params::Positional(values)
    }

    #[test]
    fn bytes_are_hex_literals_and_quoted_runs_are_left_alone() {
        let sql = "SELECT a FROM t WHERE x = ? AND y = 'what? no:pe' AND z = ? AND w = X'01'";
        let got = render(
            sql,
            &pos(vec![Value::Bytes(vec![0, 0xff, b'\'']), Value::Int(-3)]),
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(got.as_slice()).unwrap(),
            "SELECT a FROM t WHERE x = X'00ff27' AND y = 'what? no:pe' AND z = -3 AND w = X'01'"
        );
    }

    #[test]
    fn an_empty_byte_value_is_an_empty_hex_literal_and_null_is_null() {
        let got = render(
            "VALUES (?, ?, ?)",
            &pos(vec![
                Value::Bytes(vec![]),
                Value::Null,
                Value::UInt(u64::MAX),
            ]),
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(got.as_slice()).unwrap(),
            "VALUES (X'', NULL, 18446744073709551615)"
        );
    }

    #[test]
    fn a_count_mismatch_and_mixed_styles_are_refused() {
        assert_eq!(
            render("SELECT ?", &Params::Empty).unwrap_err(),
            Mismatch::Positional {
                wanted: 1,
                given: 0
            }
        );
        assert_eq!(
            render("SELECT 1", &pos(vec![Value::Int(1)])).unwrap_err(),
            Mismatch::Positional {
                wanted: 0,
                given: 1
            }
        );
        assert_eq!(
            render("SELECT :a", &pos(vec![Value::Int(1)])).unwrap_err(),
            Mismatch::Mixed
        );
    }

    #[test]
    fn a_named_parameter_binds_by_name() {
        let params = Params::from(vec![("ns".to_owned(), Value::Bytes(vec![1, 2]))]);
        let got = render(
            "SELECT :ns, TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',x)",
            &params,
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(got.as_slice()).unwrap(),
            "SELECT X'0102', TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',x)"
        );
    }

    #[test]
    fn positional_underflow_counts_only_unquoted_placeholders() {
        assert_eq!(
            render("SELECT '?', ?", &Params::Empty).unwrap_err(),
            Mismatch::Positional {
                wanted: 1,
                given: 0,
            }
        );
        assert_eq!(
            render("SELECT '?', ?, ?", &pos(vec![Value::Int(1)])).unwrap_err(),
            Mismatch::Positional {
                wanted: 2,
                given: 1,
            }
        );
    }

    #[test]
    fn empty_params_on_named_placeholder_reports_missing_name() {
        assert_eq!(
            render("SELECT :a", &Params::Empty).unwrap_err(),
            Mismatch::MissingName("a".to_owned())
        );
    }

    #[test]
    fn quoted_runs_and_doubled_quotes_are_not_substituted() {
        let params = pos(vec![Value::Int(7), Value::Int(9)]);
        let got = render(
            "SELECT 'it''s ? :a', \"col? \"\"x?\"\"\", `tbl? ``y?``` , ?, ?",
            &params,
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(got.as_slice()).unwrap(),
            "SELECT 'it''s ? :a', \"col? \"\"x?\"\"\", `tbl? ``y?``` , 7, 9"
        );
    }

    #[test]
    fn missing_named_parameter_and_mixed_positional_with_named_are_refused() {
        let named = Params::from(vec![("other".to_owned(), Value::Int(1))]);
        assert_eq!(
            render("SELECT :wanted", &named).unwrap_err(),
            Mismatch::MissingName("wanted".to_owned())
        );
        assert_eq!(render("SELECT ?", &named).unwrap_err(), Mismatch::Mixed);
    }

    #[test]
    fn unsupported_value_and_render_owned_are_handled() {
        assert_eq!(
            render("SELECT ?", &pos(vec![Value::Float(1.0)])).unwrap_err(),
            Mismatch::Unsupported
        );
        let owned = render_owned(
            "SELECT ?, ?",
            pos(vec![Value::Bytes(vec![0x0a, 0xff]), Value::Int(-9)]),
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(owned.as_slice()).unwrap(),
            "SELECT X'0aff', -9"
        );
        let repeated = render_owned(
            "SELECT :a, :a",
            Params::from(vec![("a".to_owned(), Value::Bytes(vec![1, 2]))]),
        )
        .unwrap();
        assert_eq!(
            std::str::from_utf8(repeated.as_slice()).unwrap(),
            "SELECT X'0102', X'0102'"
        );
        assert_eq!(
            render_owned(
                "SELECT ?",
                pos(vec![Value::Bytes(vec![1]), Value::Bytes(vec![2])]),
            )
            .unwrap_err(),
            Mismatch::Positional {
                wanted: 1,
                given: 2,
            }
        );
    }
}
