// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STATEMENT RENDERING. The store speaks the text protocol (`COM_QUERY`): a statement's `?` and `:name`
//! parameters are replaced by SQL literals before it is sent. Every byte value is a hex literal (`X'..'`), so a
//! parameter is never parsed as SQL text whatever `sql_mode` (`NO_BACKSLASH_ESCAPES`) or character set the
//! session has, and a value can never end its literal early. The rendered text may hold a stored value, so it
//! is wiped when dropped.

use std::io::Write as _;

use busbar_plugin_abi::secure::SecureVec;
use mysql_common::params::Params;
use mysql_common::value::Value;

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
            Self::Unsupported => f.write_str("a parameter value of an unsupported kind"),
        }
    }
}

fn literal(out: &mut SecureVec, value: &Value) -> Result<(), Mismatch> {
    match value {
        Value::NULL => out.extend(b"NULL").map_err(|_| Mismatch::Allocation)?,
        Value::Int(i) => write!(out, "{i}").map_err(|_| Mismatch::Allocation)?,
        Value::UInt(u) => write!(out, "{u}").map_err(|_| Mismatch::Allocation)?,
        Value::Bytes(bytes) => {
            out.extend(b"X'").map_err(|_| Mismatch::Allocation)?;
            for b in bytes {
                write!(out, "{b:02x}").map_err(|_| Mismatch::Allocation)?;
            }
            out.push(b'\'').map_err(|_| Mismatch::Allocation)?;
        }
        _ => return Err(Mismatch::Unsupported),
    }
    Ok(())
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Replace every `?` and `:name` outside a quoted run with its literal. A quoted run (`'..'`, `".."` or
/// `` `..` ``) is copied whole; a doubled quote closes and reopens it, which this scan reads the same way.
pub(crate) fn render(sql: &str, params: &Params) -> Result<SecureVec, Mismatch> {
    let mut out = SecureVec::with_capacity(sql.len()).map_err(|_| Mismatch::Allocation)?;
    let mut quote: Option<char> = None;
    let mut next = 0usize;
    let mut used_names = false;
    let mut used_marks = false;
    let mut chars = sql.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if let Some(q) = quote {
            out.extend(c.encode_utf8(&mut [0; 4]).as_bytes())
                .map_err(|_| Mismatch::Allocation)?;
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                out.extend(c.encode_utf8(&mut [0; 4]).as_bytes())
                    .map_err(|_| Mismatch::Allocation)?;
            }
            '?' => {
                used_marks = true;
                match params {
                    Params::Positional(values) => match values.get(next) {
                        Some(v) => literal(&mut out, v)?,
                        None => {
                            return Err(Mismatch::Positional {
                                wanted: sql.matches('?').count(),
                                given: values.len(),
                            })
                        }
                    },
                    Params::Empty => {
                        return Err(Mismatch::Positional {
                            wanted: sql.matches('?').count(),
                            given: 0,
                        })
                    }
                    Params::Named(_) => return Err(Mismatch::Mixed),
                }
                next += 1;
            }
            ':' if chars.peek().is_some_and(|(_, n)| is_name(*n)) => {
                used_names = true;
                let start = at + 1;
                let mut end = start;
                while let Some((i, n)) = chars.peek().copied() {
                    if !is_name(n) {
                        break;
                    }
                    end = i + n.len_utf8();
                    chars.next();
                }
                let name = &sql[start..end];
                match params {
                    Params::Named(map) => match map.get(name.as_bytes()) {
                        Some(v) => literal(&mut out, v)?,
                        None => return Err(Mismatch::MissingName(name.to_owned())),
                    },
                    _ => return Err(Mismatch::Mixed),
                }
            }
            _ => out
                .extend(c.encode_utf8(&mut [0; 4]).as_bytes())
                .map_err(|_| Mismatch::Allocation)?,
        }
    }
    if used_names && used_marks {
        return Err(Mismatch::Mixed);
    }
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
                Value::NULL,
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
}
