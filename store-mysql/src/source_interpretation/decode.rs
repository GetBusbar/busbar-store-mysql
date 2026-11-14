// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! mysql's historical native column/type/unit interpretation.
use busbar_contract::persistence::legacy_row::{Cell, Row};
use busbar_contract::records::{
    AuditRecord, CredentialMeta, MeteringRow, ModelTokens, ScopeRef, SecretForm, UsageLedger,
    VirtualKey, RESERVED_UNITS,
};
use std::collections::BTreeMap;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Profile {
    Released3,
    Dev4,
    Dev5,
    Dev7,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Columns,
    Type,
    Range,
    Invalid,
    Unsupported,
}

/// Credential bytes remain borrowed from the reader's wiping custody. In
/// particular a revoked historical envelope is evidence, not a new live secret.
pub struct Credential<'a> {
    pub meta: CredentialMeta,
    pub envelope: Option<&'a [u8]>,
}

/// One admitted usage fragment with explicit request-counter semantics.
pub struct UsageCell {
    pub bucket: String,
    pub window: u64,
    pub model: String,
    pub sum_requests: bool,
    pub ledger: UsageLedger,
}

pub enum HistoricalRow<'a> {
    Key {
        key: VirtualKey,
        updated_at: Option<u64>,
    },
    Credential(Credential<'a>),
    Denied {
        subject: String,
        reason: String,
        created_at: u64,
    },
    Revision(u64),
    /// Development candidates and old receipts cannot be submitted using a new
    /// execution identity. Preserve the original frame in a separate archive.
    Opaque {
        table: &'static str,
        original: Row<'a>,
    },
    MeteringUnit {
        bucket: u64,
        key_id: String,
        provider: String,
        model: String,
        priced_from_ms: u64,
        key_group_at_use: Option<String>,
        pricing_version: Option<String>,
        unit: String,
        count: i128,
    },
    UsageUnit {
        bucket: String,
        window: u64,
        model: String,
        unit: String,
        count: i128,
    },
    Usage(UsageCell),
    Metering {
        bucket: u64,
        row: MeteringRow,
    },
    /// The original encoded physical row must also be retained as the immutable
    /// preimage. Parsing never recomputes its hash or signs a replacement event.
    Audit(AuditRecord),
    Meta {
        name: &'a [u8],
        value: &'a [u8],
    },
}

const KEYS: &[&str] = &[
    "id",
    "name",
    "key_group",
    "allowed_pools",
    "labels",
    "enabled",
    "generation_hash",
    "created_at",
    "updated_at",
    "expires_at",
    "deleted_at",
    "revision",
];
const CREDENTIALS: &[&str] = &[
    "id",
    "key_id",
    "kind",
    "slot",
    "public_id",
    "secret",
    "secret_form",
    "created_at",
    "updated_at",
    "expires_at",
    "revoked_at",
    "revoke_reason",
    "revision",
];
const USAGE: &[&str] = &[
    "window_start",
    "bucket_id",
    "model",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];
const METERING: &[&str] = &[
    "bucket",
    "key_id",
    "provider",
    "model",
    "key_group_at_use",
    "pricing_version",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];
const AUDIT: &[&str] = &[
    "seq",
    "ts",
    "action",
    "resource",
    "outcome",
    "principal",
    "prev_hash",
    "hash",
];

/// The dev profiles' api_keys columns: KEYS and the identity-provider columns.
const KEYS_DEV: &[&str] = &[
    "id",
    "name",
    "key_group",
    "allowed_pools",
    "labels",
    "enabled",
    "generation_hash",
    "created_at",
    "updated_at",
    "expires_at",
    "deleted_at",
    "revision",
    "allowed_scopes_ext",
    "idp_subject",
    "binding_mode",
    "minted_by",
    "idp_provider",
];
/// The dev profiles' usage_metering columns: METERING and its pricing start.
const METERING_DEV: &[&str] = &[
    "bucket",
    "key_id",
    "provider",
    "model",
    "key_group_at_use",
    "pricing_version",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
    "priced_from_ms",
];
/// The usage_windows columns with the bucket scope: USAGE and `bucket_scope`.
const USAGE_SCOPED: &[&str] = &[
    "window_start",
    "bucket_id",
    "model",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
    "bucket_scope",
];

/// The most cells a historical row this reader interprets may carry (every table it reads has
/// fewer columns).
pub(super) const MAX_CELLS: usize = 32;

/// A historical row's cells, read once into a fixed array (no per-row allocation).
pub(super) struct Cells<'a> {
    cells: [Cell<'a>; MAX_CELLS],
    len: usize,
}
impl<'a> Cells<'a> {
    /// The cells of `row`, or `None` when it carries more than [`MAX_CELLS`].
    pub(super) fn read(row: Row<'a>) -> Option<Self> {
        let len = row.cells().len();
        if len > MAX_CELLS {
            return None;
        }
        let mut cells = [Cell::Null; MAX_CELLS];
        for (slot, cell) in cells.iter_mut().zip(row.cells()) {
            *slot = cell;
        }
        Some(Self { cells, len })
    }
    /// The cell at column `at`.
    pub(super) fn get(&self, at: usize) -> Option<Cell<'a>> {
        self.cells[..self.len].get(at).copied()
    }
}

struct Columns<'a, 'b, C> {
    unsigned: bool,
    decimal: bool,
    names: &'b [C],
    values: Cells<'a>,
}
impl<'a, 'b, C: AsRef<str>> Columns<'a, 'b, C> {
    fn new(unsigned: bool, names: &'b [C], row: Row<'a>, expected: &[&str]) -> Result<Self, Error> {
        if names.len() != expected.len()
            || row.cells().len() != names.len()
            || names.iter().enumerate().any(|(i, n)| {
                !expected.contains(&n.as_ref())
                    || names[..i].iter().any(|m| m.as_ref() == n.as_ref())
            })
        {
            return Err(Error::Columns);
        }
        let values = Cells::read(row).ok_or(Error::Columns)?;
        Ok(Self {
            unsigned,
            decimal: false,
            names,
            values,
        })
    }
    fn cell(&self, name: &str) -> Cell<'a> {
        self.names
            .iter()
            .position(|n| n.as_ref() == name)
            .and_then(|at| self.values.get(at))
            .expect("validated columns")
    }
    fn bytes(&self, name: &str) -> Result<&'a [u8], Error> {
        match self.cell(name) {
            Cell::Text(v) | Cell::Blob(v) => Ok(v),
            _ => Err(Error::Type),
        }
    }
    /// A text column, copied into the text the interpreted record owns.
    fn text(&self, name: &str) -> Result<String, Error> {
        std::str::from_utf8(self.bytes(name)?)
            .map(String::from)
            .map_err(|_| Error::Type)
    }
    fn optional_text(&self, name: &str) -> Result<Option<String>, Error> {
        if self.cell(name) == Cell::Null {
            Ok(None)
        } else {
            self.text(name).map(Some)
        }
    }
    fn uint(&self, name: &str) -> Result<u64, Error> {
        match self.cell(name) {
            Cell::Integer(v) if self.unsigned => Ok(u64::from_le_bytes(v.to_le_bytes())),
            Cell::Integer(v) => v.try_into().map_err(|_| Error::Range),
            Cell::Text(v) if self.decimal => std::str::from_utf8(v)
                .map_err(|_| Error::Type)?
                .parse()
                .map_err(|_| Error::Range),
            _ => Err(Error::Type),
        }
    }
    fn quantity(&self, name: &str) -> Result<i128, Error> {
        let value = match self.cell(name) {
            Cell::Text(v) if self.decimal => std::str::from_utf8(v)
                .map_err(|_| Error::Type)?
                .parse()
                .map_err(|_| Error::Range)?,
            Cell::Integer(_) => i128::from(self.uint(name)?),
            _ => return Err(Error::Type),
        };
        if value < 0 {
            return Err(Error::Range);
        }
        Ok(value)
    }
    fn revision(&self) -> Result<u64, Error> {
        match self.cell("revision") {
            Cell::Integer(v) => u64::try_from(v).map_err(|_| Error::Range),
            _ => Err(Error::Type),
        }
    }
    fn timestamp(&self, name: &str) -> Result<u64, Error> {
        match self.cell(name) {
            Cell::Integer(v) => Ok(u64::from_le_bytes(v.to_le_bytes())),
            _ => Err(Error::Type),
        }
    }
    fn optional_timestamp(&self, name: &str) -> Result<Option<u64>, Error> {
        if self.cell(name) == Cell::Null {
            Ok(None)
        } else {
            self.timestamp(name).map(Some)
        }
    }
    fn boolean(&self, name: &str) -> Result<bool, Error> {
        match self.uint(name)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Invalid),
        }
    }
    fn json<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<T, Error> {
        serde_json::from_slice(self.bytes(name)?).map_err(|_| Error::Invalid)
    }
    fn tokens(&self) -> Result<BTreeMap<String, i128>, Error> {
        let mut values = BTreeMap::new();
        for (column, unit) in [
            "tokens_input",
            "tokens_output",
            "tokens_cache_read",
            "tokens_cache_write",
        ]
        .into_iter()
        .zip(RESERVED_UNITS)
        {
            values.insert(String::from(unit), self.quantity(column)?);
        }
        Ok(values)
    }
}

pub fn decode<'a, C: AsRef<str>>(
    profile: Profile,
    table: &str,
    columns: &[C],
    row: Row<'a>,
) -> Result<HistoricalRow<'a>, Error> {
    let key_table = "api_keys";
    let dev = profile != Profile::Released3;
    let scale = if matches!(profile, Profile::Dev5 | Profile::Dev7) {
        6
    } else {
        0
    };
    if dev
        && matches!(
            table,
            "store_ops" | "store_records" | "plane_records" | "plane_tokens"
        )
    {
        let (table, expected): (&'static str, &[&str]) = match table {
            "store_ops" => ("store_ops", &["op_id", "body", "answer", "recorded_at"]),
            "store_records" => ("store_records", &["schema_id", "rkey", "value"]),
            "plane_tokens" => ("plane_tokens", &["kind", "token", "expires_at"]),

            _ => (
                "plane_records",
                &[
                    "kind", "ident", "seq", "id", "parent", "ts", "terminal", "body",
                ],
            ),
        };
        Columns::new(true, columns, row, expected)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "boot: an archived table is named once, while the upgrade interprets the source"
        )]
        let table: String = table.to_owned();
        return Ok(HistoricalRow::Opaque {
            table,
            original: row,
        });
    }
    if dev && matches!(table, "usage_window_units" | "usage_metering_units") {
        return decode_units(scale, table, columns, row);
    }
    let mut expected = if table == key_table {
        KEYS
    } else {
        match table {
            "credentials" => CREDENTIALS,
            "usage_windows" => USAGE,
            "usage_metering" => METERING,
            "audit_log" => AUDIT,
            "denylist" => &["sub", "reason", "created_at"],
            "store_sequence" => &["id", "revision"],
            "store_meta" => &["k", "v"],
            _ => return Err(Error::Unsupported),
        }
    };
    if dev && table == key_table {
        expected = KEYS_DEV;
    } else if dev && table == "usage_metering" {
        expected = METERING_DEV;
    } else if table == "usage_windows" {
        expected = USAGE_SCOPED;
    }
    let mut c = Columns::new(true, columns, row, expected)?;
    c.decimal = dev;
    if table == key_table {
        let group = c.optional_text("key_group")?;
        let group = group.filter(|g| !g.is_empty());
        let pools: Option<Vec<String>> = if c.cell("allowed_pools") == Cell::Null {
            None
        } else {
            Some(c.json("allowed_pools")?)
        };
        // Each pool becomes a scope.
        let allowed_scopes = pools.map(|pools| {
            let mut scopes = Vec::with_capacity(pools.len());
            for pool in pools {
                scopes.push(ScopeRef::pool(pool));
            }
            scopes
        });
        let mut key = VirtualKey {
            id: c.text("id")?,
            generation_hash: c.text("generation_hash")?,
            name: c.text("name")?,
            allowed_scopes,
            enabled: c.boolean("enabled")?,
            created_at: c.timestamp("created_at")?,
            group,
            labels: c.json("labels")?,
            expires_at: c.optional_timestamp("expires_at")?,
            deleted_at: c.optional_timestamp("deleted_at")?,
            revision: c.revision()?,
            idp_subject: None,
            binding_mode: None,
            minted_by: None,
            idp_provider: None,
        };
        if dev {
            key.idp_subject = c.optional_text("idp_subject")?;
            key.binding_mode = c.optional_text("binding_mode")?;
            key.minted_by = c.optional_text("minted_by")?;
            key.idp_provider = c.optional_text("idp_provider")?;
            let scope_column = "allowed_scopes_ext";
            if c.cell(scope_column) != Cell::Null {
                let pairs: Vec<(String, String)> = c.json(scope_column)?;
                let mut ext = BTreeMap::<String, Vec<String>>::new();
                for (kind, value) in pairs {
                    ext.entry(kind).or_default().push(value);
                }
                let scopes = key.allowed_scopes.get_or_insert_with(Vec::new);
                for (kind, values) in ext {
                    if kind == "pool" {
                        return Err(Error::Invalid);
                    }
                    for value in values {
                        if scopes.iter().any(|s| s.kind == kind && s.value == value) {
                            return Err(Error::Invalid);
                        }
                        scopes.push(ScopeRef {
                            kind: kind.clone(),
                            value,
                        });
                    }
                }
            }
        }
        if key.deleted_at.is_some() && key.enabled
            || key.expires_at.is_some_and(|v| v <= key.created_at)
        {
            return Err(Error::Invalid);
        }
        return Ok(HistoricalRow::Key {
            key,
            updated_at: Some(c.timestamp("updated_at")?),
        });
    }
    Ok(match table {
        "credentials" => {
            let form = match c.bytes("secret_form")? {
                b"none" => SecretForm::None,
                b"recoverable" => SecretForm::Recoverable,
                b"digest" => SecretForm::Digest,
                _ => return Err(Error::Invalid),
            };
            let envelope = if c.cell("secret") == Cell::Null {
                None
            } else {
                Some(c.bytes("secret")?)
            };
            let meta = CredentialMeta {
                id: c.text("id")?,
                key_id: c.text("key_id")?,
                kind: c.text("kind")?,
                slot: c.uint("slot")?.try_into().map_err(|_| Error::Range)?,
                public_id: c.text("public_id")?,
                secret_form: form,
                created_at: c.timestamp("created_at")?,
                updated_at: c.timestamp("updated_at")?,
                expires_at: c.optional_timestamp("expires_at")?,
                revoked_at: c.optional_timestamp("revoked_at")?,
                revoke_reason: c.optional_text("revoke_reason")?,
                revision: c.revision()?,
            };
            if meta.slot > 1
                || (form == SecretForm::None && envelope.is_some())
                || (form != SecretForm::None
                    && envelope.is_none()
                    && !(dev && meta.revoked_at.is_some()))
                || meta.revoke_reason.is_some() && meta.revoked_at.is_none()
                || meta.expires_at.is_some_and(|v| v <= meta.created_at)
            {
                return Err(Error::Invalid);
            }
            HistoricalRow::Credential(Credential { meta, envelope })
        }
        "usage_windows" => {
            let model = c.text("model")?;
            let mut ledger = UsageLedger {
                requests: c.uint("requests")?,
                billable_requests: c.uint("billable_requests")?,
                models: vec![],
            };
            let tokens = c.tokens()?;
            if model.is_empty() {
                if tokens.values().any(|v| *v != 0) {
                    return Err(Error::Invalid);
                }
            } else {
                ledger.models.push(ModelTokens {
                    scale,
                    model: model.clone(),
                    usage_units: tokens,
                });
            }
            ledger.normalize_scale6().map_err(|_| Error::Range)?;
            if c.bytes("bucket_scope")? != b"key" {
                return Err(Error::Unsupported);
            }
            HistoricalRow::Usage(UsageCell {
                sum_requests: true,
                bucket: c.text("bucket_id")?,
                window: c.timestamp("window_start")?,
                model,
                ledger,
            })
        }
        "usage_metering" => {
            let bucket = std::str::from_utf8(c.bytes("bucket")?)
                .map_err(|_| Error::Type)?
                .parse::<u64>()
                .map_err(|_| Error::Invalid)?;
            let mut row = MeteringRow {
                scale,
                key_id: c.text("key_id")?,
                model: c.text("model")?,
                provider: c.text("provider")?,
                tokens_input: c.quantity("tokens_input")?,
                tokens_output: c.quantity("tokens_output")?,
                tokens_cache_read: c.quantity("tokens_cache_read")?,
                tokens_cache_write: c.quantity("tokens_cache_write")?,
                requests: c.uint("requests")?,
                billable_requests: c.uint("billable_requests")?,
                key_group_at_use: c.text("key_group_at_use")?,
                pricing_version: c.text("pricing_version")?,
                priced_from_ms: if dev {
                    c.timestamp("priced_from_ms")?
                } else {
                    0
                },
                usage_units: BTreeMap::new(),
            };
            row.normalize_scale6().map_err(|_| Error::Range)?;
            HistoricalRow::Metering { bucket, row }
        }
        "denylist" => HistoricalRow::Denied {
            subject: c.text("sub")?,
            reason: c.text("reason")?,
            created_at: c.timestamp("created_at")?,
        },
        "store_sequence" => {
            let valid = c.uint("id")? == 1;
            if !valid {
                return Err(Error::Invalid);
            }
            HistoricalRow::Revision(c.revision()?)
        }
        "store_meta" => HistoricalRow::Meta {
            name: c.bytes("k")?,
            value: c.bytes("v")?,
        },
        "audit_log" => HistoricalRow::Audit(AuditRecord {
            seq: c.uint("seq")?,
            ts: c.timestamp("ts")?,
            action: c.text("action")?,
            resource: c.text("resource")?,
            outcome: c.text("outcome")?,
            principal: c.text("principal")?,
            prev_hash: c.text("prev_hash")?,
            hash: c.text("hash")?,
        }),
        _ => return Err(Error::Unsupported),
    })
}

fn decode_units<'a, C: AsRef<str>>(
    scale: u32,
    table: &str,
    columns: &[C],
    row: Row<'a>,
) -> Result<HistoricalRow<'a>, Error> {
    let meter = table == "usage_metering_units";
    let attributed = columns
        .iter()
        .any(|c| matches!(c.as_ref(), "key_group_at_use" | "pricing_version"));
    if attributed && !meter {
        return Err(Error::Columns);
    }
    if !meter && table != "usage_window_units" {
        return Err(Error::Unsupported);
    }
    let mut expected = if meter {
        vec![
            "bucket",
            "key_id",
            "provider",
            "model",
            "priced_from_ms",
            "unit",
            "count",
        ]
    } else {
        vec!["window_start", "bucket_id", "model", "unit", "count"]
    };
    if !meter {
        expected.push("bucket_scope");
    }
    if attributed {
        expected.extend(["key_group_at_use", "pricing_version"]);
    }
    let mut c = Columns::new(true, columns, row, &expected)?;
    c.decimal = true;
    let count = busbar_contract::count::Count::from_stored(c.quantity("count")?, scale)
        .map_err(|_| Error::Range)?
        .micros();
    if meter {
        let bucket = std::str::from_utf8(c.bytes("bucket")?)
            .map_err(|_| Error::Type)?
            .parse()
            .map_err(|_| Error::Invalid)?;
        Ok(HistoricalRow::MeteringUnit {
            bucket,
            key_id: c.text("key_id")?,
            provider: c.text("provider")?,
            model: c.text("model")?,
            priced_from_ms: c.timestamp("priced_from_ms")?,
            key_group_at_use: if attributed {
                Some(c.text("key_group_at_use")?)
            } else {
                None
            },
            pricing_version: if attributed {
                Some(c.text("pricing_version")?)
            } else {
                None
            },
            unit: c.text("unit")?,
            count,
        })
    } else {
        if c.bytes("bucket_scope")? != b"key" {
            return Err(Error::Unsupported);
        }
        Ok(HistoricalRow::UsageUnit {
            bucket: c.text("bucket_id")?,
            window: c.timestamp("window_start")?,
            model: c.text("model")?,
            unit: c.text("unit")?,
            count,
        })
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
mod physical_regressions {
    use super::*;
    use busbar_contract::persistence::legacy_row;
    busbar_contract::own_seal!(Own);
    // Synthetic units; published fixtures do not contain nonempty credentials.
    fn with_row<T>(cells: &[Cell<'_>], f: impl FnOnce(Row<'_>) -> T) -> T {
        let encoded = legacy_row::encode::<Own>(cells, 4096).unwrap();
        f(Row::decode(encoded.expose_own(&Own::here())).unwrap())
    }
    #[test]
    fn synthetic_mysql_preserves_released_sum_across_model_rows() {
        let columns = USAGE
            .iter()
            .copied()
            .chain(["bucket_scope"])
            .collect::<Vec<_>>();
        let cells = [
            Cell::Integer(0),
            Cell::Text(b"bucket"),
            Cell::Text(b"a"),
            Cell::Integer(4),
            Cell::Integer(3),
            Cell::Integer(7),
            Cell::Integer(0),
            Cell::Integer(0),
            Cell::Integer(0),
            Cell::Text(b"key"),
        ];
        with_row(&cells, |row| {
            let HistoricalRow::Usage(first) =
                decode(Profile::Released3, "usage_windows", &columns, row).unwrap()
            else {
                panic!()
            };
            let mut second = cells;
            second[2] = Cell::Text(b"b");
            with_row(&second, |row| {
                let HistoricalRow::Usage(second) =
                    decode(Profile::Released3, "usage_windows", &columns, row).unwrap()
                else {
                    panic!()
                };
                for value in [first, second] {
                    assert!(value.sum_requests);
                    assert_eq!(
                        (
                            value.ledger.requests,
                            value.ledger.billable_requests,
                            value.ledger.total_input()
                        ),
                        (4, 3, 7_000_000)
                    );
                }
            });
        });
    }
}
