// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! First-party sans-IO MySQL/MariaDB wire codec (zero crypto dependencies).
//!
//! Replaces `mysql_common` so the shipped `busbar-store-mysql` plugin pulls no third-party
//! hash/digest crates (`sha1`, `sha2`, `digest`); all authentication scrambles and RSA operations
//! continue to route exclusively through `busbar-plugin-sdk`'s `Host` in [`crate::wire`].

use std::collections::BTreeMap;
use std::ops::{BitAnd, BitOr};

use crate::wire::SecureBytes;

// ---- flags ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CapabilityFlags(u32);

impl CapabilityFlags {
    pub(crate) const CLIENT_LONG_PASSWORD: Self = Self(0x0000_0001);
    pub(crate) const CLIENT_LONG_FLAG: Self = Self(0x0000_0004);
    pub(crate) const CLIENT_CONNECT_WITH_DB: Self = Self(0x0000_0008);
    pub(crate) const CLIENT_PROTOCOL_41: Self = Self(0x0000_0200);
    pub(crate) const CLIENT_SSL: Self = Self(0x0000_0800);
    pub(crate) const CLIENT_TRANSACTIONS: Self = Self(0x0000_2000);
    pub(crate) const CLIENT_SECURE_CONNECTION: Self = Self(0x0000_8000);
    pub(crate) const CLIENT_PLUGIN_AUTH: Self = Self(0x0008_0000);
    pub(crate) const CLIENT_CONNECT_ATTRS: Self = Self(0x0010_0000);

    pub(crate) const fn empty() -> Self {
        Self(0)
    }

    pub(crate) const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits)
    }

    pub(crate) const fn bits(self) -> u32 {
        self.0
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub(crate) fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl BitOr for CapabilityFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for CapabilityFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct StatusFlags(u16);

impl StatusFlags {
    #[cfg(test)]
    pub(crate) const SERVER_STATUS_IN_TRANS: Self = Self(0x0001);
    pub(crate) const SERVER_MORE_RESULTS_EXISTS: Self = Self(0x0008);

    pub(crate) const fn empty() -> Self {
        Self(0)
    }

    pub(crate) const fn from_bits_truncate(bits: u16) -> Self {
        Self(bits)
    }

    #[cfg(test)]
    pub(crate) const fn bits(self) -> u16 {
        self.0
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ColumnFlags(u16);

impl ColumnFlags {
    pub(crate) const UNSIGNED_FLAG: Self = Self(0x0020);

    pub(crate) const fn from_bits_truncate(bits: u16) -> Self {
        Self(bits)
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ColumnType(u8);

impl ColumnType {
    pub(crate) const MYSQL_TYPE_TINY: Self = Self(0x01);
    pub(crate) const MYSQL_TYPE_SHORT: Self = Self(0x02);
    pub(crate) const MYSQL_TYPE_LONG: Self = Self(0x03);
    pub(crate) const MYSQL_TYPE_LONGLONG: Self = Self(0x08);
    pub(crate) const MYSQL_TYPE_INT24: Self = Self(0x09);
    pub(crate) const MYSQL_TYPE_YEAR: Self = Self(0x0d);
    #[cfg(test)]
    pub(crate) const MYSQL_TYPE_VAR_STRING: Self = Self(0xfd);
}

// ---- byte cursor helpers ----

pub(crate) fn parse_lenenc_int(input: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = input.split_first()?;
    match first {
        0..=0xfa => Some((u64::from(first), rest)),
        0xfc => {
            let (b, rest) = rest.split_at_checked(2)?;
            Some((u64::from(u16::from_le_bytes([b[0], b[1]])), rest))
        }
        0xfd => {
            let (b, rest) = rest.split_at_checked(3)?;
            let v = u64::from(b[0]) | (u64::from(b[1]) << 8) | (u64::from(b[2]) << 16);
            Some((v, rest))
        }
        0xfe => {
            let (b, rest) = rest.split_at_checked(8)?;
            Some((
                u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                rest,
            ))
        }
        _ => None,
    }
}

pub(crate) fn parse_lenenc_bytes(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = parse_lenenc_int(input)?;
    let len = usize::try_from(len).ok()?;
    rest.split_at_checked(len)
}

fn take_nul(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = input.iter().position(|&b| b == 0)?;
    Some((&input[..pos], &input[pos + 1..]))
}

// ---- handshake packet ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthPlugin {
    MysqlNativePassword,
    CachingSha2Password,
    Other,
}

pub(crate) struct HandshakePacket<'a> {
    protocol_version: u8,
    server_version: &'a [u8],
    capabilities: CapabilityFlags,
    status_flags: StatusFlags,
    scramble_1: &'a [u8],
    scramble_2: Option<&'a [u8]>,
    auth_plugin_name: Option<&'a [u8]>,
}

impl<'a> HandshakePacket<'a> {
    pub(crate) fn parse(input: &'a [u8]) -> Option<Self> {
        let (&protocol_version, rest) = input.split_first()?;
        let (server_version, rest) = take_nul(rest)?;
        // connection_id (4 bytes)
        let (_, rest) = rest.split_at_checked(4)?;
        // auth-plugin-data-part-1 (8 bytes)
        let (scramble_1, rest) = rest.split_at_checked(8)?;
        // filler (1 byte)
        let (_, rest) = rest.split_first()?;
        // capability_flags_1 (2 bytes)
        let (cap_lo, rest) = rest.split_at_checked(2)?;
        let cap_lo = u16::from_le_bytes([cap_lo[0], cap_lo[1]]);
        if rest.is_empty() {
            return Some(Self {
                protocol_version,
                server_version,
                capabilities: CapabilityFlags::from_bits_truncate(u32::from(cap_lo)),
                status_flags: StatusFlags::empty(),
                scramble_1,
                scramble_2: None,
                auth_plugin_name: None,
            });
        }
        // character_set (1 byte)
        let (_, rest) = rest.split_first()?;
        // status_flags (2 bytes)
        let (st, rest) = rest.split_at_checked(2)?;
        let status_flags = StatusFlags::from_bits_truncate(u16::from_le_bytes([st[0], st[1]]));
        // capability_flags_2 (2 bytes)
        let (cap_hi, rest) = rest.split_at_checked(2)?;
        let cap_hi = u16::from_le_bytes([cap_hi[0], cap_hi[1]]);
        let capabilities =
            CapabilityFlags::from_bits_truncate(u32::from(cap_lo) | (u32::from(cap_hi) << 16));
        // auth_plugin_data_len (1 byte)
        let (&auth_len, rest) = rest.split_first()?;
        // reserved (10 bytes)
        let (_, mut rest) = rest.split_at_checked(10)?;
        let scramble_2 = if capabilities.contains(CapabilityFlags::CLIENT_SECURE_CONNECTION) {
            let need = usize::from(auth_len.saturating_sub(8)).max(13);
            let (raw, next) = rest.split_at_checked(need)?;
            rest = next;
            let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
            Some(trimmed)
        } else {
            None
        };
        let auth_plugin_name =
            if capabilities.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) && !rest.is_empty() {
                let name = match rest.iter().position(|&b| b == 0) {
                    Some(pos) => &rest[..pos],
                    None => rest,
                };
                Some(name)
            } else {
                None
            };
        Some(Self {
            protocol_version,
            server_version,
            capabilities,
            status_flags,
            scramble_1,
            scramble_2,
            auth_plugin_name,
        })
    }

    pub(crate) fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    pub(crate) fn capabilities(&self) -> CapabilityFlags {
        self.capabilities
    }

    pub(crate) fn status_flags(&self) -> StatusFlags {
        self.status_flags
    }

    pub(crate) fn scramble_1_ref(&self) -> &'a [u8] {
        self.scramble_1
    }

    pub(crate) fn scramble_2_ref(&self) -> Option<&'a [u8]> {
        self.scramble_2
    }

    pub(crate) fn server_version_parsed(&self) -> Option<(u16, u16, u16)> {
        let text = std::str::from_utf8(self.server_version).ok()?;
        parse_triple(text)
    }

    pub(crate) fn maria_db_server_version_parsed(&self) -> Option<(u16, u16, u16)> {
        let text = std::str::from_utf8(self.server_version).ok()?;
        if !text.contains("MariaDB") {
            return None;
        }
        // MariaDB 10+ may prepend "5.5.5-" before the real version (e.g. "5.5.5-10.11.6-MariaDB").
        let body = text.strip_prefix("5.5.5-").unwrap_or(text);
        parse_triple(body)
    }

    pub(crate) fn auth_plugin(&self) -> Option<AuthPlugin> {
        let name = self.auth_plugin_name?;
        Some(match name {
            b"caching_sha2_password" => AuthPlugin::CachingSha2Password,
            b"mysql_native_password" => AuthPlugin::MysqlNativePassword,
            _ => AuthPlugin::Other,
        })
    }
}

fn parse_triple(text: &str) -> Option<(u16, u16, u16)> {
    let mut parts = text.split('.');
    let major = take_leading_u16(parts.next()?)?;
    let minor = take_leading_u16(parts.next()?)?;
    let patch = take_leading_u16(parts.next()?)?;
    Some((major, minor, patch))
}

fn take_leading_u16(part: &str) -> Option<u16> {
    let end = part
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(part.len());
    if end == 0 {
        return None;
    }
    part[..end].parse::<u16>().ok()
}

// ---- column definition ----

#[derive(Debug, Clone)]
pub(crate) struct Column {
    column_type: ColumnType,
    flags: ColumnFlags,
}

impl Column {
    #[cfg(test)]
    pub(crate) fn new(column_type: ColumnType) -> Self {
        Self {
            column_type,
            flags: ColumnFlags::from_bits_truncate(0),
        }
    }

    /// Parse a MySQL Protocol::ColumnDefinition41 packet, returning the column and any trailing
    /// unparsed bytes.
    pub(crate) fn parse(mut input: &[u8]) -> Option<(Self, &[u8])> {
        // catalog, schema, table, org_table, name, org_name
        for _ in 0..6 {
            let (_, next) = parse_lenenc_bytes(input)?;
            input = next;
        }
        let (fixed_len, rest) = parse_lenenc_int(input)?;
        if fixed_len != 0x0c {
            return None;
        }
        let (fixed, tail) = rest.split_at_checked(12)?;
        let column_type = ColumnType(fixed[6]);
        let flags = ColumnFlags::from_bits_truncate(u16::from_le_bytes([fixed[7], fixed[8]]));
        Some((Self { column_type, flags }, tail))
    }

    pub(crate) fn column_type(&self) -> ColumnType {
        self.column_type
    }

    pub(crate) fn flags(&self) -> ColumnFlags {
        self.flags
    }
}

// ---- values, params, rows ----

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bytes(Vec<u8>),
    Int(i64),
    UInt(u64),
    #[cfg(test)]
    Float(f32),
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8]> for Value {
    fn from(v: &[u8]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl<const N: usize> From<&[u8; N]> for Value {
    fn from(v: &[u8; N]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::Bytes(v.into_bytes())
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::Bytes(v.as_bytes().to_vec())
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Self::UInt(v)
    }
}

impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Self::UInt(u64::from(v))
    }
}

impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<u8> for Value {
    fn from(v: u8) -> Self {
        Self::UInt(u64::from(v))
    }
}

impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Self::UInt(v as u64)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Params {
    Empty,
    Positional(Vec<Value>),
    Named(BTreeMap<Vec<u8>, Value>),
}

impl From<()> for Params {
    fn from((): ()) -> Self {
        Self::Empty
    }
}

impl From<Vec<(String, Value)>> for Params {
    fn from(pairs: Vec<(String, Value)>) -> Self {
        let map = pairs
            .into_iter()
            .map(|(k, v)| (k.into_bytes(), v))
            .collect();
        Self::Named(map)
    }
}

macro_rules! impl_tuple_params {
    ($(($($T:ident : $idx:tt),+)),+ $(,)?) => {
        $(
            impl<$($T: Into<Value>),+> From<($($T,)+)> for Params {
                fn from(t: ($($T,)+)) -> Self {
                    Self::Positional(vec![$(t.$idx.into()),+])
                }
            }
        )+
    };
}

impl_tuple_params!(
    (T0: 0),
    (T0: 0, T1: 1),
    (T0: 0, T1: 1, T2: 2),
    (T0: 0, T1: 1, T2: 2, T3: 3),
    (T0: 0, T1: 1, T2: 2, T3: 3, T4: 4),
    (T0: 0, T1: 1, T2: 2, T3: 3, T4: 4, T5: 5),
);

#[derive(Debug)]
pub(crate) struct Row {
    values: Vec<Option<Value>>,
}

impl Row {
    pub(crate) fn new(values: Vec<Option<Value>>) -> Self {
        Self { values }
    }

    pub(crate) fn unwrap_raw(self) -> Vec<Option<Value>> {
        self.values
    }
}

pub(crate) struct FromValueError(pub(crate) Value);

pub(crate) trait FromValue: Sized {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError>;
}

impl FromValue for Value {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        Ok(v)
    }
}

impl FromValue for Vec<u8> {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::Bytes(b) => Ok(b),
            other => Err(FromValueError(other)),
        }
    }
}

impl FromValue for SecureBytes {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::Bytes(b) => Ok(SecureBytes::from(b)),
            other => Err(FromValueError(other)),
        }
    }
}

impl FromValue for String {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::Bytes(b) => {
                String::from_utf8(b).map_err(|e| FromValueError(Value::Bytes(e.into_bytes())))
            }
            other => Err(FromValueError(other)),
        }
    }
}

impl FromValue for u64 {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::UInt(u) => Ok(u),
            Value::Int(i) => u64::try_from(i).map_err(|_| FromValueError(Value::Int(i))),
            Value::Bytes(b) => match std::str::from_utf8(&b)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
            {
                Some(u) => Ok(u),
                None => Err(FromValueError(Value::Bytes(b))),
            },
            other => Err(FromValueError(other)),
        }
    }
}

impl FromValue for i64 {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::Int(i) => Ok(i),
            Value::UInt(u) => i64::try_from(u).map_err(|_| FromValueError(Value::UInt(u))),
            Value::Bytes(b) => match std::str::from_utf8(&b)
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
            {
                Some(i) => Ok(i),
                None => Err(FromValueError(Value::Bytes(b))),
            },
            other => Err(FromValueError(other)),
        }
    }
}

impl FromValue for u8 {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::UInt(u) => u8::try_from(u).map_err(|_| FromValueError(Value::UInt(u))),
            Value::Int(i) => u8::try_from(i).map_err(|_| FromValueError(Value::Int(i))),
            Value::Bytes(b) => match std::str::from_utf8(&b)
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
            {
                Some(n) => Ok(n),
                None => Err(FromValueError(Value::Bytes(b))),
            },
            other => Err(FromValueError(other)),
        }
    }
}

impl<T: FromValue> FromValue for Option<T> {
    fn from_value_opt(v: Value) -> Result<Self, FromValueError> {
        match v {
            Value::Null => Ok(None),
            other => T::from_value_opt(other).map(Some),
        }
    }
}

pub(crate) struct FromRowError(pub(crate) Row);

pub(crate) trait FromRow: Sized {
    fn from_row_opt(row: Row) -> Result<Self, FromRowError>;
}

pub(crate) fn from_row_opt<T: FromRow>(row: Row) -> Result<T, FromRowError> {
    T::from_row_opt(row)
}

impl FromRow for Row {
    fn from_row_opt(row: Row) -> Result<Self, FromRowError> {
        Ok(row)
    }
}

fn take_col<T: FromValue>(row: &mut Row, idx: usize) -> Result<T, ()> {
    let Some(val) = row.values.get_mut(idx).and_then(Option::take) else {
        return Err(());
    };
    match T::from_value_opt(val) {
        Ok(v) => Ok(v),
        Err(FromValueError(orig)) => {
            if let Some(slot) = row.values.get_mut(idx) {
                *slot = Some(orig);
            }
            Err(())
        }
    }
}

macro_rules! impl_single_from_row {
    ($($T:ty),+ $(,)?) => {
        $(
            impl FromRow for $T {
            fn from_row_opt(mut row: Row) -> Result<Self, FromRowError> {
                    if row.values.len() != 1 {
                        return Err(FromRowError(row));
                    }
                    match take_col::<Self>(&mut row, 0) {
                        Ok(v) => Ok(v),
                        Err(()) => Err(FromRowError(row)),
                    }
                }
            }
        )+
    };
}

impl_single_from_row!(
    Vec<u8>,
    SecureBytes,
    String,
    u64,
    i64,
    u8,
    Option<Vec<u8>>,
    Option<SecureBytes>,
    Option<String>,
    Option<u64>,
    Option<i64>,
    Option<u8>,
);

macro_rules! impl_tuple_from_row {
    ($n:expr, $(($T:ident, $v:ident : $idx:tt)),+ $(,)?) => {
        impl<$($T: FromValue),+> FromRow for ($($T,)+) {
            fn from_row_opt(mut row: Row) -> Result<Self, FromRowError> {
                if row.values.len() != $n {
                    return Err(FromRowError(row));
                }
                $(
                    let Ok($v) = take_col::<$T>(&mut row, $idx) else {
                        return Err(FromRowError(row));
                    };
                )+
                Ok(($($v,)+))
            }
        }
    };
}

impl_tuple_from_row!(2, (T0, t0: 0), (T1, t1: 1));
impl_tuple_from_row!(3, (T0, t0: 0), (T1, t1: 1), (T2, t2: 2));
impl_tuple_from_row!(4, (T0, t0: 0), (T1, t1: 1), (T2, t2: 2), (T3, t3: 3));
impl_tuple_from_row!(5, (T0, t0: 0), (T1, t1: 1), (T2, t2: 2), (T3, t3: 3), (T4, t4: 4));
impl_tuple_from_row!(6, (T0, t0: 0), (T1, t1: 1), (T2, t2: 2), (T3, t3: 3), (T4, t4: 4), (T5, t5: 5));

#[cfg(test)]
pub(crate) struct HandshakeResponse<'a> {
    user: &'a [u8],
    db_name: Option<&'a [u8]>,
    auth_plugin: Option<&'a [u8]>,
    connect_attributes: Option<&'a [u8]>,
}

#[cfg(test)]
impl<'a> HandshakeResponse<'a> {
    pub(crate) fn parse(input: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (cap_bytes, rest) = input.split_at_checked(4)?;
        let caps = CapabilityFlags::from_bits_truncate(u32::from_le_bytes([
            cap_bytes[0],
            cap_bytes[1],
            cap_bytes[2],
            cap_bytes[3],
        ]));
        // max_packet (4), charset (1), reserved (23)
        let (_, rest) = rest.split_at_checked(28)?;
        let (user, rest) = take_nul(rest)?;
        let (&auth_len, rest) = rest.split_first()?;
        let (_, mut rest) = rest.split_at_checked(usize::from(auth_len))?;
        let db_name = if caps.contains(CapabilityFlags::CLIENT_CONNECT_WITH_DB) {
            let (db, next) = take_nul(rest)?;
            rest = next;
            Some(db)
        } else {
            None
        };
        let auth_plugin = if caps.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
            let (plug, next) = take_nul(rest)?;
            rest = next;
            Some(plug)
        } else {
            None
        };
        let connect_attributes = if caps.contains(CapabilityFlags::CLIENT_CONNECT_ATTRS) {
            let (attrs, next) = parse_lenenc_bytes(rest)?;
            rest = next;
            Some(attrs)
        } else {
            None
        };
        Some((
            Self {
                user,
                db_name,
                auth_plugin,
                connect_attributes,
            },
            rest,
        ))
    }

    pub(crate) fn user(&self) -> &'a [u8] {
        self.user
    }

    pub(crate) fn db_name(&self) -> Option<&'a [u8]> {
        self.db_name
    }

    pub(crate) fn auth_plugin(&self) -> Option<&'a [u8]> {
        self.auth_plugin
    }

    pub(crate) fn connect_attributes(&self) -> Option<&'a [u8]> {
        self.connect_attributes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mysql_and_mariadb_versions() {
        let make = |ver: &[u8]| {
            let mut pkt = vec![10u8];
            pkt.extend_from_slice(ver);
            pkt.push(0);
            pkt.extend_from_slice(&1u32.to_le_bytes());
            pkt.extend_from_slice(&[1u8; 8]);
            pkt.push(0);
            pkt.extend_from_slice(&0x0200u16.to_le_bytes());
            pkt
        };
        let mysql = make(b"8.0.36-0ubuntu0.22.04.1");
        let hs = HandshakePacket::parse(&mysql).unwrap();
        assert_eq!(hs.server_version_parsed(), Some((8, 0, 36)));
        assert_eq!(hs.maria_db_server_version_parsed(), None);

        let maria = make(b"5.5.5-10.11.6-MariaDB-1:10.11.6+maria~ubu2204");
        let hs = HandshakePacket::parse(&maria).unwrap();
        assert_eq!(hs.server_version_parsed(), Some((5, 5, 5)));
        assert_eq!(hs.maria_db_server_version_parsed(), Some((10, 11, 6)));
    }
}
