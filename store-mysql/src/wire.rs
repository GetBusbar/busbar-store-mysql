// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MYSQL CLIENT over the host's connection Needs (IF §6.3). One [`Conn`] is one server session on one host
//! connection (`need::open`), scoped to the chain that opened it. The host pools the socket; what the server
//! tied to it (the handshake's facts) lives here, in [`Kept`], keyed by the pooled-conn id (§6.1, round 19): a
//! reused connection comes back with its session, one the store does not hold is closed and dialled again.
//!
//! The protocol is the text protocol: statements go out as `COM_QUERY` with every parameter a hex literal
//! ([`crate::sql`]), results come back as text rows typed by their column definitions (`mysql_common`). There is
//! no prepared statement, so there is no per-connection statement state to keep.
//!
//! Owned packet and credential assembly uses `SecureVec` buffers, and the scrambles are the host's SHA-1 and
//! SHA-256 (the one crypto backend, §5.2); the RSA step of `caching_sha2_password` is the host's
//! `rsa_oaep_sha1_encrypt`.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt, Key};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::conn::{Conn as HostConn, Tls};
use busbar_plugin_sdk::typed::{egress, Ctx, NeedErr, TrustHandle};
use mysql_common::constants::{CapabilityFlags, ColumnFlags, ColumnType, StatusFlags};
use mysql_common::io::ParseBuf;
use mysql_common::misc::raw::bytes::{LenEnc, RawBytes};
use mysql_common::packets::{AuthPlugin, Column, HandshakePacket};
use mysql_common::row::convert::{from_row_opt, FromRow};

pub(crate) use mysql_common::params::Params;
pub(crate) use mysql_common::row::Row;
pub(crate) use mysql_common::value::Value;

use crate::opts::Opts;

/// MySQL duplicate-key error.
const ER_DUP_ENTRY: u16 = 1062;
/// ER_LOCK_WAIT_TIMEOUT and ER_LOCK_DEADLOCK: the server asks for a retry; nothing was applied.
const ER_LOCK_WAIT_TIMEOUT: u16 = 1205;
const ER_LOCK_DEADLOCK: u16 = 1213;

/// Admission posture, also restored after every connection reset.
const INIT: [&str; 4] = [
    "SET SESSION autocommit = 1",
    "SET SESSION sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES')",
    "SET SESSION time_zone = '+00:00'",
    "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ",
];
/// The same four in one statement; older dialects and managed SQL filters can reject the combined spelling.
const INIT_BATCH: &str = "SET SESSION autocommit = 1, sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES'), time_zone = '+00:00', transaction_isolation = 'REPEATABLE-READ'";

const MAX_COLUMNS: usize = 4096;
const MAX_RESULT_ROWS: usize = 1_000_000;
pub(crate) const MAX_RESULT_BYTES: usize = 256 * 1024 * 1024;
/// In addition to the row-payload budget, column definitions plus retained Row/Option<Value>
/// structures share a 256 MiB per-statement budget. Streamed/discarded rows add no retained cost.
const MAX_RESULT_STORAGE: usize = 256 * 1024 * 1024;
/// A full three-byte MySQL frame length signals a continuation frame.
const MAX_FRAME_BODY: usize = 0xff_ffff;
const FRAME_HEADER: usize = 4;
const MAX_PAYLOAD: usize = 256 * 1024 * 1024;
const MAX_PROGRESS_PACKETS: usize = 1024;
/// The most server packets one authentication exchange may take before it says OK.
const AUTH_PACKETS: usize = 8;
const READ_CHUNK: u32 = 16 * 1024;
const DEFAULT_MAX_PACKET: u32 = 64 * 1024 * 1024;
/// Session states kept for pooled connections the host may hand back (§6.1: at least the pooled count; 64 is the
/// template default).
const KEPT_MAX: usize = 64;
/// How many stale or untracked pooled connections an open may drain before giving up.
const POOL_DRAIN: usize = 64;

const COM_QUERY: u8 = 0x03;
const COM_PING: u8 = 0x0e;
const COM_RESET_CONNECTION: u8 = 0x1f;

const DECLINED_TLS: &str = "BUSBAR-3142: the mysql server does not offer TLS, and busbar connects only over \
     verified TLS. Turn on TLS on the server, or set ssl-mode=DISABLED and add this line to this instance's \
     block: insecure_transport: { accept: plaintext, reason: \"<why this is acceptable>\" }";

// ---- errors ----

/// A server-side failure (an ERR packet).
#[derive(Eq, PartialEq, Clone)]
pub(crate) struct MySqlError {
    pub(crate) state: [u8; 5],
    pub(crate) message: &'static str,
    pub(crate) code: u16,
}

impl fmt::Display for MySqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ERROR {} ({}): ",
            self.code,
            String::from_utf8_lossy(&self.state)
        )?;
        f.write_str(self.message)
    }
}

impl fmt::Debug for MySqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// What a statement or a connection can fail with.
pub(crate) enum Error {
    /// The host's connection Need failed.
    Need(NeedErr),
    /// The byte stream failed or ended.
    Io(&'static str),
    /// The server answered with an error.
    MySql(MySqlError),
    /// The server spoke something this client cannot parse.
    Protocol(&'static str),
    /// A client-side packet, row, or storage limit was exceeded.
    Limit(&'static str),
    /// A refusal of the operator's configuration, in fixed words.
    Config(&'static str),
    /// A verdict already worded as the plugin answer it is (a refused open, a marker verdict).
    Verdict(Fail),
    /// A value did not convert to the type asked for (its type name, never the value).
    Row(&'static str),
    /// A statement and its parameters do not fit (the statement's shape, never a value).
    Sql(String),
    /// The host's crypto answered with an error.
    Crypto(CryptoErr),
}

impl Error {
    /// This error as the plugin answer it is: a FAILED fact, or a REFUSED config verdict.
    pub(crate) fn into_fail(self) -> Fail {
        match self {
            Error::Need(e) => Fail::from(e),
            Error::Io(text) => Fail::failed_because(failed::F_UNAVAILABLE, text),
            Error::MySql(e) if e.code == ER_LOCK_WAIT_TIMEOUT || e.code == ER_LOCK_DEADLOCK => {
                Fail::failed_because(failed::F_BUSY, e.to_string())
                    .with_fact(fact::FACT_BACKEND_STATUS, u64::from(e.code))
            }
            Error::MySql(e) => Fail::failed_because(failed::F_UPSTREAM, e.to_string())
                .with_fact(fact::FACT_BACKEND_STATUS, u64::from(e.code)),
            Error::Protocol(text) => Fail::failed_because(failed::F_PROTOCOL, text),
            Error::Limit(text) => Fail::failed_because(failed::F_LIMIT, text),
            Error::Config(text) => Fail::refused_because(refused::R_CONFIG, text),
            Error::Verdict(fail) => fail,
            Error::Row(ty) => Fail::failed_because(
                failed::F_PROTOCOL,
                format!("a row value does not convert to type `{ty}`"),
            ),
            Error::Sql(text) => Fail::failed_because(failed::F_INTERNAL, text),
            Error::Crypto(e) => Fail::from(e),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Need(e) => write!(f, "NeedError {{ {e:?} }}"),
            Error::Io(text) => write!(f, "IoError {{ {text} }}"),
            Error::MySql(e) => write!(f, "MySqlError {{ {e} }}"),
            Error::Protocol(text) => write!(f, "ProtocolError {{ {text} }}"),
            Error::Limit(text) => write!(f, "LimitError {{ {text} }}"),
            Error::Config(text) => f.write_str(text),
            Error::Verdict(fail) => f.write_str(fail.text()),
            Error::Row(ty) => write!(f, "a row value does not convert to type `{ty}`"),
            Error::Sql(text) => f.write_str(text),
            Error::Crypto(e) => write!(f, "CryptoError {{ {e:?} }}"),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl From<CryptoErr> for Error {
    fn from(e: CryptoErr) -> Self {
        Error::Crypto(e)
    }
}

pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

fn allocation(_: busbar_plugin_sdk::secure::Overflow) -> Error {
    Error::Verdict(Fail::failed(failed::F_LIMIT))
}

// ---- crypto ----

/// The digests and the RSA step the handshake needs. The host's backend in production ([`Ctx`]); a test host
/// supplies its own.
pub(crate) trait Crypto: Sync {
    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec>;
    fn rsa_oaep_sha1(&self, spki_der: &[u8], plain: &[u8]) -> Result<Vec<u8>>;
    /// Fill `buf` with random bytes (dataset identities).
    fn random(&self, buf: &mut [u8]) -> Result<()>;
}

impl Crypto for Ctx<'_> {
    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec> {
        // DIGEST-INTO: the host writes the digest in place; it is copied once into the wiping owner the caller
        // reads, and the in-place `Digest` is wiped when it drops.
        let mut digest = Digest::empty();
        self.services().digest_into(hash, data, &mut digest)?;
        Ok(SecureVec::from(digest.as_slice()))
    }
    fn rsa_oaep_sha1(&self, spki_der: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        Ok(self
            .services()
            .rsa_oaep_sha1_encrypt(Key::SpkiDer(spki_der), plain)?)
    }
    fn random(&self, buf: &mut [u8]) -> Result<()> {
        Ok(self.services().random_into(buf)?)
    }
}

fn xor(a: &[u8], b: &[u8]) -> Result<SecureVec> {
    let mut out = SecureVec::with_capacity(a.len().min(b.len())).map_err(allocation)?;
    for (x, y) in a.iter().zip(b) {
        out.push(x ^ y).map_err(allocation)?;
    }
    Ok(out)
}

fn scramble(
    c: &dyn Crypto,
    hash: Hash,
    password: &[u8],
    nonce: &[u8],
    nonce_first: bool,
) -> Result<SecureVec> {
    if password.is_empty() {
        return Ok(SecureVec::new());
    }
    let s1 = c.digest(hash, password)?;
    let s2 = c.digest(hash, &s1)?;
    let total = s2
        .len()
        .checked_add(nonce.len())
        .ok_or_else(|| allocation(busbar_plugin_sdk::secure::Overflow))?;
    let mut cat = SecureVec::with_capacity(total).map_err(allocation)?;
    let (first, second) = if nonce_first {
        (nonce, s2.as_slice())
    } else {
        (s2.as_slice(), nonce)
    };
    cat.extend(first).map_err(allocation)?;
    cat.extend(second).map_err(allocation)?;
    let s3 = c.digest(hash, &cat)?;
    xor(&s1, &s3)
}

/// `mysql_native_password`: SHA1(password) XOR SHA1(nonce ++ SHA1(SHA1(password))).
fn scramble_native(c: &dyn Crypto, password: &[u8], nonce: &[u8]) -> Result<SecureVec> {
    scramble(c, Hash::Sha1, password, nonce, true)
}

/// `caching_sha2_password`: SHA256(password) XOR SHA256(SHA256(SHA256(password)) ++ nonce).
fn scramble_sha2(c: &dyn Crypto, password: &[u8], nonce: &[u8]) -> Result<SecureVec> {
    scramble(c, Hash::Sha256, password, nonce, false)
}

/// The DER SubjectPublicKeyInfo inside a PEM `PUBLIC KEY` block.
fn pem_der(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

// ---- session state kept per pooled connection ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Plug {
    Native,
    Sha2,
    Clear,
}

/// What the server tied to one socket (the handshake's facts), kept with its pooled-conn id.
struct Session {
    /// An explicitly configured outbound command ceiling; the handshake default is not one.
    client_request_limit: Option<usize>,
    caps: CapabilityFlags,
    status: StatusFlags,
    server_version: Option<(u16, u16, u16)>,
    mariadb_version: Option<(u16, u16, u16)>,
    nonce: Vec<u8>,
    plugin: Plug,
    tls: bool,
    socket: bool,
}

impl Session {
    fn new(opts: &Opts) -> Self {
        Session {
            client_request_limit: opts.max_allowed_packet,
            caps: CapabilityFlags::empty(),
            status: StatusFlags::empty(),
            server_version: None,
            mariadb_version: None,
            nonce: Vec::new(),
            plugin: Plug::Native,
            tls: false,
            socket: opts.socket,
        }
    }

    /// Whether `COM_RESET_CONNECTION` exists (MySQL 5.7.3+, MariaDB 10.2.7+).
    fn can_reset(&self) -> bool {
        match (self.server_version, self.mariadb_version) {
            (Some(v), _) if v >= (5, 7, 3) => true,
            (_, Some(v)) if v >= (10, 2, 7) => true,
            _ => false,
        }
    }
}

/// The per-instance map of kept sessions, by pooled-conn id. A pooled connection is held by one chain at a time,
/// so a chain takes its entry out on OPEN and puts it back just before CLOSE(REUSABLE).
pub(crate) struct Kept {
    map: Mutex<VecDeque<(u64, Session)>>,
}

impl Kept {
    pub(crate) fn new() -> Self {
        Kept {
            map: Mutex::new(VecDeque::new()),
        }
    }

    fn take(&self, id: u64) -> Option<Session> {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let at = map.iter().position(|(k, _)| *k == id)?;
        map.remove(at).map(|(_, s)| s)
    }

    fn put(&self, id: u64, session: Session) {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        // One entry per pooled id: a stale session left by a connection the host since dropped never shadows
        // the session of the connection now holding that id.
        map.retain(|(k, _)| *k != id);
        map.push_back((id, session));
        while map.len() > KEPT_MAX {
            map.pop_front();
        }
    }
}

// ---- framing helpers ----

/// A length-encoded integer at the start of `b`: its value and its encoded length.
fn lenenc(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let le = |n: usize| -> Option<u64> {
        let bytes = b.get(1..1 + n)?;
        let mut word = [0u8; 8];
        word[..n].copy_from_slice(bytes);
        Some(u64::from_le_bytes(word))
    };
    match first {
        0..=0xfa => Some((u64::from(first), 1)),
        0xfc => le(2).map(|v| (v, 3)),
        0xfd => le(3).map(|v| (v, 4)),
        0xfe => le(8).map(|v| (v, 9)),
        _ => None,
    }
}

const fn lenenc_size(n: usize) -> usize {
    if n < 251 {
        1
    } else if n < 1 << 16 {
        3
    } else if n < 1 << 24 {
        4
    } else {
        9
    }
}

fn put_lenenc(out: &mut SecureVec, n: usize) -> Result<()> {
    if n < 251 {
        out.push(u8::try_from(n).unwrap_or(250))
            .map_err(allocation)?;
    } else if n < 1 << 16 {
        out.push(0xfc).map_err(allocation)?;
        out.extend(&u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes())
            .map_err(allocation)?;
    } else if n < 1 << 24 {
        out.push(0xfd).map_err(allocation)?;
        out.extend(&u32::try_from(n).unwrap_or(0xff_ffff).to_le_bytes()[..3])
            .map_err(allocation)?;
    } else {
        out.push(0xfe).map_err(allocation)?;
        out.extend(&(n as u64).to_le_bytes()).map_err(allocation)?;
    }
    Ok(())
}

fn put_lenenc_str(out: &mut SecureVec, s: &[u8]) -> Result<()> {
    put_lenenc(out, s.len())?;
    out.extend(s).map_err(allocation)
}

/// An ERR packet's error (the packet starts `0xff`). `None` for MariaDB's progress report (code `0xffff`).
fn parse_err(payload: &[u8]) -> Option<MySqlError> {
    let code = u16::from_le_bytes([*payload.get(1)?, *payload.get(2)?]);
    if code == 0xffff {
        return None;
    }
    let state = payload
        .get(4..9)
        .filter(|_| payload.get(3) == Some(&b'#'))
        .filter(|state| {
            state
                .iter()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        })
        .and_then(|state| <[u8; 5]>::try_from(state).ok())
        .unwrap_or(*b"HY000");
    let text = payload
        .get(if payload.get(3) == Some(&b'#') { 9 } else { 3 }..)
        .unwrap_or_default();
    let message = match code {
        // MySQL 8.0.19+ names the key with its table (`for key 't.PRIMARY'`).
        ER_DUP_ENTRY if text.ends_with(b" for key 'PRIMARY'") || text.ends_with(b".PRIMARY'") => {
            "duplicate PRIMARY"
        }
        ER_DUP_ENTRY => "duplicate key",
        1292 | 1366 => "invalid value",
        ER_LOCK_WAIT_TIMEOUT => "lock wait timeout",
        ER_LOCK_DEADLOCK => "deadlock",
        _ => "server error",
    };
    Some(MySqlError {
        state,
        message,
        code,
    })
}

/// An OK packet's status flags (the packet starts `0x00`).
fn ok_status(payload: &[u8]) -> Result<StatusFlags> {
    let bad = || Error::Protocol("a malformed OK packet");
    if payload.first() != Some(&0x00) {
        return Err(bad());
    }
    let (_, a) = lenenc(payload.get(1..).ok_or_else(bad)?).ok_or_else(bad)?;
    let (_, b) = lenenc(payload.get(1 + a..).ok_or_else(bad)?).ok_or_else(bad)?;
    let at = 1 + a + b;
    let bytes = payload.get(at..at + 4).ok_or_else(bad)?;
    single_result_status(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// In a text result, 0xfe also starts an eight-byte length. Only the shorter packet is EOF.
fn is_eof(payload: &[u8]) -> bool {
    payload.first() == Some(&0xfe) && payload.len() < 9
}

/// An EOF packet's status flags (`0xfe`, warnings u16, status u16).
fn eof_status(payload: &[u8]) -> Result<StatusFlags> {
    if payload.len() != 5 || payload.first() != Some(&0xfe) {
        return Err(Error::Protocol("a malformed PROTOCOL_41 EOF packet"));
    }
    single_result_status(u16::from_le_bytes([payload[3], payload[4]]))
}

fn single_result_status(bits: u16) -> Result<StatusFlags> {
    let status = StatusFlags::from_bits_truncate(bits);
    if status.contains(StatusFlags::SERVER_MORE_RESULTS_EXISTS) {
        return Err(Error::Protocol("an unexpected further result set"));
    }
    Ok(status)
}

/// A text-protocol value as the binary protocol would have typed it: an integer column is an `Int` (or a `UInt`
/// when UNSIGNED), everything else stays bytes. The data step reads 1.5.5's rows through this typing.
fn typed(column: &Column, bytes: RawBytes<'_, LenEnc>) -> Value {
    let integer = matches!(
        column.column_type(),
        ColumnType::MYSQL_TYPE_TINY
            | ColumnType::MYSQL_TYPE_SHORT
            | ColumnType::MYSQL_TYPE_LONG
            | ColumnType::MYSQL_TYPE_LONGLONG
            | ColumnType::MYSQL_TYPE_INT24
            | ColumnType::MYSQL_TYPE_YEAR
    );
    if integer {
        if let Ok(text) = std::str::from_utf8(&bytes.0) {
            let parsed = if column.flags().contains(ColumnFlags::UNSIGNED_FLAG) {
                text.parse::<u64>().ok().map(Value::UInt)
            } else {
                text.parse::<i64>().ok().map(Value::Int)
            };
            if let Some(value) = parsed {
                return value;
            }
        }
    }
    Value::Bytes(bytes.0.into_owned())
}

/// Per-statement result accounting, shared by metadata and retained row storage.
fn account_result_bytes(current: usize, extra: usize) -> Result<usize> {
    current
        .checked_add(extra)
        .filter(|&total| total <= MAX_RESULT_STORAGE)
        .ok_or(Error::Limit(
            "result metadata or retained row structures over the client's limit",
        ))
}

fn retained_row_cost(columns: usize) -> Result<usize> {
    columns
        .checked_mul(std::mem::size_of::<Option<Value>>())
        .and_then(|bytes| bytes.checked_add(std::mem::size_of::<Row>()))
        .ok_or(Error::Limit("a result set over the client's limit"))
}

/// Move a byte value's heap buffer into SDK wiping custody before dropping it.
pub(crate) fn wipe_value(value: &mut Value) {
    if let Value::Bytes(bytes) = value {
        drop(SecureVec::from(std::mem::take(bytes)));
    }
}

/// A MySQL byte column adopted into SDK wiping custody as each row converts, so a conversion
/// error on a later row wipes every previously converted row on drop.
#[repr(transparent)]
pub(crate) struct SecureBytes(pub(crate) SecureVec);

impl From<Vec<u8>> for SecureBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(SecureVec::from(bytes))
    }
}

impl From<SecureBytes> for SecureVec {
    fn from(bytes: SecureBytes) -> Self {
        bytes.0
    }
}

impl mysql_common::value::convert::FromValue for SecureBytes {
    type Intermediate = Vec<u8>;
}

/// Raw byte fields retain their original allocations and enter SDK wiping custody on drop.
struct RawValues(Vec<Option<Value>>);
impl Drop for RawValues {
    fn drop(&mut self) {
        for value in self.0.iter_mut().flatten() {
            wipe_value(value);
        }
    }
}

/// Dispose of a complete or partially taken native row without requiring every field to be present.
pub(crate) fn wipe_row(row: Row) {
    drop(RawValues(row.unwrap_raw()));
}

pub(crate) struct RawRows(pub(crate) Vec<Row>);
impl Drop for RawRows {
    fn drop(&mut self) {
        for row in self.0.drain(..) {
            wipe_row(row);
        }
    }
}

struct RemainingRows(std::vec::IntoIter<Row>);
impl Iterator for RemainingRows {
    type Item = Row;
    fn next(&mut self) -> Option<Row> {
        self.0.next()
    }
}
impl Drop for RemainingRows {
    fn drop(&mut self) {
        for row in self.0.by_ref() {
            wipe_row(row);
        }
    }
}

fn convert_rows<T: FromRow>(rows: Vec<Row>) -> Result<Vec<T>> {
    RemainingRows(rows.into_iter()).map(convert::<T>).collect()
}

/// Validate every text field against its packet, including fields in a row the caller discards.
fn parse_row(payload: &[u8], columns: &Arc<[Column]>, keep: bool) -> Result<Option<Row>> {
    let mut input = ParseBuf(payload);
    let mut values = keep.then(|| RawValues(Vec::with_capacity(columns.len())));
    for column in columns.iter() {
        let bytes = if input.0.first() == Some(&0xfb) {
            input.skip(1);
            None
        } else {
            Some(
                input
                    .parse::<RawBytes<'_, LenEnc>>(())
                    .map_err(|_| Error::Protocol("a malformed result row"))?,
            )
        };
        if let Some(values) = &mut values {
            values.0.push(Some(
                bytes.map_or(Value::NULL, |bytes| typed(column, bytes)),
            ));
        }
    }
    if !input.0.is_empty() {
        return Err(Error::Protocol("trailing fields in a result row"));
    }
    Ok(values.map(|mut values| {
        mysql_common::row::new_row_raw(std::mem::take(&mut values.0), Arc::clone(columns))
    }))
}

/// `row` as `T`; a value that does not convert is named by type only.
fn convert<T: FromRow>(row: Row) -> Result<T> {
    from_row_opt(row).map_err(|error| {
        wipe_row(error.0);
        Error::Row(std::any::type_name::<T>())
    })
}

// ---- the connection ----

enum Io {
    Need(Ctx<'static>, HostConn),
    /// This crate's live tests and loopback tests use a plain blocking TCP stream (no TLS: an upgrade is refused).
    #[cfg(test)]
    Socket(std::net::TcpStream),
}

/// ONE SERVER SESSION on one host connection.
pub(crate) struct Conn {
    io: Io,
    inbuf: SecureVec,
    seq: u8,
    sess: Session,
    pooled: u64,
    /// A `Transaction` was dropped uncommitted: roll it back before the next statement.
    rollback_pending: bool,
    /// The byte stream or the protocol failed: the connection is never kept.
    broken: bool,
}

impl Conn {
    fn new(io: Io, sess: Session, pooled: u64) -> Self {
        Conn {
            io,
            inbuf: SecureVec::new(),
            seq: 0,
            sess,
            pooled,
            rollback_pending: false,
            broken: false,
        }
    }

    /// THE OP'S CONNECTION: a pooled one this store holds the session of (checked with a ping), else a fresh dial
    /// and its handshake, authentication and the `INIT` statements.
    pub(crate) async fn open(cx: Ctx<'static>, opts: &Opts, kept: &Kept) -> Result<Conn> {
        for _ in 0..=POOL_DRAIN {
            let tls = if opts.tls {
                Tls::Inband {
                    sni: &opts.sni,
                    alpn: &[],
                    trust: TrustHandle::NONE,
                    cert: None,
                }
            } else {
                Tls::None
            };
            let opened = cx
                .conn_open(&opts.dial, tls, egress::OPERATOR_INFRASTRUCTURE)
                .await
                .map_err(Error::Need)?;
            let mut c = Conn::new(Io::Need(cx, opened.conn), Session::new(opts), opened.pooled);
            if !opened.reused {
                return match c.handshake(&cx, opts).await {
                    Ok(()) => Ok(c),
                    Err(e) => {
                        c.discard().await;
                        Err(e)
                    }
                };
            }
            if let Some(sess) = kept.take(opened.pooled) {
                c.sess = sess;
                if c.ping().await.is_ok() {
                    return Ok(c);
                }
            }
            // A pooled connection whose session is unknown or dead: closed without REUSABLE, dial again.
            c.discard().await;
        }
        Err(Error::Io("no usable connection"))
    }

    /// A connection over a plain TCP stream (this crate's tests only).
    #[cfg(test)]
    pub(crate) async fn open_socket(
        crypto: &dyn Crypto,
        opts: &Opts,
        session: std::net::TcpStream,
    ) -> Result<Conn> {
        let mut c = Conn::new(Io::Socket(session), Session::new(opts), 0);
        c.handshake(crypto, opts).await?;
        Ok(c)
    }

    /// The op is done with the connection: reset it for the next op (`COM_RESET_CONNECTION`, then the `INIT`
    /// statements again), put its session back and CLOSE it REUSABLE. A connection whose stream failed, that is
    /// in a transaction or that does not reset is closed without REUSABLE.
    pub(crate) async fn release(mut self, kept: &Kept) {
        let ready = !self.broken
            && self.sess.can_reset()
            && self.settle().await.is_ok()
            && self.reset().await.is_ok();
        if !ready {
            self.discard().await;
            return;
        }
        let Conn {
            io, sess, pooled, ..
        } = self;
        kept.put(pooled, sess);
        match io {
            Io::Need(cx, conn) => {
                let _ = cx.close(conn, true).await;
            }
            #[cfg(test)]
            Io::Socket(_) => {}
        }
    }

    /// Close the connection without REUSABLE (the host drops it from its pool).
    pub(crate) async fn discard(self) {
        match self.io {
            Io::Need(cx, conn) => {
                let _ = cx.close(conn, false).await;
            }
            #[cfg(test)]
            Io::Socket(_) => {}
        }
    }

    async fn reset(&mut self) -> Result<()> {
        self.command(COM_RESET_CONNECTION, &[]).await?;
        let packet = self.read_packet().await?;
        self.sess.status = ok_status(&packet).inspect_err(|_| self.broken = true)?;
        self.initialize().await
    }

    async fn initialize(&mut self) -> Result<()> {
        match self.run(INIT_BATCH.as_bytes(), 0).await {
            Ok(_) => return Ok(()),
            // Older dialects and managed SQL filters can reject the combined spelling.
            Err(Error::MySql(e)) if matches!(e.code, 1064 | 1142 | 1143 | 1193 | 1227) => {}
            Err(e) => return Err(e),
        }
        for statement in INIT {
            self.run(statement.as_bytes(), 0).await?;
        }
        Ok(())
    }

    // ---- bytes ----

    /// Read more bytes onto the input buffer.
    async fn fill(&mut self) -> Result<()> {
        match &mut self.io {
            Io::Need(cx, c) => match cx.read_into(c, READ_CHUNK, &mut self.inbuf).await {
                Ok(false) => Ok(()),
                Ok(true) => {
                    self.broken = true;
                    Err(Error::Io("server disconnected"))
                }
                Err(e) => {
                    self.broken = true;
                    Err(Error::Need(e))
                }
            },
            #[cfg(test)]
            Io::Socket(s) => {
                use std::io::Read;
                let mut chunk = vec![0u8; READ_CHUNK as usize];
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => {
                        self.broken = true;
                        Err(Error::Io("server disconnected"))
                    }
                    Ok(n) => {
                        self.inbuf.extend(&chunk[..n]).map_err(allocation)?;
                        Ok(())
                    }
                }
            }
        }
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<()> {
        let written = match &mut self.io {
            Io::Need(cx, c) => cx.write(c, bytes).await.map_err(Error::Need),
            #[cfg(test)]
            Io::Socket(s) => {
                use std::io::Write;
                s.write_all(bytes)
                    .map_err(|_| Error::Io("the test server closed the connection"))
            }
        };
        if written.is_err() {
            self.broken = true;
        }
        written
    }

    /// Frame the optional command byte and its data directly in the buffer sent to the host.
    async fn send(&mut self, mut cmd: Option<u8>, mut data: &[u8]) -> Result<()> {
        let mut remaining = data
            .len()
            .checked_add(cmd.as_slice().len())
            .ok_or_else(|| allocation(busbar_plugin_sdk::secure::Overflow))?;
        let packets = remaining / MAX_FRAME_BODY + 1;
        let size = packets
            .checked_mul(FRAME_HEADER)
            .and_then(|headers| remaining.checked_add(headers))
            .ok_or_else(|| allocation(busbar_plugin_sdk::secure::Overflow))?;
        let mut out = SecureVec::with_capacity(size).map_err(allocation)?;
        loop {
            let n = remaining.min(MAX_FRAME_BODY);
            let mut header = n.to_le_bytes();
            header[3] = self.seq;
            out.extend(&header[..FRAME_HEADER]).map_err(allocation)?;
            self.seq = self.seq.wrapping_add(1);
            let prefix = cmd.take();
            out.extend(prefix.as_slice()).map_err(allocation)?;
            let (chunk, rest) = data.split_at(n - prefix.as_slice().len());
            out.extend(chunk).map_err(allocation)?;
            data = rest;
            remaining -= n;
            if n < MAX_FRAME_BODY {
                break;
            }
        }
        self.write_raw(&out).await
    }

    /// One command: the sequence restarts at 0.
    async fn command(&mut self, cmd: u8, data: &[u8]) -> Result<()> {
        if self.broken {
            return Err(Error::Io("connection is broken"));
        }
        self.seq = 0;
        if self
            .sess
            .client_request_limit
            .is_some_and(|limit| data.len() >= limit)
        {
            return Err(allocation(busbar_plugin_sdk::secure::Overflow));
        }
        self.send(Some(cmd), data).await
    }

    /// One whole packet (continuations joined). An ERR packet is the error; a MariaDB progress report is skipped.
    async fn read_packet(&mut self) -> Result<SecureVec> {
        let mut payload = SecureVec::new();
        self.read_packet_into(&mut payload).await?;
        Ok(payload)
    }

    async fn read_packet_into(&mut self, payload: &mut SecureVec) -> Result<()> {
        for _ in 0..MAX_PROGRESS_PACKETS {
            // Reuse ordinary packet storage across a result. Release an oversized row
            // before reading the next packet so it cannot pin a large scratch allocation.
            if payload.capacity() > READ_CHUNK as usize {
                *payload = SecureVec::new();
            } else {
                payload.clear();
            }
            loop {
                while self.inbuf.len() < FRAME_HEADER {
                    self.fill().await?;
                }
                let len = usize::from(self.inbuf[0])
                    | usize::from(self.inbuf[1]) << 8
                    | usize::from(self.inbuf[2]) << 16;
                let seq = self.inbuf[3];
                if payload.len().saturating_add(len) > MAX_PAYLOAD {
                    self.broken = true;
                    return Err(Error::Limit("a packet over the client's limit"));
                }
                let end = FRAME_HEADER + len;
                while self.inbuf.len() < end {
                    self.fill().await?;
                }
                if seq != self.seq {
                    self.broken = true;
                    return Err(Error::Protocol("a packet out of sequence"));
                }
                self.seq = self.seq.wrapping_add(1);
                if payload.is_empty() && len > payload.capacity() {
                    *payload = SecureVec::with_capacity(len).map_err(|e| {
                        self.broken = true;
                        allocation(e)
                    })?;
                }
                payload
                    .extend(&self.inbuf[FRAME_HEADER..end])
                    .map_err(|e| {
                        self.broken = true;
                        allocation(e)
                    })?;
                self.inbuf.consume(end);
                self.inbuf.shrink_when_empty(READ_CHUNK as usize);
                if len < MAX_FRAME_BODY {
                    break;
                }
            }
            match payload.first() {
                None => {
                    self.broken = true;
                    return Err(Error::Protocol("an empty packet"));
                }
                Some(0xff) => match parse_err(payload) {
                    Some(e) => {
                        self.sess.status = StatusFlags::empty();
                        return Err(Error::MySql(e));
                    }
                    None if payload.get(1..3) == Some(&[0xff, 0xff]) => continue,
                    None => {
                        self.broken = true;
                        return Err(Error::Protocol("a malformed ERR packet"));
                    }
                },
                Some(_) => return Ok(()),
            }
        }
        self.broken = true;
        Err(Error::Protocol("too many progress packets"))
    }

    // ---- the handshake ----

    fn client_flags(&self, opts: &Opts, server: CapabilityFlags) -> CapabilityFlags {
        let mut flags = CapabilityFlags::CLIENT_PROTOCOL_41
            | CapabilityFlags::CLIENT_SECURE_CONNECTION
            | CapabilityFlags::CLIENT_LONG_PASSWORD
            | CapabilityFlags::CLIENT_TRANSACTIONS
            | CapabilityFlags::CLIENT_PLUGIN_AUTH
            | CapabilityFlags::CLIENT_CONNECT_ATTRS
            | (server & CapabilityFlags::CLIENT_LONG_FLAG);
        if opts.tls {
            flags.insert(CapabilityFlags::CLIENT_SSL);
        }
        if opts.db_name.as_deref().is_some_and(|d| !d.is_empty()) {
            flags.insert(CapabilityFlags::CLIENT_CONNECT_WITH_DB);
        }
        flags
    }

    fn collation(&self) -> u8 {
        if self.sess.server_version.unwrap_or((0, 0, 0)) >= (5, 5, 3) {
            45
        } else {
            33
        }
    }

    fn max_packet(opts: &Opts) -> u32 {
        opts.max_allowed_packet
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(DEFAULT_MAX_PACKET)
    }

    async fn handshake(&mut self, crypto: &dyn Crypto, opts: &Opts) -> Result<()> {
        self.seq = 0;
        let payload = self.read_packet().await?;
        let server_caps;
        {
            let hs = ParseBuf(&payload[..])
                .parse::<HandshakePacket<'_>>(())
                .map_err(|_| {
                    self.broken = true;
                    Error::Protocol("a malformed server greeting")
                })?;
            if hs.protocol_version() != 10 {
                self.broken = true;
                return Err(Error::Protocol("an unsupported protocol version"));
            }
            server_caps = hs.capabilities();
            if !server_caps.contains(CapabilityFlags::CLIENT_PROTOCOL_41) {
                self.broken = true;
                return Err(Error::Protocol("the server must set CLIENT_PROTOCOL_41"));
            }
            if !server_caps.contains(CapabilityFlags::CLIENT_SECURE_CONNECTION) {
                self.broken = true;
                return Err(Error::Protocol(
                    "the server must set CLIENT_SECURE_CONNECTION",
                ));
            }
            self.sess.caps = server_caps & self.client_flags(opts, server_caps);
            self.sess.status = hs.status_flags();
            self.sess.server_version = hs.server_version_parsed();
            self.sess.mariadb_version = hs.maria_db_server_version_parsed();
            self.sess.nonce.clear();
            self.sess.nonce.extend_from_slice(hs.scramble_1_ref());
            self.sess
                .nonce
                .extend_from_slice(hs.scramble_2_ref().unwrap_or(&[][..]));
            self.sess.nonce.resize(20, 0);
            self.sess.plugin = match hs.auth_plugin() {
                Some(AuthPlugin::CachingSha2Password) => Plug::Sha2,
                _ => Plug::Native,
            };
        }
        drop(payload);
        if opts.tls {
            self.secure(opts, server_caps).await?;
        }
        self.write_handshake_response(crypto, opts).await?;
        self.continue_auth(crypto, opts).await?;
        self.initialize().await
    }

    /// TLS in band (TRANSPORT-SECURITY-POLICY §5, TLS_INBAND): a server that does not offer TLS is refused with
    /// nothing sent in clear; otherwise the SSLRequest (the handshake response's first 32 bytes), then the host's
    /// verified upgrade. The handshake response follows over TLS.
    async fn secure(&mut self, opts: &Opts, server_caps: CapabilityFlags) -> Result<()> {
        if !server_caps.contains(CapabilityFlags::CLIENT_SSL) {
            self.broken = true;
            return Err(Error::Config(DECLINED_TLS));
        }
        let mut request = [0u8; 32];
        request[..4].copy_from_slice(&self.sess.caps.bits().to_le_bytes());
        request[4..8].copy_from_slice(&Self::max_packet(opts).to_le_bytes());
        request[8] = self.collation();
        self.send(None, &request).await?;
        if !self.inbuf.is_empty() {
            self.broken = true;
            return Err(Error::Protocol(
                "the server sent unencrypted data before the TLS upgrade",
            ));
        }
        let upgraded = match &mut self.io {
            Io::Need(cx, c) => cx
                .starttls(
                    c,
                    Tls::Required {
                        sni: &opts.sni,
                        alpn: &[],
                        trust: TrustHandle::NONE,
                    },
                )
                .await
                .map_err(Error::Need),
            #[cfg(test)]
            Io::Socket(_) => Err(Error::Io("the test server TLS upgrade is not available")),
        };
        if let Err(e) = upgraded {
            self.broken = true;
            return Err(e);
        }
        self.sess.tls = true;
        Ok(())
    }

    fn auth_response(
        &self,
        crypto: &dyn Crypto,
        opts: &Opts,
        plugin: Plug,
        nonce: &[u8],
    ) -> Result<SecureVec> {
        match plugin {
            Plug::Native => scramble_native(crypto, &opts.password, nonce),
            Plug::Sha2 => scramble_sha2(crypto, &opts.password, nonce),
            Plug::Clear => {
                if !opts.enable_cleartext_plugin {
                    return Err(Error::Config(
                        "the server asked for mysql_clear_password (the password in clear), which the \
                         operator's URL does not allow: add `enable_cleartext_plugin=true` to allow it",
                    ));
                }
                if !(self.sess.tls || self.sess.socket) {
                    return Err(Error::Config(
                        "mysql_clear_password is only sent over TLS or a unix socket",
                    ));
                }
                Self::password_nul(opts)
            }
        }
    }

    /// The password and its NUL, as the cleartext and full-authentication packets carry it.
    fn password_nul(opts: &Opts) -> Result<SecureVec> {
        let size = opts
            .password
            .len()
            .checked_add(1)
            .ok_or_else(|| allocation(busbar_plugin_sdk::secure::Overflow))?;
        let mut out = SecureVec::with_capacity(size).map_err(allocation)?;
        out.extend(&opts.password).map_err(allocation)?;
        out.push(0).map_err(allocation)?;
        Ok(out)
    }

    fn plugin_name(plugin: Plug) -> &'static [u8] {
        match plugin {
            Plug::Native => b"mysql_native_password",
            Plug::Sha2 => b"caching_sha2_password",
            Plug::Clear => b"mysql_clear_password",
        }
    }

    async fn write_handshake_response(&mut self, crypto: &dyn Crypto, opts: &Opts) -> Result<()> {
        let response = self.auth_response(crypto, opts, self.sess.plugin, &self.sess.nonce)?;
        let auth_len = u8::try_from(response.len())
            .map_err(|_| allocation(busbar_plugin_sdk::secure::Overflow))?;
        let user = opts.user.as_deref().unwrap_or_default().as_bytes();
        let with_db = self
            .sess
            .caps
            .contains(CapabilityFlags::CLIENT_CONNECT_WITH_DB);
        let db = opts.db_name.as_deref().unwrap_or_default().as_bytes();
        let with_plugin = self.sess.caps.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH);
        let plugin = Self::plugin_name(self.sess.plugin);
        let attrs = if self
            .sess
            .caps
            .contains(CapabilityFlags::CLIENT_CONNECT_ATTRS)
        {
            let pairs = [
                ("_client_name", "busbar-store-mysql"),
                ("_client_version", env!("CARGO_PKG_VERSION")),
                ("program_name", "busbar"),
            ];
            let attrs_cap: usize = pairs
                .iter()
                .map(|(k, v)| lenenc_size(k.len()) + k.len() + lenenc_size(v.len()) + v.len())
                .sum();
            let mut buf = SecureVec::with_capacity(attrs_cap).map_err(allocation)?;
            for (key, value) in pairs {
                put_lenenc_str(&mut buf, key.as_bytes())?;
                put_lenenc_str(&mut buf, value.as_bytes())?;
            }
            Some(buf)
        } else {
            None
        };
        let overflow = || allocation(busbar_plugin_sdk::secure::Overflow);
        let mut total = 32usize
            .checked_add(user.len())
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(response.len()))
            .ok_or_else(overflow)?;
        if with_db {
            total = total
                .checked_add(db.len())
                .and_then(|n| n.checked_add(1))
                .ok_or_else(overflow)?;
        }
        if with_plugin {
            total = total
                .checked_add(plugin.len())
                .and_then(|n| n.checked_add(1))
                .ok_or_else(overflow)?;
        }
        if let Some(ref attrs) = attrs {
            total = total
                .checked_add(lenenc_size(attrs.len()))
                .and_then(|n| n.checked_add(attrs.len()))
                .ok_or_else(overflow)?;
        }
        let mut p = SecureVec::with_capacity(total).map_err(allocation)?;
        p.extend(&self.sess.caps.bits().to_le_bytes())
            .map_err(allocation)?;
        p.extend(&Self::max_packet(opts).to_le_bytes())
            .map_err(allocation)?;
        p.push(self.collation()).map_err(allocation)?;
        p.extend(&[0u8; 23]).map_err(allocation)?;
        p.extend(user).map_err(allocation)?;
        p.push(0).map_err(allocation)?;
        // CLIENT_SECURE_CONNECTION: a one-byte length (a scramble is 20 or 32 bytes).
        p.push(auth_len).map_err(allocation)?;
        p.extend(&response).map_err(allocation)?;
        if with_db {
            p.extend(db).map_err(allocation)?;
            p.push(0).map_err(allocation)?;
        }
        if with_plugin {
            p.extend(plugin).map_err(allocation)?;
            p.push(0).map_err(allocation)?;
        }
        if let Some(ref attrs) = attrs {
            put_lenenc(&mut p, attrs.len())?;
            p.extend(attrs).map_err(allocation)?;
        }
        self.send(None, &p).await
    }

    /// Read the server's answers to the handshake response until it says OK: a fast-auth success, a full
    /// authentication request (the password over TLS or a socket, else RSA-encrypted to the server's key) and one
    /// auth switch.
    async fn continue_auth(&mut self, crypto: &dyn Crypto, opts: &Opts) -> Result<()> {
        let mut switched = false;
        for _ in 0..AUTH_PACKETS {
            let payload = self.read_packet().await?;
            match (self.sess.plugin, payload[0]) {
                (_, 0x00) => {
                    self.sess.status = ok_status(&payload).inspect_err(|_| self.broken = true)?;
                    return Ok(());
                }
                (Plug::Sha2, 0x01) => match payload.get(1) {
                    // Fast authentication succeeded: the OK packet follows.
                    Some(0x03) => {}
                    Some(0x04) => self.full_auth(crypto, opts).await?,
                    _ => {
                        self.broken = true;
                        return Err(Error::Protocol("an unexpected authentication packet"));
                    }
                },
                (_, 0xfe) if !switched && payload.len() > 1 => {
                    switched = true;
                    let rest = &payload[1..];
                    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
                    let plugin = match &rest[..end] {
                        b"mysql_native_password" => Plug::Native,
                        b"caching_sha2_password" => Plug::Sha2,
                        b"mysql_clear_password" => Plug::Clear,
                        _ => {
                            self.broken = true;
                            return Err(Error::Config(
                                "the server asked for an authentication plugin this store does not \
                                 speak (mysql_native_password, caching_sha2_password and, when \
                                 enabled, mysql_clear_password)",
                            ));
                        }
                    };
                    let mut data = rest.get(end + 1..).unwrap_or_default().to_vec();
                    if data.last() == Some(&0) {
                        data.pop();
                    }
                    self.sess.plugin = plugin;
                    self.sess.nonce = data;
                    let response = self.auth_response(crypto, opts, plugin, &self.sess.nonce)?;
                    self.send(None, &response).await?;
                }
                _ => {
                    self.broken = true;
                    return Err(Error::Protocol("an unexpected authentication packet"));
                }
            }
        }
        // A real exchange is at most an auth switch, one fast-auth or full-auth marker, then OK.
        self.broken = true;
        Err(Error::Protocol("too many authentication packets"))
    }

    async fn full_auth(&mut self, crypto: &dyn Crypto, opts: &Opts) -> Result<()> {
        // Over a unix socket or TLS the password goes as is (libmysqlclient's rule).
        if self.sess.socket || self.sess.tls {
            return self.send(None, &Self::password_nul(opts)?).await;
        }
        let pin = required_rsa_pin(opts)?;
        self.send(None, &[0x02]).await?;
        let reply = self.read_packet().await?;
        let der = pem_der(reply.get(1..).unwrap_or_default())
            .ok_or(Error::Protocol("the server's public key is not PEM"))?;
        {
            let seen = crypto.digest(Hash::Sha256, &der)?;
            if seen.as_slice() != pin {
                self.broken = true;
                return Err(Error::Config(
                    "the MySQL server's RSA public key does not match the operator's \
                     `server_public_key_sha256` pin, so the password was not sent: check the pin \
                     against the server's key",
                ));
            }
        }
        let nonce = &self.sess.nonce;
        if nonce.is_empty() {
            return Err(Error::Protocol("no nonce to encrypt the password with"));
        }
        let plain = Self::password_nul(opts)?;
        let mut masked = SecureVec::with_capacity(plain.len()).map_err(allocation)?;
        for (i, byte) in plain.iter().enumerate() {
            masked
                .push(byte ^ nonce[i % nonce.len()])
                .map_err(allocation)?;
        }
        let encrypted = crypto.rsa_oaep_sha1(&der, &masked)?;
        self.send(None, &encrypted).await
    }

    // ---- statements ----

    /// Roll back a transaction dropped uncommitted.
    async fn settle(&mut self) -> Result<()> {
        if self.broken {
            return Err(Error::Io("connection is broken"));
        }
        if self.rollback_pending {
            self.rollback_pending = false;
            if let Err(e) = self.run(b"ROLLBACK", 0).await {
                self.broken = true;
                return Err(e);
            }
        }
        Ok(())
    }

    async fn run(&mut self, sql: impl AsRef<[u8]>, keep: usize) -> Result<Vec<Row>> {
        self.command(COM_QUERY, sql.as_ref()).await?;
        drop(sql);
        self.read_result(keep).await
    }

    /// Drain and validate the whole result, retaining at most the rows requested by the caller.
    async fn read_result(&mut self, keep: usize) -> Result<Vec<Row>> {
        let was_broken = self.broken;
        // Cancellation leaves an incomplete result on the stream, so presume it unusable until
        // the full result or a native server ERR has been consumed.
        self.broken = true;
        let result = self.read_result_inner(keep).await;
        if result.is_ok() || matches!(&result, Err(Error::MySql(_))) {
            self.broken = was_broken;
        }
        result
    }

    /// Caller (`read_result`) owns `self.broken` for the whole result read.
    async fn read_result_inner(&mut self, keep: usize) -> Result<Vec<Row>> {
        let mut packet = self.read_packet().await?;
        match packet[0] {
            0x00 => {
                self.sess.status = ok_status(&packet)?;
                return Ok(Vec::new());
            }
            0xfb => {
                return Err(Error::Protocol("LOCAL INFILE is not supported"));
            }
            _ => {}
        }
        let count = match lenenc(&packet) {
            Some((n, used)) if used == packet.len() && n > 0 && n <= MAX_COLUMNS as u64 => {
                usize::try_from(n).unwrap_or(0)
            }
            _ => {
                return Err(Error::Protocol("a malformed result set header"));
            }
        };
        let mut storage = account_result_bytes(0, count * std::mem::size_of::<Column>())?;
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            self.read_packet_into(&mut packet).await?;
            storage = account_result_bytes(storage, packet.len())?;
            let mut input = ParseBuf(&packet[..]);
            let column: Column = input
                .parse(())
                .map_err(|_| Error::Protocol("a malformed column definition"))?;
            if !input.0.is_empty() {
                return Err(Error::Protocol("trailing fields in a column definition"));
            }
            columns.push(column);
        }
        self.read_packet_into(&mut packet).await?;
        if !is_eof(&packet) {
            return Err(Error::Protocol("a column list not closed by EOF"));
        }
        self.sess.status = eof_status(&packet)?;
        let columns: Arc<[Column]> = columns.into();
        let row_cost = retained_row_cost(columns.len())?;
        let mut rows = RawRows(Vec::new());
        let (mut bytes, mut count) = (0usize, 0usize);
        loop {
            self.read_packet_into(&mut packet).await?;
            if is_eof(&packet) {
                self.sess.status = eof_status(&packet)?;
                break;
            }
            bytes = bytes.saturating_add(packet.len());
            count += 1;
            if count > MAX_RESULT_ROWS || bytes > MAX_RESULT_BYTES {
                return Err(Error::Limit("a result set over the client's limit"));
            }
            let retain = rows.0.len() < keep;
            if retain {
                storage = account_result_bytes(storage, row_cost)?;
                rows.0
                    .try_reserve(1)
                    .map_err(|_| allocation(busbar_plugin_sdk::secure::Overflow))?;
            }
            if let Some(row) = parse_row(&packet, &columns, retain)? {
                rows.0.push(row);
            }
        }
        Ok(std::mem::take(&mut rows.0))
    }

    async fn query_rows(&mut self, sql: impl AsRef<[u8]>, keep: usize) -> Result<Vec<Row>> {
        self.settle().await?;
        self.run(sql, keep).await
    }

    pub(crate) async fn ping(&mut self) -> Result<()> {
        self.settle().await?;
        self.command(COM_PING, &[]).await?;
        let packet = self.read_packet().await?;
        self.sess.status = ok_status(&packet).inspect_err(|_| self.broken = true)?;
        Ok(())
    }

    pub(crate) async fn query<T: FromRow>(&mut self, sql: impl AsRef<str>) -> Result<Vec<T>> {
        let rows = self
            .query_rows(sql.as_ref().as_bytes(), MAX_RESULT_ROWS)
            .await?;
        convert_rows(rows)
    }

    pub(crate) async fn query_first<T: FromRow>(
        &mut self,
        sql: impl AsRef<str>,
    ) -> Result<Option<T>> {
        let rows = self.query_rows(sql.as_ref().as_bytes(), 1).await?;
        RemainingRows(rows.into_iter())
            .next()
            .map(convert::<T>)
            .transpose()
    }

    pub(crate) async fn query_drop(&mut self, sql: impl AsRef<str>) -> Result<()> {
        self.query_rows(sql.as_ref().as_bytes(), 0).await.map(drop)
    }

    /// The explicitly admitted client command ceiling, enforced by `command` on this same session.
    /// A handshake default, reply limit or raw server max_allowed_packet is not an observed exact server
    /// receive bound. Native allocation/rounding can differ, so that unqualified path stays unknown.
    pub(crate) fn request_limit(&self) -> Option<usize> {
        self.sess.client_request_limit
    }

    async fn exec_rows(&mut self, sql: &str, params: Params, keep: usize) -> Result<Vec<Row>> {
        let text = render_statement(sql, params)?;
        self.query_rows(text, keep).await
    }

    pub(crate) async fn exec<T: FromRow>(
        &mut self,
        sql: impl AsRef<str>,
        params: impl Into<Params>,
    ) -> Result<Vec<T>> {
        let rows = self
            .exec_rows(sql.as_ref(), params.into(), MAX_RESULT_ROWS)
            .await?;
        convert_rows(rows)
    }

    pub(crate) async fn exec_first<T: FromRow>(
        &mut self,
        sql: impl AsRef<str>,
        params: impl Into<Params>,
    ) -> Result<Option<T>> {
        let rows = self.exec_rows(sql.as_ref(), params.into(), 1).await?;
        RemainingRows(rows.into_iter())
            .next()
            .map(convert::<T>)
            .transpose()
    }

    pub(crate) async fn exec_drop(
        &mut self,
        sql: impl AsRef<str>,
        params: impl Into<Params>,
    ) -> Result<()> {
        self.exec_rows(sql.as_ref(), params.into(), 0)
            .await
            .map(drop)
    }

    /// `START TRANSACTION`: rolled back unless committed.
    pub(crate) async fn start_transaction(&mut self) -> Result<Transaction<'_>> {
        self.query_drop("START TRANSACTION").await?;
        Ok(Transaction {
            conn: self,
            done: false,
        })
    }

    /// `START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY` under REPEATABLE READ: every read until the
    /// commit sees one point in time.
    pub(crate) async fn start_snapshot(&mut self) -> Result<Transaction<'_>> {
        self.query_drop("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .await?;
        self.query_drop("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await?;
        Ok(Transaction {
            conn: self,
            done: false,
        })
    }
}

/// Select the configured public-key pin for plaintext full authentication.
fn required_rsa_pin(opts: &Opts) -> Result<[u8; 32]> {
    opts.rsa_pin.ok_or(Error::Config(
        "plaintext MySQL full authentication requires an operator \
         `server_public_key_sha256` pin before requesting the server's RSA key",
    ))
}

/// The actual text-protocol renderer, shared by execution and the candidate's pre-send measurement.
pub(crate) fn render_statement(sql: &str, params: Params) -> Result<SecureVec> {
    crate::sql::render_owned(sql, params).map_err(|m| match m {
        crate::sql::Mismatch::Allocation => allocation(busbar_plugin_sdk::secure::Overflow),
        other => Error::Sql(other.to_string()),
    })
}

/// A transaction; rolled back unless committed (before the connection's next statement).
pub(crate) struct Transaction<'a> {
    conn: &'a mut Conn,
    done: bool,
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.conn.rollback_pending = true;
        }
    }
}

impl std::ops::Deref for Transaction<'_> {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        self.conn
    }
}

impl std::ops::DerefMut for Transaction<'_> {
    fn deref_mut(&mut self) -> &mut Conn {
        self.conn
    }
}

impl Transaction<'_> {
    pub(crate) async fn commit(mut self) -> Result<()> {
        self.conn.query_drop("COMMIT").await?;
        self.done = true;
        Ok(())
    }

    pub(crate) async fn rollback(mut self) -> Result<()> {
        self.conn.query_drop("ROLLBACK").await?;
        self.done = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_accounting_bounds_metadata_and_retained_row_structures() {
        let row = retained_row_cost(2).unwrap();
        assert_eq!(
            row,
            std::mem::size_of::<Row>() + 2 * std::mem::size_of::<Option<Value>>()
        );
        assert_eq!(
            account_result_bytes(MAX_RESULT_BYTES - row, row).unwrap(),
            MAX_RESULT_BYTES
        );
        assert!(account_result_bytes(MAX_RESULT_BYTES, row).is_err());
        assert!(account_result_bytes(MAX_RESULT_BYTES, 1).is_err());
        assert!(account_result_bytes(usize::MAX, 1).is_err());
    }

    fn byte_columns(count: usize) -> Arc<[Column]> {
        (0..count)
            .map(|_| Column::new(ColumnType::MYSQL_TYPE_VAR_STRING))
            .collect::<Vec<_>>()
            .into()
    }

    #[test]
    fn row_fields_must_match_the_declared_column_count() {
        let columns = byte_columns(1);
        assert!(parse_row(&[1, b'a', 1, b'b'], &columns, true).is_err());
        assert!(parse_row(&[1, b'a', 1, b'b'], &columns, false).is_err());
    }

    #[test]
    fn protocol_41_eof_has_exactly_five_bytes() {
        assert!(eof_status(&[0xfe, 0, 0, 0, 0]).is_ok());
        assert!(eof_status(&[0xfe]).is_err());
        assert!(eof_status(&[0xfe, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn result_terminators_refuse_unrequested_additional_results() {
        let flags = StatusFlags::SERVER_MORE_RESULTS_EXISTS.bits().to_le_bytes();
        assert!(ok_status(&[0, 0, 0, flags[0], flags[1], 0, 0]).is_err());
        assert!(eof_status(&[0xfe, 0, 0, flags[0], flags[1]]).is_err());
    }

    #[test]
    fn server_errors_retain_only_static_safe_labels_and_valid_states() {
        let error = parse_err(b"\xff\x15\x04#42000statement rejected").unwrap();
        assert_eq!(error.code, 1045);
        assert_eq!(error.state, *b"42000");
        assert_eq!(error.message, "server error");
        let error = parse_err(b"\xff\x15\x04#abcdeunclassified").unwrap();
        assert_eq!(error.state, *b"HY000");
    }

    #[test]
    fn plaintext_full_auth_requires_an_operator_rsa_pin() {
        let missing = Opts::parse("mysql://u:p@host/db?ssl-mode=DISABLED").unwrap();
        assert!(matches!(required_rsa_pin(&missing), Err(Error::Config(_))));

        let configured = Opts::parse(&format!(
            "mysql://u:p@host/db?ssl-mode=DISABLED&server_public_key_sha256={}",
            "ab".repeat(32)
        ))
        .unwrap();
        assert_eq!(required_rsa_pin(&configured).unwrap(), [0xab; 32]);
    }

    #[test]
    fn length_encoded_integers_round_trip() {
        for n in [0usize, 250, 251, 65_535, 65_536, 16_777_215, 16_777_216] {
            let mut out = SecureVec::new();
            put_lenenc(&mut out, n).unwrap();
            assert_eq!(lenenc(&out), Some((n as u64, out.len())), "{n}");
        }
        assert_eq!(lenenc(&[0xfb]), None);
        assert_eq!(lenenc(&[0xfc, 1]), None);
    }

    #[test]
    fn an_err_packet_carries_its_code_state_and_text() {
        let mut packet = vec![0xff, 0x26, 0x04, b'#'];
        packet.extend_from_slice(b"23000Duplicate entry 'secret' for key 'PRIMARY'");
        let e = parse_err(&packet).unwrap();
        assert_eq!((e.code, &e.state), (1062, b"23000"));
        // A duplicate entry never shows the value it names.
        assert_eq!(e.to_string(), "ERROR 1062 (23000): duplicate PRIMARY");
        // MySQL 8.0.19+ names the primary key with its table.
        let mut packet = vec![0xff, 0x26, 0x04, b'#'];
        packet.extend_from_slice(b"23000Duplicate entry 'x' for key 'busbar_v4_records.PRIMARY'");
        assert_eq!(parse_err(&packet).unwrap().message, "duplicate PRIMARY");
        let mut packet = vec![0xff, 0x26, 0x04, b'#'];
        packet.extend_from_slice(b"23000Duplicate entry 'x' for key 'busbar_v4_records.other'");
        assert_eq!(parse_err(&packet).unwrap().message, "duplicate key");
        // MariaDB's progress report is not an error.
        assert!(parse_err(&[0xff, 0xff, 0xff, 1, 2]).is_none());
        // Without a SQLSTATE marker the state is HY000.
        let e = parse_err(&[0xff, 0x01, 0x00, b'x']).unwrap();
        assert_eq!((&e.state, e.message), (b"HY000", "server error"));
    }

    #[test]
    fn an_ok_packet_yields_its_status_flags() {
        // OK: affected 0, insert id 0, status SERVER_STATUS_IN_TRANS (0x0001), warnings 0.
        let status = ok_status(&[0x00, 0, 0, 0x01, 0x00, 0, 0]).unwrap();
        assert!(status.contains(StatusFlags::SERVER_STATUS_IN_TRANS));
        assert!(ok_status(&[0x00, 0]).is_err());
    }

    #[test]
    fn a_pem_public_key_decodes_to_its_der() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x05];
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n");
        assert_eq!(pem_der(pem.as_bytes()).as_deref(), Some(&der[..]));
        assert!(pem_der(b"not pem \xff").is_none());
    }

    /// A deterministic stand-in for the host's digests: the scramble algebra is what is tested.
    struct Echo;
    impl Crypto for Echo {
        fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec> {
            let n = if matches!(hash, Hash::Sha1) { 20 } else { 32 };
            let mut out = vec![0u8; n];
            for (i, b) in data.iter().enumerate() {
                out[i % n] = out[i % n]
                    .wrapping_mul(31)
                    .wrapping_add(*b)
                    .wrapping_add(i as u8);
            }
            Ok(SecureVec::from(out))
        }
        fn rsa_oaep_sha1(&self, _: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
            Ok(plain.to_vec())
        }
        fn random(&self, buf: &mut [u8]) -> Result<()> {
            buf.fill(7);
            Ok(())
        }
    }

    #[test]
    fn a_scramble_is_empty_for_no_password_and_xors_two_digests_otherwise() {
        let nonce = [7u8; 20];
        assert!(scramble_native(&Echo, b"", &nonce).unwrap().is_empty());
        assert!(scramble_sha2(&Echo, b"", &nonce).unwrap().is_empty());
        assert_eq!(scramble_native(&Echo, b"pw", &nonce).unwrap().len(), 20);
        assert_eq!(scramble_sha2(&Echo, b"pw", &nonce).unwrap().len(), 32);
        let a = scramble_sha2(&Echo, b"pw", &nonce).unwrap();
        let b = scramble_sha2(&Echo, b"pw2", &nonce).unwrap();
        assert_ne!(a.as_slice(), b.as_slice());
    }

    /// DES-store-zeroizing-residual T2 (#24): a digest the handshake asks for comes back in an SDK
    /// `SecureVec`, from the host and from a test stand-in alike.
    #[test]
    fn crypto_digests_are_sdk_secure_vecs() {
        let _: fn(&Ctx<'static>, Hash, &[u8]) -> Result<SecureVec> =
            <Ctx<'static> as Crypto>::digest;
        let _: fn(&Echo, Hash, &[u8]) -> Result<SecureVec> = <Echo as Crypto>::digest;
    }

    /// TRANSPORT-SECURITY-POLICY 5 and 8 mysql P arm, declined TLS: a server whose handshake lacks CLIENT_SSL fails the
    /// TLS-in-band step with the policy text, and nothing at all reaches the server (no SSLRequest, no login in
    /// clear).
    #[test]
    fn a_server_that_does_not_offer_tls_is_refused_and_nothing_is_sent() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let opts = Opts::parse(&format!("mysql://u:p@127.0.0.1:{}/d", addr.port())).unwrap();
        assert!(opts.tls, "no ssl-mode asks for TLS");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
            let refused = conn
                .secure(&opts, CapabilityFlags::CLIENT_PROTOCOL_41)
                .await;
            match refused {
                Err(Error::Config(text)) => assert_eq!(text, DECLINED_TLS),
                _ => panic!("a server without CLIENT_SSL must be refused with the policy text"),
            }
            assert!(conn.broken, "the connection is dead after the refusal");
            drop(conn);
        });
        let (mut server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut received = Vec::new();
        server.read_to_end(&mut received).unwrap();
        assert!(
            received.is_empty(),
            "nothing is sent in clear: {received:?}"
        );
    }

    /// The scramble algebra itself, against the stand-in digest (position-dependent, so concatenation order and
    /// which digest is XORed both matter).
    #[test]
    fn a_scramble_is_the_documented_composition_of_its_digests() {
        let nonce: Vec<u8> = (1..=20).collect();
        let d = |hash, data: &[u8]| Crypto::digest(&Echo, hash, data).unwrap();
        let cat = |a: &[u8], b: &[u8]| [a, b].concat();
        let s1 = d(Hash::Sha1, b"pw");
        let s2 = d(Hash::Sha1, &s1);
        let native = xor(&s1, &d(Hash::Sha1, &cat(&nonce, &s2))).unwrap();
        assert_eq!(
            scramble_native(&Echo, b"pw", &nonce).unwrap().as_slice(),
            native.as_slice()
        );
        let s1 = d(Hash::Sha256, b"pw");
        let s2 = d(Hash::Sha256, &s1);
        let sha2 = xor(&s1, &d(Hash::Sha256, &cat(&s2, &nonce))).unwrap();
        assert_eq!(
            scramble_sha2(&Echo, b"pw", &nonce).unwrap().as_slice(),
            sha2.as_slice()
        );
        assert_ne!(native.as_slice(), &sha2[..20]);
    }

    /// One kept session per pooled id: the session a connection put back last is the one its id reuses.
    #[test]
    fn a_pooled_id_keeps_only_its_latest_session() {
        let opts = Opts::parse("mysql://u@h/d").unwrap();
        let kept = Kept::new();
        let mut stale = Session::new(&opts);
        stale.server_version = Some((5, 0, 0));
        let mut fresh = Session::new(&opts);
        fresh.server_version = Some((8, 0, 36));
        kept.put(7, stale);
        kept.put(7, fresh);
        let taken = kept.take(7).unwrap();
        assert_eq!(taken.server_version, Some((8, 0, 36)));
        assert!(kept.take(7).is_none(), "no stale entry is left behind");
    }

    /// A server that never ends the authentication exchange is refused after a bounded number of packets.
    #[test]
    fn an_endless_authentication_exchange_is_refused() {
        use std::io::{Read, Write};
        use std::time::Duration;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut script = Vec::new();
            for seq in 0..=u8::try_from(AUTH_PACKETS).unwrap() {
                // Fast authentication succeeded (01 03), again and again: never an OK.
                script.extend_from_slice(&[2, 0, 0, seq, 0x01, 0x03]);
            }
            socket.write_all(&script).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut rest = Vec::new();
            let _ = socket.read_to_end(&mut rest);
        });
        let opts = Opts::parse(&format!(
            "mysql://u:p@127.0.0.1:{}/d?ssl-mode=DISABLED",
            addr.port()
        ))
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
            conn.sess.plugin = Plug::Sha2;
            match conn.continue_auth(&Echo, &opts).await {
                Err(Error::Protocol(text)) => assert_eq!(text, "too many authentication packets"),
                _ => panic!("an exchange that never says OK must be refused"),
            }
            assert!(conn.broken);
            drop(conn);
        });
        server.join().unwrap();
    }

    #[test]
    fn client_result_limits_map_to_failed_limit() {
        assert_eq!(
            account_result_bytes(MAX_RESULT_STORAGE, 1)
                .unwrap_err()
                .into_fail()
                .code(),
            failed::F_LIMIT
        );
        assert_eq!(
            retained_row_cost(usize::MAX)
                .unwrap_err()
                .into_fail()
                .code(),
            failed::F_LIMIT
        );
    }

    fn server_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len())
            .expect("small packet")
            .to_le_bytes();
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&[len[0], len[1], len[2], seq]);
        out.extend_from_slice(payload);
        out
    }

    fn greeting_payload(protocol: u8, caps: CapabilityFlags, plugin: &[u8]) -> Vec<u8> {
        let bits = caps.bits();
        let lower = (bits as u16).to_le_bytes();
        let upper = ((bits >> 16) as u16).to_le_bytes();
        let mut out = Vec::new();
        out.push(protocol);
        out.extend_from_slice(b"8.0.36\0");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&[1u8; 8]);
        out.push(0);
        out.extend_from_slice(&lower);
        out.push(45);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&upper);
        out.push(if caps.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
            21
        } else {
            0
        });
        out.extend_from_slice(&[0u8; 10]);
        if caps.contains(CapabilityFlags::CLIENT_SECURE_CONNECTION) {
            out.extend_from_slice(&[2u8; 12]);
            out.push(0);
        }
        if caps.contains(CapabilityFlags::CLIENT_PLUGIN_AUTH) {
            out.extend_from_slice(plugin);
            out.push(0);
        }
        out
    }

    fn read_client_packet(stream: &mut std::net::TcpStream) -> Option<(u8, Vec<u8>)> {
        use std::io::Read;
        let mut hdr = [0u8; 4];
        if stream.read_exact(&mut hdr).is_err() {
            return None;
        }
        let len = usize::from(hdr[0]) | usize::from(hdr[1]) << 8 | usize::from(hdr[2]) << 16;
        let mut body = vec![0u8; len];
        if stream.read_exact(&mut body).is_err() {
            return None;
        }
        Some((hdr[3], body))
    }

    #[test]
    fn handshake_refuses_bad_protocol_and_missing_required_caps() {
        use std::io::Write;
        let base_caps = CapabilityFlags::CLIENT_PROTOCOL_41
            | CapabilityFlags::CLIENT_SECURE_CONNECTION
            | CapabilityFlags::CLIENT_PLUGIN_AUTH;
        for (protocol, caps, expected) in [
            (9u8, base_caps, "an unsupported protocol version"),
            (
                10,
                CapabilityFlags::CLIENT_SECURE_CONNECTION | CapabilityFlags::CLIENT_PLUGIN_AUTH,
                "the server must set CLIENT_PROTOCOL_41",
            ),
            (
                10,
                CapabilityFlags::CLIENT_PROTOCOL_41 | CapabilityFlags::CLIENT_PLUGIN_AUTH,
                "the server must set CLIENT_SECURE_CONNECTION",
            ),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let greeting = server_packet(
                0,
                &greeting_payload(protocol, caps, b"mysql_native_password"),
            );
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let _ = socket.write_all(&greeting);
            });
            let opts = Opts::parse(&format!(
                "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
                addr.port()
            ))
            .unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let stream = std::net::TcpStream::connect(addr).unwrap();
                match Conn::open_socket(&Echo, &opts, stream).await {
                    Err(Error::Protocol(text)) => assert_eq!(text, expected),
                    Ok(_) => panic!("expected Protocol({expected}), got Ok(Conn)"),
                    Err(other) => panic!("expected Protocol({expected}), got Err({other:?})"),
                }
            });
            server.join().unwrap();
        }
    }

    #[test]
    fn handshake_response_gates_plugin_attrs_and_db_on_negotiated_caps() {
        use mysql_common::packets::HandshakeResponse;
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let caps = CapabilityFlags::CLIENT_PROTOCOL_41 | CapabilityFlags::CLIENT_SECURE_CONNECTION;
        let greeting = server_packet(0, &greeting_payload(10, caps, b""));
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.write_all(&greeting).unwrap();
            let (seq, body) = read_client_packet(&mut socket).unwrap();
            assert_eq!(seq, 1);
            socket
                .write_all(&server_packet(2, &[0x00, 0, 0, 0x02, 0x00, 0, 0]))
                .unwrap();
            let (qseq, _) = read_client_packet(&mut socket).unwrap();
            assert_eq!(qseq, 0);
            socket
                .write_all(&server_packet(1, &[0x00, 0, 0, 0x02, 0x00, 0, 0]))
                .unwrap();
            body
        });
        let opts = Opts::parse(&format!(
            "mysql://u@127.0.0.1:{}/db?ssl-mode=DISABLED",
            addr.port()
        ))
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            let conn = Conn::open_socket(&Echo, &opts, stream).await.unwrap();
            drop(conn);
        });
        let raw_resp = server.join().unwrap();
        let mut buf = ParseBuf(&raw_resp);
        let resp: HandshakeResponse<'_> = buf.parse(()).unwrap();
        assert!(
            buf.0.is_empty(),
            "exact wire framing with no trailing bytes"
        );
        assert_eq!(resp.user(), b"u");
        assert_eq!(resp.db_name(), None);
        assert!(resp.auth_plugin().is_none());
        assert!(resp.connect_attributes().is_none());
    }

    #[test]
    fn auth_switch_and_cleartext_plugin_gating() {
        use std::io::Write;
        let run_auth =
            |url: &str, switch_payload: Vec<u8>, reply_ok: bool| -> (Result<()>, Vec<u8>) {
                let opts = Opts::parse(url).unwrap();
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let server = std::thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .write_all(&server_packet(0, &switch_payload))
                        .unwrap();
                    let mut got = Vec::new();
                    if reply_ok {
                        if let Some((_, body)) = read_client_packet(&mut socket) {
                            got = body;
                            let _ = socket
                                .write_all(&server_packet(2, &[0x00, 0, 0, 0x02, 0x00, 0, 0]));
                        }
                    }
                    got
                });
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let ans = runtime.block_on(async {
                    let stream = std::net::TcpStream::connect(addr).unwrap();
                    let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
                    conn.sess.plugin = Plug::Sha2;
                    conn.sess.nonce = vec![9u8; 20];
                    conn.continue_auth(&Echo, &opts).await
                });
                (ans, server.join().unwrap())
            };

        let mut to_native = vec![0xfe];
        to_native.extend_from_slice(b"mysql_native_password\0");
        to_native.extend_from_slice(&[3u8; 20]);
        to_native.push(0);
        let (ans, body) = run_auth(
            "mysql://u:pw@127.0.0.1/d?ssl-mode=DISABLED",
            to_native,
            true,
        );
        assert!(ans.is_ok());
        assert_eq!(body.len(), 20);

        let (ans, _) = run_auth(
            "mysql://u:pw@127.0.0.1/d?ssl-mode=DISABLED",
            b"\xfedialog\0nonce\0".to_vec(),
            false,
        );
        assert!(matches!(ans, Err(Error::Config(_))));

        let (ans, _) = run_auth(
            "mysql://u:pw@127.0.0.1/d?ssl-mode=DISABLED",
            b"\xfemysql_clear_password\0\0".to_vec(),
            false,
        );
        assert!(matches!(ans, Err(Error::Config(_))));

        let (ans, _) = run_auth(
            "mysql://u:pw@127.0.0.1/d?ssl-mode=DISABLED&enable_cleartext_plugin=true",
            b"\xfemysql_clear_password\0\0".to_vec(),
            false,
        );
        assert!(matches!(ans, Err(Error::Config(_))));

        let (ans, body) = run_auth(
            "mysql://u:pw@127.0.0.1/d?socket=/tmp/test.sock&enable_cleartext_plugin=true",
            b"\xfemysql_clear_password\0\0".to_vec(),
            true,
        );
        assert!(ans.is_ok());
        assert_eq!(body, b"pw\0");
    }

    #[test]
    fn init_batch_sets_autocommit_and_falls_back_to_init_statements() {
        use std::io::Write;
        assert!(INIT_BATCH.starts_with("SET SESSION autocommit = 1"));
        assert_eq!(INIT[0], "SET SESSION autocommit = 1");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let caps = CapabilityFlags::CLIENT_PROTOCOL_41
            | CapabilityFlags::CLIENT_SECURE_CONNECTION
            | CapabilityFlags::CLIENT_PLUGIN_AUTH;
        let greeting = server_packet(0, &greeting_payload(10, caps, b"mysql_native_password"));
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.write_all(&greeting).unwrap();
            let _ = read_client_packet(&mut socket).unwrap();
            socket
                .write_all(&server_packet(2, &[0x00, 0, 0, 0x02, 0x00, 0, 0]))
                .unwrap();
            // Reject INIT_BATCH with ER_PARSE_ERROR (1064 = 0x0428).
            let (_, batch) = read_client_packet(&mut socket).unwrap();
            assert_eq!(batch[0], COM_QUERY);
            assert_eq!(&batch[1..], INIT_BATCH.as_bytes());
            socket
                .write_all(&server_packet(1, b"\xff\x28\x04#42000unsupported batch"))
                .unwrap();
            let mut seen = Vec::new();
            for _ in 0..INIT.len() {
                let (_, stmt) = read_client_packet(&mut socket).unwrap();
                assert_eq!(stmt[0], COM_QUERY);
                seen.push(String::from_utf8(stmt[1..].to_vec()).unwrap());
                socket
                    .write_all(&server_packet(1, &[0x00, 0, 0, 0x02, 0x00, 0, 0]))
                    .unwrap();
            }
            seen
        });
        let opts = Opts::parse(&format!(
            "mysql://u@127.0.0.1:{}/d?ssl-mode=DISABLED",
            addr.port()
        ))
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            let conn = Conn::open_socket(&Echo, &opts, stream).await.unwrap();
            drop(conn);
        });
        let seen = server.join().unwrap();
        assert_eq!(seen, INIT);
    }

    #[test]
    fn typed_and_local_infile_wire_edges() {
        use std::io::Write;
        let signed = Column::new(ColumnType::MYSQL_TYPE_LONGLONG);
        assert_eq!(
            typed(&signed, RawBytes::new(b"-42".as_slice())),
            Value::Int(-42)
        );
        assert_eq!(
            typed(&signed, RawBytes::new(b"not-int".as_slice())),
            Value::Bytes(b"not-int".to_vec())
        );
        let text = Column::new(ColumnType::MYSQL_TYPE_VAR_STRING);
        assert_eq!(
            typed(&text, RawBytes::new(b"42".as_slice())),
            Value::Bytes(b"42".to_vec())
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = read_client_packet(&mut socket).unwrap();
            socket.write_all(&server_packet(1, &[0xfb, b'x'])).unwrap();
        });
        let opts = Opts::parse("mysql://u@127.0.0.1/d?ssl-mode=DISABLED").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            let mut conn = Conn::new(Io::Socket(stream), Session::new(&opts), 0);
            match conn.query_drop("SELECT 1").await {
                Err(Error::Protocol(msg)) => assert_eq!(msg, "LOCAL INFILE is not supported"),
                other => panic!("expected LOCAL INFILE refusal, got {other:?}"),
            }
            assert!(conn.broken);
        });
        server.join().unwrap();
    }
}

// The rc1 promise suite: caching_sha2_password full authentication (PROM-4de5ddc6fa5270a3, PROM-0d66b0a3e1d4e68a).
#[cfg(test)]
#[path = "tests/rc1_promises.rs"]
mod rc1_promises;
