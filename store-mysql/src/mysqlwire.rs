// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MySQL client protocol over the host's connector: the `mysql` driver's connection logic (`mysql` 28, the `minimal-rust` build), every byte through the op's one connection ([`Wire`], the store SDK's `wire`), so this store opens no socket of its own.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::fmt::Write as _;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use busbar_contract::abi::sdk::wipe::wipe_bytes;
use busbar_contract::secure::{SecureString, SecureVec};
use bytes::BytesMut;
use mysql_common::constants::{
    CapabilityFlags, ColumnType, Command, StatusFlags, DEFAULT_MAX_ALLOWED_PACKET, MAX_PAYLOAD_LEN,
};
use mysql_common::io::{ParseBuf, ReadMysqlExt};
use mysql_common::packets::NullBitmap;
use mysql_common::packets::{
    AuthPlugin, AuthSwitchRequest, Column, ComStmtExecuteRequestBuilder, CommonOkPacket, ErrPacket,
    HandshakePacket, OkPacketDeserializer, OkPacketKind, OldAuthSwitchRequest, OldEofPacket,
    ResultSetTerminator, StmtPacket,
};
use mysql_common::proto::codec::{CodecSink, CodecSource, Compression, PacketCodec};
use mysql_common::proto::MySerialize;
use mysql_common::row::convert::{from_row_opt, FromRow};
use mysql_common::value::{BinValue, ServerSide, TextValue, ValueDeserializer};

pub use mysql_common::params::Params;
pub use mysql_common::row::Row;
pub use mysql_common::value::Value;

use crate::credentials::{CredUrl, MysqlAuth, MysqlHandshake, PasswordAt};
use crate::query_hash::QueryMap;
use busbar_contract::abi::sdk::cred::Seal;
use busbar_contract::abi::sdk::store::wire::Wire;

struct SecretParams(Params);

impl Drop for SecretParams {
    fn drop(&mut self) {
        match &mut self.0 {
            Params::Empty => {}
            Params::Positional(values) => values.iter_mut().for_each(wipe_value),
            Params::Named(values) => values.values_mut().for_each(wipe_value),
        }
    }
}

struct SecretValues(Vec<Value>);

impl Drop for SecretValues {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(wipe_value);
    }
}

fn wipe_value(value: &mut Value) {
    if let Value::Bytes(bytes) = value {
        wipe_bytes(bytes);
    }
}

struct SecretRows(Vec<Row>);
impl Drop for SecretRows {
    fn drop(&mut self) {
        for row in &mut self.0 {
            for index in 0..row.len() {
                if let Some(mut value) = row.take::<Value, _>(index) {
                    wipe_value(&mut value);
                }
            }
        }
    }
}

/// Admission posture, also restored after every successful connection reset.
pub(crate) const NATIVE_INIT: &[&str] = &[
    "SET SESSION sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES')",
    "SET SESSION time_zone = '+00:00'",
    "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ",
];
const BATCH_NATIVE_INIT: &str = "SET SESSION sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES'), time_zone = '+00:00', transaction_isolation = 'REPEATABLE-READ'";

/// The native identity query ([`crate::identity::native_identity`]), the first statement of every op.
pub(crate) const IDENTITY_QUERY: &str = "SELECT @@GLOBAL.server_uuid,DATABASE()";

/// Older dialects and managed SQL filters can reject the combined spelling.
/// Retry only the existing authoritative commands, never a transport/codec fault.
pub(crate) fn batching_refused(error: &Error) -> bool {
    matches!(error, Error::MySql(error) if matches!(error.code,
        1064 | 1142 | 1143 | 1193 | 1227))
}

const MAX_COLUMNS: usize = 4096;
const MAX_RESULT_ROWS: usize = 1_000_000;
const MAX_RESULT_BYTES: usize = 256 * 1024 * 1024;
const MAX_RESULT_SETS: usize = 64;
const MAX_PROGRESS_PACKETS: usize = 1024;
const MAX_DEFAULT_PACKET: usize = 64 * 1024 * 1024;

fn result_budget_exceeded(rows: usize, bytes: usize) -> bool {
    rows > MAX_RESULT_ROWS || bytes > MAX_RESULT_BYTES
}

/// A reusable per-connection buffer larger than this is released after use rather than kept,
/// so a burst of large values does not pin memory on an idle kept connection.
const KEEP_BUFFER: usize = 16 * 1024;
/// Column definitions remembered per connection ([`State::columns`]).
const KEEP_COLUMNS: usize = 16;
/// Request bytes a pipeline may have in flight. Small enough that the whole batch always fits
/// the socket buffers, so writing it can never wait on the server draining its answers.
const PIPELINE_BYTES: usize = 8 * 1024;

/// Named parameters, borrowed: `(name, bytes)` in any order, as `params!` named them.
pub(crate) type Args<'a> = &'a [(&'a str, &'a [u8])];

/// `args!{"ns" => a, "hash" => b}`: borrowed byte parameters for the `*_args` statements.
macro_rules! args {
    ($($name:literal => $value:expr),* $(,)?) => {
        &[$(($name, &$value[..])),*][..]
    };
}
pub(crate) use args;

/// The generic path's values for a statement that needs long data: each of `names` taken
/// from `args` (absent ones empty), owned as the `Value`s the request builder takes.
fn long_data_values(names: &[Vec<u8>], args: Args<'_>) -> SecretValues {
    let mut values = SecretValues(Vec::with_capacity(names.len()));
    for name in names {
        let value = arg(args, name).unwrap_or_default();
        values.0.push(Value::Bytes(crate::cold::owned_bytes(value)));
    }
    values
}

fn zip_args<'a, const N: usize>(
    names: [&'a str; N],
    values: [&'a [u8]; N],
) -> [(&'a str, &'a [u8]); N] {
    let mut i = 0;
    names.map(|name| {
        let value = values[i];
        i += 1;
        (name, value)
    })
}

/// The value `args` names `name` (the last, as a `params!` map keeps the last of a repeated name).
fn arg<'a>(args: Args<'a>, name: &[u8]) -> Option<&'a [u8]> {
    args.iter()
        .rev()
        .find(|(key, _)| key.as_bytes() == name)
        .map(|(_, value)| *value)
}

fn missing(name: &[u8]) -> Error {
    Error::Driver(DriverError::MissingNamedParameter(
        String::from_utf8_lossy(name).into(),
    ))
}

/// The length of `n` as a MySQL length-encoded integer.
fn lenenc_len(n: u64) -> usize {
    match n {
        0..=250 => 1,
        251..=0xffff => 3,
        0x1_0000..=0xff_ffff => 4,
        _ => 9,
    }
}

fn put_lenenc(buf: &mut SecureVec, n: u64) {
    match n {
        0..=250 => buf.extend_from_slice(&[n as u8]),
        251..=0xffff => {
            buf.extend_from_slice(&[0xfc]);
            buf.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xff_ffff => {
            buf.extend_from_slice(&[0xfd]);
            buf.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
        }
        _ => {
            buf.extend_from_slice(&[0xfe]);
            buf.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// The `COM_STMT_EXECUTE` payload `ComStmtExecuteRequestBuilder` serializes for statement `id`
/// with every parameter `Value::Bytes` (no long data), the values taken from `args` by name.
fn put_execute(buf: &mut SecureVec, id: u32, names: &[Vec<u8>], args: Args<'_>) {
    buf.extend_from_slice(&[Command::COM_STMT_EXECUTE as u8]);
    buf.extend_from_slice(&id.to_le_bytes());
    buf.extend_from_slice(&[0]); // CURSOR_TYPE_NO_CURSOR
    buf.extend_from_slice(&1u32.to_le_bytes()); // iteration count
    if names.is_empty() {
        return;
    }
    // A bytes value is never NULL: the bitmap is all zero.
    for _ in 0..names.len().div_ceil(8) {
        buf.extend_from_slice(&[0]);
    }
    buf.extend_from_slice(&[1]); // NEW_PARAMS_BOUND
    for _ in names {
        buf.extend_from_slice(&[ColumnType::MYSQL_TYPE_VAR_STRING as u8, 0]);
    }
    for name in names {
        let value = arg(args, name).unwrap_or_default();
        put_lenenc(buf, value.len() as u64);
        buf.extend_from_slice(value);
    }
}

/// The size of the `COM_STMT_EXECUTE` payload `ComStmtExecuteRequestBuilder` built for
/// `values` serializes to (long-data values are sent apart and leave no bytes in it).
fn execute_len(values: &[Value], as_long_data: bool) -> usize {
    let mut len = 10;
    if !values.is_empty() {
        len += values.len().div_ceil(8) + 1 + 2 * values.len();
    }
    for value in values {
        if !(as_long_data && matches!(value, Value::Bytes(_))) {
            len += value.bin_len() as usize;
        }
    }
    len
}

/// A connection's packet buffer (codec input, encoded output, a packet payload): a
/// [`SecureVec`], so growth moves the live bytes into a fresh block and wipes the old one, a
/// consumed prefix is wiped as it is released, and drop wipes what is left.
#[derive(Default)]
struct WireBuf(SecureVec);

impl std::ops::Deref for WireBuf {
    type Target = SecureVec;
    fn deref(&self) -> &SecureVec {
        &self.0
    }
}

impl std::ops::DerefMut for WireBuf {
    fn deref_mut(&mut self) -> &mut SecureVec {
        &mut self.0
    }
}

impl CodecSource for WireBuf {
    fn unread(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn release(&mut self, count: usize) {
        self.0.consume(count);
    }
}

impl CodecSink for WireBuf {
    fn written(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn written_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    fn append_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

/// Wipe a kept buffer's bytes and keep its allocation, unless it outgrew [`KEEP_BUFFER`].
fn wipe_kept(buf: &mut WireBuf) {
    if buf.capacity() > KEEP_BUFFER {
        *buf = WireBuf::default();
    } else {
        buf.clear();
    }
}

/// A result row whose every column is bytes, decoded straight from the binary row packet
/// without the generic `Value`/`Row` staging. Anything the fast decode does not take (a NULL,
/// a non-bytes column type, a short packet) goes through the generic parse and conversion,
/// so results and refusals are exactly the generic path's.
pub(crate) trait BytesRow: FromRow + Sized {
    const WIDTH: usize;
    fn build(next: &mut dyn FnMut() -> Option<Vec<u8>>) -> Option<Self>;
    fn wipe(&mut self);
}
impl BytesRow for Vec<u8> {
    const WIDTH: usize = 1;
    fn build(next: &mut dyn FnMut() -> Option<Vec<u8>>) -> Option<Self> {
        next()
    }
    fn wipe(&mut self) {
        wipe_bytes(self);
    }
}
impl BytesRow for (Vec<u8>, Vec<u8>) {
    const WIDTH: usize = 2;
    fn build(next: &mut dyn FnMut() -> Option<Vec<u8>>) -> Option<Self> {
        let first = next()?;
        match next() {
            Some(second) => Some((first, second)),
            None => {
                let mut first = first;
                wipe_bytes(&mut first);
                None
            }
        }
    }
    fn wipe(&mut self) {
        wipe_bytes(&mut self.0);
        wipe_bytes(&mut self.1);
    }
}

/// A fast-decoded row, wiped if it is dropped before it is handed over.
struct Held<T: BytesRow>(Option<T>);
impl<T: BytesRow> Drop for Held<T> {
    fn drop(&mut self) {
        if let Some(row) = &mut self.0 {
            row.wipe();
        }
    }
}

/// Whether the binary protocol decodes this column type as `Value::Bytes` (a length-encoded string).
fn bytes_column(column: &Column) -> bool {
    use ColumnType as T;
    matches!(
        column.column_type(),
        T::MYSQL_TYPE_STRING
            | T::MYSQL_TYPE_VAR_STRING
            | T::MYSQL_TYPE_BLOB
            | T::MYSQL_TYPE_TINY_BLOB
            | T::MYSQL_TYPE_MEDIUM_BLOB
            | T::MYSQL_TYPE_LONG_BLOB
            | T::MYSQL_TYPE_SET
            | T::MYSQL_TYPE_ENUM
            | T::MYSQL_TYPE_DECIMAL
            | T::MYSQL_TYPE_VARCHAR
            | T::MYSQL_TYPE_BIT
            | T::MYSQL_TYPE_NEWDECIMAL
            | T::MYSQL_TYPE_GEOMETRY
            | T::MYSQL_TYPE_VECTOR
            | T::MYSQL_TYPE_JSON
    )
}

/// The fast decode of [`BytesRow`]: `None` sends the packet through the generic path.
fn fast_row<T: BytesRow>(payload: &[u8], columns: &[Column]) -> Option<T> {
    if columns.len() != T::WIDTH || !columns.iter().all(bytes_column) {
        return None;
    }
    // Binary row: a 0x00 header, the server-side NULL bitmap, then the values (as `parse_row`).
    let mut input = ParseBuf(payload);
    if input.checked_eat_u8() != Some(0) {
        return None;
    }
    let bitmap = input
        .parse::<NullBitmap<ServerSide, Cow<'_, [u8]>>>(columns.len())
        .ok()?;
    if (0..columns.len()).any(|i| bitmap.is_null(i)) {
        return None;
    }
    let mut next = || Some(row_value(input.checked_eat_lenenc_str()?));
    T::build(&mut next)
}

/// A decoded row value, owned by the row the caller keeps: [`BytesRow`] hands each value over by
/// ownership, so its one allocation is the value itself.
fn row_value(bytes: &[u8]) -> Vec<u8> {
    crate::cold::owned_bytes(bytes)
}

/// A server-side failure (an ERR packet).
#[derive(Eq, PartialEq, Clone)]
pub struct MySqlError {
    pub state: SqlState,
    pub message: String,
    pub code: u16,
}

/// An ERR packet's five-byte SQLSTATE, kept by value and rendered as text (lossily, as the
/// driver did) only when the error is displayed.
#[derive(Eq, PartialEq, Clone, Copy)]
pub struct SqlState(pub [u8; 5]);

impl fmt::Display for SqlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}

impl MySqlError {
    /// The server's text with any stored or offered VALUE left out: a duplicate entry names the key it hit (`duplicate credentials.uq_cred_public`), an incorrect-value error the column.
    fn write_rendered(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            // ER_DUP_ENTRY: `Duplicate entry '<value>' for key '<key>'`. The value is arbitrary
            // text, so the key is read from the END of the message.
            crate::ER_DUP_ENTRY => match self
                .message
                .strip_suffix('\'')
                .and_then(|m| m.rfind('\'').map(|at| &m[at + 1..]))
            {
                Some(key) => write!(f, "duplicate {key}"),
                None => f.write_str("duplicate key"),
            },

            1292 | 1366 => match self.message.rfind(" for column ") {
                Some(at) => {
                    let column = &self.message[at + " for column ".len()..];
                    let column = column.split(" at row ").next().unwrap_or(column);
                    write!(f, "invalid value for column {column}")
                }
                None => f.write_str("invalid value"),
            },
            _ => f.write_str(&self.message),
        }
    }
}

impl fmt::Display for MySqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ERROR {} ({}): ", self.code, self.state)?;
        self.write_rendered(f)
    }
}

impl fmt::Debug for MySqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<'a> From<mysql_common::packets::ServerError<'a>> for MySqlError {
    fn from(x: mysql_common::packets::ServerError<'a>) -> MySqlError {
        MySqlError {
            state: SqlState(x.sql_state_ref().map_or(*b"HY000", |s| s.as_bytes())),
            code: x.error_code(),
            // The text outlives the packet it arrived in: the error owns it.
            message: crate::cold::owned_text(x.message_str().as_ref()),
        }
    }
}

/// The driver's own refusals.
#[derive(Eq, PartialEq, Clone)]
pub enum DriverError {
    /// `(address, description)`: the host's connector could not reach the server.
    CouldNotConnect(Option<(String, String)>),
    UnsupportedProtocol(u8),
    Protocol41NotSet,
    UnexpectedPacket,
    MismatchedStmtParams(u16, usize),
    SetupError,
    AuthRefused(String),
    /// A server that does not offer TLS to a connect that asked for it (TRANSPORT-SECURITY-POLICY
    /// §5): the whole text, which names the server and the line that would accept plaintext.
    TlsDeclined(String),
    MissingNamedParameter(String),
    NamedParamsForPositionalQuery,
    MixedParams,
    UnknownAuthPlugin(String),
    OldMysqlPasswordDisabled,
    CleartextPluginDisabled,
    /// A row did not convert to the type asked for (its name, never the value).
    RowConversion(&'static str),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DriverError::CouldNotConnect(None) => {
                write!(f, "Could not connect: address not specified")
            }
            DriverError::CouldNotConnect(Some((addr, desc))) => {
                write!(f, "Could not connect to address `{addr}': {desc}")
            }
            DriverError::UnsupportedProtocol(v) => write!(f, "Unsupported protocol version {v}"),
            DriverError::Protocol41NotSet => write!(f, "Server must set CLIENT_PROTOCOL_41 flag"),
            DriverError::UnexpectedPacket => write!(f, "Unexpected packet"),
            DriverError::MismatchedStmtParams(exp, prov) => write!(
                f,
                "Statement takes {exp} parameters but {prov} was supplied"
            ),
            DriverError::AuthRefused(message) | DriverError::TlsDeclined(message) => {
                f.write_str(message)
            }
            DriverError::SetupError => write!(f, "Could not setup connection"),
            DriverError::MissingNamedParameter(name) => {
                write!(f, "Missing named parameter `{name}' for statement")
            }
            DriverError::NamedParamsForPositionalQuery => {
                write!(f, "Can not pass named parameters to positional query")
            }
            DriverError::MixedParams => write!(
                f,
                "Can not mix named and positional parameters in one statement"
            ),
            DriverError::RowConversion(ty) => {
                write!(f, "A row value does not convert to type `{ty}'")
            }
            DriverError::UnknownAuthPlugin(name) => {
                write!(f, "Unknown authentication protocol: `{name}`")
            }
            DriverError::OldMysqlPasswordDisabled => write!(
                f,
                "`old_mysql_password` plugin is insecure and disabled by default",
            ),
            DriverError::CleartextPluginDisabled => {
                write!(f, "mysql_clear_password must be enabled on the client side")
            }
        }
    }
}

impl fmt::Debug for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A connection URL the driver does not accept.
#[derive(Eq, PartialEq, Clone)]
pub enum UrlError {
    ParseError(url::ParseError),
    /// The parsed URL, named by its scheme.
    UnsupportedScheme(url::Url),
    InvalidValue(String, String),
    UnknownParameter(String),
    /// A refusal in this store's own words (text withheld because the URL carries a password).
    Refused(&'static str),
    /// A transport-security refusal (TRANSPORT-SECURITY-POLICY §5): its text quotes no setting
    /// value, so it is shown as written wherever the URL is refused.
    Transport(&'static str),
    /// A URL parameter this store accepts nowhere, because it could never apply: the parameter
    /// (`None` when its text is withheld because the URL carries a password) and why.
    NotSupported(Option<String>, Unsupported),
    /// `max_allowed_packet` outside MySQL's own range.
    PacketOutOfRange,
    BadUrl,
}

/// Why a URL parameter is not supported ([`UrlError::NotSupported`]).
#[derive(Eq, PartialEq, Clone, Copy)]
pub enum Unsupported {
    /// `pool_min` / `pool_max`.
    Pooling,
    /// A socket option of the connection the host's connector owns.
    HostSocket,
    /// `stmt_cache_size`.
    StatementCache,
    /// A TLS parameter other than `ssl-mode`.
    Tls,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unsupported::Pooling => write!(
                f,
                "this store keeps {} connections over the host's connector",
                crate::KEPT_CONNECTIONS
            ),
            Unsupported::HostSocket => f.write_str(
                "the host's connector owns the connection and its sockets, so this option could \
                 never apply",
            ),
            Unsupported::StatementCache => {
                f.write_str("this store's per-connection statement cache has a fixed size")
            }
            Unsupported::Tls => f.write_str(
                "TLS is not supported through this parameter: set ssl-mode (REQUIRED, VERIFY_CA, \
                 VERIFY_IDENTITY or DISABLED); busbar's connector secures the connection and \
                 verifies the server against advanced.tls",
            ),
        }
    }
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UrlError::ParseError(err) => write!(f, "URL ParseError {{ {err} }}"),
            UrlError::UnsupportedScheme(url) => {
                write!(f, "URL scheme `{}' is not supported", url.scheme())
            }
            UrlError::InvalidValue(parameter, value) => {
                write!(f, "Invalid value `{value}' for URL parameter `{parameter}'")
            }
            UrlError::UnknownParameter(parameter) => {
                write!(f, "Unknown URL parameter `{parameter}'")
            }
            UrlError::Refused(m) | UrlError::Transport(m) => f.write_str(m),
            UrlError::NotSupported(key, why) => write!(
                f,
                "mysql store: URL parameter `{}` is not supported: {why}",
                key.as_deref()
                    .unwrap_or("withheld: the URL carries a password")
            ),
            UrlError::PacketOutOfRange => write!(
                f,
                "mysql store: URL parameter `max_allowed_packet` must be between \
                 {MAX_PACKET_FLOOR} and {MAX_PACKET_CEILING} bytes (MySQL's range)"
            ),
            UrlError::BadUrl => write!(f, "Invalid or incomplete connection URL"),
        }
    }
}

impl fmt::Debug for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl From<url::ParseError> for UrlError {
    fn from(x: url::ParseError) -> UrlError {
        UrlError::ParseError(x)
    }
}

/// A driver error. Its text keeps the `mysql` crate's words (`IoError { .. }` and so on).
pub enum Error {
    Io(String),
    Codec(mysql_common::proto::codec::error::PacketCodecError),
    MySql(MySqlError),
    Driver(DriverError),
}

impl Error {
    /// This error with the URL's password redacted from every text it carries.
    pub(crate) fn scrubbed(self, opts: &Opts) -> Self {
        match self {
            Error::Io(m) => Error::Io(opts.scrub(m)),
            Error::MySql(mut e) => {
                e.message = opts.scrub(e.message);
                Error::MySql(e)
            }
            Error::Driver(DriverError::CouldNotConnect(Some((a, d)))) => {
                Error::Driver(DriverError::CouldNotConnect(Some((a, opts.scrub(d)))))
            }
            Error::Driver(DriverError::UnknownAuthPlugin(name)) => {
                Error::Driver(DriverError::UnknownAuthPlugin(opts.scrub(name)))
            }
            e => e,
        }
    }

    fn server_disconnected() -> Self {
        Error::Io("server disconnected".into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "IoError {{ {err} }}"),
            Error::Codec(err) => write!(f, "CodecError {{ {err} }}"),
            Error::MySql(err) => write!(f, "MySqlError {{ {err} }}"),
            Error::Driver(err) => write!(f, "DriverError {{ {err} }}"),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        io_err(&e)
    }
}

impl From<DriverError> for Error {
    fn from(e: DriverError) -> Self {
        Error::Driver(e)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The driver's per-connection prepared-statement cache.
const STMT_CACHE_DEFAULT: usize = 32;

/// The supported `mysql://` URL settings; host-owned socket options are explicitly refused.
#[derive(Clone, PartialEq, Eq)]
pub struct Opts {
    pub user: Option<String>,
    pub host: url::Host,
    pub port: u16,
    pub db_name: Option<String>,
    /// A unix-socket path (`socket=`): the connection goes there instead of `host:port`.
    pub socket: Option<String>,
    /// TLS in band (TRANSPORT-SECURITY-POLICY §5, TLS_INBAND): the SSLRequest, then the host's
    /// verified upgrade. On for no `ssl-mode` and for REQUIRED, VERIFY_CA and VERIFY_IDENTITY (all
    /// verified against busbar's trust store, `advanced.tls`); off for DISABLED and a unix socket.
    pub tls: bool,
    pub compress: bool,
    pub compression_level: u32,
    pub tcp_connect_timeout_ms: Option<u64>,
    pub max_allowed_packet: Option<usize>,
    pub secure_auth: bool,
    pub enable_cleartext_plugin: bool,
    pub stmt_cache_size: usize,
    /// Captured before any public URL parsing; clones share SDK-owned secret storage.
    credential_url: CredUrl,
    /// [`Opts::target`], formatted once when the URL is parsed (every op dials it).
    dial: String,
}

impl fmt::Debug for Opts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opts")
            .field("user", &self.user)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("db_name", &self.db_name)
            .finish_non_exhaustive()
    }
}

/// MySQL's smallest `max_allowed_packet` (1024 bytes).
const MAX_PACKET_FLOOR: usize = 1024;

/// MySQL's largest `max_allowed_packet` (1 GiB).
const MAX_PACKET_CEILING: usize = 1 << 30;

/// A URL parameter whose value does not parse, in the driver's words: the parsed pair moves
/// into the refusal.
fn invalid_value(key: String, value: String) -> UrlError {
    UrlError::InvalidValue(key, value)
}

/// The packet ceiling a server-reported `@@max_allowed_packet` may set (0 when it could not be read) and must lie in
/// MySQL's own range, the same bounds the URL parameter is held to.
fn checked_packet_ceiling(n: usize) -> Result<usize> {
    if !(MAX_PACKET_FLOOR..=MAX_PACKET_CEILING).contains(&n) {
        return Err(DriverError::SetupError.into());
    }
    Ok(n)
}

/// `ssl-mode` (or `ssl_mode`, `sslmode`), in any letter case: the one TLS parameter this store reads.
fn is_ssl_mode(k: &str) -> bool {
    ["ssl-mode", "ssl_mode", "sslmode"]
        .into_iter()
        .any(|name| k.eq_ignore_ascii_case(name))
}

/// `ssl-mode=PREFERRED` (TRANSPORT-SECURITY-POLICY §5, BUSBAR-3142 in this store's range).
const PREFERRED_REFUSED: &str = "BUSBAR-3142: ssl-mode=PREFERRED is opportunistic: it falls back \
     to plaintext without telling anyone, which busbar never does. Set ssl-mode=REQUIRED (busbar \
     verifies the server against advanced.tls), or set ssl-mode=DISABLED and add this line to \
     this instance's block: insecure_transport: { accept: plaintext, reason: \"<why this is \
     acceptable>\" }";

/// A verifying `ssl-mode` with `socket=`: busbar's connector has no TLS on a unix socket.
const TLS_OVER_A_SOCKET: &str = "mysql store: TLS is not supported over a unix socket (socket=): \
     busbar's connector has no TLS on one. Remove ssl-mode to connect over the socket in \
     plaintext, or reach the server over TCP with TLS";

/// The failure of a TLS connect whose server does not offer TLS (no CLIENT_SSL in its greeting;
/// TRANSPORT-SECURITY-POLICY §5): no plaintext fallback, and the line that would accept it.
fn declined_tls(address: &str) -> Error {
    Error::Driver(DriverError::TlsDeclined(format!(
        "BUSBAR-3142: the mysql server at {address} does not offer TLS, and busbar connects only \
         over verified TLS. Turn on TLS on the server, or set ssl-mode=DISABLED and add this line \
         to this instance's block: insecure_transport: {{ accept: plaintext, reason: \"<why this \
         is acceptable>\" }}"
    )))
}

fn is_tls_parameter(k: &str) -> bool {
    let starts = |prefix: &str| {
        k.as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    };
    starts("ssl")
        || starts("tls")
        || ["require_ssl", "verify_ca", "verify_identity"]
            .into_iter()
            .any(|name| k.eq_ignore_ascii_case(name))
}

/// The URL's user or database, percent-decoded into the text the settings keep.
fn decode(s: &str) -> String {
    crate::cold::percent_decoded(s)
}

impl Opts {
    /// Capture the password from a `mysql://user:pass@host:port/db?key=value&...` URL, then parse its public connection options with the driver's validation and refusals.
    #[cfg(test)]
    pub fn from_url(url_str: &str) -> Result<Opts, UrlError> {
        let captured = CredUrl::parse(url_str.trim_matches(|ch: char| ch <= ' '))
            .map_err(|_| UrlError::BadUrl)?;
        Self::from_captured(captured)
    }

    /// Redact server and connector echoes within the SDK, without exposing the password.
    #[must_use]
    pub fn scrub(&self, text: String) -> String {
        self.credential_url
            .redact_echo(SecureString::from(text).as_str())
    }

    pub(crate) fn from_captured(credential_url: CredUrl) -> Result<Opts, UrlError> {
        let has_password = credential_url.password().is_some();
        Self::parse_captured(credential_url).map_err(|error| match error {
            UrlError::UnknownParameter(_) | UrlError::InvalidValue(..) if has_password => UrlError::Refused(
                "mysql store: invalid URL parameter (its text is withheld: the URL carries a password; percent-encode `?`, `@`, `/` and `:` inside it)",
            ),
            error => error,
        })
    }

    fn parse_captured(credential_url: CredUrl) -> Result<Opts, UrlError> {
        if credential_url.password_at() == Some(PasswordAt::UserinfoUnencoded) {
            return Err(UrlError::Refused(
                "mysql store: invalid URL parameter (its text is withheld: the URL carries a password; percent-encode `?`, `@`, `/` and `:` inside it)",
            ));
        }
        if credential_url.password_at() == Some(PasswordAt::Query("pass")) {
            return Err(UrlError::UnknownParameter("pass".into()));
        }
        let has_password = credential_url.password().is_some();
        let url = url::Url::parse(credential_url.public())?;
        if url.scheme() != "mysql" {
            return Err(UrlError::UnsupportedScheme(url));
        }
        if url.cannot_be_a_base() {
            return Err(UrlError::BadUrl);
        }
        let user = Some(url.username()).filter(|u| !u.is_empty()).map(decode);
        // A `mysql:` URL's host is opaque text: a name is parsed again as a host (normalised and
        // validated); an address is already one.
        let host = match url.host().ok_or(UrlError::BadUrl)? {
            url::Host::Domain(name) => url::Host::parse(name).map_err(|_| UrlError::BadUrl)?,
            url::Host::Ipv4(ip) => url::Host::Ipv4(ip),
            url::Host::Ipv6(ip) => url::Host::Ipv6(ip),
        };
        let port = url.port().unwrap_or(3306);
        let db_name = url
            .path_segments()
            .and_then(|mut s| s.next().filter(|d| !d.is_empty()).map(decode));
        let mut opts = Opts {
            user,
            host,
            port,
            db_name,
            socket: None,
            tls: true,
            compress: false,
            compression_level: Compression::default().level(),
            tcp_connect_timeout_ms: None,
            max_allowed_packet: None,
            secure_auth: true,
            enable_cleartext_plugin: false,
            stmt_cache_size: STMT_CACHE_DEFAULT,
            credential_url,
            dial: String::new(),
        };
        // `ssl-mode`: `Some(true)` verifying, `Some(false)` DISABLED, `None` not written.
        let mut ssl_mode: Option<bool> = None;
        for (index, (key, value)) in url.query_pairs().into_owned().enumerate() {
            // A repeated parameter takes its last value, as the driver's map of them kept it.
            if url
                .query_pairs()
                .skip(index + 1)
                .any(|(later, _)| later == key.as_str())
            {
                continue;
            }
            match key.as_str() {
                "pool_min" | "pool_max" => {
                    return Err(UrlError::NotSupported(Some(key), Unsupported::Pooling));
                }
                "user" => opts.user = Some(value),
                "host" => {
                    // A bare IPv6 literal (no brackets) is an address, not a domain name.
                    opts.host = match url::Host::parse(&value)
                        .or_else(|_| value.parse::<std::net::Ipv6Addr>().map(url::Host::Ipv6))
                    {
                        Ok(host) => host,
                        Err(_) => url::Host::Domain(value),
                    };
                }
                "port" => opts.port = value.parse().map_err(|_| invalid_value(key, value))?,
                "socket" => opts.socket = Some(value),
                "db_name" => opts.db_name = Some(value),

                "prefer_socket"
                | "reset_connection"
                | "check_health"
                | "tcp_keepalive_time_ms"
                | "tcp_keepalive_probe_interval_secs"
                | "tcp_keepalive_probe_count"
                | "tcp_user_timeout_ms" => {
                    return Err(UrlError::NotSupported(Some(key), Unsupported::HostSocket));
                }
                "enable_cleartext_plugin" => {
                    opts.enable_cleartext_plugin =
                        value.parse().map_err(|_| invalid_value(key, value))?;
                }
                "secure_auth" => {
                    opts.secure_auth = value.parse().map_err(|_| invalid_value(key, value))?;
                }
                "server_public_key_sha256" => {
                    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(invalid_value(key, value));
                    }
                }
                "compress" => {
                    opts.compress = true;
                    opts.compression_level = match value.parse::<u32>() {
                        Ok(level @ 0..=9) => level,
                        Ok(_) => return Err(invalid_value(key, value)),
                        Err(_) => match value.as_str() {
                            "fast" => Compression::fast().level(),
                            "best" => Compression::best().level(),
                            "true" => Compression::default().level(),
                            _ => return Err(invalid_value(key, value)),
                        },
                    };
                }
                "tcp_connect_timeout_ms" => {
                    opts.tcp_connect_timeout_ms =
                        Some(value.parse().map_err(|_| invalid_value(key, value))?);
                }
                "stmt_cache_size" => {
                    return Err(UrlError::NotSupported(
                        Some(key),
                        Unsupported::StatementCache,
                    ));
                }
                "max_allowed_packet" => {
                    let n: usize = value.parse().map_err(|_| invalid_value(key, value))?;
                    if !(MAX_PACKET_FLOOR..=MAX_PACKET_CEILING).contains(&n) {
                        return Err(UrlError::PacketOutOfRange);
                    }
                    opts.max_allowed_packet = Some(n);
                }
                k if is_ssl_mode(k) => {
                    ssl_mode = Some(match value.to_ascii_uppercase().as_str() {
                        "REQUIRED" | "VERIFY_CA" | "VERIFY_IDENTITY" => true,
                        "DISABLED" => false,
                        "PREFERRED" => return Err(UrlError::Transport(PREFERRED_REFUSED)),
                        _ => return Err(invalid_value(key, value)),
                    });
                }
                k if is_tls_parameter(k) => {
                    // The key may be the tail of an unencoded password: withheld when one is set.
                    let key = if has_password { None } else { Some(key) };
                    return Err(UrlError::NotSupported(key, Unsupported::Tls));
                }
                _ => return Err(UrlError::UnknownParameter(key)),
            }
        }
        // A unix socket carries no TLS (the connector has none on one): plaintext unless a verifying
        // mode was asked for, which is refused rather than silently dropped.
        match (opts.socket.is_some(), ssl_mode) {
            (true, Some(true)) => return Err(UrlError::Transport(TLS_OVER_A_SOCKET)),
            (true, _) => opts.tls = false,
            (false, mode) => opts.tls = mode.unwrap_or(true),
        }
        // The dial target is written once, straight into the text the settings keep.
        let port = opts.port;
        let _ = match (&opts.socket, &opts.host) {
            (Some(socket), _) => write!(opts.dial, "unix:{socket}"),
            (None, url::Host::Ipv6(ip)) => write!(opts.dial, "[{ip}]:{port}"),
            (None, url::Host::Domain(d)) => write!(opts.dial, "{d}:{port}"),
            (None, url::Host::Ipv4(ip)) => write!(opts.dial, "{ip}:{port}"),
        };
        Ok(opts)
    }

    /// Whether the store reaches only a loopback server or a unix socket: the only destinations
    /// busbar's plaintext rule admits a login without TLS to.
    #[must_use]
    pub fn reaches_loopback_only(&self) -> bool {
        if self.socket.is_some() {
            return true;
        }
        match &self.host {
            url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
            url::Host::Ipv4(ip) => ip.is_loopback(),
            url::Host::Ipv6(ip) => ip.is_loopback(),
        }
    }

    /// The target the store's need dials on the host's connector: `host:port`, or `unix:<path>`
    /// (tests read it back; the store itself dials the kept text directly).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn target(&self) -> &str {
        &self.dial
    }

    /// The address a failed connect names, as the driver named it (an IPv6 address unbracketed).
    fn address(&self) -> String {
        let host: &dyn fmt::Display = match (&self.socket, &self.host) {
            (Some(socket), _) => return socket.clone(),
            (None, url::Host::Domain(d)) => d,
            (None, url::Host::Ipv4(ip)) => ip,
            (None, url::Host::Ipv6(ip)) => ip,
        };
        crate::cold::address_text(host, self.port)
    }
}

/// Where a connection's bytes go: the op's wire (the host's connector), or, in this crate's own tests only, a plain TCP stream to the live server (the internals' tests drive the client directly; nothing here is in the shipped image).
pub(crate) enum Io {
    Wire(Wire),
    #[cfg(test)]
    Tcp(std::net::TcpStream),
}

impl Io {
    async fn write_sealed(&mut self, seal: Seal) -> Result<(), String> {
        match self {
            Io::Wire(w) => w.write_sealed(seal).await.map_err(|e| failure_text(&e)),
            #[cfg(test)]
            Io::Tcp(s) => tests::write_sealed_tcp(s, seal),
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        match self {
            Io::Wire(w) => w.write_all(bytes).await.map_err(|e| failure_text(&e)),
            #[cfg(test)]
            Io::Tcp(s) => std::io::Write::write_all(s, bytes).map_err(|e| e.to_string()),
        }
    }

    /// Read more bytes onto `into`: how many (`0` = the server closed the connection).
    async fn fill(&mut self, into: &mut WireBuf) -> Result<usize, String> {
        match self {
            Io::Wire(w) => {
                let n = w.fill().await.map_err(|e| failure_text(&e))?;
                w.input(|i| {
                    into.extend_from_slice(i);
                    i.clear();
                });
                Ok(n)
            }
            #[cfg(test)]
            Io::Tcp(s) => {
                // Read straight into the wiping input buffer: the lent room past the held bytes,
                // the unread tail wiped again.
                into.read_into(16 * 1024, busbar_contract::secure::Tail::Wipe, |room| {
                    std::io::Read::read(s, room)
                })
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
            }
        }
    }

    /// Secure the connection from its next byte on: the host's verified upgrade (busbar's trust
    /// store, `advanced.tls`), checking the server's certificate against `name`.
    async fn upgrade(&mut self, name: &str) -> Result<(), String> {
        match self {
            Io::Wire(w) => w
                .upgrade_secure(Some(name))
                .await
                .map_err(|e| failure_text(&e)),
            #[cfg(test)]
            Io::Tcp(_) => Err("the test TCP stream has no TLS".into()),
        }
    }

    fn wire(&self) -> Option<&Wire> {
        match self {
            Io::Wire(w) => Some(w),
            #[cfg(test)]
            Io::Tcp(_) => None,
        }
    }
}

/// A prepared statement, as the connection's cache keeps it.
struct Stmt {
    id: u32,
    num_params: u16,
}

/// A query text parsed once: the positional text sent to the server and, for a named query, the order its parameters were named in.
struct ParsedQuery {
    positional: Vec<u8>,
    named: Option<Vec<Vec<u8>>>,
}

/// What a connection carries across the ops that reuse it (the store SDK's kept set keeps it with the connection, [`Wire::set_session`]).
struct State {
    opts: Arc<Opts>,
    codec: PacketCodec,
    inbuf: WireBuf,
    caps: CapabilityFlags,
    status: StatusFlags,
    server_version: Option<(u16, u16, u16)>,
    mariadb_version: Option<(u16, u16, u16)>,
    connection_id: u32,
    nonce: Vec<u8>,
    auth_plugin: AuthPlugin<'static>,
    /// Prepared statements by their (positional) query text.
    stmts: QueryMap<Vec<u8>, Arc<Stmt>>,
    /// Each query text's parse into (positional text, named-parameter order), so a repeated query is not re-parsed per execute.
    parsed: QueryMap<String, Arc<ParsedQuery>>,
    /// The encoded outbound packets of one write, wiped and kept for the next (never above [`KEEP_BUFFER`]).
    out: WireBuf,
    /// One outbound command payload, wiped and kept for the next.
    payload: WireBuf,
    /// A read packet's buffer handed back by [`Conn::recycle`], wiped, for the next read.
    spare: WireBuf,
    /// Column definitions this connection already parsed, by their exact packet bytes: the
    /// server repeats the same definitions for every execute of a statement, and the parse of
    /// identical bytes is identical, so a repeat reuses the parse (and its shared metadata).
    /// Keyed by the packet's hash (the bytes are checked on a hit); [`State::column_order`] is the
    /// eviction order.
    columns: QueryMap<u64, (Vec<u8>, Column)>,
    column_order: VecDeque<u64>,
    /// Result-set shapes this connection already built from [`State::columns`], shared again for an
    /// equal set (the same definitions in the same order).
    /// Keyed by the hash of its definitions' hashes (the columns are compared on a hit);
    /// [`State::set_order`] is the eviction order.
    sets: QueryMap<u64, Arc<[Column]>>,
    set_order: VecDeque<u64>,
    /// The columns of the result set being read (kept for the next).
    set: Vec<Column>,
    /// A throwaway target for re-deriving the codec's sequence state before a pipelined answer.
    rewind: BytesMut,
    /// The last OK packet (affected rows, last insert id).
    has_results: bool,
    /// The connection is a unix socket (the driver sent a cleartext password over one).
    socket: bool,
    /// The connection was secured in band (TLS after the SSLRequest; TRANSPORT-SECURITY-POLICY §5).
    tls: bool,
}

/// The kept-connection session ([`Wire::set_session`] needs `Clone`).
type Kept = Arc<Mutex<Option<State>>>;

/// One result set's shape.
enum Meta {
    Empty,
    Rows(Arc<[Column]>),
}

/// ONE CONNECTION TO THE SERVER over the op's transport.
pub struct Conn {
    io: Io,
    st: State,
    /// A `Transaction` was dropped uncommitted: roll it back before the next statement.
    rollback_pending: bool,
    /// A query [`Conn::open_ahead`] already wrote whose answer is unread: the next [`Conn::query`]
    /// of exactly that text reads it; anything else first reads and drops it.
    ahead: Option<&'static str>,
    /// The statement [`Conn::will_prepare`] declared for the next write.
    next_prepare: Option<Arc<ParsedQuery>>,
    /// A prepare written ahead whose answer is unread.
    preparing: Option<Arc<ParsedQuery>>,
    /// A prepare written ahead that the server refused, for that statement's `prepare`.
    prepare_failed: Option<(Arc<ParsedQuery>, Error)>,
    /// The byte stream failed (an I/O or codec error): never kept.
    broken: bool,
    /// [`Conn::release`] reset it: keep it.
    keep: bool,
}

impl Drop for Conn {
    fn drop(&mut self) {
        if !self.keep {
            if let Some(w) = self.io.wire() {
                w.discard();
            }
        }
    }
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn")
            .field("connection_id", &self.st.connection_id)
            .finish_non_exhaustive()
    }
}

/// The connect attributes the driver sends (`performance_schema.session_connect_attrs`); the
/// program name and pid are worded once per process.
fn connect_attr_pairs() -> [(&'static [u8], &'static [u8]); 6] {
    static WORDED: OnceLock<(String, String)> = OnceLock::new();
    let (program_name, pid) = WORDED.get_or_init(|| {
        // The program name is taken as it is (lossily only when it is not UTF-8); the pid is
        // written into the text kept for the process.
        let program_name = std::env::args_os()
            .next()
            .map(|a| {
                a.into_string()
                    .unwrap_or_else(|a| a.to_string_lossy().into())
            })
            .unwrap_or_default();
        (program_name, crate::cold::pid_text())
    });
    [
        ("_client_name".as_bytes(), "rust-mysql-simple".as_bytes()),
        (
            "_client_version".as_bytes(),
            env!("CARGO_PKG_VERSION").as_bytes(),
        ),
        ("_os".as_bytes(), std::env::consts::OS.as_bytes()),
        ("_pid".as_bytes(), pid.as_bytes()),
        ("_platform".as_bytes(), std::env::consts::ARCH.as_bytes()),
        ("program_name".as_bytes(), program_name.as_bytes()),
    ]
}

/// [`connect_attr_pairs`] as the server reads them back (this crate's tests compare the two).
#[cfg(test)]
fn connect_attrs() -> std::collections::HashMap<String, String> {
    connect_attr_pairs()
        .iter()
        .map(|(key, value)| {
            (
                String::from_utf8_lossy(key).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            )
        })
        .collect()
}

fn io_err(e: &std::io::Error) -> Error {
    Error::Io(failure_text(e))
}

/// A failure's words, written straight into the text the error that reports it keeps.
fn failure_text(failure: &dyn fmt::Display) -> String {
    crate::cold::failure_text(failure)
}

impl State {
    fn new(opts: Arc<Opts>) -> Self {
        let socket = opts.socket.is_some();
        State {
            opts,
            codec: PacketCodec::default(),
            inbuf: WireBuf::default(),
            caps: CapabilityFlags::empty(),
            status: StatusFlags::empty(),
            server_version: None,
            mariadb_version: None,
            connection_id: 0,
            nonce: Vec::new(),
            auth_plugin: AuthPlugin::MysqlNativePassword,
            stmts: QueryMap::default(),
            parsed: QueryMap::default(),
            out: WireBuf::default(),
            payload: WireBuf::default(),
            spare: WireBuf::default(),
            columns: QueryMap::default(),
            column_order: VecDeque::new(),
            sets: QueryMap::default(),
            set_order: VecDeque::new(),
            set: Vec::new(),
            rewind: BytesMut::new(),
            has_results: false,
            socket,
            tls: false,
        }
    }
}

/// An auth step that may switch plugins and continue (the one recursive path).
type AuthStep<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

impl Conn {
    fn new(io: Io, opts: Arc<Opts>) -> Self {
        Conn {
            io,
            st: State::new(opts),
            rollback_pending: false,
            ahead: None,
            next_prepare: None,
            preparing: None,
            prepare_failed: None,
            broken: false,
            keep: false,
        }
    }

    /// THE OP'S CONNECTION over `wire` (need `need`, the target the URL names): the kept one when it is idle and answers a ping (the driver pool's `check_health`), else a fresh dial, its handshake, authentication, `max_allowed_packet` and the `init` statements, exactly as the driver's `Conn::new` ran them.
    pub async fn open(wire: Wire, opts: &Arc<Opts>, need: u32, init: &[&str]) -> Result<Conn> {
        Self::open_unscrubbed(wire, opts, need, init, None)
            .await
            .map_err(|e| e.scrubbed(opts))
    }

    /// [`Conn::open`] for an op whose first statement is the text query `ahead`: a kept
    /// connection's health ping and that query go out in one write (a fresh connection sends
    /// it later, as usual). The ping is still judged first: a connection that fails it is
    /// discarded unread, exactly as before, and the query is then sent on its replacement.
    pub async fn open_ahead(
        wire: Wire,
        opts: &Arc<Opts>,
        need: u32,
        init: &[&str],
        ahead: &'static str,
    ) -> Result<Conn> {
        Self::open_unscrubbed(wire, opts, need, init, Some(ahead))
            .await
            .map_err(|e| e.scrubbed(opts))
    }

    async fn open_unscrubbed(
        wire: Wire,
        opts: &Arc<Opts>,
        need: u32,
        init: &[&str],
        ahead: Option<&'static str>,
    ) -> Result<Conn> {
        let timeout = opts
            .tcp_connect_timeout_ms
            .map_or(0, |ms| u32::try_from(ms).unwrap_or(u32::MAX));
        let could_not = |e: busbar_contract::abi::sdk::conn::ConnFailure| {
            Error::Driver(DriverError::CouldNotConnect(Some((
                opts.address(),
                opts.scrub(failure_text(&e)),
            ))))
        };
        wire.connect_timed(need, Some(&opts.dial), timeout)
            .await
            .map_err(could_not)?;
        if wire.reused() {
            let kept = wire
                .session::<Kept>()
                .and_then(|k| k.lock().unwrap_or_else(PoisonError::into_inner).take());
            if let Some(st) = kept {
                let mut c = Conn {
                    io: Io::Wire(wire.clone()),
                    st,
                    rollback_pending: false,
                    ahead: None,
                    next_prepare: None,
                    preparing: None,
                    prepare_failed: None,
                    broken: false,
                    keep: false,
                };
                let healthy = match ahead {
                    Some(query) if c.can_pipeline() => c.ping_ahead(query).await,
                    _ => c.ping().await,
                };
                if healthy.is_ok() {
                    return Ok(c);
                }

                drop(c);
            }
            wire.reconnect().await.map_err(could_not)?;
        }
        let mut c = Conn::new(Io::Wire(wire), opts.clone());
        c.handshake(init).await?;
        Ok(c)
    }

    /// A connection over a plain TCP stream to the live server (this crate's tests only).
    #[cfg(test)]
    pub(crate) async fn open_tcp(opts: &Arc<Opts>, init: &[&str]) -> Result<Conn> {
        let s = std::net::TcpStream::connect(opts.target()).map_err(|e| {
            Error::Driver(DriverError::CouldNotConnect(Some((
                opts.address(),
                e.to_string(),
            ))))
        })?;
        let _ = s.set_nodelay(true);
        let mut c = Conn::new(Io::Tcp(s), opts.clone());
        c.handshake(init).await?;
        Ok(c)
    }

    /// A connection over an open TCP stream, no handshake run: this crate's tests drive a
    /// scripted server with it.
    #[cfg(test)]
    pub(crate) fn over_tcp(stream: std::net::TcpStream, opts: &Arc<Opts>) -> Conn {
        Conn::new(Io::Tcp(stream), opts.clone())
    }

    /// The op is done with the connection: reset it for the next op (the driver pool's `reset_connection`: `COM_RESET_CONNECTION`, then the `init` statements again) and keep it; a connection whose stream failed, or that does not reset, is discarded.
    pub async fn release(mut self, init: &[&str]) {
        // A prepare written ahead is answered before the reset (the stream stays in order).
        self.next_prepare = None;
        self.collect_prepare().await;
        self.prepare_failed = None;
        if self.broken || self.ahead.is_some() || !self.st.inbuf.is_empty() || self.st.has_results {
            return;
        }
        let reset = match (self.st.server_version, self.st.mariadb_version) {
            (Some(v), _) if v >= (5, 7, 3) => true,
            (_, Some(v)) if v >= (10, 2, 7) => true,
            _ => false,
        };

        if !reset || self.reset(init).await.is_err() {
            return;
        }
        let Some(wire) = self.io.wire().cloned() else {
            return;
        };
        let fresh = State::new(self.st.opts.clone());
        let st = std::mem::replace(&mut self.st, fresh);
        // The session slot this connection was taken from (now empty) takes it back; a fresh
        // slot only for a connection that had none.
        match wire.session::<Kept>() {
            Some(kept) => *kept.lock().unwrap_or_else(PoisonError::into_inner) = Some(st),
            None => wire.set_session::<Kept>(Arc::new(Mutex::new(Some(st)))),
        }
        self.keep = true;
    }

    async fn reset(&mut self, init: &[&str]) -> Result<()> {
        // The batched native init always follows a successful reset: send both in one write
        // and read the answers in order (same packets, same order; only the wait changes).
        // A failed reset still refuses before the init answer is read, and its connection is
        // discarded, so the session the init touched is never used.
        let batched = init == NATIVE_INIT && self.can_pipeline();
        if batched {
            if self.broken {
                return Err(Error::Io("connection is broken".into()));
            }
            self.stage_payload(1)
                .extend_from_slice(&[Command::COM_RESET_CONNECTION as u8]);
            self.encode_staged()?;
            let query = BATCH_NATIVE_INIT.as_bytes();
            let buf = self.stage_payload(1 + query.len());
            buf.extend_from_slice(&[Command::COM_QUERY as u8]);
            buf.extend_from_slice(query);
            self.encode_staged()?;
            self.flush_out().await?;
            self.rewind();
        } else {
            self.write_command(Command::COM_RESET_CONNECTION, &[])
                .await?;
        }
        let packet = self.read_packet().await?;
        self.handle_ok::<CommonOkPacket>(&packet)?;
        self.recycle(packet);
        self.st.stmts.clear();
        self.rollback_pending = false;
        if batched {
            self.rewind();
            let answer = async {
                let meta = self.handle_result_set().await?;
                self.rows_kept(meta, false, 0).await.map(drop)
            };
            match answer.await {
                Ok(()) => return Ok(()),
                Err(error) if batching_refused(&error) => {}
                Err(error) => return Err(error),
            }
            for command in init {
                self.query_drop(command).await?;
            }
            return Ok(());
        }
        self.initialize(init).await
    }

    /// Whether answers can be read after several commands were written at once: the codec's
    /// sequence state before each answer is then re-derived ([`Conn::rewind`]), which holds
    /// for single-packet commands on the plain (uncompressed) codec.
    fn can_pipeline(&self) -> bool {
        !self.has_capability(CapabilityFlags::CLIENT_COMPRESS)
    }

    /// Put the codec where writing one single-packet command left it (sequence reset, one
    /// packet encoded), so the next pipelined answer is read exactly as if its command had just
    /// been written alone.
    fn rewind(&mut self) {
        self.st.codec.reset_seq_id();
        let _ = self.st.codec.encode(&mut &[][..], &mut self.st.rewind);
        self.st.rewind.clear();
    }

    /// Encode the staged command payload (sequence reset) onto the pending output, then wipe it.
    fn encode_staged(&mut self) -> Result<()> {
        let payload = std::mem::take(&mut self.st.payload);
        self.st.codec.reset_seq_id();
        let encoded = self.encode_packet(&payload);
        self.st.payload = payload;
        wipe_kept(&mut self.st.payload);
        encoded
    }

    async fn initialize(&mut self, init: &[&str]) -> Result<()> {
        if init == NATIVE_INIT {
            match self.query_drop(BATCH_NATIVE_INIT).await {
                Ok(()) => return Ok(()),
                Err(error) if batching_refused(&error) => {}
                Err(error) => return Err(error),
            }
        }
        for command in init {
            self.query_drop(command).await?;
        }
        Ok(())
    }

    async fn raw_read(&mut self, buf: &mut WireBuf) -> Result<()> {
        loop {
            match self.st.codec.decode(&mut self.st.inbuf, buf) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => {
                    self.broken = true;
                    return Err(Error::Codec(e));
                }
            }
            match self.io.fill(&mut self.st.inbuf).await {
                Ok(0) => {
                    self.broken = true;
                    return Err(Error::server_disconnected());
                }
                Ok(_) => {}
                Err(e) => {
                    self.broken = true;
                    return Err(Error::Io(e));
                }
            }
        }
    }

    async fn read_packet(&mut self) -> Result<WireBuf> {
        for _ in 0..MAX_PROGRESS_PACKETS {
            // The kept buffer is empty and wiped ([`Conn::recycle`]); a fresh one otherwise.
            let mut buffer = std::mem::take(&mut self.st.spare);
            buffer.clear();
            match self.raw_read(&mut buffer).await {
                Ok(()) if buffer.first() == Some(&0xff) => {
                    match ParseBuf(&buffer)
                        .parse::<ErrPacket<'_>>(self.st.caps)
                        .map_err(|e| self.parse_err(&e))?
                    {
                        ErrPacket::Error(server_error) => {
                            self.handle_err();
                            let mut e = MySqlError::from(server_error);
                            e.message = self.st.opts.scrub(e.message);
                            return Err(Error::MySql(e));
                        }
                        ErrPacket::Progress(_) => continue,
                    }
                }

                Ok(()) if buffer.is_empty() => {
                    self.broken = true;
                    return Err(DriverError::UnexpectedPacket.into());
                }
                Ok(()) => return Ok(buffer),
                Err(e) => {
                    self.handle_err();
                    return Err(e);
                }
            }
        }
        self.broken = true;
        Err(DriverError::UnexpectedPacket.into())
    }

    /// Hand a read packet's buffer back for the next read: wiped, and kept unless oversized.
    fn recycle(&mut self, mut packet: WireBuf) {
        wipe_kept(&mut packet);
        if packet.capacity() > self.st.spare.capacity() {
            self.st.spare = packet;
        }
    }

    /// Encode `payload` as the next packet(s) onto the pending output.
    fn encode_packet(&mut self, payload: &[u8]) -> Result<()> {
        // The output is a `SecureVec`: every growth, on any packet, moves it into a fresh block
        // and wipes the old one.
        if let Err(e) = self.st.codec.encode(&mut &payload[..], &mut self.st.out) {
            self.broken = true;
            self.wipe_out();
            return Err(Error::Codec(e));
        }
        Ok(())
    }

    fn wipe_out(&mut self) {
        wipe_kept(&mut self.st.out);
    }

    /// Write the pending output in one write, then wipe it.
    async fn flush_out(&mut self) -> Result<()> {
        let written = self.io.write_all(&self.st.out).await;
        self.wipe_out();
        if let Err(e) = written {
            self.broken = true;
            return Err(Error::Io(e));
        }
        Ok(())
    }

    async fn write_packet(&mut self, payload: &[u8]) -> Result<()> {
        self.encode_packet(payload)?;
        self.flush_out().await
    }

    /// Write the command payload staged in `self.st.payload`, then wipe it.
    async fn write_payload(&mut self) -> Result<()> {
        self.encode_staged()?;
        self.flush_out().await
    }

    /// Stage a command payload of `len` bytes: the kept buffer, cleared and big enough.
    fn stage_payload(&mut self, len: usize) -> &mut SecureVec {
        if self.st.payload.capacity() < len {
            // Room for the whole payload up front; without it the first growth still wipes.
            if let Ok(room) = SecureVec::with_capacity(len) {
                self.st.payload = WireBuf(room);
            }
        }
        &mut self.st.payload.0
    }

    /// Stage `body`, which serializes to exactly `len` bytes, in the kept payload buffer.
    /// mysql_common serializes into a `Vec`, so the buffer's own block is lent as one, emptied
    /// (wiped) and already big enough for all `len` bytes: it never grows, so no block is freed
    /// holding payload bytes, and it goes straight back into the `SecureVec`.
    fn stage_serialized<T: MySerialize>(&mut self, body: &T, len: usize) {
        self.st.payload.clear();
        let mut lent = std::mem::take(&mut self.st.payload.0).into_vec();
        lent.reserve_exact(len);
        let room = lent.capacity();
        body.serialize(&mut lent);
        debug_assert_eq!(lent.capacity(), room, "the payload outgrew its lent block");
        self.st.payload = WireBuf(SecureVec::from(lent));
    }

    async fn write_command(&mut self, cmd: Command, data: &[u8]) -> Result<()> {
        if self.broken {
            return Err(Error::Io("connection is broken".into()));
        }
        let buf = self.stage_payload(1 + data.len());
        buf.extend_from_slice(&[cmd as u8]);
        buf.extend_from_slice(data);
        self.encode_staged()?;
        if cmd != Command::COM_STMT_PREPARE {
            self.attach_prepare()?;
        }
        self.flush_out().await
    }

    /// `COM_STMT_CLOSE` for statement `id` (the bytes `ComStmtClose` serializes).
    async fn write_stmt_close(&mut self, id: u32) -> Result<()> {
        if self.broken {
            return Err(Error::Io("connection is broken".into()));
        }
        let buf = self.stage_payload(5);
        buf.extend_from_slice(&[Command::COM_STMT_CLOSE as u8]);
        buf.extend_from_slice(&id.to_le_bytes());
        self.write_payload().await
    }

    /// One `COM_STMT_SEND_LONG_DATA` chunk of parameter `param` (the bytes
    /// `ComStmtSendLongData` serializes), staged straight in the kept payload buffer.
    async fn write_long_data(&mut self, stmt_id: u32, param: u16, chunk: &[u8]) -> Result<()> {
        if self.broken {
            return Err(Error::Io("connection is broken".into()));
        }
        let buf = self.stage_payload(7 + chunk.len());
        buf.extend_from_slice(&[Command::COM_STMT_SEND_LONG_DATA as u8]);
        buf.extend_from_slice(&stmt_id.to_le_bytes());
        buf.extend_from_slice(&param.to_le_bytes());
        buf.extend_from_slice(chunk);
        self.write_payload().await
    }

    /// A packet that fails to parse leaves the rest of its reply unread: the stream is desynced,
    /// so the connection is marked broken and `release` discards it.
    fn parse_err(&mut self, e: &std::io::Error) -> Error {
        self.broken = true;
        io_err(e)
    }

    fn handle_ok<T: OkPacketKind>(&mut self, buffer: &[u8]) -> Result<()> {
        let ok = ParseBuf(buffer)
            .parse::<OkPacketDeserializer<T>>(self.st.caps)
            .map_err(|e| self.parse_err(&e))?
            .into_inner();
        self.st.status = ok.status_flags();
        Ok(())
    }

    fn handle_err(&mut self) {
        self.st.status = StatusFlags::empty();
        self.st.has_results = false;
    }

    fn more_results_exists(&self) -> bool {
        self.st
            .status
            .contains(StatusFlags::SERVER_MORE_RESULTS_EXISTS)
    }

    fn has_capability(&self, flag: CapabilityFlags) -> bool {
        self.st.caps.contains(flag)
    }

    fn client_flags(&self) -> CapabilityFlags {
        let mut flags = CapabilityFlags::CLIENT_PROTOCOL_41
            | CapabilityFlags::CLIENT_SECURE_CONNECTION
            | CapabilityFlags::CLIENT_LONG_PASSWORD
            | CapabilityFlags::CLIENT_TRANSACTIONS
            | CapabilityFlags::CLIENT_MULTI_STATEMENTS
            | CapabilityFlags::CLIENT_MULTI_RESULTS
            | CapabilityFlags::CLIENT_PS_MULTI_RESULTS
            | CapabilityFlags::CLIENT_PLUGIN_AUTH
            | CapabilityFlags::CLIENT_CONNECT_ATTRS
            | (self.st.caps & CapabilityFlags::CLIENT_LONG_FLAG);
        if self.st.opts.tls {
            flags.insert(CapabilityFlags::CLIENT_SSL);
        }
        if self.st.opts.compress {
            flags.insert(CapabilityFlags::CLIENT_COMPRESS);
        }
        if self
            .st
            .opts
            .db_name
            .as_deref()
            .is_some_and(|d| !d.is_empty())
        {
            flags.insert(CapabilityFlags::CLIENT_CONNECT_WITH_DB);
        }
        flags
    }

    async fn handshake(&mut self, init: &[&str]) -> Result<()> {
        let payload = self.read_packet().await?;
        let handshake = ParseBuf(&payload)
            .parse::<HandshakePacket<'_>>(())
            .map_err(|e| self.parse_err(&e))?;
        if handshake.protocol_version() != 10 {
            return Err(DriverError::UnsupportedProtocol(handshake.protocol_version()).into());
        }
        if !handshake
            .capabilities()
            .contains(CapabilityFlags::CLIENT_PROTOCOL_41)
        {
            return Err(DriverError::Protocol41NotSet.into());
        }
        self.st.caps = handshake.capabilities() & self.client_flags();
        self.st.status = handshake.status_flags();
        self.st.connection_id = handshake.connection_id();
        self.st.server_version = handshake.server_version_parsed();
        self.st.mariadb_version = handshake.maria_db_server_version_parsed();

        // The connection's nonce buffer, refilled in place.
        self.st.nonce.clear();
        self.st.nonce.extend_from_slice(handshake.scramble_1_ref());
        self.st
            .nonce
            .extend_from_slice(handshake.scramble_2_ref().unwrap_or(&[][..]));
        self.st.nonce.resize(20, 0);
        self.st.auth_plugin = match handshake.auth_plugin() {
            Some(x @ AuthPlugin::CachingSha2Password) => x.into_owned(),
            _ => AuthPlugin::MysqlNativePassword,
        };
        drop(payload);
        if self.st.opts.tls {
            self.secure().await?;
        }
        self.write_handshake_response().await?;
        self.continue_auth(false).await?;
        if self.has_capability(CapabilityFlags::CLIENT_COMPRESS) {
            self.st
                .codec
                .compress(Compression::new(self.st.opts.compression_level));
        }
        let max_allowed_packet = match self.st.opts.max_allowed_packet {
            Some(x) => x,
            None => {
                let v: Option<Row> = self.query_first("SELECT @@max_allowed_packet").await?;
                v.and_then(|mut r| r.take_opt::<usize, _>(0))
                    .and_then(std::result::Result::ok)
                    .ok_or(Error::Driver(DriverError::SetupError))?
                    .min(MAX_DEFAULT_PACKET)
            }
        };
        let max_allowed_packet = checked_packet_ceiling(max_allowed_packet)?;
        self.st.codec.max_allowed_packet = max_allowed_packet;
        self.initialize(init).await
    }

    /// TLS in band (TRANSPORT-SECURITY-POLICY §5, TLS_INBAND): a server that does not offer TLS is
    /// refused with nothing sent in clear; otherwise the SSLRequest (the handshake response's first
    /// 32 bytes: capabilities with CLIENT_SSL, max packet, collation, 23 reserved zeros), then the
    /// host's verified upgrade. The handshake response follows over TLS.
    async fn secure(&mut self) -> Result<()> {
        if !self.has_capability(CapabilityFlags::CLIENT_SSL) {
            self.broken = true;
            return Err(declined_tls(&self.st.opts.dial));
        }
        let mut request = [0_u8; 32];
        request[..4].copy_from_slice(&self.st.caps.bits().to_le_bytes());
        request[4..8].copy_from_slice(&self.max_packet().to_le_bytes());
        request[8] = self.collation();
        self.write_packet(&request).await?;
        if !self.st.inbuf.is_empty() {
            self.broken = true;
            return Err(Error::Io(
                "the server sent unencrypted data before the TLS upgrade".into(),
            ));
        }
        let name = match &self.st.opts.host {
            url::Host::Domain(d) => d.clone(),
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Ipv6(ip) => ip.to_string(),
        };
        if let Err(e) = self.io.upgrade(&name).await {
            self.broken = true;
            return Err(Error::Io(self.st.opts.scrub(e)));
        }
        self.st.tls = true;
        Ok(())
    }

    /// The `max_allowed_packet` the handshake states.
    fn max_packet(&self) -> u32 {
        self.st
            .opts
            .max_allowed_packet
            .unwrap_or(DEFAULT_MAX_ALLOWED_PACKET) as u32
    }

    /// The connection's collation: utf8mb4 from MySQL 5.5.3, else utf8.
    fn collation(&self) -> u8 {
        if self.st.server_version.unwrap_or((0, 0, 0)) >= (5, 5, 3) {
            45
        } else {
            33
        }
    }

    async fn write_handshake_response(&mut self) -> Result<()> {
        let seq = self.next_auth_seq()?;
        let attrs = connect_attr_pairs();
        let auth = self.mysql_auth()?;
        // The public parts are staged in the kept payload buffer, wiped again below.
        let mut scratch = std::mem::take(&mut self.st.payload);
        let seal = self.st.opts.credential_url.mysql_handshake_response(
            &MysqlHandshake {
                seq,
                capabilities: self.st.caps.bits(),
                max_packet: self.max_packet(),
                collation: self.collation(),
                user: self.st.opts.user.as_deref().unwrap_or_default().as_bytes(),
                database: self.st.opts.db_name.as_deref().map(str::as_bytes),
                auth,
                nonce: &self.st.nonce,
                attrs: &attrs,
            },
            &mut scratch,
        );
        self.st.payload = scratch;
        wipe_kept(&mut self.st.payload);
        self.write_auth(seal.map_err(auth_refused)?).await
    }

    /// Auth is uncompressed and each SDK recipe emits exactly one complete packet.
    fn next_auth_seq(&mut self) -> Result<u8> {
        let mut header = BytesMut::new();
        self.st
            .codec
            .encode(&mut &[][..], &mut header)
            .map_err(Error::Codec)?;
        Ok(header[3])
    }

    fn mysql_auth(&self) -> Result<MysqlAuth> {
        match &self.st.auth_plugin {
            AuthPlugin::MysqlNativePassword => Ok(MysqlAuth::Native),
            AuthPlugin::CachingSha2Password => Ok(MysqlAuth::CachingSha2),
            AuthPlugin::MysqlOldPassword => Ok(MysqlAuth::Old),
            AuthPlugin::MysqlClearPassword => Ok(MysqlAuth::Clear),
            other => Err(DriverError::UnknownAuthPlugin(
                String::from_utf8_lossy(other.as_bytes()).into(),
            )
            .into()),
        }
    }

    async fn write_auth(&mut self, seal: Seal) -> Result<()> {
        if seal.len().saturating_sub(4) > self.st.codec.max_allowed_packet {
            self.broken = true;
            return Err(Error::Codec(
                mysql_common::proto::codec::error::PacketCodecError::PacketTooLarge,
            ));
        }
        if let Err(e) = self.io.write_sealed(seal).await {
            self.broken = true;
            return Err(Error::Io(self.st.opts.scrub(e)));
        }
        Ok(())
    }

    fn continue_auth(&mut self, auth_switched: bool) -> AuthStep<'_> {
        Box::pin(self.continue_auth_inner(auth_switched))
    }

    async fn continue_auth_inner(&mut self, auth_switched: bool) -> Result<()> {
        match self.st.auth_plugin {
            AuthPlugin::CachingSha2Password => self.continue_caching_sha2(auth_switched).await,
            AuthPlugin::MysqlNativePassword | AuthPlugin::MysqlOldPassword => {
                self.continue_native(auth_switched).await
            }
            AuthPlugin::MysqlClearPassword => {
                if !self.st.opts.enable_cleartext_plugin {
                    return Err(DriverError::CleartextPluginDisabled.into());
                }
                self.continue_native(auth_switched).await
            }
            AuthPlugin::Ed25519 => {
                let payload = self.read_packet().await?;
                match payload[0] {
                    0x00 => Ok(()),
                    0xfe if !auth_switched => {
                        let req = ParseBuf(&payload)
                            .parse::<AuthSwitchRequest<'_>>(())
                            .map_err(|e| self.parse_err(&e))?
                            .into_owned();
                        self.auth_switch(req).await
                    }
                    _ => Err(DriverError::UnexpectedPacket.into()),
                }
            }
            AuthPlugin::Other(ref name) => {
                Err(DriverError::UnknownAuthPlugin(String::from_utf8_lossy(name).into()).into())
            }
        }
    }

    async fn continue_native(&mut self, auth_switched: bool) -> Result<()> {
        let payload = self.read_packet().await?;
        match payload[0] {
            0x00 => self.handle_ok::<CommonOkPacket>(&payload),
            0xfe if !auth_switched => {
                let req = if payload.len() > 1 {
                    ParseBuf(&payload)
                        .parse::<AuthSwitchRequest<'_>>(())
                        .map_err(|e| self.parse_err(&e))?
                        .into_owned()
                } else {
                    let _ = ParseBuf(&payload)
                        .parse::<OldAuthSwitchRequest>(())
                        .map_err(|e| self.parse_err(&e))?;
                    AuthSwitchRequest::new("mysql_old_password".as_bytes(), &*self.st.nonce)
                        .into_owned()
                };
                self.auth_switch(req).await
            }
            _ => Err(DriverError::UnexpectedPacket.into()),
        }
    }

    async fn continue_caching_sha2(&mut self, auth_switched: bool) -> Result<()> {
        let payload = self.read_packet().await?;
        match payload[0] {
            0x00 => Ok(()),
            0x01 => match payload.get(1) {
                Some(0x03) => {
                    let payload = self.read_packet().await?;
                    self.handle_ok::<CommonOkPacket>(&payload)
                }

                Some(0x04) => {
                    let credential = self.st.opts.credential_url.clone();
                    // Over a unix socket or TLS the password goes as is (libmysqlclient's rule);
                    // otherwise RSA-encrypted to the server's key.
                    if self.st.socket || self.st.tls {
                        let seq = self.next_auth_seq()?;
                        let seal = credential.mysql_clear_packet(seq).map_err(auth_refused)?;
                        self.write_auth(seal).await?;
                    } else {
                        if self.st.nonce.is_empty() {
                            return Err(DriverError::UnexpectedPacket.into());
                        }
                        self.write_packet(&[0x02]).await?;
                        let payload = self.read_packet().await?;
                        let key = payload.get(1..).unwrap_or_default();
                        let seq = self.next_auth_seq()?;
                        let seal = credential
                            .mysql_rsa_packet(seq, &self.st.nonce, key)
                            .map_err(auth_refused)?;
                        self.write_auth(seal).await?;
                    }
                    let payload = self.read_packet().await?;
                    self.handle_ok::<CommonOkPacket>(&payload)
                }
                _ => Err(DriverError::UnexpectedPacket.into()),
            },
            0xfe if !auth_switched => {
                let req = ParseBuf(&payload)
                    .parse::<AuthSwitchRequest<'_>>(())
                    .map_err(|e| self.parse_err(&e))?
                    .into_owned();
                self.auth_switch(req).await
            }
            _ => Err(DriverError::UnexpectedPacket.into()),
        }
    }

    async fn auth_switch(&mut self, req: AuthSwitchRequest<'static>) -> Result<()> {
        if matches!(req.auth_plugin(), AuthPlugin::Ed25519) {
            return Err(DriverError::UnknownAuthPlugin("client_ed25519".into()).into());
        }
        if matches!(req.auth_plugin(), AuthPlugin::MysqlOldPassword) && self.st.opts.secure_auth {
            return Err(DriverError::OldMysqlPasswordDisabled.into());
        }
        if matches!(req.auth_plugin(), AuthPlugin::MysqlClearPassword)
            && !self.st.opts.enable_cleartext_plugin
        {
            return Err(DriverError::CleartextPluginDisabled.into());
        }
        self.st.nonce.clear();
        self.st.nonce.extend_from_slice(req.plugin_data());
        self.st.auth_plugin = req.auth_plugin().into_owned();
        if matches!(self.st.auth_plugin, AuthPlugin::MysqlOldPassword) && self.st.nonce.len() < 8 {
            return Err(DriverError::UnexpectedPacket.into());
        }
        if matches!(self.st.auth_plugin, AuthPlugin::Other(_)) {
            self.write_packet(&[]).await?;
        } else {
            let seq = self.next_auth_seq()?;
            let seal = self
                .st
                .opts
                .credential_url
                .mysql_auth_switch_response(seq, self.mysql_auth()?, &self.st.nonce)
                .map_err(auth_refused)?;
            self.write_auth(seal).await?;
        }
        self.continue_auth(true).await
    }

    /// A column definition packet's parse: the remembered one for identical bytes, else parsed
    /// here (a parse error breaks the connection, as before) and remembered.
    /// Also returns the packet's cache key, which [`Conn::column_set`] folds into the set's key.
    fn column(&mut self, packet: &[u8]) -> Result<(Column, u64)> {
        let key = self.st.columns.hasher().hash_one(packet);
        if let Some((raw, column)) = self.st.columns.get(&key) {
            if raw[..] == packet[..] {
                return Ok((column.clone(), key));
            }
        }
        let column: Column = ParseBuf(packet).parse(()).map_err(|e| self.parse_err(&e))?;
        if packet.len() > 512 {
            return Ok((column, key));
        }
        // A key collision takes over that entry (and its buffer) in place.
        if let Some((raw, kept)) = self.st.columns.get_mut(&key) {
            raw.clear();
            raw.extend_from_slice(packet);
            *kept = column.clone();
            return Ok((column, key));
        }
        // A full cache drops its oldest definition and hands that entry's buffer to this one.
        let evicted = if self.st.column_order.len() == KEEP_COLUMNS {
            self.st
                .column_order
                .pop_front()
                .and_then(|oldest| self.st.columns.remove(&oldest))
        } else {
            None
        };
        // Until the cache is full the entry's buffer is new, grown here once.
        let mut raw = evicted.map(|(raw, _)| raw).unwrap_or_default();
        raw.clear();
        raw.extend_from_slice(packet);
        self.st.columns.insert(key, (raw, column.clone()));
        self.st.column_order.push_back(key);
        Ok((column, key))
    }

    /// The shared column set equal to `columns` (remembered under `key`, the fold of its
    /// definitions' keys), else a new one; `columns` is kept, emptied, for the next result set.
    fn column_set(&mut self, mut columns: Vec<Column>, key: u64) -> Arc<[Column]> {
        let set = match self.st.sets.get(&key) {
            Some(set) if set[..] == columns[..] => set.clone(),
            _ => {
                let set = crate::cold::share_columns(&columns);
                if columns.len() <= 8 && self.st.sets.insert(key, set.clone()).is_none() {
                    if self.st.set_order.len() == KEEP_COLUMNS {
                        if let Some(oldest) = self.st.set_order.pop_front() {
                            self.st.sets.remove(&oldest);
                        }
                    }
                    self.st.set_order.push_back(key);
                }
                set
            }
        };
        columns.clear();
        if columns.capacity() <= 64 {
            self.st.set = columns;
        }
        set
    }

    async fn handle_result_set(&mut self) -> Result<Meta> {
        if self.more_results_exists() {
            self.st.codec.sync_seq_id();
        }
        let pld = self.read_packet().await?;
        match pld[0] {
            0x00 => {
                self.handle_ok::<CommonOkPacket>(&pld)?;
                self.recycle(pld);
                Ok(Meta::Empty)
            }

            0xfb => {
                self.write_packet(&[]).await?;
                let payload = self.read_packet().await?;
                self.handle_ok::<CommonOkPacket>(&payload)?;
                self.recycle(payload);
                Ok(Meta::Empty)
            }
            _ => {
                let mut reader = &pld[..];
                let column_count = reader.read_lenenc_int().map_err(|e| self.parse_err(&e))?;
                self.recycle(pld);
                // The server's count is untrusted; 4096 is MySQL's column ceiling. A count
                // above it is refused before a definition is read, so a lying server cannot
                // stream definitions into an unbounded Vec.
                if column_count > MAX_COLUMNS as u64 {
                    self.broken = true;
                    return Err(DriverError::UnexpectedPacket.into());
                }
                let mut columns = std::mem::take(&mut self.st.set);
                columns.clear();
                columns.reserve(
                    usize::try_from(column_count)
                        .unwrap_or(usize::MAX)
                        .min(MAX_COLUMNS),
                );
                let mut metadata_bytes = 0usize;
                let mut set_key = 0u64;
                for _ in 0..column_count {
                    let pld = self.read_packet().await?;
                    metadata_bytes = metadata_bytes.saturating_add(pld.len());
                    if metadata_bytes > MAX_RESULT_BYTES {
                        self.broken = true;
                        return Err(DriverError::UnexpectedPacket.into());
                    }
                    let (column, key) = self.column(&pld)?;
                    set_key = self.st.sets.hasher().hash_one((set_key, key));
                    columns.push(column);
                    self.recycle(pld);
                }

                let eof = self.read_packet().await?;
                self.handle_ok::<OldEofPacket>(&eof)?;
                self.recycle(eof);
                self.st.has_results = column_count > 0;
                Ok(Meta::Rows(self.column_set(columns, set_key)))
            }
        }
    }

    async fn next_row_packet(&mut self) -> Result<Option<WireBuf>> {
        if !self.st.has_results {
            return Ok(None);
        }
        let pld = self.read_packet().await?;
        if self.has_capability(CapabilityFlags::CLIENT_DEPRECATE_EOF) {
            if pld[0] == 0xfe && pld.len() < MAX_PAYLOAD_LEN {
                self.st.has_results = false;
                self.handle_ok::<ResultSetTerminator>(&pld)?;
                self.recycle(pld);
                return Ok(None);
            }
        } else if pld[0] == 0xfe && pld.len() < 8 {
            self.st.has_results = false;
            self.handle_ok::<OldEofPacket>(&pld)?;
            self.recycle(pld);
            return Ok(None);
        }
        Ok(Some(pld))
    }

    /// The rows of the result set `meta` opened (all of them), then every further result set the statement produced is read and dropped, as the driver's `QueryResult` did when dropped.
    async fn rows(&mut self, meta: Meta, binary: bool) -> Result<Vec<Row>> {
        self.rows_kept(meta, binary, usize::MAX).await
    }

    async fn rows_kept(&mut self, meta: Meta, binary: bool, keep: usize) -> Result<Vec<Row>> {
        let mut out = SecretRows(Vec::new());
        let mut bytes = 0usize;
        let mut count = 0usize;
        if let Meta::Rows(columns) = meta {
            while let Some(pld) = self.next_row_packet().await? {
                bytes = bytes.saturating_add(pld.len()).saturating_add(
                    columns
                        .len()
                        .saturating_mul(std::mem::size_of::<Option<Value>>()),
                );
                count += 1;
                if result_budget_exceeded(count, bytes) {
                    self.broken = true;
                    return Err(DriverError::UnexpectedPacket.into());
                }
                if out.0.len() == keep {
                    self.recycle(pld);
                    continue;
                }
                let row =
                    parse_row(&pld, columns.clone(), binary).map_err(|e| self.parse_err(&e))?;
                self.recycle(pld);
                out.0.push(row);
            }
        }
        self.finish_sets(bytes, count).await?;
        Ok(std::mem::take(&mut out.0))
    }

    /// The rows of the result set `meta` opened, only the first kept and fast-decoded when it
    /// can be ([`BytesRow`]); the rest exactly as [`Conn::rows_kept`] with `keep` 1, then the
    /// conversion `exec_first` made.
    async fn first_row<T: BytesRow>(&mut self, meta: Meta) -> Result<Option<T>> {
        let mut fast = Held::<T>(None);
        let mut slow = SecretRows(Vec::new());
        let mut bytes = 0usize;
        let mut count = 0usize;
        if let Meta::Rows(columns) = meta {
            while let Some(pld) = self.next_row_packet().await? {
                bytes = bytes.saturating_add(pld.len()).saturating_add(
                    columns
                        .len()
                        .saturating_mul(std::mem::size_of::<Option<Value>>()),
                );
                count += 1;
                if result_budget_exceeded(count, bytes) {
                    self.broken = true;
                    return Err(DriverError::UnexpectedPacket.into());
                }
                if count == 1 {
                    match fast_row::<T>(&pld, &columns) {
                        Some(row) => fast.0 = Some(row),
                        None => {
                            let row = parse_row(&pld, columns.clone(), true)
                                .map_err(|e| self.parse_err(&e))?;
                            slow.0.push(row);
                        }
                    }
                }
                self.recycle(pld);
            }
        }
        self.finish_sets(bytes, count).await?;
        if let Some(row) = fast.0.take() {
            return Ok(Some(row));
        }
        std::mem::take(&mut slow.0)
            .into_iter()
            .next()
            .map(convert::<T>)
            .transpose()
    }

    /// Every further result set the statement produced, read and dropped (bounded).
    async fn finish_sets(&mut self, mut bytes: usize, mut count: usize) -> Result<()> {
        let mut sets = 1usize;
        while self.more_results_exists() {
            sets += 1;
            if sets > MAX_RESULT_SETS {
                self.broken = true;
                return Err(DriverError::UnexpectedPacket.into());
            }
            let meta = self.handle_result_set().await?;
            if let Meta::Rows(_) = meta {
                while let Some(packet) = self.next_row_packet().await? {
                    bytes = bytes.saturating_add(packet.len());
                    count += 1;
                    if result_budget_exceeded(count, bytes) {
                        self.broken = true;
                        return Err(DriverError::UnexpectedPacket.into());
                    }
                    self.recycle(packet);
                }
            }
        }
        Ok(())
    }

    /// Roll back a transaction dropped uncommitted.
    async fn settle(&mut self) -> Result<()> {
        self.prepare_failed = None;
        self.collect_prepare().await;
        if self.ahead.take().is_some() {
            self.drain(1).await;
        }
        if self.broken {
            return Err(Error::Io("connection is broken".into()));
        }
        if self.rollback_pending {
            if let Err(error) = self.query_raw("ROLLBACK").await {
                self.broken = true;
                return Err(error);
            }
            self.rollback_pending = false;
        }
        Ok(())
    }

    async fn query_raw(&mut self, query: &str) -> Result<Vec<Row>> {
        self.write_command(Command::COM_QUERY, query.as_bytes())
            .await?;
        let meta = self.handle_result_set().await?;
        self.rows(meta, false).await
    }

    /// PREPARE AHEAD: the next command this connection writes carries `query`'s
    /// `COM_STMT_PREPARE` behind it in the same write (when `query` is not prepared yet). Its
    /// answer is read before anything else is written, and taken by the `prepare` of `query`.
    ///
    /// The server receives the packets the one-at-a-time calls send, in the same order, as long
    /// as the caller declares only the statement that follows on the expected path: then only
    /// the waiting differs. On another path (the command failed, or the code branched) the
    /// server has prepared one statement the old order would not have; a prepare reads no rows
    /// and takes no row locks, and every statement is dropped by the connection's reset.
    pub fn will_prepare(&mut self, query: &str) -> Result<()> {
        if !self.can_pipeline() || self.st.opts.stmt_cache_size == 0 {
            return Ok(());
        }
        let parsed = self.parsed_query(query)?;
        if !self.st.stmts.contains_key(&parsed.positional) {
            self.next_prepare = Some(parsed);
        }
        Ok(())
    }

    /// Put the declared [`Conn::will_prepare`] behind the command being written.
    fn attach_prepare(&mut self) -> Result<()> {
        let Some(parsed) = self.next_prepare.take() else {
            return Ok(());
        };
        if self.preparing.is_some() || self.st.stmts.contains_key(&parsed.positional) {
            return Ok(());
        }
        let query = &parsed.positional;
        let buf = self.stage_payload(1 + query.len());
        buf.extend_from_slice(&[Command::COM_STMT_PREPARE as u8]);
        buf.extend_from_slice(query);
        self.encode_staged()?;
        self.preparing = Some(parsed);
        Ok(())
    }

    /// Read the answer of a prepare sent ahead, if one is pending: cached on success, kept for
    /// the `prepare` of the same text on a server refusal.
    async fn collect_prepare(&mut self) {
        let Some(parsed) = self.preparing.take() else {
            return;
        };
        if self.broken {
            return;
        }
        self.rewind();
        if let Err(error) = self.prepared_answer(&parsed.positional).await {
            self.prepare_failed = Some((parsed, error));
        }
    }

    async fn prepare(&mut self, query: &[u8]) -> Result<Arc<Stmt>> {
        self.collect_prepare().await;
        if let Some((parsed, error)) = self.prepare_failed.take() {
            if parsed.positional == query {
                return Err(error);
            }
        }
        if let Some(s) = self.st.stmts.get(query) {
            return Ok(s.clone());
        }
        self.write_command(Command::COM_STMT_PREPARE, query).await?;
        self.prepared_answer(query).await
    }

    /// The answer to `COM_STMT_PREPARE` of `query`, cached (`stmt_cache_size`).
    async fn prepared_answer(&mut self, query: &[u8]) -> Result<Arc<Stmt>> {
        let pld = self.read_packet().await?;
        let stmt = ParseBuf(&pld)
            .parse::<StmtPacket>(())
            .map_err(|e| self.parse_err(&e))?;
        if usize::from(stmt.num_columns()) > MAX_COLUMNS {
            self.broken = true;
            return Err(DriverError::UnexpectedPacket.into());
        }
        let mut metadata_bytes = 0usize;
        for count in [stmt.num_params(), stmt.num_columns()] {
            if count == 0 {
                continue;
            }
            for _ in 0..count {
                let definition = self.read_packet().await?;
                metadata_bytes = metadata_bytes.saturating_add(definition.len());
                if metadata_bytes > MAX_RESULT_BYTES {
                    self.broken = true;
                    return Err(DriverError::UnexpectedPacket.into());
                }
                self.recycle(definition);
            }
            let eof = self.read_packet().await?;
            self.handle_ok::<OldEofPacket>(&eof)?;
            self.recycle(eof);
        }
        self.recycle(pld);
        let s = Arc::new(Stmt {
            id: stmt.statement_id(),
            num_params: stmt.num_params(),
        });
        let cap = self.st.opts.stmt_cache_size;
        if cap > 0 {
            let evicted = if self.st.stmts.len() >= cap {
                self.st.stmts.extract_if(|_, _| true).next()
            } else {
                None
            };
            // A full cache hands its evicted entry's text buffer to the new statement; until
            // then the entry's buffer is new, grown here once.
            let mut key = match evicted {
                Some((key, evicted)) => {
                    self.write_stmt_close(evicted.id).await?;
                    key
                }
                None => Vec::new(),
            };
            key.clear();
            key.extend_from_slice(query);
            self.st.stmts.insert(key, s.clone());
        }
        Ok(s)
    }

    async fn send_long_data(&mut self, stmt_id: u32, params: &[Value]) -> Result<()> {
        for (i, value) in params.iter().enumerate() {
            if let Value::Bytes(bytes) = value {
                // An empty value is still sent, as one empty chunk.
                let mut chunks = bytes.chunks(MAX_PAYLOAD_LEN - 6);
                let first = chunks.next().unwrap_or(&[][..]);
                for chunk in std::iter::once(first).chain(chunks) {
                    self.write_long_data(stmt_id, i as u16, chunk).await?;
                }
            }
        }
        Ok(())
    }

    /// The query text's cached parse (positional text, named-parameter order).
    fn parsed_query(&mut self, query: &str) -> Result<Arc<ParsedQuery>> {
        if let Some(p) = self.st.parsed.get(query) {
            return Ok(p.clone());
        }
        // The parse is cached: its texts are owned by the cached entry.
        let (positional, named) = crate::cold::parse_query(query.as_bytes())
            .ok_or(Error::Driver(DriverError::MixedParams))?;
        let parsed = Arc::new(ParsedQuery { positional, named });
        let cap = self.st.opts.stmt_cache_size;
        if cap > 0 {
            let evicted = if self.st.parsed.len() >= cap {
                self.st.parsed.extract_if(|_, _| true).next()
            } else {
                None
            };
            // A full cache hands its evicted entry's text buffer to the new query; until then
            // the entry's buffer is new, grown here once.
            let mut key = evicted.map(|(key, _)| key).unwrap_or_default();
            key.clear();
            key.push_str(query);
            self.st.parsed.insert(key, parsed.clone());
        }
        Ok(parsed)
    }

    async fn execute(&mut self, query: &str, params: Params) -> Result<Meta> {
        let params = SecretParams(params);
        self.settle().await?;
        let parsed = self.parsed_query(query)?;
        let (positional, named) = (&parsed.positional, &parsed.named);
        let stmt = self.prepare(positional).await?;
        let mut values = SecretValues(Vec::new());
        match &params.0 {
            Params::Empty => {}
            Params::Positional(v) => values.0.extend(v.iter().cloned()),
            Params::Named(map) => {
                let names = named
                    .as_ref()
                    .ok_or(DriverError::NamedParamsForPositionalQuery)?;
                for name in names {
                    let value = map.get(name).ok_or_else(|| missing(name))?;
                    values.0.push(value.clone());
                }
            }
        }
        self.execute_values(&stmt, &values.0).await
    }

    async fn execute_values(&mut self, stmt: &Stmt, values: &[Value]) -> Result<Meta> {
        self.write_execute_values(stmt, values).await?;
        self.handle_result_set().await
    }

    /// The writes of [`Conn::execute_values`] (long data, then the execute), no answer read.
    async fn write_execute_values(&mut self, stmt: &Stmt, values: &[Value]) -> Result<()> {
        if stmt.num_params as usize != values.len() {
            return Err(DriverError::MismatchedStmtParams(stmt.num_params, values.len()).into());
        }
        let (body, as_long_data) = ComStmtExecuteRequestBuilder::new(stmt.id).build(values);
        if as_long_data {
            self.send_long_data(stmt.id, values).await?;
        }
        // Staged in the kept payload buffer once the long data is out (it stages there too).
        self.stage_serialized(&body, execute_len(values, as_long_data));
        self.encode_staged()?;
        self.attach_prepare()?;
        self.flush_out().await
    }

    /// [`Conn::execute`] with borrowed byte parameters named as `params!` named them: the same
    /// checks in the same order and the same `COM_STMT_EXECUTE` bytes, encoded straight from
    /// the borrowed values (no `Value` copies, no map). A statement that would need
    /// `COM_STMT_SEND_LONG_DATA` takes the generic path.
    async fn execute_args(&mut self, query: &str, args: Args<'_>) -> Result<Meta> {
        self.settle().await?;
        let parsed = self.parsed_query(query)?;
        let stmt = self.prepare(&parsed.positional).await?;
        match self.encode_execute(&stmt, &parsed, args)? {
            true => {
                self.encode_staged()?;
                self.attach_prepare()?;
                self.flush_out().await?;
                self.handle_result_set().await
            }
            false => {
                let names = parsed.named.as_deref().unwrap_or_default();
                let values = long_data_values(names, args);
                self.execute_values(&stmt, &values.0).await
            }
        }
    }

    /// Stage the `COM_STMT_EXECUTE` payload of `stmt` with `args` in `self.st.payload` (with
    /// the generic path's refusals); `false` when it needs long data (nothing staged).
    fn encode_execute(
        &mut self,
        stmt: &Stmt,
        parsed: &ParsedQuery,
        args: Args<'_>,
    ) -> Result<bool> {
        let names = parsed
            .named
            .as_ref()
            .ok_or(DriverError::NamedParamsForPositionalQuery)?;
        // `ComStmtExecuteRequestBuilder`: header 10, NULL bitmap, bound flag, 2 type bytes per
        // parameter, then each value as a length-encoded string.
        let bitmap = names.len().div_ceil(8);
        let mut total = 10 + bitmap + 1 + 2 * names.len();
        for name in names {
            let value = arg(args, name).ok_or_else(|| missing(name))?;
            total = total
                .saturating_add(lenenc_len(value.len() as u64))
                .saturating_add(value.len());
        }
        if stmt.num_params as usize != names.len() {
            return Err(DriverError::MismatchedStmtParams(stmt.num_params, names.len()).into());
        }
        if total > MAX_PAYLOAD_LEN {
            return Ok(false);
        }
        let buf = self.stage_payload(total);
        put_execute(buf, stmt.id, names, args);
        Ok(true)
    }

    /// PIPELINED STATEMENTS: write the `COM_STMT_EXECUTE` of `query` for a prefix of `rows`
    /// (each row's parameters by `values`, named `names`) in one write, without reading any
    /// answer; how many were written (at least one when `rows` is not empty). Each answer is
    /// then read, in order, with [`Conn::recv_first_args`] or [`Conn::recv_drop`] — every
    /// written statement's answer must be read before anything else is sent.
    ///
    /// The server receives exactly the packets the one-at-a-time calls would have sent, in the
    /// same order (settle, prepare once, then the executes); only the waiting differs. The
    /// caller must only pipeline statements that are harmless to have run after an earlier
    /// one failed or was refused (for example, lock-free reads): in MySQL a failed statement
    /// does not stop the ones queued behind it, and a rolled-back transaction would let them
    /// run in autocommit.
    ///
    /// The batch stops at [`PIPELINE_BYTES`] of payload, so writing it never waits on the
    /// server; a row that needs long data, or a compressed connection, is sent alone.
    pub async fn send_args<'a, R, const N: usize>(
        &mut self,
        query: &str,
        names: [&str; N],
        rows: &'a [R],
        values: impl Fn(&'a R) -> [&'a [u8]; N],
    ) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        self.settle().await?;
        let parsed = self.parsed_query(query)?;
        let stmt = self.prepare(&parsed.positional).await?;
        let single = !self.can_pipeline();
        let mut bytes = 0usize;
        let mut sent = 0usize;
        for row in rows {
            let args = zip_args(names, values(row));
            if !self.encode_execute(&stmt, &parsed, &args)? {
                if sent > 0 {
                    break;
                }
                // Long data: the generic writes, alone (nothing is pending yet).
                let names = parsed.named.as_deref().unwrap_or_default();
                let owned = long_data_values(names, &args);
                self.write_execute_values(&stmt, &owned.0).await?;
                return Ok(1);
            }
            let len = self.st.payload.len();
            if sent > 0 && (single || bytes.saturating_add(len) > PIPELINE_BYTES) {
                wipe_kept(&mut self.st.payload);
                break;
            }
            bytes = bytes.saturating_add(len);
            self.encode_staged()?;
            sent += 1;
        }
        self.flush_out().await?;
        Ok(sent)
    }

    /// The next pipelined answer ([`Conn::send_args`]), as [`Conn::exec_first_args`] reads it.
    pub async fn recv_first_args<T: BytesRow>(&mut self) -> Result<Option<T>> {
        if self.can_pipeline() {
            self.rewind();
        }
        let meta = self.handle_result_set().await?;
        self.first_row(meta).await
    }

    /// The next pipelined answer ([`Conn::send_args`]), read and dropped.
    pub(crate) async fn recv_drop(&mut self) -> Result<()> {
        if self.can_pipeline() {
            self.rewind();
        }
        let meta = self.handle_result_set().await?;
        self.rows_kept(meta, true, 0).await.map(drop)
    }

    /// Read and drop `count` pipelined answers no longer wanted (a server error is an answer
    /// too); stops at a fault that leaves the stream unusable (the connection is then broken).
    pub async fn drain(&mut self, count: usize) {
        for _ in 0..count {
            if self.broken {
                return;
            }
            match self.recv_drop().await {
                Ok(()) | Err(Error::MySql(_)) => {}
                Err(_) => {
                    self.broken = true;
                    return;
                }
            }
        }
    }

    /// A prepared statement with borrowed byte parameters ([`args!`]), the first row
    /// (binary protocol), as `T`: [`Conn::exec_first`] without the copies.
    pub async fn exec_first_args<T: BytesRow>(
        &mut self,
        query: &str,
        args: Args<'_>,
    ) -> Result<Option<T>> {
        let meta = self.execute_args(query, args).await?;
        self.first_row(meta).await
    }

    /// A prepared statement with borrowed byte parameters ([`args!`]), its rows dropped.
    pub async fn exec_drop_args(&mut self, query: &str, args: Args<'_>) -> Result<()> {
        let meta = self.execute_args(query, args).await?;
        self.rows_kept(meta, true, 0).await.map(drop)
    }

    /// `COM_QUERY`, every row (text protocol), as `T`.
    pub async fn query<T: FromRow>(&mut self, query: impl AsRef<str>) -> Result<Vec<T>> {
        let rows = if self.take_ahead(query.as_ref()).await {
            let meta = self.handle_result_set().await?;
            self.rows(meta, false).await?
        } else {
            self.settle().await?;
            self.query_raw(query.as_ref()).await?
        };
        let mut rows = SecretRows(rows);
        let mut converted: Vec<T> = crate::cold::gathered::<_, Result<Vec<T>>>(
            std::iter::from_fn(|| rows.0.pop()).map(convert::<T>),
        )?;
        converted.reverse();
        Ok(converted)
    }

    /// `COM_QUERY`, the first row (text protocol), as `T`.
    pub async fn query_first<T: FromRow>(&mut self, query: impl AsRef<str>) -> Result<Option<T>> {
        self.settle().await?;
        self.write_command(Command::COM_QUERY, query.as_ref().as_bytes())
            .await?;
        let meta = self.handle_result_set().await?;
        let rows = self.rows_kept(meta, false, 1).await?;
        rows.into_iter().next().map(convert::<T>).transpose()
    }

    /// `COM_QUERY`, its rows dropped.
    pub async fn query_drop(&mut self, query: impl AsRef<str>) -> Result<()> {
        self.settle().await?;
        self.write_command(Command::COM_QUERY, query.as_ref().as_bytes())
            .await?;
        let meta = self.handle_result_set().await?;
        self.rows_kept(meta, false, 0).await.map(drop)
    }

    /// A prepared statement, every row (binary protocol), as `T`.
    pub async fn exec<T: FromRow>(
        &mut self,
        query: impl AsRef<str>,
        params: impl Into<Params>,
    ) -> Result<Vec<T>> {
        let params = params.into();
        let meta = self.execute(query.as_ref(), params).await?;
        let rows = self.rows(meta, true).await?;
        let mut rows = SecretRows(rows);
        let mut converted: Vec<T> = crate::cold::gathered::<_, Result<Vec<T>>>(
            std::iter::from_fn(|| rows.0.pop()).map(convert::<T>),
        )?;
        converted.reverse();
        Ok(converted)
    }

    /// A prepared statement, the first row (binary protocol), as `T`.
    pub async fn exec_first<T: FromRow>(
        &mut self,
        query: impl AsRef<str>,
        params: impl Into<Params>,
    ) -> Result<Option<T>> {
        let params = params.into();
        let meta = self.execute(query.as_ref(), params).await?;
        let rows = self.rows_kept(meta, true, 1).await?;
        rows.into_iter().next().map(convert::<T>).transpose()
    }

    /// A prepared statement, its rows dropped.
    pub async fn exec_drop(
        &mut self,
        query: impl AsRef<str>,
        params: impl Into<Params>,
    ) -> Result<()> {
        let params = params.into();
        let meta = self.execute(query.as_ref(), params).await?;
        self.rows_kept(meta, true, 0).await.map(drop)
    }

    /// `COM_PING` with the text query `query` written behind it in the same write; the ping's
    /// answer is read and judged as [`Conn::ping`] does, the query's is left for [`Conn::query`].
    async fn ping_ahead(&mut self, query: &'static str) -> Result<()> {
        if self.broken {
            return Err(Error::Io("connection is broken".into()));
        }
        self.stage_payload(1)
            .extend_from_slice(&[Command::COM_PING as u8]);
        self.encode_staged()?;
        let buf = self.stage_payload(1 + query.len());
        buf.extend_from_slice(&[Command::COM_QUERY as u8]);
        buf.extend_from_slice(query.as_bytes());
        self.encode_staged()?;
        self.flush_out().await?;
        self.rewind();
        let packet = self.read_packet().await?;
        if packet.first() != Some(&0x00) {
            self.broken = true;
            return Err(DriverError::UnexpectedPacket.into());
        }
        self.recycle(packet);
        self.ahead = Some(query);
        Ok(())
    }

    /// Whether the answer of `query` is already on its way ([`Conn::open_ahead`]): then the
    /// codec is set to read it. Any other pending answer is read and dropped first.
    async fn take_ahead(&mut self, query: &str) -> bool {
        match self.ahead.take() {
            None => false,
            Some(sent) if sent == query && !self.broken && !self.rollback_pending => {
                self.rewind();
                true
            }
            Some(_) => {
                self.drain(1).await;
                false
            }
        }
    }

    /// `COM_PING`.
    pub async fn ping(&mut self) -> Result<()> {
        self.write_command(Command::COM_PING, &[]).await?;
        let packet = self.read_packet().await?;
        if packet.first() != Some(&0x00) {
            self.broken = true;
            return Err(DriverError::UnexpectedPacket.into());
        }
        Ok(())
    }

    /// `START TRANSACTION` (the driver's `TxOpts::default()`: the server's isolation level).
    pub async fn start_transaction(&mut self) -> Result<Transaction<'_>> {
        self.query_drop("START TRANSACTION").await?;
        Ok(Transaction {
            conn: self,
            done: false,
        })
    }
}

impl Conn {
    /// `START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY` under REPEATABLE READ: every read until the commit sees one point in time.
    pub async fn start_snapshot(&mut self) -> Result<Transaction<'_>> {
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

/// A transaction; rolled back unless committed (before the connection's next statement).
pub struct Transaction<'a> {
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
    /// `COMMIT`.
    pub async fn commit(mut self) -> Result<()> {
        self.conn.query_drop("COMMIT").await?;
        self.done = true;
        Ok(())
    }

    /// `ROLLBACK`.
    pub async fn rollback(mut self) -> Result<()> {
        self.conn.query_drop("ROLLBACK").await?;
        self.done = true;
        Ok(())
    }
}

fn parse_row(payload: &[u8], columns: Arc<[Column]>, binary: bool) -> std::io::Result<Row> {
    let mut input = ParseBuf(payload);
    let bitmap = if binary {
        if input.checked_eat_u8() != Some(0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid binary row header",
            ));
        }
        Some(input.parse::<NullBitmap<ServerSide, Cow<'_, [u8]>>>(columns.len())?)
    } else {
        None
    };
    let mut values = SecretValues(Vec::with_capacity(columns.len()));
    for (index, column) in columns.iter().enumerate() {
        let value = match &bitmap {
            Some(bitmap) if bitmap.is_null(index) => Value::NULL,
            Some(_) => {
                input
                    .parse::<ValueDeserializer<BinValue>>((column.column_type(), column.flags()))?
                    .0
            }
            None => input.parse::<ValueDeserializer<TextValue>>(())?.0,
        };
        values.0.push(value);
    }
    Ok(mysql_common::row::new_row(
        std::mem::take(&mut values.0),
        columns,
    ))
}

/// `row` as `T`; the driver's `from_row` panics (echoing the row) when it does not convert.
fn convert<T: FromRow>(row: Row) -> Result<T> {
    from_row_opt(row).map_err(|mut error| {
        for index in 0..error.0.len() {
            if let Some(mut value) = error.0.take::<Value, _>(index) {
                wipe_value(&mut value);
            }
        }
        DriverError::RowConversion(std::any::type_name::<T>()).into()
    })
}

fn auth_refused(error: busbar_contract::abi::sdk::chip::Refused) -> Error {
    Error::Driver(DriverError::AuthRefused(failure_text(&error)))
}

#[cfg(test)]
#[path = "mysqlwire_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mysqlwire_auth_tests.rs"]
mod auth_tests;

#[cfg(test)]
#[path = "mysqlwire_tls_tests.rs"]
mod tls_tests;
