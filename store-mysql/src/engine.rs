// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ENGINE: `read`, `scan`, `commit` and `clock` over InnoDB (IF §8.1). A store is a driver: it runs M1
//! (STORE-TRANSACTIONS §2.5) and reports facts. It decodes no control record and knows no writer, epoch or
//! closure; core fences, judges and retries. Each request is decoded to owned values first (nothing borrowed from
//! the request crosses a Need), then run on one connection.
//!
//! Locking (§2.6 mysql): every transaction of `read` and `commit` runs under READ COMMITTED (so there are no gap
//! locks) and starts with M1 step 0: the namespaces it touches, once each in byte order, locked through their row
//! in `busbar_v4_locks`, shared for a reader or a condition, exclusive for a writer. A namespace's first use
//! inserts its lock row; a shared lock that finds no row takes the exclusive one (a locking read of a missing key
//! locks nothing under READ COMMITTED). Slot rows (G1) live in `busbar_v4_slots`, never in the records, so a read
//! or scan of `SLOT_NS` sees an ordinary empty namespace. Generation records (G2) are records of
//! `GENERATION_NS`, written only here and never by a mutation. A `scan` is one consistent-snapshot read-only
//! transaction, so its generation and its rows agree.

use std::collections::{BTreeMap, BTreeSet};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::store::plumbing::{
    self as slot, CommitSlot, Judgement, SlotRow, Use, Verdict,
};
use busbar_plugin_sdk::typed::store::{self as wire, room, Bad, Read, Rows, Scan, Values};

use crate::schema::Facts;
use crate::wire::{Conn, Crypto, Error, Params, SecureBytes, Value};

type Result<T, E = Fail> = std::result::Result<T, E>;

/// The key batch a `scan` and a range delete walk a namespace in.
const FETCH_ROWS: usize = 128;
/// The most keys one value statement asks for.
const VALUE_BATCH: usize = 64;
/// The most bytes one `read` or `scan` answer carries (the store ceiling `door` advertises as `max_out`).
pub(crate) const REPLY_BYTES: usize = 16 * 1024 * 1024;
/// The byte target of one key batch (only changes batching: a larger first key is still fetched).
const BATCH_BYTES: u64 = 8 * 1024 * 1024;

/// Per-row metadata allowance when sizing key/value SQL fetch batches against [`BATCH_BYTES`].
const BATCH_ROW_OVERHEAD: u64 = 256;

const READ_COMMITTED: &str = "SET TRANSACTION ISOLATION LEVEL READ COMMITTED";
const LOCK_X: &str = "INSERT INTO busbar_v4_locks VALUES(?) ON DUPLICATE KEY UPDATE ns=ns";
const LOCK_S: &str = "SELECT ns FROM busbar_v4_locks WHERE ns=? LOCK IN SHARE MODE";
const GET: &str =
    "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=? AND address_hash=?";
/// A read batch's stored lengths, one row per stored address (the `IN (` list is closed by [`in_statement`]).
const READ_LENGTHS: &str = "SELECT address_hash,OCTET_LENGTH(raw_key),OCTET_LENGTH(value) FROM busbar_v4_records WHERE namespace=? AND address_hash IN (";
/// A read batch's raw keys only, by address hash (collision check when values are not needed).
const READ_KEYS: &str =
    "SELECT address_hash,raw_key FROM busbar_v4_records WHERE namespace=? AND address_hash IN (";
/// A read batch's raw keys and values, by address hash.
const READ_VALUES: &str =
    "SELECT address_hash,raw_key,value FROM busbar_v4_records WHERE namespace=? AND address_hash IN (";
/// A scan page's raw keys and values, by address hash.
const SCAN_VALUES: &str =
    "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=? AND address_hash IN (";
const PUT: &str = "INSERT INTO busbar_v4_records(namespace,address_hash,raw_key,value) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)";
const PUT_ROWS_HEAD: &str =
    "INSERT INTO busbar_v4_records(namespace,address_hash,raw_key,value) VALUES";
const PUT_ROWS_TAIL: &str = " ON DUPLICATE KEY UPDATE value=VALUES(value)";
const DELETE: &str = "DELETE FROM busbar_v4_records WHERE namespace=? AND address_hash=?";
const DELETE_IN: &str = "DELETE FROM busbar_v4_records WHERE namespace=? AND address_hash IN (";
const SLOT_FIRST_USE: &str =
    "INSERT INTO busbar_v4_slots VALUES(?,?,0,REPEAT(0x00,32),0,0) ON DUPLICATE KEY UPDATE seq=seq";
const SLOT_LOCK: &str =
    "SELECT seq,fp,verdict,observed FROM busbar_v4_slots WHERE writer=? AND slot=? FOR UPDATE";
const SLOT_READ: &str =
    "SELECT seq,fp,verdict,observed FROM busbar_v4_slots WHERE writer=? AND slot=? LOCK IN SHARE MODE";
const SLOT_RECORD: &str =
    "UPDATE busbar_v4_slots SET seq=?,fp=?,verdict=?,observed=CAST(? AS CHAR CHARACTER SET ascii) WHERE writer=? AND slot=?";
const SLOT_CLOSE: &str = "DELETE FROM busbar_v4_slots WHERE writer=?";
const CLOCK: &str = "SELECT TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',UTC_TIMESTAMP())";
const DELETE_LENGTHS: [&str; 2] = [
    "SELECT address_hash,OCTET_LENGTH(raw_key) FROM busbar_v4_records WHERE namespace=? AND OCTET_LENGTH(raw_key)=? AND LEFT(raw_key,?)=? ORDER BY address_hash LIMIT ",
    "SELECT address_hash,OCTET_LENGTH(raw_key) FROM busbar_v4_records WHERE namespace=? AND OCTET_LENGTH(raw_key)=? AND LEFT(raw_key,?)=? AND address_hash>? ORDER BY address_hash LIMIT ",
];
const DELETE_KEYS: [&str; 2] = [
    "SELECT address_hash,raw_key FROM busbar_v4_records WHERE namespace=? AND OCTET_LENGTH(raw_key)=? AND LEFT(raw_key,?)=? ORDER BY address_hash LIMIT ",
    "SELECT address_hash,raw_key FROM busbar_v4_records WHERE namespace=? AND OCTET_LENGTH(raw_key)=? AND LEFT(raw_key,?)=? AND address_hash>? ORDER BY address_hash LIMIT ",
];

/// Fixed-width numeric spelling keeps the native range statements exactly measurable before locks.
/// Every batch is in 1..=FETCH_ROWS (128); leading zeroes preserve the SQL integer value.
fn key_statement(template: &str, rows: usize) -> String {
    format!("{template}{rows:03}")
}

/// BIGINT is nonnegative here. Bind its exact 19-byte decimal spelling as a byte literal; SLOT_RECORD
/// explicitly converts it to text before integer assignment (a hex literal alone has numeric semantics).
/// Every authoritative clock value has the same rendered width.
fn slot_observed(observed: u64) -> Result<String> {
    let observed = i64::try_from(observed).map_err(|_| corrupt())?;
    Ok(format!("{observed:019}"))
}

fn db(e: Error) -> Fail {
    e.into_fail()
}

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

fn limit() -> Fail {
    Fail::failed(failed::F_LIMIT)
}

fn corrupt() -> Fail {
    Fail::failed_because(
        failed::F_INTERNAL,
        "the mysql store's state is inconsistent",
    )
}

// ---- the requests, copied out of their views ----

pub(crate) fn admit(size: usize, budget: usize) -> Result<()> {
    if size > budget {
        return Err(invalid("request exceeds the configured input_budget"));
    }
    Ok(())
}

/// A guard naming flags outside the two bounds is a malformed request, refused at decode before any work.
fn guard_flags(guard: &wire::TimeGuard) -> Result<()> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(Bad::Malformed.fail());
    }
    Ok(())
}

/// Whether the observation satisfies the guard (half-open: `not_before <= now < before`).
fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool> {
    guard_flags(guard)?;
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

fn bind(facts: &Facts, dataset: [u8; 16]) -> Result<()> {
    if dataset == facts.dataset {
        Ok(())
    } else {
        Err(invalid(
            "request names a dataset this instance did not open",
        ))
    }
}

/// A `read` request, owned.
pub(crate) struct ReadReq {
    dataset: [u8; 16],
    guard: wire::TimeGuard,
    addresses: Vec<([u8; 16], SecureVec)>,
}

impl ReadReq {
    pub(crate) fn of(r: &Read<'_>) -> Result<Self> {
        guard_flags(&r.guard)?;
        let mut addresses = Vec::new();
        for (namespace, key) in r.addresses() {
            addresses.try_reserve(1).map_err(|_| limit())?;
            addresses.push((namespace, held(key)?));
        }
        Ok(ReadReq {
            dataset: r.dataset,
            guard: r.guard,
            addresses,
        })
    }
}

/// A `scan` request, owned.
pub(crate) struct ScanReq {
    dataset: [u8; 16],
    namespace: [u8; 16],
    max_rows: usize,
    max_bytes: usize,
    generation: u64,
    allow_change: bool,
    pinned: bool,
    prefix: SecureVec,
    after: Option<SecureVec>,
}

impl ScanReq {
    pub(crate) fn of(s: &Scan<'_>) -> Result<Self> {
        s.check()?;
        Ok(ScanReq {
            dataset: s.dataset,
            namespace: s.namespace,
            max_rows: usize::try_from(s.max_rows).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(s.max_bytes).unwrap_or(usize::MAX),
            generation: s.generation,
            allow_change: s.allow_change,
            pinned: s.pinned,
            prefix: held(s.prefix)?,
            after: s.after.map(held).transpose()?,
        })
    }
}

/// One decoded FENCE or PREDICATE.
struct Cond {
    ns: [u8; 16],
    tag: u32,
    key: SecureVec,
    expected: SecureVec,
}

/// One decoded MUTATION.
struct Mutn {
    ns: [u8; 16],
    tag: u32,
    key: SecureVec,
    value: SecureVec,
    exact_length: u64,
}

/// A `commit` candidate, owned.
pub(crate) struct CommitReq {
    dataset: [u8; 16],
    writer: [u8; 16],
    guard: wire::TimeGuard,
    slot: CommitSlot,
    fences: Vec<Cond>,
    predicates: Vec<Cond>,
    mutations: Vec<Mutn>,
    namespace_plan: Vec<([u8; 16], bool)>,
    /// The candidate's fingerprint: the digest of exactly what core sent.
    fp: [u8; 32],
}

impl CommitReq {
    pub(crate) fn of(c: &slot::Commit<'_>, fp: [u8; 32]) -> Result<Self> {
        guard_flags(&c.head.guard)?;
        let own_conditions = |conditions: &[slot::Cond<'_>]| -> Result<Vec<Cond>> {
            let mut owned = Vec::new();
            owned
                .try_reserve_exact(conditions.len())
                .map_err(|_| limit())?;
            for c in conditions {
                owned.push(Cond {
                    ns: c.namespace,
                    tag: c.tag,
                    key: held(c.key)?,
                    expected: held(c.expected)?,
                });
            }
            Ok(owned)
        };
        let namespace_plan = slot::try_prelude_order(
            c.head
                .fences
                .iter()
                .chain(&c.predicates)
                .map(|c| (&c.namespace, c.key, Use::Condition))
                .chain(
                    c.mutations
                        .iter()
                        .map(|m| (&m.namespace, m.key, Use::Mutation)),
                ),
        )
        .map_err(|_| limit())?;
        let mut mutations = Vec::new();
        mutations
            .try_reserve_exact(c.mutations.len())
            .map_err(|_| limit())?;
        for m in &c.mutations {
            mutations.push(Mutn {
                ns: m.namespace,
                tag: m.tag,
                key: held(m.key)?,
                value: held(m.value)?,
                exact_length: m.exact_length,
            });
        }
        Ok(CommitReq {
            dataset: c.head.id.dataset,
            writer: c.head.id.writer,
            guard: c.head.guard,
            slot: c.head.slot,
            fences: own_conditions(&c.head.fences)?,
            predicates: own_conditions(&c.predicates)?,
            mutations,
            namespace_plan,
            fp,
        })
    }
}

fn held(bytes: &[u8]) -> Result<SecureVec> {
    let mut value = SecureVec::with_capacity(bytes.len()).map_err(|_| limit())?;
    value.extend(bytes).map_err(|_| limit())?;
    Ok(value)
}

/// One fetched row's stored key and value, adopted into wiping owners without a copy.
fn adopt_row<K: Into<SecureVec>, V: Into<SecureVec>>(
    stored: K,
    value: V,
) -> (SecureVec, SecureVec) {
    (stored.into(), value.into())
}

/// A fetched batch, every row adopted (no copy) into wiping owners. When the list cannot be
/// allocated, each row is still adopted and dropped, so its value is wiped before the refusal.
fn adopt_rows<K: Into<SecureVec>, V: Into<SecureVec>>(
    rows: Vec<(K, V)>,
) -> Result<Vec<(SecureVec, SecureVec)>> {
    let mut adopted = Vec::new();
    if adopted.try_reserve_exact(rows.len()).is_err() {
        for (stored, value) in rows {
            drop(adopt_row(stored, value));
        }
        return Err(limit());
    }
    adopted.extend(
        rows.into_iter()
            .map(|(stored, value)| adopt_row(stored, value)),
    );
    Ok(adopted)
}

/// The row whose stored key is `key`, taken out of `rows` (at most one batch: a
/// linear search, no hashing); `None` when no row has it.
fn take_row(rows: &mut Vec<(SecureVec, SecureVec)>, key: &[u8]) -> Option<(SecureVec, SecureVec)> {
    let at = rows
        .iter()
        .position(|(stored, _)| stored.as_slice() == key)?;
    Some(rows.swap_remove(at))
}

// ---- statements ----

fn hash_parts(crypto: &dyn Crypto, namespace: &[u8; 16], key: &[u8]) -> Result<[u8; 32]> {
    let size = 16usize.checked_add(key.len()).ok_or_else(limit)?;
    let mut cat = SecureVec::with_capacity(size).map_err(|_| limit())?;
    cat.extend(namespace).map_err(|_| limit())?;
    cat.extend(key).map_err(|_| limit())?;
    let digest = crypto
        .digest(busbar_plugin_sdk::host::Hash::Sha256, &cat)
        .map_err(db)?;
    <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes"))
}

fn check_key(
    crypto: &dyn Crypto,
    namespace: &[u8; 16],
    digest: &[u8],
    key: &[u8],
) -> Result<[u8; 32]> {
    let hash = hash_parts(crypto, namespace, key)?;
    if hash.as_slice() != digest {
        return Err(corrupt());
    }
    Ok(hash)
}

/// Move a keyset cursor to `digest`, which must sort strictly after it (`address_hash>?` in hash order): a
/// server that answers a page without moving forward is inconsistent, never looped on.
fn advance(cursor: &mut Option<Vec<u8>>, digest: Vec<u8>) -> Result<()> {
    if cursor
        .as_deref()
        .is_some_and(|last| digest.as_slice() <= last)
    {
        return Err(corrupt());
    }
    *cursor = Some(digest);
    Ok(())
}

/// M1 step 0: take each namespace's lock row, in the order given (byte order, each once).
async fn lock_namespaces(conn: &mut Conn, order: &[([u8; 16], bool)], cut: &mut Cut) -> Result<()> {
    for (ns, exclusive) in order {
        let taken = if *exclusive {
            false
        } else {
            let held: Option<Vec<u8>> = conn
                .exec_first(LOCK_S, (ns.as_slice(),))
                .await
                .map_err(db)?;
            held.is_some()
        };
        if !taken {
            cut.at()?;
            conn.exec_drop(LOCK_X, (ns.as_slice(),)).await.map_err(db)?;
        }
    }
    Ok(())
}

/// `get` for a key whose address `hash` the caller already made.
async fn get_hashed(
    conn: &mut Conn,
    hash: &[u8; 32],
    namespace: &[u8; 16],
    key: &[u8],
) -> Result<Option<SecureVec>> {
    let row: Option<(SecureBytes, SecureBytes)> = conn
        .exec_first(GET, (namespace.as_slice(), hash.as_slice()))
        .await
        .map_err(db)?;
    match row {
        None => Ok(None),
        Some((stored, value)) => {
            let (stored, value) = adopt_row(stored, value);
            if stored.as_slice() != key {
                return Err(corrupt());
            }
            Ok(Some(value))
        }
    }
}

async fn put(
    conn: &mut Conn,
    hash: &[u8; 32],
    namespace: &[u8; 16],
    key: &[u8],
    value: &[u8],
) -> Result<()> {
    conn.exec_drop(PUT, (namespace.as_slice(), hash.as_slice(), key, value))
        .await
        .map_err(db)
}

async fn clock_now(conn: &mut Conn) -> Result<u64> {
    // UTC_TIMESTAMP is statement-time; no caller wall clock enters the decision.
    let now: Option<u64> = conn.query_first(CLOCK).await.map_err(db)?;
    now.ok_or_else(corrupt)
}

/// The generation of `namespace`: the nonzero record `commit` keeps for it, or 0 when it was never mutated.
async fn generation(conn: &mut Conn, crypto: &dyn Crypto, namespace: &[u8; 16]) -> Result<u64> {
    let hash = hash_parts(crypto, &wire::GENERATION_NS, namespace)?;
    generation_hashed(conn, &hash, namespace).await
}

/// `generation` for a record address `hash` the caller already made.
async fn generation_hashed(conn: &mut Conn, hash: &[u8; 32], namespace: &[u8; 16]) -> Result<u64> {
    match get_hashed(conn, hash, &wire::GENERATION_NS, namespace).await? {
        None => Ok(0),
        Some(bytes) => {
            let bytes: [u8; 8] = bytes.as_slice().try_into().map_err(|_| corrupt())?;
            match u64::from_le_bytes(bytes) {
                0 => Err(corrupt()),
                n => Ok(n),
            }
        }
    }
}

trait ExpectedLength {
    fn digest(&self) -> &[u8];
    fn key_len(&self) -> u64;
}

impl ExpectedLength for (Vec<u8>, u64) {
    fn digest(&self) -> &[u8] {
        &self.0
    }
    fn key_len(&self) -> u64 {
        self.1
    }
}

impl ExpectedLength for (Vec<u8>, u64, u64) {
    fn digest(&self) -> &[u8] {
        &self.0
    }
    fn key_len(&self) -> u64 {
        self.1
    }
}

fn delete_range_params(
    namespace: &[u8; 16],
    exact_length: u64,
    prefix: &[u8],
    cursor: Option<&[u8]>,
) -> Params {
    let mut values = Vec::with_capacity(4 + usize::from(cursor.is_some()));
    values.push(Value::Bytes(namespace.to_vec()));
    values.push(Value::UInt(exact_length));
    values.push(Value::UInt(prefix.len() as u64));
    values.push(Value::Bytes(prefix.to_vec()));
    if let Some(cursor) = cursor {
        values.push(Value::Bytes(cursor.to_vec()));
    }
    Params::Positional(values)
}

fn prefix_upper(prefix: &[u8]) -> Option<Vec<u8>> {
    let pos = prefix.iter().rposition(|&b| b < u8::MAX)?;
    let mut upper = prefix[..=pos].to_vec();
    upper[pos] += 1;
    Some(upper)
}

fn head_statement(cols: &str, op: &str, has_upper: bool, rows: usize) -> String {
    use std::fmt::Write as _;
    let mut sql = format!(
        "SELECT {cols} FROM busbar_v4_records FORCE INDEX (idx_key_head) WHERE namespace=? AND key_head{op}?"
    );
    if has_upper {
        sql.push_str(" AND key_head<?");
    }
    let _ = write!(sql, " ORDER BY key_head,address_hash LIMIT {rows:03}");
    sql
}

fn head_batch_params(namespace: &[u8; 16], head_bound: &[u8], upper_head: Option<&[u8]>) -> Params {
    let mut values = Vec::with_capacity(2 + usize::from(upper_head.is_some()));
    values.push(Value::Bytes(namespace.to_vec()));
    values.push(Value::Bytes(head_bound.to_vec()));
    if let Some(upper) = upper_head {
        values.push(Value::Bytes(upper.to_vec()));
    }
    Params::Positional(values)
}

fn bucket_statement(cols: &str, op: Option<&str>, has_upper: bool, rows: usize) -> String {
    use std::fmt::Write as _;
    let mut sql = format!(
        "SELECT {cols} FROM busbar_v4_records FORCE INDEX (idx_key_head) WHERE namespace=? AND key_head=?"
    );
    if let Some(op) = op {
        let _ = write!(sql, " AND raw_key{op}?");
    }
    if has_upper {
        sql.push_str(" AND raw_key<?");
    }
    let _ = write!(sql, " ORDER BY raw_key LIMIT {rows:03}");
    sql
}

fn bucket_params(
    namespace: &[u8; 16],
    bucket_head: &[u8],
    lower_raw: Option<&[u8]>,
    upper_raw: Option<&[u8]>,
) -> Params {
    let mut values =
        Vec::with_capacity(2 + usize::from(lower_raw.is_some()) + usize::from(upper_raw.is_some()));
    values.push(Value::Bytes(namespace.to_vec()));
    values.push(Value::Bytes(bucket_head.to_vec()));
    if let Some(lower) = lower_raw {
        values.push(Value::Bytes(lower.to_vec()));
    }
    if let Some(upper) = upper_raw {
        values.push(Value::Bytes(upper.to_vec()));
    }
    Params::Positional(values)
}

fn batch_fetch_count<L: ExpectedLength>(lengths: &[L]) -> usize {
    let (mut fetch, mut size) = (0usize, 0u64);
    for entry in lengths {
        let next = size
            .saturating_add(entry.key_len())
            .saturating_add(BATCH_ROW_OVERHEAD);
        if fetch != 0 && next > BATCH_BYTES {
            break;
        }
        fetch += 1;
        size = next;
    }
    fetch
}

/// The next batch of a namespace's keys matching `(prefix, exact_length)` after `after`, in hash order.
async fn key_batch(
    conn: &mut Conn,
    namespace: &[u8; 16],
    exact_length: u64,
    prefix: &[u8],
    after: Option<&[u8]>,
) -> Result<Vec<(Vec<u8>, SecureVec)>> {
    let at = usize::from(after.is_some());
    // Inspect only fixed-size hashes and key lengths first, so a batch of individually legal large keys never
    // overflows the response budget. The byte target only changes batching: even a larger first key is fetched.
    let lengths: Vec<(Vec<u8>, u64)> = conn
        .exec(
            key_statement(DELETE_LENGTHS[at], FETCH_ROWS),
            delete_range_params(namespace, exact_length, prefix, after),
        )
        .await
        .map_err(db)?;
    for (_, key_len) in &lengths {
        check_blob_length(*key_len)?;
    }
    let fetch = batch_fetch_count(&lengths);
    if fetch == 0 {
        return Ok(Vec::new());
    }
    let rows: Vec<(Vec<u8>, SecureBytes)> = conn
        .exec(
            key_statement(DELETE_KEYS[at], fetch),
            delete_range_params(namespace, exact_length, prefix, after),
        )
        .await
        .map_err(db)?;
    let rows: Vec<(Vec<u8>, SecureVec)> = rows
        .into_iter()
        .map(|(digest, key)| (digest, key.into()))
        .collect();
    keys_answer_lengths(&rows, &lengths, fetch)?;
    Ok(rows)
}

/// The keys answer the `fetch` lengths just listed, row for row: a short or different answer is inconsistent,
/// never read as the namespace's end.
fn keys_answer_lengths<L: ExpectedLength>(
    rows: &[(Vec<u8>, SecureVec)],
    lengths: &[L],
    fetch: usize,
) -> Result<()> {
    if rows.len() != fetch
        || lengths.len() < fetch
        || rows.iter().zip(lengths).any(|((digest, key), entry)| {
            digest.as_slice() != entry.digest() || key.len() as u64 != entry.key_len()
        })
    {
        return Err(corrupt());
    }
    Ok(())
}

// ---- the four methods ----

/// `clock`: the authoritative UTC for the dataset.
pub(crate) async fn clock(
    conn: &mut Conn,
    facts: &Facts,
    dataset: [u8; 16],
) -> Result<wire::ClockRec> {
    bind(facts, dataset)?;
    let observed_at = clock_now(conn).await?;
    Ok(wire::ClockRec {
        observed_at,
        authority: facts.clock_authority,
    })
}

/// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails).
pub(crate) async fn read(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    facts: &Facts,
    req: &ReadReq,
    out: &mut Values,
) -> Result<()> {
    bind(facts, req.dataset)?;
    let order = slot::try_prelude_order(
        req.addresses
            .iter()
            .map(|(ns, key)| (ns, key.as_slice(), Use::Read)),
    )
    .map_err(|_| limit())?;
    conn.query_drop(READ_COMMITTED).await.map_err(db)?;
    let mut tx = conn.start_transaction().await.map_err(db)?;
    let mut cut = Cut::none();
    lock_namespaces(&mut tx, &order, &mut cut).await?;
    // The answer's size is accounted as the ABI frames it, READ_DONE included.
    let mut values = Some(Retained {
        used: room(std::mem::size_of::<wire::ReadDone>()),
        values: Vec::new(),
    });
    // A few statements per [`VALUE_BATCH`] addresses, not one point query per address; values in request order.
    // Once the probed reply size exceeds `REPLY_BYTES`, stop fetching values while still evaluating later
    // addresses for errors (including hash collisions via `READ_KEYS`).
    for batch in req.addresses.chunks(VALUE_BATCH) {
        read_batch(&mut tx, crypto, batch, &mut values).await?;
    }
    let observed_at = clock_now(&mut tx).await?;
    tx.commit().await.map_err(db)?;
    let done = |code| wire::ReadDone {
        code,
        _r: 0,
        observed_at,
        authority: facts.clock_authority,
    };
    if !permits(&req.guard, observed_at)? {
        out.done(&done(wire::READ_TIME_GUARD_FAILED))?;
        return Ok(());
    }
    let retained = values.ok_or_else(limit)?;
    out.done(&done(wire::READ_VALUES))?;
    for value in &retained.values {
        out.value(value.as_deref())?;
    }
    Ok(())
}

/// `template` (ending in `IN (`) with `rows` placeholders and the list closed.
fn in_statement(template: &str, rows: usize) -> String {
    let mut sql = String::with_capacity(template.len() + 2 * rows + 1);
    sql.push_str(template);
    for at in 0..rows {
        sql.push_str(if at == 0 { "?" } else { ",?" });
    }
    sql.push(')');
    sql
}

fn hash_batch_len(template: &str, rows: usize) -> Result<usize> {
    let mut params = Vec::with_capacity(1 + rows);
    params.push(Value::Bytes(vec![0; 16]));
    params.resize(1 + rows, Value::Bytes(vec![0; 32]));
    crate::wire::render_statement(&in_statement(template, rows), Params::Positional(params))
        .map(|sql| sql.len())
        .map_err(db)
}

fn hash_batch_rows(template: &str, max_rows: usize, bound: Option<usize>) -> Result<usize> {
    let Some(bound) = bound else {
        return Ok(max_rows);
    };
    let one = hash_batch_len(template, 1)?;
    let each = hash_batch_len(template, 2)? - one;
    let mut rows = 1;
    while rows < max_rows && !slot::capacity_exceeded([1, one + rows * each], bound) {
        rows += 1;
    }
    Ok(rows)
}

fn read_entry_framed_size(value_len: Option<u64>) -> Option<usize> {
    let payload_len = match value_len {
        None => 0usize,
        Some(len) => usize::try_from(len).ok()?,
    };
    let body = std::mem::size_of::<wire::ValueRec>().checked_add(payload_len)?;
    let framed = room(body);
    (framed != usize::MAX).then_some(framed)
}

/// Query `READ_LENGTHS` for `hashes` in `ns`, chunked to `conn.request_limit()`.
async fn fetch_read_lengths(
    conn: &mut Conn,
    ns: &[u8; 16],
    hashes: &[[u8; 32]],
) -> Result<Vec<(Vec<u8>, u64, u64)>> {
    let max_hashes = hash_batch_rows(READ_LENGTHS, VALUE_BATCH, conn.request_limit())?;
    let mut lengths = Vec::new();
    for chunk in hashes.chunks(max_hashes) {
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(Value::Bytes(ns.to_vec()));
        params.extend(chunk.iter().map(|h| Value::Bytes(h.to_vec())));
        let mut rows: Vec<(Vec<u8>, u64, u64)> = conn
            .exec(
                in_statement(READ_LENGTHS, chunk.len()),
                Params::Positional(params),
            )
            .await
            .map_err(db)?;
        for (_, key_len, value_len) in &rows {
            check_blob_length(*key_len)?;
            check_blob_length(*value_len)?;
        }
        lengths.append(&mut rows);
    }
    Ok(lengths)
}

/// Check stored raw keys without fetching values (used when reply budget already overflowed or for `PUT`/`DELETE`
/// collision pre-reads).
async fn verify_stored_keys(
    conn: &mut Conn,
    ns: &[u8; 16],
    hashes: &[[u8; 32]],
    key_lengths: &[usize],
    mut check: impl FnMut(&[u8], &[u8]) -> Result<()>,
    expected_lengths: Option<&[(Vec<u8>, u64, u64)]>,
) -> Result<()> {
    let max_hashes = hash_batch_rows(READ_KEYS, VALUE_BATCH, conn.request_limit())?;
    let mut at = 0;
    while at < hashes.len() {
        let end = value_batch_end_iter(key_lengths[at..].iter().map(|&kl| (kl, 0)), at, max_hashes);
        let chunk = &hashes[at..end];
        let chunk_start = at;
        at = end;
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(Value::Bytes(ns.to_vec()));
        params.extend(chunk.iter().map(|h| Value::Bytes(h.to_vec())));
        let rows: Vec<(Vec<u8>, SecureBytes)> = conn
            .exec(
                in_statement(READ_KEYS, chunk.len()),
                Params::Positional(params),
            )
            .await
            .map_err(db)?;
        let mut seen = vec![false; chunk.len()];
        for (hash, stored) in rows {
            let stored: SecureVec = stored.into();
            let pos = chunk
                .iter()
                .position(|h| h.as_slice() == hash.as_slice())
                .ok_or_else(corrupt)?;
            if seen[pos] {
                return Err(corrupt());
            }
            seen[pos] = true;
            if let Some(lengths) = expected_lengths {
                let (_, exp_key_len, _) = lengths.get(chunk_start + pos).ok_or_else(corrupt)?;
                if stored.len() as u64 != *exp_key_len {
                    return Err(corrupt());
                }
            }
            check(&hash, stored.as_slice())?;
        }
        if expected_lengths.is_some() && seen.into_iter().any(|ok| !ok) {
            return Err(corrupt());
        }
    }
    Ok(())
}

/// Read one batch of `addresses` (at most [`VALUE_BATCH`]), verifying stored keys and lengths, and appending
/// values into `retained` unless the probed framed reply size exceeds `REPLY_BYTES`.
async fn read_batch(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    addresses: &[([u8; 16], SecureVec)],
    retained: &mut Option<Retained>,
) -> Result<()> {
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(addresses.len());
    for (ns, key) in addresses {
        hashes.push(hash_parts(crypto, ns, key)?);
    }
    struct NsGroup {
        ns: [u8; 16],
        by_hash: BTreeMap<[u8; 32], Vec<usize>>,
        lengths: Vec<(Vec<u8>, u64, u64)>,
    }
    let mut by_ns: BTreeMap<[u8; 16], BTreeMap<[u8; 32], Vec<usize>>> = BTreeMap::new();
    for (idx, (ns, _)) in addresses.iter().enumerate() {
        by_ns
            .entry(*ns)
            .or_default()
            .entry(hashes[idx])
            .or_default()
            .push(idx);
    }
    let mut groups = Vec::with_capacity(by_ns.len());
    for (ns, by_hash) in by_ns {
        let unique_hashes: Vec<[u8; 32]> = by_hash.keys().copied().collect();
        let lengths = fetch_read_lengths(conn, &ns, &unique_hashes).await?;
        let mut seen_lengths = vec![false; unique_hashes.len()];
        for (h, ..) in &lengths {
            let pos = unique_hashes
                .binary_search_by(|cand| cand.as_slice().cmp(h.as_slice()))
                .map_err(|_| corrupt())?;
            if seen_lengths[pos] {
                return Err(corrupt());
            }
            seen_lengths[pos] = true;
        }
        groups.push(NsGroup {
            ns,
            by_hash,
            lengths,
        });
    }
    // Account probed reply sizes in request order (counting duplicates) before fetching any value.
    if let Some(state) = retained.as_mut() {
        let mut probed_used = state.used;
        let mut overflow = false;
        for (idx, (ns, _)) in addresses.iter().enumerate() {
            let group = groups.iter().find(|g| g.ns == *ns).ok_or_else(corrupt)?;
            let vlen = group
                .lengths
                .iter()
                .find(|(h, ..)| h.as_slice() == hashes[idx].as_slice())
                .map(|(_, _, vl)| *vl);
            let Some(size) = read_entry_framed_size(vlen) else {
                overflow = true;
                break;
            };
            match probed_used.checked_add(size) {
                Some(next) if next <= REPLY_BYTES => probed_used = next,
                _ => {
                    overflow = true;
                    break;
                }
            }
        }
        if overflow {
            *retained = None;
        }
    }
    if retained.is_none() {
        // Budget already exceeded: do not fetch values, only verify stored keys for collision errors.
        for group in &groups {
            let present_hashes: Vec<[u8; 32]> = group
                .lengths
                .iter()
                .filter_map(|(h, ..)| <[u8; 32]>::try_from(h.as_slice()).ok())
                .collect();
            if present_hashes.len() != group.lengths.len() {
                return Err(corrupt());
            }
            let key_lens: Vec<usize> = group
                .lengths
                .iter()
                .map(|(_, kl, _)| usize::try_from(*kl).unwrap_or(usize::MAX))
                .collect();
            verify_stored_keys(
                conn,
                &group.ns,
                &present_hashes,
                &key_lens,
                |hash, stored| {
                    let hash_arr: [u8; 32] = hash.try_into().map_err(|_| corrupt())?;
                    let members = group.by_hash.get(&hash_arr).ok_or_else(corrupt)?;
                    for &member in members {
                        if stored != addresses[member].1.as_slice() {
                            return Err(corrupt());
                        }
                    }
                    Ok(())
                },
                Some(&group.lengths),
            )
            .await?;
        }
        return Ok(());
    }
    let max_val_hashes = hash_batch_rows(READ_VALUES, VALUE_BATCH, conn.request_limit())?;
    let mut found: Vec<Option<SecureVec>> = Vec::with_capacity(addresses.len());
    found.resize_with(addresses.len(), || None);
    for group in &groups {
        let mut at = 0;
        while at < group.lengths.len() {
            let end = value_batch_end_iter(
                group
                    .lengths
                    .iter()
                    .skip(at)
                    .map(|(_, key_len, value_len)| {
                        (usize::try_from(*key_len).unwrap_or(usize::MAX), *value_len)
                    }),
                at,
                max_val_hashes,
            );
            let chunk = &group.lengths[at..end];
            at = end;
            let mut params = Vec::with_capacity(1 + chunk.len());
            params.push(Value::Bytes(group.ns.to_vec()));
            params.extend(chunk.iter().map(|(hash, ..)| Value::Bytes(hash.clone())));
            let rows: Vec<(Vec<u8>, SecureBytes, SecureBytes)> = conn
                .exec(
                    in_statement(READ_VALUES, chunk.len()),
                    Params::Positional(params),
                )
                .await
                .map_err(db)?;
            let mut seen = vec![false; chunk.len()];
            for (hash, stored, value) in rows {
                let (stored, value) = adopt_row(stored, value);
                let pos = chunk
                    .iter()
                    .position(|(h, ..)| h.as_slice() == hash.as_slice())
                    .ok_or_else(corrupt)?;
                if seen[pos] {
                    return Err(corrupt());
                }
                seen[pos] = true;
                let (_, exp_key_len, exp_val_len) = &chunk[pos];
                if stored.len() as u64 != *exp_key_len || value.len() as u64 != *exp_val_len {
                    return Err(corrupt());
                }
                let hash_arr: [u8; 32] = hash.as_slice().try_into().map_err(|_| corrupt())?;
                let members = group.by_hash.get(&hash_arr).ok_or_else(corrupt)?;
                let mut last_member = None;
                for &member in members {
                    if stored.as_slice() != addresses[member].1.as_slice() {
                        return Err(corrupt());
                    }
                    if let Some(prev) = last_member.replace(member) {
                        found[prev] = Some(value.clone());
                    }
                }
                if let Some(last) = last_member {
                    found[last] = Some(value);
                }
            }
            if seen.into_iter().any(|ok| !ok) {
                return Err(corrupt());
            }
        }
    }
    for value in found {
        retain_read_value(retained, value, REPLY_BYTES);
    }
    Ok(())
}

/// The values a read has fetched, with the bytes their answer records will take.
struct Retained {
    used: usize,
    values: Vec<Option<SecureVec>>,
}

/// On overflow, release the prefix immediately and keep evaluating later reads for errors.
fn retain_read_value(values: &mut Option<Retained>, value: Option<SecureVec>, bound: usize) {
    let Some(retained) = values.as_mut() else {
        return;
    };
    let size =
        room(std::mem::size_of::<wire::ValueRec>() + value.as_ref().map_or(0, SecureVec::len));
    match retained.used.checked_add(size) {
        Some(used) if used <= bound && retained.values.try_reserve(1).is_ok() => {
            retained.used = used;
            retained.values.push(value);
        }
        _ => *values = None,
    }
}

/// A stored raw key a scan walks, in wiping custody, ordered by its bytes (the page order).
struct Key(SecureVec);

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}
impl Eq for Key {}
impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_slice().cmp(other.0.as_slice())
    }
}
impl std::ops::Deref for Key {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0.as_slice()
    }
}
impl AsRef<[u8]> for Key {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}
/// A key is record data: never printed, only its length.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({} bytes)", self.0.len())
    }
}
#[cfg(test)]
impl PartialEq<Vec<u8>> for Key {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.0.as_slice() == other.as_slice()
    }
}

#[cfg(test)]
struct Selection {
    keys: BTreeMap<Key, ([u8; 32], u64)>,
    bytes: u64,
    encoded: u64,
    more: bool,
    cutoff: Option<Key>,
}

#[cfg(test)]
impl Selection {
    fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            bytes: 0,
            encoded: 0,
            more: false,
            cutoff: None,
        }
    }
    fn insert(&mut self, key: impl Into<SecureVec>, value_len: u64, req: &ScanReq) -> Result<()> {
        self.insert_verified(key, [0; 32], value_len, req)
    }
    fn insert_verified(
        &mut self,
        key: impl Into<SecureVec>,
        hash: [u8; 32],
        value_len: u64,
        req: &ScanReq,
    ) -> Result<()> {
        let key = Key(key.into());
        check_blob_length(key.len() as u64)?;
        check_blob_length(value_len)?;
        if !key.starts_with(&req.prefix)
            || req.after.as_deref().is_some_and(|after| &key[..] <= after)
        {
            return Ok(());
        }
        if self.cutoff.as_ref().is_some_and(|cutoff| key >= *cutoff) {
            self.more = true;
            return Ok(());
        }
        let payload = (key.len() as u64)
            .checked_add(value_len)
            .ok_or_else(limit)?;
        let encoded = row_size(payload);
        if self.keys.contains_key(&key) {
            return Err(corrupt());
        }
        self.bytes = self.bytes.checked_add(payload).ok_or_else(limit)?;
        self.encoded = self.encoded.checked_add(encoded).ok_or_else(limit)?;
        self.keys.insert(key, (hash, value_len));
        let overhead = room(std::mem::size_of::<wire::ScanDone>()) as u64;
        // Keep a lone unfit first key so its page refusal preserves lexicographic order.
        while self.keys.len() > 1
            && (self.keys.len() > req.max_rows
                || self.bytes > req.max_bytes as u64
                || self.encoded > REPLY_BYTES as u64 - overhead)
        {
            let (key, (_, value_len)) = self.keys.pop_last().ok_or_else(corrupt)?;
            let payload = (key.len() as u64)
                .checked_add(value_len)
                .ok_or_else(limit)?;
            self.bytes = self.bytes.checked_sub(payload).ok_or_else(corrupt)?;
            self.encoded = self
                .encoded
                .checked_sub(row_size(payload))
                .ok_or_else(corrupt)?;
            if self.cutoff.as_ref().is_none_or(|cutoff| key < *cutoff) {
                self.cutoff = Some(key);
            }
            self.more = true;
        }
        Ok(())
    }
}

fn row_size(payload: u64) -> u64 {
    let body = usize::try_from(payload)
        .ok()
        .and_then(|n| n.checked_add(std::mem::size_of::<wire::RowRec>()));
    // An unencodable row is still ordering metadata: a later large row must not refuse an earlier page.
    body.map(room).filter(|n| *n != usize::MAX).map_or_else(
        || (REPLY_BYTES as u64).saturating_add(payload),
        |n| n as u64,
    )
}

/// LONGBLOB's maximum byte length is 2^32 - 1, independently of caller page limits.
fn check_blob_length(length: u64) -> Result<()> {
    if length > u64::from(u32::MAX) {
        return Err(corrupt());
    }
    Ok(())
}

fn scan_reply_fits(done: u64, rows: u64, next: u64, bound: u64) -> bool {
    done.checked_add(rows)
        .and_then(|size| size.checked_add(next))
        .is_some_and(|size| size <= bound)
}

/// Whether a single `(key, value)` row fits in a one-row scan page with continuation space.
pub(crate) fn scan_row_fits(key_len: usize, value_len: usize) -> bool {
    if check_blob_length(key_len as u64).is_err() || check_blob_length(value_len as u64).is_err() {
        return false;
    }
    let Some(payload) = (key_len as u64).checked_add(value_len as u64) else {
        return false;
    };
    let done = room(std::mem::size_of::<wire::ScanDone>()) as u64;
    let next = room(key_len);
    if next == usize::MAX {
        return false;
    }
    scan_reply_fits(done, row_size(payload), next as u64, REPLY_BYTES as u64)
}

fn value_batch_end_iter(
    entries: impl Iterator<Item = (usize, u64)>,
    start: usize,
    max_hashes: usize,
) -> usize {
    let mut end = start;
    let mut bytes = 0u64;
    for (key_len, value_len) in entries.take(max_hashes) {
        let next = bytes
            .saturating_add(key_len as u64)
            .saturating_add(value_len)
            .saturating_add(BATCH_ROW_OVERHEAD);
        if end != start && next > BATCH_BYTES {
            break;
        }
        bytes = next;
        end += 1;
    }
    end
}

#[cfg(test)]
fn value_batch_end<K: AsRef<[u8]>>(keys: &[(K, u64)], start: usize) -> usize {
    value_batch_end_iter(
        keys.iter().skip(start).map(|(k, v)| (k.as_ref().len(), *v)),
        start,
        VALUE_BATCH,
    )
}

/// Whether a single `(key, value)` row fits in a single-row `read` reply.
pub(crate) fn read_entry_fits(value_len: usize) -> bool {
    let done = room(std::mem::size_of::<wire::ReadDone>());
    read_entry_framed_size(Some(value_len as u64))
        .and_then(|entry| done.checked_add(entry))
        .is_some_and(|total| total <= REPLY_BYTES)
}

/// Whether a single `(key, value)` row is readable by both `read` and `scan` within `REPLY_BYTES`.
pub(crate) fn record_fits(key_len: usize, value_len: usize) -> bool {
    scan_row_fits(key_len, value_len) && read_entry_fits(value_len)
}

struct PageCollector {
    keys: Vec<(Key, ([u8; 32], u64))>,
    bytes: u64,
    encoded: u64,
    more: bool,
    done_size: u64,
}

impl PageCollector {
    fn new() -> Self {
        Self {
            keys: Vec::new(),
            bytes: 0,
            encoded: 0,
            more: false,
            done_size: room(std::mem::size_of::<wire::ScanDone>()) as u64,
        }
    }

    /// Push one key in strict binary lexicographic order. Returns `Ok(false)` once a spillover
    /// row establishes `more = true` so the caller can stop scanning immediately.
    fn push(
        &mut self,
        key: SecureVec,
        hash: [u8; 32],
        value_len: u64,
        req: &ScanReq,
    ) -> Result<bool> {
        check_blob_length(key.len() as u64)?;
        check_blob_length(value_len)?;
        if !key.starts_with(&req.prefix)
            || req
                .after
                .as_deref()
                .is_some_and(|after| key.as_slice() <= after)
        {
            return Err(corrupt());
        }
        if self
            .keys
            .last()
            .is_some_and(|(prev, _)| prev.0.as_slice() >= key.as_slice())
        {
            return Err(corrupt());
        }
        let payload = (key.len() as u64)
            .checked_add(value_len)
            .ok_or_else(limit)?;
        let row_enc = row_size(payload);
        if self.keys.is_empty() {
            if payload > req.max_bytes as u64 {
                return Err(invalid(
                    "one row is larger than the scan's max_bytes, so no page can hold it",
                ));
            }
            if req.max_rows == 0 {
                self.more = true;
                return Ok(false);
            }
            if !scan_reply_fits(self.done_size, row_enc, 0, REPLY_BYTES as u64) {
                return Err(limit());
            }
            self.keys.push((Key(key), (hash, value_len)));
            self.bytes = payload;
            self.encoded = row_enc;
            return Ok(true);
        }
        let next_bytes = self.bytes.checked_add(payload).ok_or_else(limit)?;
        let next_encoded = self.encoded.checked_add(row_enc).ok_or_else(limit)?;
        if self.keys.len() < req.max_rows
            && next_bytes <= req.max_bytes as u64
            && scan_reply_fits(self.done_size, next_encoded, 0, REPLY_BYTES as u64)
        {
            self.keys.push((Key(key), (hash, value_len)));
            self.bytes = next_bytes;
            self.encoded = next_encoded;
            return Ok(true);
        }
        self.more = true;
        while let Some((last_key, (_, last_vlen))) = self.keys.last() {
            let next_rec = room(last_key.len()) as u64;
            if scan_reply_fits(self.done_size, self.encoded, next_rec, REPLY_BYTES as u64) {
                break;
            }
            if self.keys.len() == 1 {
                return Err(limit());
            }
            let last_payload = (last_key.len() as u64)
                .checked_add(*last_vlen)
                .ok_or_else(corrupt)?;
            self.bytes = self.bytes.checked_sub(last_payload).ok_or_else(corrupt)?;
            self.encoded = self
                .encoded
                .checked_sub(row_size(last_payload))
                .ok_or_else(corrupt)?;
            self.keys.pop();
        }
        Ok(false)
    }
}

/// Fetch and hash-verify raw keys for a chunk of `idx_key_head` rows whose `key_head.len() < KEY_HEAD_LEN`.
async fn fetch_short_head_keys(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    namespace: &[u8; 16],
    entries: &[([u8; 32], Vec<u8>, u64, u64)],
) -> Result<Vec<([u8; 32], SecureVec, u64)>> {
    let max_hashes = hash_batch_rows(READ_KEYS, VALUE_BATCH, conn.request_limit())?;
    let mut out = Vec::with_capacity(entries.len());
    let mut at = 0;
    while at < entries.len() {
        let end = value_batch_end_iter(
            entries[at..]
                .iter()
                .map(|(_, _, kl, _)| (usize::try_from(*kl).unwrap_or(usize::MAX), 0)),
            at,
            max_hashes,
        );
        let chunk = &entries[at..end];
        at = end;
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(Value::Bytes(namespace.to_vec()));
        params.extend(chunk.iter().map(|(h, ..)| Value::Bytes(h.to_vec())));
        let rows: Vec<(Vec<u8>, SecureBytes)> = conn
            .exec(
                in_statement(READ_KEYS, chunk.len()),
                Params::Positional(params),
            )
            .await
            .map_err(db)?;
        let mut ordered: Vec<Option<SecureVec>> = Vec::with_capacity(chunk.len());
        ordered.resize_with(chunk.len(), || None);
        for (hash, stored) in rows {
            let stored: SecureVec = stored.into();
            let pos = chunk
                .iter()
                .position(|(h, ..)| h.as_slice() == hash.as_slice())
                .ok_or_else(corrupt)?;
            if ordered[pos].is_some() {
                return Err(corrupt());
            }
            let (exp_hash, exp_head, exp_key_len, _) = &chunk[pos];
            if stored.len() as u64 != *exp_key_len
                || stored.as_slice() != exp_head.as_slice()
                || check_key(crypto, namespace, exp_hash, &stored)? != *exp_hash
            {
                return Err(corrupt());
            }
            ordered[pos] = Some(stored);
        }
        for ((digest, _, _, value_len), maybe_key) in chunk.iter().zip(ordered) {
            let key = maybe_key.ok_or_else(corrupt)?;
            out.push((*digest, key, *value_len));
        }
    }
    Ok(out)
}

struct BucketBounds<'a> {
    head: &'a [u8],
    initial_lower: Option<(&'a [u8], bool)>,
    upper_raw: Option<&'a [u8]>,
}

/// Drain a single `key_head` bucket (`len == KEY_HEAD_LEN`) in exact `ORDER BY raw_key`.
async fn scan_bucket(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    req: &ScanReq,
    bounds: BucketBounds<'_>,
    page: &mut PageCollector,
) -> Result<bool> {
    let mut lower = bounds.initial_lower.map(|(k, strict)| (k.to_vec(), strict));
    loop {
        let op = lower
            .as_ref()
            .map(|(_, strict)| if *strict { ">" } else { ">=" });
        let lower_bytes = lower.as_ref().map(|(k, _)| k.as_slice());
        let lengths: Vec<(Vec<u8>, u64, u64)> = conn
            .exec(
                bucket_statement(
                    "address_hash,OCTET_LENGTH(raw_key),OCTET_LENGTH(value)",
                    op,
                    bounds.upper_raw.is_some(),
                    FETCH_ROWS,
                ),
                bucket_params(&req.namespace, bounds.head, lower_bytes, bounds.upper_raw),
            )
            .await
            .map_err(db)?;
        for (_, key_len, value_len) in &lengths {
            check_blob_length(*key_len)?;
            check_blob_length(*value_len)?;
        }
        let fetch = batch_fetch_count(&lengths);
        if fetch == 0 {
            return Ok(true);
        }
        let rows: Vec<(Vec<u8>, SecureBytes)> = conn
            .exec(
                bucket_statement(
                    "address_hash,raw_key",
                    op,
                    bounds.upper_raw.is_some(),
                    fetch,
                ),
                bucket_params(&req.namespace, bounds.head, lower_bytes, bounds.upper_raw),
            )
            .await
            .map_err(db)?;
        let rows: Vec<(Vec<u8>, SecureVec)> = rows
            .into_iter()
            .map(|(digest, key)| (digest, key.into()))
            .collect();
        keys_answer_lengths(&rows, &lengths, fetch)?;
        let mut last_key: Option<Vec<u8>> = None;
        for ((digest, key), (_, _, value_len)) in rows.into_iter().zip(&lengths[..fetch]) {
            let hash = check_key(crypto, &req.namespace, &digest, &key)?;
            if crate::schema::key_head(&key) != bounds.head {
                return Err(corrupt());
            }
            if let Some(prev) = &last_key {
                if key.as_slice() <= prev.as_slice() {
                    return Err(corrupt());
                }
            }
            last_key = Some(key.as_slice().to_vec());
            if !page.push(key, hash, *value_len, req)? {
                return Ok(false);
            }
        }
        if lengths.len() < FETCH_ROWS && fetch == lengths.len() {
            return Ok(true);
        }
        lower = last_key.map(|k| (k, true));
    }
}

/// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value), NEXT when more remain.
///
/// Uses the `idx_key_head (namespace, key_head, address_hash)` index for `O(page_size)` indexed pagination in
/// exact binary lexicographic order while verifying each row's raw-key SHA-256 hash.
pub(crate) async fn scan(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    facts: &Facts,
    req: &ScanReq,
    out: &mut Rows,
) -> Result<()> {
    bind(facts, req.dataset)?;
    let mut tx = conn.start_snapshot().await.map_err(db)?;
    let current = generation(&mut tx, crypto, &req.namespace).await?;
    if !req.allow_change && req.pinned && req.generation != current {
        tx.rollback().await.map_err(db)?;
        out.done(&wire::ScanDone {
            code: wire::SCAN_STALE,
            continuation: wire::SCAN_EXHAUSTED,
            generation: current,
        })?;
        return Ok(());
    }
    let mut page_sel = PageCollector::new();
    let upper_raw = prefix_upper(&req.prefix);
    let after_past_prefix = req
        .after
        .as_deref()
        .is_some_and(|a| upper_raw.as_deref().is_some_and(|u| a >= u));
    if !after_past_prefix {
        let (start_raw, start_strict) = match req.after.as_deref() {
            Some(a) if a >= req.prefix.as_slice() => (a, true),
            _ => (req.prefix.as_slice(), false),
        };
        let upper_head = prefix_upper(crate::schema::key_head(&req.prefix));
        let mut head_cursor: (Vec<u8>, bool);
        let mut keep_going = true;
        if start_raw.len() >= crate::schema::KEY_HEAD_LEN {
            let bucket_head = crate::schema::key_head(start_raw);
            keep_going = scan_bucket(
                &mut tx,
                crypto,
                req,
                BucketBounds {
                    head: bucket_head,
                    initial_lower: Some((start_raw, start_strict)),
                    upper_raw: upper_raw.as_deref(),
                },
                &mut page_sel,
            )
            .await?;
            head_cursor = (bucket_head.to_vec(), true);
        } else {
            head_cursor = (start_raw.to_vec(), start_strict);
        }
        'scan: loop {
            if !keep_going {
                break;
            }
            let op = if head_cursor.1 { ">" } else { ">=" };
            let raw_rows: Vec<(Vec<u8>, Vec<u8>, u64, u64)> = tx
                .exec(
                    head_statement(
                        "address_hash,key_head,OCTET_LENGTH(raw_key),OCTET_LENGTH(value)",
                        op,
                        upper_head.is_some(),
                        FETCH_ROWS,
                    ),
                    head_batch_params(&req.namespace, &head_cursor.0, upper_head.as_deref()),
                )
                .await
                .map_err(db)?;
            if raw_rows.is_empty() {
                break;
            }
            let raw_len = raw_rows.len();
            let mut entries = Vec::with_capacity(raw_len);
            for (digest, head, key_len, value_len) in raw_rows {
                check_blob_length(key_len)?;
                check_blob_length(value_len)?;
                let digest_arr: [u8; 32] = digest.as_slice().try_into().map_err(|_| corrupt())?;
                if head.len() > crate::schema::KEY_HEAD_LEN
                    || (head_cursor.1 && head.as_slice() <= head_cursor.0.as_slice())
                    || (!head_cursor.1 && head.as_slice() < head_cursor.0.as_slice())
                {
                    return Err(corrupt());
                }
                entries.push((digest_arr, head, key_len, value_len));
            }
            let mut idx = 0;
            while idx < entries.len() {
                if entries[idx].1.len() < crate::schema::KEY_HEAD_LEN {
                    let start = idx;
                    while idx < entries.len() && entries[idx].1.len() < crate::schema::KEY_HEAD_LEN
                    {
                        if idx > start && entries[idx].1 <= entries[idx - 1].1 {
                            return Err(corrupt());
                        }
                        idx += 1;
                    }
                    // Fetch and verify only up to remaining page slots + 1 overflow witness.
                    let mut sub_at = start;
                    while sub_at < idx {
                        let remain = req
                            .max_rows
                            .saturating_sub(page_sel.keys.len())
                            .saturating_add(1);
                        let sub_end = (sub_at + remain.min(VALUE_BATCH)).min(idx);
                        let checked = fetch_short_head_keys(
                            &mut tx,
                            crypto,
                            &req.namespace,
                            &entries[sub_at..sub_end],
                        )
                        .await?;
                        for (digest, key, value_len) in checked {
                            if !page_sel.push(key, digest, value_len, req)? {
                                break 'scan;
                            }
                        }
                        sub_at = sub_end;
                    }
                    head_cursor = (entries[idx - 1].1.clone(), true);
                } else {
                    let bucket_head = entries[idx].1.clone();
                    if !scan_bucket(
                        &mut tx,
                        crypto,
                        req,
                        BucketBounds {
                            head: &bucket_head,
                            initial_lower: None,
                            upper_raw: upper_raw.as_deref(),
                        },
                        &mut page_sel,
                    )
                    .await?
                    {
                        break 'scan;
                    }
                    head_cursor = (bucket_head.clone(), true);
                    while idx < entries.len() && entries[idx].1 == bucket_head {
                        idx += 1;
                    }
                }
            }
            if raw_len < FETCH_ROWS {
                break;
            }
        }
    }
    let mut more = page_sel.more;
    let keys = page_sel.keys;
    let fetch = keys.len();
    let mut page: Vec<(SecureVec, SecureVec)> = Vec::new();
    page.try_reserve_exact(fetch).map_err(|_| limit())?;
    let scan_max_hashes = hash_batch_rows(SCAN_VALUES, VALUE_BATCH, tx.request_limit())?;
    let mut used = 0usize;
    let mut at = 0;
    'page: while at < keys.len() {
        let end = value_batch_end_iter(
            keys.iter().skip(at).map(|(k, (_, v))| (k.len(), *v)),
            at,
            scan_max_hashes,
        );
        let chunk = &keys[at..end];
        at = end;
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(Value::Bytes(req.namespace.to_vec()));
        for (_, (hash, _)) in chunk {
            params.push(Value::Bytes(hash.to_vec()));
        }
        let sql = in_statement(SCAN_VALUES, chunk.len());
        let rows: Vec<(SecureBytes, SecureBytes)> =
            tx.exec(sql, Params::Positional(params)).await.map_err(db)?;
        let mut adopted = adopt_rows(rows)?;
        for (key, (_, expected_len)) in chunk {
            let (stored, value) = take_row(&mut adopted, key).ok_or_else(corrupt)?;
            if value.len() as u64 != *expected_len {
                return Err(corrupt());
            }
            let size = key.len().checked_add(value.len()).ok_or_else(limit)?;
            if size > req.max_bytes.checked_sub(used).ok_or_else(corrupt)? {
                more = true;
                break 'page;
            }
            used = used.checked_add(size).ok_or_else(corrupt)?;
            page.push((stored, value));
        }
    }
    if more && page.is_empty() {
        return Err(invalid(
            "one row is larger than the scan's max_bytes, so no page can hold it",
        ));
    }
    tx.commit().await.map_err(db)?;
    out.done(&wire::ScanDone {
        code: wire::SCAN_PAGE,
        continuation: if more {
            wire::SCAN_CONTINUE
        } else {
            wire::SCAN_EXHAUSTED
        },
        generation: current,
    })?;
    for (key, value) in &page {
        out.row(key, value)?;
    }
    if more {
        if let Some((last, _)) = page.last() {
            out.next(last)?;
        }
    }
    Ok(())
}

fn parse_slot_row(row: Option<(u64, Vec<u8>, u8, i64)>) -> Result<Option<SlotRow>> {
    // A seq-0 first-use placeholder has no verdict and reads as a never-used slot; a corrupt row is never
    // treated as absent.
    row.map(|(seq, fp, verdict, observed)| {
        if seq == 0 {
            return Ok(None);
        }
        Ok(Some(SlotRow {
            seq,
            fp: fp.as_slice().try_into().map_err(|_| corrupt())?,
            verdict: Verdict::from_u8(verdict).map_err(|_| corrupt())?,
            observed: u64::try_from(observed).map_err(|_| corrupt())?,
        }))
    })
    .transpose()
    .map(Option::flatten)
}

async fn lock_slot(conn: &mut Conn, writer: &[u8; 16], index: u32) -> Result<Option<SlotRow>> {
    let row: Option<(u64, Vec<u8>, u8, i64)> = conn
        .exec_first(SLOT_LOCK, (writer.as_slice(), index))
        .await
        .map_err(db)?;
    parse_slot_row(row)
}

async fn read_slot_serialized(
    conn: &mut Conn,
    writer: &[u8; 16],
    index: u32,
) -> Result<Option<SlotRow>> {
    let row: Option<(u64, Vec<u8>, u8, i64)> = conn
        .exec_first(SLOT_READ, (writer.as_slice(), index))
        .await
        .map_err(db)?;
    parse_slot_row(row)
}

async fn record_slot(
    conn: &mut Conn,
    writer: &[u8; 16],
    index: u32,
    seq: u64,
    fp: &[u8; 32],
    verdict: Verdict,
    observed: u64,
) -> Result<()> {
    let observed = slot_observed(observed)?;
    conn.exec_drop(
        SLOT_RECORD,
        (
            seq,
            fp.as_slice(),
            verdict.to_u8(),
            observed.as_bytes(),
            writer.as_slice(),
            index,
        ),
    )
    .await
    .map_err(db)
}

/// m3 (designer 1A 22:06, STORE-ATOMIC-K1): the largest packet a commit of `payload` key and value bytes sends,
/// from the encoder's own rules. The largest statement such a commit sends is one `PUT` whose key and value carry
/// the whole payload (every other statement binds fixed-width namespaces, hashes and numbers). Its packet is the
/// `COM_QUERY` byte, `PUT` rendered with an empty key and value (namespace and hash are fixed width), and the hex
/// literal growth of `payload` bytes (two digits per byte, whatever the byte and however key and value split it).
///
/// # Errors
/// An overflowing size (never for `REPLY_BYTES`).
pub(crate) fn commit_packet_floor(payload: usize) -> std::result::Result<u64, Error> {
    let width =
        |len: usize| crate::sql::hex_literal_width(len).map_err(|m| Error::Sql(m.to_string()));
    let empty = crate::wire::render_statement(
        PUT,
        (
            [0u8; 16].as_slice(),
            [0u8; 32].as_slice(),
            [0u8; 0].as_slice(),
            [0u8; 0].as_slice(),
        )
            .into(),
    )?;
    let growth = width(payload)? - width(0)?;
    1usize
        .checked_add(empty.len())
        .and_then(|n| n.checked_add(growth))
        .map(|n| n as u64)
        .ok_or_else(|| Error::Sql("the commit packet floor overflows".to_owned()))
}

/// Preflight the complete native candidate, including all conditional auxiliary statements. Hashes and
/// generations are binary literals of invariant width; their contents do not change the rendered length.
/// The clock and range counts also have invariant spellings. No estimate can produce a refusal here.
fn candidate_fits(req: &CommitReq, bound: usize) -> Result<bool> {
    let mut fits = true;
    let mut statement = |sql: &str, params: Params| -> Result<()> {
        let rendered = crate::wire::render_statement(sql, params).map_err(db)?;
        fits &= !slot::capacity_exceeded([1, rendered.len()], bound);
        Ok(())
    };
    for sql in [
        READ_COMMITTED,
        "START TRANSACTION",
        CLOCK,
        "COMMIT",
        "ROLLBACK",
    ] {
        statement(sql, Params::Empty)?;
    }
    let hash = [0u8; 32];
    for (ns, exclusive) in &req.namespace_plan {
        if !*exclusive {
            statement(LOCK_S, (ns.as_slice(),).into())?;
        }
        statement(LOCK_X, (ns.as_slice(),).into())?;
        if *exclusive {
            statement(
                GET,
                (wire::GENERATION_NS.as_slice(), hash.as_slice()).into(),
            )?;
            statement(
                PUT,
                (
                    wire::GENERATION_NS.as_slice(),
                    hash.as_slice(),
                    ns.as_slice(),
                    [0u8; 8].as_slice(),
                )
                    .into(),
            )?;
        }
    }
    if let CommitSlot::Slotted { slot: index, seq } = req.slot {
        statement(SLOT_FIRST_USE, (req.writer.as_slice(), index).into())?;
        statement(SLOT_LOCK, (req.writer.as_slice(), index).into())?;
        let observed = slot_observed(0)?;
        statement(
            SLOT_RECORD,
            (
                seq,
                req.fp.as_slice(),
                Verdict::Applied.to_u8(),
                observed.as_bytes(),
                req.writer.as_slice(),
                index,
            )
                .into(),
        )?;
    }
    if !req.fences.is_empty() || !req.predicates.is_empty() {
        statement(
            &in_statement(READ_LENGTHS, 1),
            ([0u8; 16].as_slice(), hash.as_slice()).into(),
        )?;
        statement(
            &in_statement(READ_VALUES, 1),
            ([0u8; 16].as_slice(), hash.as_slice()).into(),
        )?;
    }
    if req
        .mutations
        .iter()
        .any(|m| matches!(m.tag, wire::MUTATION_PUT | wire::MUTATION_DELETE))
    {
        statement(
            &in_statement(READ_KEYS, 1),
            ([0u8; 16].as_slice(), hash.as_slice()).into(),
        )?;
    }
    for m in &req.mutations {
        match m.tag {
            wire::MUTATION_PUT => statement(
                PUT,
                (
                    m.ns.as_slice(),
                    hash.as_slice(),
                    m.key.as_slice(),
                    m.value.as_slice(),
                )
                    .into(),
            )?,
            wire::MUTATION_DELETE => statement(DELETE, (m.ns.as_slice(), hash.as_slice()).into())?,
            wire::MUTATION_DELETE_RANGE if m.ns == wire::SLOT_NS => {
                statement(SLOT_CLOSE, (m.key.as_slice(),).into())?
            }
            wire::MUTATION_DELETE_RANGE => {
                for templates in [DELETE_LENGTHS, DELETE_KEYS] {
                    statement(
                        &key_statement(templates[0], FETCH_ROWS),
                        delete_range_params(&m.ns, m.exact_length, &m.key, None),
                    )?;
                    statement(
                        &key_statement(templates[1], FETCH_ROWS),
                        delete_range_params(&m.ns, m.exact_length, &m.key, Some(&hash)),
                    )?;
                }
                // `delete_range` binds only as many hashes per statement as `bound` admits.
                statement(
                    &delete_statement(1),
                    (m.ns.as_slice(), hash.as_slice()).into(),
                )?;
            }
            _ => return Err(corrupt()),
        }
    }
    Ok(fits)
}

/// Crash injection for the native conformance subject (M17, `Subject::interrupt_next_commit`): a test arms the NEXT
/// commit on one dataset to be cut after a number of its native writes (each mutation, each generation, the slot
/// row, COMMIT), as a lost connection cuts it. A cut before COMMIT returns with the transaction uncommitted and the
/// connection rolls it back, as the server does when the connection is lost; a cut after COMMIT loses only the
/// answer. Outside `cfg(test)` nothing can arm one and every commit runs whole.
pub(crate) struct Cut(Option<usize>);

impl Cut {
    fn none() -> Self {
        Self(None)
    }

    /// The cut armed for this dataset's next commit; taking it disarms it.
    pub(crate) fn take(dataset: [u8; 16]) -> Self {
        #[cfg(test)]
        let armed = cut::take(dataset);
        #[cfg(not(test))]
        let armed = {
            let _ = dataset;
            None
        };
        Self(armed)
    }

    /// The commit is about to make its next native write (after COMMIT: to answer). FAILED when it is cut here,
    /// every write the cut was armed with having been made.
    pub(crate) fn at(&mut self) -> Result<()> {
        match &mut self.0 {
            Some(0) => Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the commit was cut by the test's crash injection",
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

/// The armed cuts, per dataset (tests only).
#[cfg(test)]
pub(crate) mod cut {
    use std::sync::{Mutex, PoisonError};

    static ARMED: Mutex<Vec<([u8; 16], usize)>> = Mutex::new(Vec::new());

    /// Arms `dataset`'s next commit to be cut after `writes` of its native writes.
    pub(crate) fn arm(dataset: [u8; 16], writes: usize) {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        armed.retain(|(at, _)| *at != dataset);
        armed.push((dataset, writes));
    }

    pub(super) fn take(dataset: [u8; 16]) -> Option<usize> {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        let at = armed.iter().position(|(at, _)| *at == dataset)?;
        Some(armed.swap_remove(at).1)
    }

    /// The injection point's own contract: an armed cut is
    /// taken once per dataset and disarms, a re-arm replaces the earlier one, and a taken cut fires exactly after
    /// its number of native writes.
    #[test]
    fn an_armed_cut_is_taken_once_per_dataset_and_fires_after_its_writes() {
        use super::Cut;
        let (a, b) = ([0xA1; 16], [0xB2; 16]);
        arm(a, 5);
        arm(a, 2);
        arm(b, 0);
        assert_eq!(take(a), Some(2), "a re-arm replaces the earlier cut");
        assert_eq!(take(a), None, "taking disarms");
        assert_eq!(take(b), Some(0));
        arm(a, 2);
        let mut cut = Cut::take(a);
        assert_eq!(
            (cut.at().is_err(), cut.at().is_err(), cut.at().is_err()),
            (false, false, true),
            "cut after two native writes"
        );
        let mut none = Cut::take(a);
        assert!(none.at().is_ok(), "a commit with no armed cut runs whole");
    }
}

/// `commit`: STORE-TRANSACTIONS §2.5 M1, one InnoDB transaction.
pub(crate) async fn commit(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    facts: &Facts,
    req: &CommitReq,
) -> Result<wire::Committed> {
    // Step 1: bind to the opened dataset (the slot fields were validated by the decode).
    bind(facts, req.dataset)?;
    // The native conformance subject's crash injection (tests only): see [`Cut`].
    let mut cut = Cut::take(facts.dataset);
    let answer = |code: u32, observed_at: u64| wire::Committed {
        code,
        _r: 0,
        observed_at,
        authority: facts.clock_authority,
    };
    let put_records_fit = req
        .mutations
        .iter()
        .all(|m| m.tag != wire::MUTATION_PUT || record_fits(m.key.len(), m.value.len()));
    let packet_fits = conn
        .request_limit()
        .map(|bound| candidate_fits(req, bound))
        .transpose()?
        != Some(false);
    if !put_records_fit || !packet_fits {
        if let CommitSlot::Slotted { slot: index, seq } = req.slot {
            conn.query_drop(READ_COMMITTED).await.map_err(db)?;
            let row = read_slot_serialized(conn, &req.writer, index).await?;
            let early = match slot::judge(row.as_ref(), seq, &req.fp) {
                Judgement::Fresh => None,
                Judgement::Stale => Some(answer(wire::COMMIT_STALE, clock_now(conn).await?)),
                Judgement::OpIdConflict => {
                    Some(answer(wire::COMMIT_OPID_CONFLICT, clock_now(conn).await?))
                }
                Judgement::Replay => Some(row.ok_or_else(corrupt)?.replay(facts.clock_authority)),
            };
            if let Some(committed) = early {
                return Ok(committed);
            }
        }
        let now = clock_now(conn).await?;
        return Ok(answer(wire::COMMIT_CAPACITY_REFUSED, now));
    }
    conn.query_drop(READ_COMMITTED).await.map_err(db)?;
    let mut tx = conn.start_transaction().await.map_err(db)?;
    // Step 0: the lock set, then the slot record if slotted.
    lock_namespaces(&mut tx, &req.namespace_plan, &mut cut).await?;
    let slotted = match req.slot {
        CommitSlot::Slotted { slot: index, seq } => Some((index, seq)),
        CommitSlot::SelfFenced => None,
    };
    if let Some((index, seq)) = slotted {
        cut.at()?;
        tx.exec_drop(SLOT_FIRST_USE, (req.writer.as_slice(), index))
            .await
            .map_err(db)?;
        // Step 2: replay, STALE and OPID_CONFLICT each write nothing.
        let row = lock_slot(&mut tx, &req.writer, index).await?;
        let early = match slot::judge(row.as_ref(), seq, &req.fp) {
            Judgement::Fresh => None,
            Judgement::Stale => Some(answer(wire::COMMIT_STALE, clock_now(&mut tx).await?)),
            Judgement::OpIdConflict => Some(answer(
                wire::COMMIT_OPID_CONFLICT,
                clock_now(&mut tx).await?,
            )),
            Judgement::Replay => Some(row.ok_or_else(corrupt)?.replay(facts.clock_authority)),
        };
        if let Some(committed) = early {
            tx.rollback().await.map_err(db)?;
            return Ok(committed);
        }
    }
    let now = clock_now(&mut tx).await?;
    // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
    if !conditions_hold(&mut tx, crypto, &req.fences).await? {
        tx.rollback().await.map_err(db)?;
        return Ok(answer(wire::COMMIT_FENCED, now));
    }
    // Step 4: the time guard, then the predicates, are the verdict. Every evaluated verdict is recorded.
    let mut verdict = if permits(&req.guard, now)? {
        None
    } else {
        Some(Verdict::TimeGuard)
    };
    if verdict.is_none() && !conditions_hold(&mut tx, crypto, &req.predicates).await? {
        verdict = Some(Verdict::Conflict);
    }
    if let Some(verdict) = verdict {
        if let Some((index, seq)) = slotted {
            cut.at()?;
            record_slot(&mut tx, &req.writer, index, seq, &req.fp, verdict, now).await?;
        }
        cut.at()?;
        tx.commit().await.map_err(db)?;
        cut.at()?;
        return Ok(answer(verdict.code(), now));
    }
    // Step 5: pre-read stored keys for all point mutations in bounded `IN (...)` batches to refuse hash
    // collisions, then apply the mutations in order (a SLOT_NS DeleteRange is G1's per-writer delete), bump each
    // mutated namespace's generation, write the slot record.
    let mut_hashes = check_mutation_keys(&mut tx, crypto, &req.mutations).await?;
    let put_packet_limit = tx.request_limit().unwrap_or(BATCH_BYTES as usize);
    let del_rows_max = delete_rows(tx.request_limit())?;
    let mut pending_puts: Vec<(&[u8; 32], &Mutn)> = Vec::new();
    let mut put_seen: BTreeSet<([u8; 16], [u8; 32])> = BTreeSet::new();
    let mut put_bytes = 0usize;
    let mut pending_deletes: Option<([u8; 16], Vec<[u8; 32]>)> = None;

    for (m, hash) in req.mutations.iter().zip(&mut_hashes) {
        match m.tag {
            wire::MUTATION_PUT => {
                flush_deletes(&mut tx, &mut cut, &mut pending_deletes).await?;
                let hash = hash.as_ref().ok_or_else(corrupt)?;
                let row_len = 114usize
                    .saturating_add(m.key.len().saturating_add(m.value.len()).saturating_mul(2));
                let next_bytes = if pending_puts.is_empty() {
                    PUT_ROWS_HEAD.len() + PUT_ROWS_TAIL.len() + row_len
                } else {
                    put_bytes.saturating_add(row_len)
                };
                if !pending_puts.is_empty()
                    && (put_seen.contains(&(m.ns, *hash))
                        || pending_puts.len() >= FETCH_ROWS
                        || slot::capacity_exceeded([1, next_bytes], put_packet_limit))
                {
                    flush_puts(
                        &mut tx,
                        &mut cut,
                        &mut pending_puts,
                        &mut put_seen,
                        &mut put_bytes,
                    )
                    .await?;
                }
                if pending_puts.is_empty() {
                    put_bytes = PUT_ROWS_HEAD.len() + PUT_ROWS_TAIL.len() + row_len;
                } else {
                    put_bytes = put_bytes.saturating_add(row_len);
                }
                put_seen.insert((m.ns, *hash));
                pending_puts.push((hash, m));
            }
            wire::MUTATION_DELETE => {
                flush_puts(
                    &mut tx,
                    &mut cut,
                    &mut pending_puts,
                    &mut put_seen,
                    &mut put_bytes,
                )
                .await?;
                let hash = *hash.as_ref().ok_or_else(corrupt)?;
                let must_flush = pending_deletes.as_ref().is_some_and(|(ns, list)| {
                    *ns != m.ns || list.len() >= del_rows_max || list.contains(&hash)
                });
                if must_flush {
                    flush_deletes(&mut tx, &mut cut, &mut pending_deletes).await?;
                }
                let (_, list) = pending_deletes.get_or_insert_with(|| (m.ns, Vec::new()));
                list.push(hash);
            }
            wire::MUTATION_DELETE_RANGE if m.ns == wire::SLOT_NS => {
                flush_puts(
                    &mut tx,
                    &mut cut,
                    &mut pending_puts,
                    &mut put_seen,
                    &mut put_bytes,
                )
                .await?;
                flush_deletes(&mut tx, &mut cut, &mut pending_deletes).await?;
                cut.at()?;
                // The decode guarantees a 16-byte writer prefix (G2).
                let writer: [u8; 16] = m.key.as_slice().try_into().map_err(|_| corrupt())?;
                tx.exec_drop(SLOT_CLOSE, (writer.as_slice(),))
                    .await
                    .map_err(db)?;
            }
            wire::MUTATION_DELETE_RANGE => {
                flush_puts(
                    &mut tx,
                    &mut cut,
                    &mut pending_puts,
                    &mut put_seen,
                    &mut put_bytes,
                )
                .await?;
                flush_deletes(&mut tx, &mut cut, &mut pending_deletes).await?;
                cut.at()?;
                delete_range(&mut tx, crypto, m).await?;
            }
            _ => return Err(corrupt()),
        }
    }
    flush_puts(
        &mut tx,
        &mut cut,
        &mut pending_puts,
        &mut put_seen,
        &mut put_bytes,
    )
    .await?;
    flush_deletes(&mut tx, &mut cut, &mut pending_deletes).await?;
    for ns in req
        .namespace_plan
        .iter()
        .filter_map(|(ns, exclusive)| exclusive.then_some(ns))
    {
        let hash = hash_parts(crypto, &wire::GENERATION_NS, ns)?;
        let next = generation_hashed(&mut tx, &hash, ns)
            .await?
            .checked_add(1)
            .ok_or_else(|| invalid("a namespace's generation counter is exhausted"))?;
        cut.at()?;
        put(
            &mut tx,
            &hash,
            &wire::GENERATION_NS,
            ns,
            &next.to_le_bytes(),
        )
        .await?;
    }
    if let Some((index, seq)) = slotted {
        cut.at()?;
        record_slot(
            &mut tx,
            &req.writer,
            index,
            seq,
            &req.fp,
            Verdict::Applied,
            now,
        )
        .await?;
    }
    cut.at()?;
    tx.commit().await.map_err(db)?;
    cut.at()?;
    Ok(answer(wire::COMMIT_APPLIED, now))
}

async fn flush_puts(
    tx: &mut crate::wire::Transaction<'_>,
    cut: &mut Cut,
    puts: &mut Vec<(&[u8; 32], &Mutn)>,
    seen: &mut BTreeSet<([u8; 16], [u8; 32])>,
    bytes: &mut usize,
) -> Result<()> {
    if puts.is_empty() {
        return Ok(());
    }
    cut.at()?;
    if puts.len() == 1 {
        let (hash, m) = puts[0];
        put(tx, hash, &m.ns, &m.key, &m.value).await?;
    } else {
        let mut sql =
            String::with_capacity(PUT_ROWS_HEAD.len() + PUT_ROWS_TAIL.len() + puts.len() * 10);
        sql.push_str(PUT_ROWS_HEAD);
        let mut params = Vec::with_capacity(puts.len() * 4);
        for (i, &(hash, m)) in puts.iter().enumerate() {
            sql.push_str(if i == 0 { "(?,?,?,?)" } else { ",(?,?,?,?)" });
            params.extend([
                Value::Bytes(m.ns.to_vec()),
                Value::Bytes(hash.as_slice().to_vec()),
                Value::Bytes(m.key.as_slice().to_vec()),
                Value::Bytes(m.value.as_slice().to_vec()),
            ]);
        }
        sql.push_str(PUT_ROWS_TAIL);
        tx.exec_drop(sql, Params::Positional(params))
            .await
            .map_err(db)?;
    }
    puts.clear();
    seen.clear();
    *bytes = 0;
    Ok(())
}

async fn flush_deletes(
    tx: &mut crate::wire::Transaction<'_>,
    cut: &mut Cut,
    dels: &mut Option<([u8; 16], Vec<[u8; 32]>)>,
) -> Result<()> {
    let Some((ns, hashes)) = dels.take() else {
        return Ok(());
    };
    if hashes.is_empty() {
        return Ok(());
    }
    cut.at()?;
    if hashes.len() == 1 {
        tx.exec_drop(DELETE, (ns.as_slice(), hashes[0].as_slice()))
            .await
            .map_err(db)?;
    } else {
        let mut params = Vec::with_capacity(1 + hashes.len());
        params.push(Value::Bytes(ns.to_vec()));
        params.extend(hashes.iter().map(|h| Value::Bytes(h.to_vec())));
        tx.exec_drop(delete_statement(hashes.len()), Params::Positional(params))
            .await
            .map_err(db)?;
    }
    Ok(())
}

/// Batch-evaluate fences or predicates in order, returning `false` on the first condition that does not hold.
/// Absence predicates (`PREDICATE_ABSENT`) query keys only (`READ_KEYS`) while preserving raw-key collision checks;
/// value predicates evaluate each row immediately as it arrives and drop the fetched value without retaining the batch.
async fn conditions_hold(conn: &mut Conn, crypto: &dyn Crypto, conds: &[Cond]) -> Result<bool> {
    if conds.is_empty() {
        return Ok(true);
    }
    let max_val_hashes = hash_batch_rows(READ_VALUES, VALUE_BATCH, conn.request_limit())?;
    for batch in conds.chunks(VALUE_BATCH) {
        let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(batch.len());
        for c in batch {
            hashes.push(hash_parts(crypto, &c.ns, &c.key)?);
        }
        struct CondHashGroup {
            members: Vec<usize>,
            needs_value: bool,
        }
        let mut by_ns: BTreeMap<[u8; 16], BTreeMap<[u8; 32], CondHashGroup>> = BTreeMap::new();
        for (idx, c) in batch.iter().enumerate() {
            let group = by_ns
                .entry(c.ns)
                .or_default()
                .entry(hashes[idx])
                .or_insert_with(|| CondHashGroup {
                    members: Vec::new(),
                    needs_value: false,
                });
            group.members.push(idx);
            if c.tag != wire::PREDICATE_ABSENT {
                group.needs_value = true;
            }
        }
        let mut results: Vec<bool> = vec![false; batch.len()];
        for (ns, by_hash) in &by_ns {
            let mut key_only_hashes: Vec<[u8; 32]> = Vec::new();
            let mut key_only_lens: Vec<usize> = Vec::new();
            let mut value_hashes: Vec<[u8; 32]> = Vec::new();
            for (&hash, hgroup) in by_hash {
                if hgroup.needs_value {
                    value_hashes.push(hash);
                } else {
                    let first = hgroup.members[0];
                    for &m in &hgroup.members {
                        results[m] = slot::holds(batch[m].tag, &batch[m].expected, None);
                    }
                    key_only_hashes.push(hash);
                    key_only_lens.push(batch[first].key.len());
                }
            }
            if !key_only_hashes.is_empty() {
                let mut present_keys: BTreeMap<[u8; 32], ()> = BTreeMap::new();
                verify_stored_keys(
                    conn,
                    ns,
                    &key_only_hashes,
                    &key_only_lens,
                    |hash, stored| {
                        let hash_arr: [u8; 32] = hash.try_into().map_err(|_| corrupt())?;
                        let hgroup = by_hash.get(&hash_arr).ok_or_else(corrupt)?;
                        if present_keys.insert(hash_arr, ()).is_some() {
                            return Err(corrupt());
                        }
                        for &member in &hgroup.members {
                            if stored != batch[member].key.as_slice() {
                                return Err(corrupt());
                            }
                            results[member] =
                                slot::holds(batch[member].tag, &batch[member].expected, Some(&[]));
                        }
                        Ok(())
                    },
                    None,
                )
                .await?;
            }
            if !value_hashes.is_empty() {
                let lengths = fetch_read_lengths(conn, ns, &value_hashes).await?;
                let mut seen_lengths = vec![false; value_hashes.len()];
                for (h, ..) in &lengths {
                    let pos = value_hashes
                        .binary_search_by(|cand| cand.as_slice().cmp(h.as_slice()))
                        .map_err(|_| corrupt())?;
                    if seen_lengths[pos] {
                        return Err(corrupt());
                    }
                    seen_lengths[pos] = true;
                }
                for (hash, present) in value_hashes.iter().zip(seen_lengths) {
                    if !present {
                        let hgroup = by_hash.get(hash).ok_or_else(corrupt)?;
                        for &member in &hgroup.members {
                            results[member] =
                                slot::holds(batch[member].tag, &batch[member].expected, None);
                        }
                    }
                }
                let mut at = 0;
                while at < lengths.len() {
                    let end = value_batch_end_iter(
                        lengths.iter().skip(at).map(|(_, key_len, value_len)| {
                            (usize::try_from(*key_len).unwrap_or(usize::MAX), *value_len)
                        }),
                        at,
                        max_val_hashes,
                    );
                    let chunk = &lengths[at..end];
                    at = end;
                    let mut params = Vec::with_capacity(1 + chunk.len());
                    params.push(Value::Bytes(ns.to_vec()));
                    params.extend(chunk.iter().map(|(hash, ..)| Value::Bytes(hash.clone())));
                    let rows: Vec<(Vec<u8>, SecureBytes, SecureBytes)> = conn
                        .exec(
                            in_statement(READ_VALUES, chunk.len()),
                            Params::Positional(params),
                        )
                        .await
                        .map_err(db)?;
                    let mut seen = vec![false; chunk.len()];
                    for (hash, stored, value) in rows {
                        let (stored, value) = adopt_row(stored, value);
                        let pos = chunk
                            .iter()
                            .position(|(h, ..)| h.as_slice() == hash.as_slice())
                            .ok_or_else(corrupt)?;
                        if seen[pos] {
                            return Err(corrupt());
                        }
                        seen[pos] = true;
                        let (_, exp_key_len, exp_val_len) = &chunk[pos];
                        if stored.len() as u64 != *exp_key_len || value.len() as u64 != *exp_val_len
                        {
                            return Err(corrupt());
                        }
                        let hash_arr: [u8; 32] =
                            hash.as_slice().try_into().map_err(|_| corrupt())?;
                        let hgroup = by_hash.get(&hash_arr).ok_or_else(corrupt)?;
                        for &member in &hgroup.members {
                            if stored.as_slice() != batch[member].key.as_slice() {
                                return Err(corrupt());
                            }
                            results[member] = slot::holds(
                                batch[member].tag,
                                &batch[member].expected,
                                Some(value.as_slice()),
                            );
                        }
                    }
                    if seen.into_iter().any(|ok| !ok) {
                        return Err(corrupt());
                    }
                }
            }
        }
        if results.iter().any(|&ok| !ok) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Pre-read stored raw keys for all `MUTATION_PUT | MUTATION_DELETE` mutations in bounded `IN (...)` batches,
/// computing each address hash once and refusing any stored identity mismatch.
async fn check_mutation_keys(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    mutations: &[Mutn],
) -> Result<Vec<Option<[u8; 32]>>> {
    let mut hashes = Vec::with_capacity(mutations.len());
    for m in mutations {
        let hash = if matches!(m.tag, wire::MUTATION_PUT | wire::MUTATION_DELETE) {
            Some(hash_parts(crypto, &m.ns, &m.key)?)
        } else {
            None
        };
        hashes.push(hash);
    }
    let mut by_ns: BTreeMap<[u8; 16], BTreeMap<[u8; 32], Vec<usize>>> = BTreeMap::new();
    for (idx, (m, hash)) in mutations.iter().zip(&hashes).enumerate() {
        let Some(hash) = hash else {
            continue;
        };
        by_ns
            .entry(m.ns)
            .or_default()
            .entry(*hash)
            .or_default()
            .push(idx);
    }
    for (ns, by_hash) in &by_ns {
        let mut unique_hashes = Vec::with_capacity(by_hash.len());
        let mut key_lens = Vec::with_capacity(by_hash.len());
        for (&hash, members) in by_hash {
            unique_hashes.push(hash);
            key_lens.push(mutations[members[0]].key.len());
        }
        verify_stored_keys(
            conn,
            ns,
            &unique_hashes,
            &key_lens,
            |hash, stored| {
                let hash_arr: [u8; 32] = hash.try_into().map_err(|_| corrupt())?;
                let members = by_hash.get(&hash_arr).ok_or_else(corrupt)?;
                for &member in members {
                    if stored != mutations[member].key.as_slice() {
                        return Err(corrupt());
                    }
                }
                Ok(())
            },
            None,
        )
        .await?;
    }
    Ok(hashes)
}

/// The batched range delete of `rows` (at least one) address hashes of one namespace.
fn delete_statement(rows: usize) -> String {
    in_statement(DELETE_IN, rows)
}

/// The rendered length of a batched range delete of `rows` hashes (hash contents never change it).
#[cfg(test)]
fn delete_len(rows: usize) -> Result<usize> {
    hash_batch_len(DELETE_IN, rows)
}

/// The most address hashes (1..=`FETCH_ROWS`) one batched range delete binds while its packet still fits the
/// explicit client ceiling `bound` (`FETCH_ROWS` without one).
fn delete_rows(bound: Option<usize>) -> Result<usize> {
    hash_batch_rows(DELETE_IN, FETCH_ROWS, bound)
}

/// A `DeleteRange`: every record of the namespace whose key starts with `m.key` and is `exact_length` long.
/// Each key batch's matches go in batched deletes (one round trip per `delete_rows` hashes, not per key), so
/// the namespace's exclusive lock is not held across one round trip per deleted record.
async fn delete_range(conn: &mut Conn, crypto: &dyn Crypto, m: &Mutn) -> Result<()> {
    if m.exact_length < m.key.len() as u64 {
        return Ok(());
    }
    let rows = delete_rows(conn.request_limit())?;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let batch = key_batch(conn, &m.ns, m.exact_length, &m.key, cursor.as_deref()).await?;
        if batch.is_empty() {
            return Ok(());
        }
        let mut doomed = Vec::with_capacity(batch.len());
        for (digest, key) in batch {
            let _ = check_key(crypto, &m.ns, &digest, &key)?;
            if key.starts_with(&m.key) && key.len() as u64 == m.exact_length {
                doomed.push(Value::Bytes(digest.clone()));
            }
            advance(&mut cursor, digest)?;
        }
        for chunk in doomed.chunks(rows) {
            let mut params = Vec::with_capacity(1 + chunk.len());
            params.push(Value::Bytes(m.ns.to_vec()));
            params.extend_from_slice(chunk);
            conn.exec_drop(delete_statement(chunk.len()), Params::Positional(params))
                .await
                .map_err(db)?;
        }
    }
}

#[cfg(test)]
#[path = "engine_unit_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "engine_custody_tests.rs"]
mod custody_tests;
