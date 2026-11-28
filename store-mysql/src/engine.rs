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

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::kinds::store::plumbing::{
    self as slot, CommitErr, CommitSlot, Judgement, SlotRow, Use, Verdict,
};
use busbar_plugin_sdk::records::{record_size, tag, Rec, RecErr, Records, Reply, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::store as wire;

use crate::schema::Facts;
use crate::wire::{Conn, Crypto, Error, Params, Value};

type Result<T, E = Fail> = std::result::Result<T, E>;

/// The key batch a `scan` and a range delete walk a namespace in.
const FETCH_ROWS: usize = 128;
/// The most keys one value statement asks for.
const VALUE_BATCH: usize = 64;
/// The most bytes one `read` or `scan` answer carries (the store ceiling `door` advertises as `max_out`).
pub(crate) const REPLY_BYTES: usize = 16 * 1024 * 1024;
/// The byte target of one key batch (only changes batching: a larger first key is still fetched).
const BATCH_BYTES: u64 = 8 * 1024 * 1024;

const READ_COMMITTED: &str = "SET TRANSACTION ISOLATION LEVEL READ COMMITTED";
const LOCK_X: &str = "INSERT INTO busbar_v4_locks VALUES(?) ON DUPLICATE KEY UPDATE ns=ns";
const LOCK_S: &str = "SELECT ns FROM busbar_v4_locks WHERE ns=? LOCK IN SHARE MODE";
const GET_KEY: &str = "SELECT raw_key FROM busbar_v4_records WHERE namespace=? AND address_hash=?";
const GET: &str =
    "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=? AND address_hash=?";
const PUT: &str = "INSERT INTO busbar_v4_records(namespace,address_hash,raw_key,value) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)";
const DELETE: &str = "DELETE FROM busbar_v4_records WHERE namespace=? AND address_hash=?";
const SLOT_FIRST_USE: &str =
    "INSERT INTO busbar_v4_slots VALUES(?,?,0,REPEAT(0x00,32),0,0) ON DUPLICATE KEY UPDATE seq=seq";
const SLOT_LOCK: &str =
    "SELECT seq,fp,verdict,observed FROM busbar_v4_slots WHERE writer=? AND slot=? FOR UPDATE";
const SLOT_RECORD: &str =
    "UPDATE busbar_v4_slots SET seq=?,fp=?,verdict=?,observed=CAST(? AS CHAR CHARACTER SET ascii) WHERE writer=? AND slot=?";
const SLOT_CLOSE: &str = "DELETE FROM busbar_v4_slots WHERE writer=?";
const CLOCK: &str = "SELECT TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',UTC_TIMESTAMP())";
const LENGTHS: [&str; 2] = [
    "SELECT address_hash,OCTET_LENGTH(raw_key) FROM busbar_v4_records WHERE namespace=? ORDER BY address_hash LIMIT ",
    "SELECT address_hash,OCTET_LENGTH(raw_key) FROM busbar_v4_records WHERE namespace=? AND address_hash>? ORDER BY address_hash LIMIT ",
];
const KEYS: [&str; 2] = [
    "SELECT address_hash,raw_key FROM busbar_v4_records WHERE namespace=? ORDER BY address_hash LIMIT ",
    "SELECT address_hash,raw_key FROM busbar_v4_records WHERE namespace=? AND address_hash>? ORDER BY address_hash LIMIT ",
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

// ---- decoding ----

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(rec)) if rec.tag == tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
    }
}

/// Nothing may follow.
fn end(recs: &mut Records<'_>) -> Result<()> {
    match next(recs)? {
        None => Ok(()),
        Some(rec) => Err(RecErr::Unknown(rec.tag).into()),
    }
}

pub(crate) fn admit(request: &[u8], budget: usize) -> Result<()> {
    if request.len() > budget {
        return Err(invalid("request exceeds the configured input_budget"));
    }
    Ok(())
}

/// A guard naming flags outside the two bounds is a malformed request, refused at decode before any work.
fn guard_flags(guard: &wire::TimeGuard) -> Result<()> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(RecErr::Size.into());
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
    pub(crate) fn decode(req: &[u8], budget: usize) -> Result<Self> {
        admit(req, budget)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        guard_flags(&head.guard)?;
        let mut addresses = Vec::new();
        while let Some(rec) = next(&mut recs)? {
            if rec.tag != wire::tag::ADDRESS {
                return Err(RecErr::Unknown(rec.tag).into());
            }
            let (address, key) = rec.pod_tail::<wire::AddressRec>()?;
            addresses.try_reserve(1).map_err(|_| limit())?;
            addresses.push((address.namespace, held(key)?));
        }
        Ok(ReadReq {
            dataset: head.dataset,
            guard: head.guard,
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
    pub(crate) fn decode(req: &[u8], budget: usize) -> Result<Self> {
        admit(req, budget)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
        let prefix = held(one(&mut recs, wire::tag::SCAN_PREFIX)?.body)?;
        let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
            Some(held(one(&mut recs, wire::tag::SCAN_AFTER)?.body)?)
        } else {
            None
        };
        end(&mut recs)?;
        if head.flags
            & !(wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE)
            != 0
        {
            return Err(RecErr::Size.into());
        }
        let allow_change = head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0;
        let pinned = head.flags & wire::SCAN_FLAG_GENERATION != 0;
        let max_rows = usize::try_from(head.max_rows).unwrap_or(usize::MAX);
        let max_bytes = usize::try_from(head.max_bytes).unwrap_or(usize::MAX);
        if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        Ok(ScanReq {
            dataset: head.dataset,
            namespace: head.namespace,
            max_rows,
            max_bytes,
            generation: head.generation,
            allow_change,
            pinned,
            prefix,
            after,
        })
    }
}

/// One decoded FENCE or PREDICATE.
pub(crate) struct Cond {
    ns: [u8; 16],
    tag: u32,
    key: SecureVec,
    expected: SecureVec,
}

/// One decoded MUTATION.
pub(crate) struct Mutn {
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
    pub(crate) fn decode(req: &[u8], fp: [u8; 32], budget: usize) -> Result<Self> {
        admit(req, budget)?;
        let c = slot::try_decode_commit(Records::new(req)).map_err(|e| match e {
            slot::PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
            slot::PrepareErr::Allocation => limit(),
            slot::PrepareErr::Commit(CommitErr::Refused) => invalid(
                "a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0",
            ),
        })?;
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
fn adopt_row(stored: Vec<u8>, value: Vec<u8>) -> (SecureVec, SecureVec) {
    (SecureVec::from(stored), SecureVec::from(value))
}

/// A fetched batch, every row adopted (no copy) into wiping owners. When the list cannot be
/// allocated, each row is still adopted and dropped, so its value is wiped before the refusal.
fn adopt_rows(rows: Vec<(Vec<u8>, Vec<u8>)>) -> Result<Vec<(SecureVec, SecureVec)>> {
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

/// A `clock` request: the dataset, 16 bytes.
pub(crate) fn decode_dataset(req: &[u8], budget: usize) -> Result<[u8; 16]> {
    admit(req, budget)?;
    req.try_into().map_err(|_| invalid("a dataset is 16 bytes"))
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

fn check_key(crypto: &dyn Crypto, namespace: &[u8; 16], digest: &[u8], key: &[u8]) -> Result<()> {
    if hash_parts(crypto, namespace, key)?.as_slice() != digest {
        return Err(corrupt());
    }
    Ok(())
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
async fn lock_namespaces(conn: &mut Conn, order: &[([u8; 16], bool)]) -> Result<()> {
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
            conn.exec_drop(LOCK_X, (ns.as_slice(),)).await.map_err(db)?;
        }
    }
    Ok(())
}

async fn get(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    namespace: &[u8; 16],
    key: &[u8],
) -> Result<Option<SecureVec>> {
    let hash = hash_parts(crypto, namespace, key)?;
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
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
    match get(conn, crypto, &wire::GENERATION_NS, namespace).await? {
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

/// One condition against the state as it is now (a condition on `GENERATION_NS` names the namespace whose
/// generation record it reads: the plain lookup, since the record sits in that namespace).
async fn condition_holds(conn: &mut Conn, crypto: &dyn Crypto, c: &Cond) -> Result<bool> {
    let current = get(conn, crypto, &c.ns, &c.key).await?;
    Ok(slot::holds(c.tag, &c.expected, current.as_deref()))
}

/// The next batch of a namespace's keys after the hash `after`, in hash order.
async fn key_batch(
    conn: &mut Conn,
    namespace: &[u8; 16],
    after: Option<&[u8]>,
) -> Result<Vec<(Vec<u8>, SecureVec)>> {
    let at = usize::from(after.is_some());
    let params = || -> Params {
        let mut values = vec![Value::Bytes(namespace.to_vec())];
        if let Some(cursor) = after {
            values.push(Value::Bytes(cursor.to_vec()));
        }
        Params::Positional(values)
    };
    // Inspect only fixed-size hashes and key lengths first, so a batch of individually legal large keys never
    // overflows the response budget. The byte target only changes batching: even a larger first key is fetched.
    let lengths: Vec<(Vec<u8>, u64)> = conn
        .exec(key_statement(LENGTHS[at], FETCH_ROWS), params())
        .await
        .map_err(db)?;
    if lengths.is_empty() {
        return Ok(Vec::new());
    }
    let (mut fetch, mut size) = (0usize, 0u64);
    for (_, length) in &lengths {
        let next = size.saturating_add(*length).saturating_add(256);
        if fetch != 0 && next > BATCH_BYTES {
            break;
        }
        fetch += 1;
        size = next;
    }
    let rows: Vec<(Vec<u8>, Vec<u8>)> = conn
        .exec(key_statement(KEYS[at], fetch), params())
        .await
        .map_err(db)?;
    // Stored keys enter wiping custody before anything is checked.
    let rows: Vec<(Vec<u8>, SecureVec)> = rows
        .into_iter()
        .map(|(digest, key)| (digest, SecureVec::from(key)))
        .collect();
    keys_answer_lengths(&rows, &lengths, fetch)?;
    Ok(rows)
}

/// The keys answer the `fetch` lengths just listed, row for row: a short or different answer is inconsistent,
/// never read as the namespace's end.
fn keys_answer_lengths(
    rows: &[(Vec<u8>, SecureVec)],
    lengths: &[(Vec<u8>, u64)],
    fetch: usize,
) -> Result<()> {
    if rows.len() != fetch
        || rows
            .iter()
            .zip(lengths)
            .any(|((digest, key), (expected, len))| digest != expected || key.len() as u64 != *len)
    {
        return Err(corrupt());
    }
    Ok(())
}

// ---- the four methods ----

/// `clock`: the authoritative UTC for the dataset, as one CLOCK record.
pub(crate) async fn clock(
    conn: &mut Conn,
    facts: &Facts,
    dataset: [u8; 16],
    out: &mut Reply,
) -> Result<()> {
    bind(facts, dataset)?;
    let observed_at = clock_now(conn).await?;
    out.put_pod(
        wire::tag::CLOCK,
        &wire::ClockRec {
            observed_at,
            authority: facts.clock_authority,
        },
    )?;
    Ok(())
}

/// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails).
pub(crate) async fn read(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    facts: &Facts,
    req: &ReadReq,
    out: &mut Reply,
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
    lock_namespaces(&mut tx, &order).await?;
    // Reply supplies the ABI's exact record framing and padding budget, including READ_DONE.
    let mut values = Some(Reply::new());
    values.as_mut().ok_or_else(limit)?.put_pod(
        wire::tag::READ_DONE,
        &wire::ReadDone {
            code: wire::READ_VALUES,
            _r: 0,
            observed_at: 0,
            authority: facts.clock_authority,
        },
    )?;
    for (ns, key) in &req.addresses {
        let value = get(&mut tx, crypto, ns, key).await?;
        retain_read_value(&mut values, value.as_deref(), REPLY_BYTES);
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
        out.put_pod(wire::tag::READ_DONE, &done(wire::READ_TIME_GUARD_FAILED))?;
        return Ok(());
    }
    let values = values.ok_or_else(limit)?;
    out.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES))?;
    for rec in Records::new(values.as_bytes()).skip(1) {
        let rec = rec?;
        out.put(rec.tag, rec.body)?;
    }
    Ok(())
}

/// On overflow, release the prefix immediately and keep evaluating later reads for errors.
fn retain_read_value(values: &mut Option<Reply>, value: Option<&[u8]>, bound: usize) {
    let Some(reply) = values.as_mut() else {
        return;
    };
    let body = std::mem::size_of::<wire::ValueRec>().checked_add(value.map_or(0, <[u8]>::len));
    let fits = body
        .and_then(record_size)
        .and_then(|n| reply.len().checked_add(n))
        .is_some_and(|n| n <= bound);
    if !fits
        || reply
            .put_pod_tail(
                wire::tag::VALUE,
                &wire::ValueRec {
                    found: u32::from(value.is_some()),
                    _r: 0,
                },
                value.unwrap_or_default(),
            )
            .is_err()
    {
        *values = None;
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

struct Selection {
    keys: BTreeMap<Key, u64>,
    bytes: u64,
    encoded: u64,
    more: bool,
    cutoff: Option<Key>,
}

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
        self.keys.insert(key, value_len);
        let overhead = record_size(std::mem::size_of::<wire::ScanDone>()).ok_or_else(limit)? as u64;
        // Keep a lone unfit first key so its page refusal preserves lexicographic order.
        while self.keys.len() > 1
            && (self.keys.len() > req.max_rows
                || self.bytes > req.max_bytes as u64
                || self.encoded > REPLY_BYTES as u64 - overhead)
        {
            let (key, value_len) = self.keys.pop_last().ok_or_else(corrupt)?;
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
    body.and_then(record_size).map_or_else(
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

/// Fetch key lengths and value lengths before asking the driver to retain any large cells.
async fn scan_key_batch(
    conn: &mut Conn,
    namespace: &[u8; 16],
    after: Option<&[u8]>,
) -> Result<Vec<(Vec<u8>, SecureVec, u64)>> {
    let at = usize::from(after.is_some());
    let params = || {
        let mut values = vec![Value::Bytes(namespace.to_vec())];
        if let Some(cursor) = after {
            values.push(Value::Bytes(cursor.to_vec()));
        }
        Params::Positional(values)
    };
    let sql = LENGTHS[at].replace(
        "OCTET_LENGTH(raw_key)",
        "OCTET_LENGTH(raw_key),OCTET_LENGTH(value)",
    );
    let lengths: Vec<(Vec<u8>, u64, u64)> = conn
        .exec(key_statement(&sql, FETCH_ROWS), params())
        .await
        .map_err(db)?;
    for (_, key_len, value_len) in &lengths {
        check_blob_length(*key_len)?;
        check_blob_length(*value_len)?;
    }
    let mut fetch = 0;
    let mut size = 0u64;
    for (_, length, _) in &lengths {
        let next = size.saturating_add(*length).saturating_add(256);
        if fetch != 0 && next > BATCH_BYTES {
            break;
        }
        fetch += 1;
        size = next;
    }
    if fetch == 0 {
        return Ok(Vec::new());
    }
    let rows: Vec<(Vec<u8>, Vec<u8>)> = conn
        .exec(key_statement(KEYS[at], fetch), params())
        .await
        .map_err(db)?;
    // Stored keys enter wiping custody before anything is checked.
    let rows: Vec<(Vec<u8>, SecureVec)> = rows
        .into_iter()
        .map(|(digest, key)| (digest, SecureVec::from(key)))
        .collect();
    if rows.len() != fetch {
        return Err(corrupt());
    }
    rows.into_iter()
        .zip(lengths)
        .map(|((digest, key), (expected, len, value_len))| {
            if digest != expected || key.len() as u64 != len {
                return Err(corrupt());
            }
            Ok((digest, key, value_len))
        })
        .collect()
}

fn value_batch_end<K: AsRef<[u8]>>(keys: &[(K, u64)], start: usize) -> usize {
    let mut end = start;
    let mut bytes = 0u64;
    for (key, value_len) in keys.iter().skip(start).take(VALUE_BATCH) {
        let next = bytes
            .saturating_add(key.as_ref().len() as u64)
            .saturating_add(*value_len)
            .saturating_add(256);
        if end != start && next > BATCH_BYTES {
            break;
        }
        bytes = next;
        end += 1;
    }
    end
}

/// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value), NEXT when more remain.
///
/// The hash index is independent of raw-key order: the page is chosen by visiting the whole namespace in one
/// snapshot and retaining the lowest prefix bounded by both page bytes and ABI record bytes.
pub(crate) async fn scan(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    facts: &Facts,
    req: &ScanReq,
    out: &mut Reply,
) -> Result<()> {
    bind(facts, req.dataset)?;
    let mut tx = conn.start_snapshot().await.map_err(db)?;
    let current = generation(&mut tx, crypto, &req.namespace).await?;
    if !req.allow_change && req.pinned && req.generation != current {
        tx.rollback().await.map_err(db)?;
        out.put_pod(
            wire::tag::SCAN_DONE,
            &wire::ScanDone {
                code: wire::SCAN_STALE,
                continuation: wire::SCAN_EXHAUSTED,
                generation: current,
            },
        )?;
        return Ok(());
    }
    let mut selected = Selection::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let batch = scan_key_batch(&mut tx, &req.namespace, cursor.as_deref()).await?;
        if batch.is_empty() {
            break;
        }
        for (digest, key, value_len) in batch {
            check_key(crypto, &req.namespace, &digest, &key)?;
            selected.insert(key, value_len, req)?;
            advance(&mut cursor, digest)?;
        }
    }
    let mut more = selected.more;
    let mut keys: Vec<(Key, u64)> = selected.keys.into_iter().collect();
    if keys.first().is_some_and(|(key, value_len)| {
        (key.len() as u64)
            .checked_add(*value_len)
            .is_none_or(|size| size > req.max_bytes as u64)
    }) {
        return Err(invalid(
            "one row is larger than the scan's max_bytes, so no page can hold it",
        ));
    }
    let done_size = record_size(std::mem::size_of::<wire::ScanDone>()).ok_or_else(limit)? as u64;
    let mut encoded = selected.encoded;
    while let Some((key, value_len)) = keys.last() {
        let next = if more {
            record_size(key.len()).ok_or_else(limit)? as u64
        } else {
            0
        };
        if scan_reply_fits(done_size, encoded, next, REPLY_BYTES as u64) {
            break;
        }
        if keys.len() == 1 {
            return Err(limit());
        }
        let payload = (key.len() as u64)
            .checked_add(*value_len)
            .ok_or_else(corrupt)?;
        encoded = encoded.checked_sub(row_size(payload)).ok_or_else(corrupt)?;
        keys.pop();
        more = true;
    }
    let fetch = keys.len();
    let mut page: Vec<(SecureVec, SecureVec)> = Vec::new();
    page.try_reserve_exact(fetch).map_err(|_| limit())?;
    let mut used = 0usize;
    let mut at = 0;
    'page: while at < keys.len() {
        let end = value_batch_end(&keys, at);
        let chunk = &keys[at..end];
        at = end;
        let mut marks = String::with_capacity(2 * chunk.len());
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(Value::Bytes(req.namespace.to_vec()));
        for (key, _) in chunk {
            let hash = hash_parts(crypto, &req.namespace, key)?;
            params.push(Value::Bytes(hash.to_vec()));
            marks.push_str(if marks.is_empty() { "?" } else { ",?" });
        }
        let sql = format!(
            "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=? AND address_hash IN ({marks})"
        );
        let rows: Vec<(Vec<u8>, Vec<u8>)> =
            tx.exec(sql, Params::Positional(params)).await.map_err(db)?;
        let mut adopted = adopt_rows(rows)?;
        for (key, expected_len) in chunk {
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
    out.put_pod(
        wire::tag::SCAN_DONE,
        &wire::ScanDone {
            code: wire::SCAN_PAGE,
            continuation: if more {
                wire::SCAN_CONTINUE
            } else {
                wire::SCAN_EXHAUSTED
            },
            generation: current,
        },
    )?;
    let mut scratch = SecureVec::new();
    for (key, value) in &page {
        slot::write_row(out, &mut scratch, key, value).map_err(|e| match e {
            slot::RowErr::Full(e) => Fail::from(e),
            slot::RowErr::Size | slot::RowErr::Allocation => limit(),
        })?;
    }
    if more {
        if let Some((last, _)) = page.last() {
            out.put(wire::tag::NEXT, last)?;
        }
    }
    Ok(())
}

async fn lock_slot(conn: &mut Conn, writer: &[u8; 16], index: u32) -> Result<Option<SlotRow>> {
    let row: Option<(u64, Vec<u8>, u8, i64)> = conn
        .exec_first(SLOT_LOCK, (writer.as_slice(), index))
        .await
        .map_err(db)?;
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
    for c in req.fences.iter().chain(&req.predicates) {
        statement(GET, (c.ns.as_slice(), hash.as_slice()).into())?;
    }
    for m in &req.mutations {
        if matches!(m.tag, wire::MUTATION_PUT | wire::MUTATION_DELETE) {
            statement(GET_KEY, (m.ns.as_slice(), hash.as_slice()).into())?;
        }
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
                for templates in [LENGTHS, KEYS] {
                    statement(
                        &key_statement(templates[0], FETCH_ROWS),
                        (m.ns.as_slice(),).into(),
                    )?;
                    statement(
                        &key_statement(templates[1], FETCH_ROWS),
                        (m.ns.as_slice(), hash.as_slice()).into(),
                    )?;
                }
                statement(DELETE, (m.ns.as_slice(), hash.as_slice()).into())?;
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

    /// The injection point's own contract (the live crash case moved out with busbar-plugin-test): an armed cut is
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
            (cut.here(), cut.here(), cut.here()),
            (false, false, true),
            "cut after two native writes"
        );
        let mut none = Cut::take(a);
        assert!(!none.here(), "a commit with no armed cut runs whole");
    }
}

/// `commit`: STORE-TRANSACTIONS §2.5 M1, one InnoDB transaction.
pub(crate) async fn commit(
    conn: &mut Conn,
    crypto: &dyn Crypto,
    facts: &Facts,
    req: &CommitReq,
    out: &mut Reply,
) -> Result<()> {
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
    if conn
        .request_limit()
        .map(|bound| candidate_fits(req, bound))
        .transpose()?
        == Some(false)
    {
        let now = clock_now(conn).await?;
        out.put_pod(
            wire::tag::COMMITTED,
            &answer(wire::COMMIT_CAPACITY_REFUSED, now),
        )?;
        return Ok(());
    }
    conn.query_drop(READ_COMMITTED).await.map_err(db)?;
    let mut tx = conn.start_transaction().await.map_err(db)?;
    // Step 0: the lock set, then the slot record if slotted.
    lock_namespaces(&mut tx, &req.namespace_plan).await?;
    let slotted = match req.slot {
        CommitSlot::Slotted { slot: index, seq } => Some((index, seq)),
        CommitSlot::SelfFenced => None,
    };
    if let Some((index, seq)) = slotted {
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
            out.put_pod(wire::tag::COMMITTED, &committed)?;
            return Ok(());
        }
    }
    let now = clock_now(&mut tx).await?;
    // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
    for fence in &req.fences {
        if !condition_holds(&mut tx, crypto, fence).await? {
            tx.rollback().await.map_err(db)?;
            out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_FENCED, now))?;
            return Ok(());
        }
    }
    // Step 4: the time guard, then the predicates, are the verdict. Every evaluated verdict is recorded.
    let mut verdict = if permits(&req.guard, now)? {
        None
    } else {
        Some(Verdict::TimeGuard)
    };
    if verdict.is_none() {
        for predicate in &req.predicates {
            if !condition_holds(&mut tx, crypto, predicate).await? {
                verdict = Some(Verdict::Conflict);
                break;
            }
        }
    }
    if let Some(verdict) = verdict {
        if let Some((index, seq)) = slotted {
            cut.at()?;
            record_slot(&mut tx, &req.writer, index, seq, &req.fp, verdict, now).await?;
        }
        cut.at()?;
        tx.commit().await.map_err(db)?;
        cut.at()?;
        out.put_pod(wire::tag::COMMITTED, &answer(verdict.code(), now))?;
        return Ok(());
    }
    // Step 5: apply the mutations in order (a SLOT_NS DeleteRange is G1's per-writer delete), bump each mutated
    // namespace's generation, write the slot record.
    for m in &req.mutations {
        let hash = if matches!(m.tag, wire::MUTATION_PUT | wire::MUTATION_DELETE) {
            let hash = hash_parts(crypto, &m.ns, &m.key)?;
            let existing: Option<Vec<u8>> = tx
                .exec_first(GET_KEY, (m.ns.as_slice(), hash.as_slice()))
                .await
                .map_err(db)?;
            if let Some(existing) = existing {
                let existing = SecureVec::from(existing);
                if existing.as_slice() != m.key.as_slice() {
                    return Err(corrupt());
                }
            }
            Some(hash)
        } else {
            None
        };
        cut.at()?;
        match m.tag {
            wire::MUTATION_PUT => {
                put(
                    &mut tx,
                    hash.as_ref().ok_or_else(corrupt)?,
                    &m.ns,
                    &m.key,
                    &m.value,
                )
                .await?
            }
            wire::MUTATION_DELETE => tx
                .exec_drop(
                    DELETE,
                    (
                        m.ns.as_slice(),
                        hash.as_ref().ok_or_else(corrupt)?.as_slice(),
                    ),
                )
                .await
                .map_err(db)?,
            wire::MUTATION_DELETE_RANGE if m.ns == wire::SLOT_NS => {
                // The decode guarantees a 16-byte writer prefix (G2).
                let writer: [u8; 16] = m.key.as_slice().try_into().map_err(|_| corrupt())?;
                tx.exec_drop(SLOT_CLOSE, (writer.as_slice(),))
                    .await
                    .map_err(db)?;
            }
            wire::MUTATION_DELETE_RANGE => delete_range(&mut tx, crypto, m).await?,
            _ => return Err(corrupt()),
        }
    }
    for ns in req
        .namespace_plan
        .iter()
        .filter_map(|(ns, exclusive)| exclusive.then_some(ns))
    {
        let next = generation(&mut tx, crypto, ns)
            .await?
            .checked_add(1)
            .ok_or_else(|| invalid("a namespace's generation counter is exhausted"))?;
        let hash = hash_parts(crypto, &wire::GENERATION_NS, ns)?;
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
    out.put_pod(wire::tag::COMMITTED, &answer(wire::COMMIT_APPLIED, now))?;
    Ok(())
}

/// A `DeleteRange`: every record of the namespace whose key starts with `m.key` and is `exact_length` long.
async fn delete_range(conn: &mut Conn, crypto: &dyn Crypto, m: &Mutn) -> Result<()> {
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let batch = key_batch(conn, &m.ns, cursor.as_deref()).await?;
        if batch.is_empty() {
            return Ok(());
        }
        for (digest, key) in batch {
            check_key(crypto, &m.ns, &digest, &key)?;
            if key.starts_with(&m.key) && key.len() as u64 == m.exact_length {
                conn.exec_drop(DELETE, (m.ns.as_slice(), digest.as_slice()))
                    .await
                    .map_err(db)?;
            }
            advance(&mut cursor, digest)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_request(budget: usize, with_address: bool) -> Result<ReadReq> {
        let mut buf = Reply::new();
        buf.put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: [1; 16],
                guard: wire::TimeGuard {
                    flags: 0,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
            },
        )
        .unwrap();
        if with_address {
            buf.put_pod_tail(
                wire::tag::ADDRESS,
                &wire::AddressRec { namespace: [2; 16] },
                b"key",
            )
            .unwrap();
        }
        ReadReq::decode(buf.as_bytes(), budget)
    }

    #[test]
    fn a_read_decodes_to_owned_addresses_and_the_budget_refuses_a_large_request() {
        let req = read_request(usize::MAX, true).unwrap();
        assert_eq!(req.dataset, [1; 16]);
        assert_eq!(req.addresses.len(), 1);
        assert_eq!(req.addresses[0].0, [2; 16]);
        assert_eq!(req.addresses[0].1.as_slice(), b"key");
        let e = read_request(8, true).err().unwrap();
        assert_eq!(e.code(), refused::R_INVALID);
    }

    #[test]
    fn a_request_for_another_dataset_is_refused() {
        let facts = Facts {
            dataset: [9; 16],
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: 3,
        };
        assert_eq!(
            bind(&facts, [1; 16]).unwrap_err().code(),
            refused::R_INVALID
        );
        assert!(bind(&facts, [9; 16]).is_ok());
    }

    #[test]
    fn a_time_guard_bounds_are_half_open_and_unknown_flags_are_malformed() {
        let guard = |flags, not_before, before| wire::TimeGuard {
            flags,
            _r: 0,
            not_before,
            before,
        };
        let both = guard(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE, 10, 20);
        assert_eq!(
            [9, 10, 19, 20].map(|now| permits(&both, now).unwrap()),
            [false, true, true, false]
        );
        assert!(permits(&guard(0, 0, 0), 0).unwrap());
        assert!(permits(&guard(8, 0, 0), 0).is_err());
    }

    fn scan_request(max_rows: usize, max_bytes: usize) -> ScanReq {
        ScanReq {
            dataset: [1; 16],
            namespace: [2; 16],
            max_rows,
            max_bytes,
            generation: 0,
            allow_change: false,
            pinned: false,
            prefix: SecureVec::new(),
            after: None,
        }
    }

    #[test]
    fn scan_selection_keeps_only_the_earliest_byte_bounded_prefix() {
        let req = scan_request(100, 4);
        let mut selected = Selection::new();
        for key in [b"dddd", b"cccc", b"bbbb", b"aaaa"] {
            selected.insert(key.to_vec(), 0, &req).unwrap();
        }
        assert_eq!(
            selected.keys.into_keys().collect::<Vec<_>>(),
            vec![b"aaaa".to_vec()]
        );
    }

    #[test]
    fn scan_selection_preserves_empty_keys_and_byte_order() {
        let req = scan_request(3, 100);
        let mut selected = Selection::new();
        for key in [b"b".as_slice(), b"", b"a", b"c"] {
            selected.insert(key.to_vec(), 0, &req).unwrap();
        }
        assert_eq!(
            selected.keys.into_keys().collect::<Vec<_>>(),
            vec![b"".to_vec(), b"a".to_vec(), b"b".to_vec()]
        );
    }

    #[test]
    fn scan_selection_retains_an_unfit_first_key_for_page_refusal() {
        let req = scan_request(100, 1);
        let mut selected = Selection::new();
        for key in [b"zz", b"aa", b"bb"] {
            selected.insert(key.to_vec(), 0, &req).unwrap();
        }
        assert_eq!(
            selected.keys.into_keys().collect::<Vec<_>>(),
            vec![b"aa".to_vec()]
        );
    }

    #[test]
    fn read_retention_accounts_for_framing_and_discards_the_entire_prefix() {
        let mut expected = Reply::new();
        expected
            .put_pod_tail(wire::tag::VALUE, &wire::ValueRec { found: 1, _r: 0 }, b"a")
            .unwrap();
        expected
            .put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })
            .unwrap();
        let bound = expected.len();
        let mut retained = Some(Reply::new());
        retain_read_value(&mut retained, Some(b"a"), bound);
        retain_read_value(&mut retained, None, bound);
        assert_eq!(retained.as_ref().unwrap().as_bytes(), expected.as_bytes());
        retain_read_value(&mut retained, Some(b""), bound);
        assert!(retained.is_none());
        retain_read_value(&mut retained, None, bound);
        assert!(
            retained.is_none(),
            "overflow is sticky for subsequent reads"
        );
    }

    #[test]
    fn scan_selection_preserves_the_first_unfit_boundary_after_earlier_insertions() {
        let req = scan_request(100, 4);
        let mut selected = Selection::new();
        selected.insert(b"b".to_vec(), 4, &req).unwrap();
        selected.insert(b"c".to_vec(), 0, &req).unwrap();
        selected.insert(b"a".to_vec(), 0, &req).unwrap();
        selected.insert(b"d".to_vec(), 0, &req).unwrap();
        assert_eq!(
            selected.keys.into_keys().collect::<Vec<_>>(),
            vec![b"a".to_vec()]
        );
        assert!(selected.more);
    }

    #[test]
    fn scan_selection_counts_value_bytes_and_retains_empty_rows() {
        let req = scan_request(100, 4);
        let mut selected = Selection::new();
        selected.insert(b"".to_vec(), 0, &req).unwrap();
        selected.insert(b"a".to_vec(), 3, &req).unwrap();
        selected.insert(b"b".to_vec(), 0, &req).unwrap();
        assert_eq!(
            selected.keys.into_keys().collect::<Vec<_>>(),
            vec![b"".to_vec(), b"a".to_vec()]
        );
        assert!(selected.more);
    }

    #[test]
    fn scan_row_accounting_matches_abi_padding_even_for_empty_rows() {
        for (key, value) in [(b"".as_slice(), b"".as_slice()), (b"k", b"value")] {
            let mut reply = Reply::new();
            slot::write_row(&mut reply, &mut SecureVec::new(), key, value).unwrap();
            assert_eq!(
                row_size((key.len() + value.len()) as u64),
                reply.len() as u64
            );
            assert!(reply.len() > key.len() + value.len());
        }
    }

    #[test]
    fn scan_value_batches_bound_metadata_bytes_and_preserve_small_row_batching() {
        let small = (0..100).map(|_| (b"k".to_vec(), 4)).collect::<Vec<_>>();
        assert_eq!(value_batch_end(&small, 0), VALUE_BATCH);
        let large = vec![
            (b"a".to_vec(), BATCH_BYTES / 2),
            (b"b".to_vec(), BATCH_BYTES / 2),
            (b"c".to_vec(), 0),
        ];
        assert_eq!(value_batch_end(&large, 0), 1);
        assert_eq!(value_batch_end(&large, 1), 3);
    }

    #[test]
    fn scan_selection_refuses_impossible_longblob_length_metadata() {
        let req = scan_request(10, 64);
        let mut selected = Selection::new();
        let error = selected
            .insert(b"key".to_vec(), u64::from(u32::MAX) + 1, &req)
            .unwrap_err();
        assert_eq!(error.code(), failed::F_INTERNAL);
        assert!(selected.keys.is_empty());
    }

    #[test]
    fn scan_reply_capacity_accounting_checks_boundaries_without_allocating_payloads() {
        assert!(scan_reply_fits(16, 32, 16, 64));
        assert!(!scan_reply_fits(16, 33, 16, 64));
        assert!(!scan_reply_fits(16, u64::MAX, 16, 64));
        assert!(!scan_reply_fits(1, u64::MAX, 0, u64::MAX));
        assert!(!scan_reply_fits(0, u64::MAX, 1, u64::MAX));
        assert!(check_blob_length(u64::from(u32::MAX)).is_ok());
        assert!(check_blob_length(u64::from(u32::MAX) + 1).is_err());
        assert_eq!(row_size(u64::MAX), u64::MAX);
    }

    /// m3 (designer 1A 22:06, STORE-ATOMIC-K1): the packet floor is the largest packet a max_out commit really
    /// sends, from the encoder's own rules. The worst case is one put whose key and value fill max_out, every byte
    /// a value no escaping shortens (0xff): built here with the encoder `put` sends, plus its `COM_QUERY` byte.
    #[test]
    fn the_packet_floor_is_the_largest_packet_a_max_out_commit_sends() {
        let key = vec![0xffu8; 1024];
        let value = vec![0xffu8; REPLY_BYTES - key.len()];
        let statement = crate::wire::render_statement(
            PUT,
            (
                [0x5au8; 16].as_slice(),
                [0xa5u8; 32].as_slice(),
                key.as_slice(),
                value.as_slice(),
            )
                .into(),
        )
        .unwrap();
        let sent = 1 + statement.len() as u64;
        assert!(
            sent > REPLY_BYTES as u64,
            "a max_out commit's packet is larger than max_out"
        );
        assert_eq!(
            commit_packet_floor(REPLY_BYTES).unwrap(),
            sent,
            "the packet floor is the length of the packet a worst-case max_out commit sends"
        );
        let split = crate::wire::render_statement(
            PUT,
            (
                [0u8; 16].as_slice(),
                [0u8; 32].as_slice(),
                value.as_slice(),
                key.as_slice(),
            )
                .into(),
        )
        .unwrap();
        assert_eq!(
            1 + split.len() as u64,
            sent,
            "how the payload splits between key and value does not change the packet"
        );
    }

    #[test]
    fn a_dataset_is_exactly_sixteen_bytes() {
        assert!(decode_dataset(&[0; 16], usize::MAX).is_ok());
        assert!(decode_dataset(&[0; 15], usize::MAX).is_err());
    }

    #[test]
    fn the_input_budget_admits_exactly_its_size_on_every_entry() {
        assert!(admit(&[0; 16], 16).is_ok());
        assert_eq!(admit(&[0; 16], 15).unwrap_err().code(), refused::R_INVALID);
        assert!(decode_dataset(&[0; 16], 16).is_ok());
        assert_eq!(
            decode_dataset(&[0; 16], 15).unwrap_err().code(),
            refused::R_INVALID
        );
        let size = {
            let mut buf = Reply::new();
            buf.put_pod(
                wire::tag::READ_HEAD,
                &wire::ReadHead {
                    dataset: [1; 16],
                    guard: wire::TimeGuard {
                        flags: 0,
                        _r: 0,
                        not_before: 0,
                        before: 0,
                    },
                },
            )
            .unwrap();
            buf.len()
        };
        assert!(read_request(size, false).is_ok());
        assert_eq!(
            read_request(size - 1, false).err().unwrap().code(),
            refused::R_INVALID
        );
    }

    #[test]
    fn a_read_with_unknown_guard_flags_is_refused_at_decode() {
        let mut buf = Reply::new();
        buf.put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: [1; 16],
                guard: wire::TimeGuard {
                    flags: 8,
                    _r: 0,
                    not_before: 0,
                    before: 0,
                },
            },
        )
        .unwrap();
        assert!(ReadReq::decode(buf.as_bytes(), usize::MAX).is_err());
        let known = wire::TimeGuard {
            flags: wire::TIME_NOT_BEFORE | wire::TIME_BEFORE,
            _r: 0,
            not_before: 0,
            before: 0,
        };
        assert!(guard_flags(&known).is_ok());
    }

    #[test]
    fn a_keyset_cursor_only_moves_forward() {
        let mut cursor = None;
        advance(&mut cursor, vec![1; 32]).unwrap();
        advance(&mut cursor, vec![2; 32]).unwrap();
        assert_eq!(cursor.as_deref(), Some([2u8; 32].as_slice()));
        let same = advance(&mut cursor, vec![2; 32]).unwrap_err();
        assert_eq!(same.code(), failed::F_INTERNAL);
        let back = advance(&mut cursor, vec![1; 32]).unwrap_err();
        assert_eq!(back.code(), failed::F_INTERNAL);
        assert_eq!(cursor.as_deref(), Some([2u8; 32].as_slice()));
    }

    /// The page plus its SCAN_DONE must fit the reply: rows filling it exactly to the ceiling less SCAN_DONE stay,
    /// one 8-byte step more trims the last row.
    #[test]
    fn scan_selection_leaves_room_for_scan_done_at_the_exact_boundary() {
        let overhead = record_size(std::mem::size_of::<wire::ScanDone>()).unwrap() as u64;
        let ceiling = REPLY_BYTES as u64 - overhead;
        let small = row_size(1);
        // The largest value length whose row is at most `target` bytes (row sizes step by 8).
        let fit = |target: u64| {
            let (mut low, mut high) = (0u64, REPLY_BYTES as u64);
            while low < high {
                let mid = (low + high + 1) / 2;
                if row_size(1 + mid) <= target {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            low
        };
        let exact = fit(ceiling - small);
        assert_eq!(
            row_size(1 + exact) + small,
            ceiling,
            "the rows fill the page exactly"
        );
        let req = scan_request(100, usize::MAX);
        let mut kept = Selection::new();
        kept.insert(b"a".to_vec(), exact, &req).unwrap();
        kept.insert(b"b".to_vec(), 0, &req).unwrap();
        assert_eq!(kept.keys.len(), 2, "rows that fit with SCAN_DONE are kept");
        assert!(!kept.more);
        let over = fit(ceiling - small + 8);
        assert_eq!(row_size(1 + over) + small, ceiling + 8);
        let mut trimmed = Selection::new();
        trimmed.insert(b"a".to_vec(), over, &req).unwrap();
        trimmed.insert(b"b".to_vec(), 0, &req).unwrap();
        assert_eq!(
            trimmed.keys.into_keys().collect::<Vec<_>>(),
            vec![b"a".to_vec()],
            "no room is left for SCAN_DONE"
        );
        assert!(trimmed.more);
    }

    #[test]
    fn every_decode_refuses_a_request_over_its_budget() {
        // The bytes are malformed too: only the budget's own words prove the budget refused them first.
        let bytes = [0u8; 64];
        let budget = "request exceeds the configured input_budget";
        for refusal in [
            ScanReq::decode(&bytes, 63).err().unwrap(),
            CommitReq::decode(&bytes, [0; 32], 63).err().unwrap(),
            ReadReq::decode(&bytes, 63).err().unwrap(),
        ] {
            assert_eq!(refusal.code(), refused::R_INVALID);
            assert_eq!(refusal.text(), budget);
        }
    }

    #[test]
    fn a_key_batch_must_answer_the_lengths_it_listed() {
        let lengths = vec![(vec![1u8; 32], 1u64), (vec![2u8; 32], 2u64)];
        let row = |d: u8, key: &[u8]| (vec![d; 32], SecureVec::from(key));
        let both = vec![row(1, b"a"), row(2, b"bb")];
        assert!(keys_answer_lengths(&both, &lengths, 2).is_ok());
        // A short answer is inconsistent, never the namespace's end.
        let short = vec![row(1, b"a")];
        assert!(keys_answer_lengths(&short, &lengths, 2).is_err());
        assert!(keys_answer_lengths(&[], &lengths, 2).is_err());
        // A different digest or key length is inconsistent too.
        assert!(keys_answer_lengths(&[row(1, b"a"), row(3, b"bb")], &lengths, 2).is_err());
        assert!(keys_answer_lengths(&[row(1, b"a"), row(2, b"b")], &lengths, 2).is_err());
        // A batch may fetch fewer rows than were listed.
        assert!(keys_answer_lengths(&both[..1], &lengths, 1).is_ok());
    }

    #[test]
    fn scan_selection_trims_to_the_reply_ceiling_when_the_page_bounds_do_not() {
        let req = scan_request(100, usize::MAX);
        let mut selected = Selection::new();
        let half = (REPLY_BYTES / 2) as u64;
        selected.insert(b"b".to_vec(), half, &req).unwrap();
        selected.insert(b"a".to_vec(), half, &req).unwrap();
        assert_eq!(
            selected.keys.into_keys().collect::<Vec<_>>(),
            vec![b"a".to_vec()]
        );
        assert!(selected.more);
    }
}

#[cfg(test)]
#[path = "engine_custody_tests.rs"]
mod custody_tests;
