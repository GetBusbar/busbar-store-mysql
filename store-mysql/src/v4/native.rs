// SPDX-License-Identifier: Apache-2.0
//! Native InnoDB transactions; every locking prestate read survives until COMMIT.
use super::backend::{Own, OwnSecret};
use super::schema;
use crate::mysqlwire::{args, Conn, Params};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::store::v4::backend::Committed;
use busbar_contract::abi::sdk::store::v4::retirement::MIN_RETENTION;
use busbar_contract::persistence::{control, *};
use busbar_contract::plugin::markers::StoreKind;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Failure>;
const FETCH_ROWS: usize = 128;
// The batch queries below spell FETCH_ROWS as the literal `128`.
const _: () = assert!(FETCH_ROWS == 128);

/// How a record read locks: a consistent read, a shared lock, or an exclusive lock.
#[derive(Clone, Copy)]
enum Lock {
    Consistent,
    Shared,
    Exclusive,
}

/// The record read, one fixed text per lock (the parameters are positional: namespace, hash).
macro_rules! record_read {
    ($lock:literal) => {
        concat!(
            "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=? AND address_hash=? ",
            $lock
        )
    };
}

/// The locator lock, one fixed text per lock (namespace, hash).
macro_rules! locator_lock {
    ($lock:literal) => {
        concat!(
            "SELECT address_hash FROM busbar_v4_records WHERE namespace=? AND address_hash=? ",
            $lock
        )
    };
}

/// A key batch's first pass (hashes and key lengths), one fixed text per cursor and lock.
macro_rules! batch_lengths {
    ($condition:literal, $lock:literal) => {
        concat!(
            "SELECT address_hash,OCTET_LENGTH(raw_key) FROM busbar_v4_records WHERE namespace=? ",
            $condition,
            " ORDER BY address_hash LIMIT 128 ",
            $lock
        )
    };
}

/// A writer's receipt page, one fixed text per cursor (writer, then the cursor).
macro_rules! receipt_page {
    ($condition:literal) => {
        concat!(
            "SELECT operation FROM busbar_v4_receipts WHERE writer=? ",
            $condition,
            " ORDER BY operation LIMIT 128 FOR UPDATE"
        )
    };
}

/// A key batch's two statements over a namespace's hashes, up to their row limit (positional
/// parameters: the namespace, then the cursor when there is one): without a cursor, then after
/// one. [`batch_text`] completes each with the limit and lock, as the `format!` spelled them.
macro_rules! batch_sql {
    ($columns:literal) => {
        [
            concat!(
                "SELECT ",
                $columns,
                " FROM busbar_v4_records WHERE namespace=? ORDER BY address_hash LIMIT "
            ),
            concat!(
                "SELECT ",
                $columns,
                " FROM busbar_v4_records WHERE namespace=? AND address_hash>? ORDER BY address_hash LIMIT "
            ),
        ]
    };
}
/// A key batch's first pass (hashes and key lengths), by `[after a cursor]`.
const BATCH_LENGTHS_SQL: [&str; 2] = batch_sql!("address_hash,OCTET_LENGTH(raw_key)");
/// A key batch's second pass (hashes and keys), by `[after a cursor]`.
const BATCH_KEYS_SQL: [&str; 2] = batch_sql!("address_hash,raw_key");

/// `head` completed with the row `limit` and the lock suffix, written into the op's reused
/// statement text `sql`.
fn batch_text<'s>(sql: &'s mut String, head: &str, limit: usize, for_update: bool) -> &'s str {
    sql.clear();
    sql.push_str(head);
    let _ = write!(sql, "{limit} ");
    if for_update {
        sql.push_str("FOR UPDATE");
    }
    sql
}
/// A writer's receipt page (the writer, then the cursor when there is one), by `[after a cursor]`.
const RECEIPT_PAGE_SQL: [&str; 2] = [
    "SELECT operation FROM busbar_v4_receipts WHERE writer=? ORDER BY operation LIMIT 128 FOR UPDATE",
    "SELECT operation FROM busbar_v4_receipts WHERE writer=? AND operation>? ORDER BY operation LIMIT 128 FOR UPDATE",
];
// The receipt pages spell FETCH_ROWS as the literal `128`.
const _: () = assert!(FETCH_ROWS == 128);

fn hash_parts(namespace: [u8; 16], key: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(namespace);
    digest.update(key);
    digest.finalize().into()
}
fn hash(address: &Address) -> [u8; 32] {
    hash_parts(address.namespace, &address.key)
}
fn bytes(value: &OwnSecret) -> &[u8] {
    value.expose_own(&Own::here())
}
fn generation(value: Option<&[u8]>) -> Result<u64> {
    match value {
        None => Ok(0),
        Some(value) => {
            let number = u64::from_le_bytes(value.try_into().map_err(|_| Failure::Corrupt)?);
            if number == 0 {
                Err(Failure::Corrupt)
            } else {
                Ok(number)
            }
        }
    }
}

/// The statement text `format!("{prefix} {lock}")` spelled, static for the three locks used.
fn locked(
    lock: &str,
    [plain, share, update]: [&'static str; 3],
    prefix: &str,
) -> Cow<'static, str> {
    match lock {
        "" => Cow::Borrowed(plain),
        "LOCK IN SHARE MODE" => Cow::Borrowed(share),
        "FOR UPDATE" => Cow::Borrowed(update),
        // No caller in this store asks for another lock; the text is still spelled the same.
        other => {
            let mut text = String::with_capacity(prefix.len() + 1 + other.len());
            text.push_str(prefix);
            text.push(' ');
            text.push_str(other);
            Cow::Owned(text)
        }
    }
}
macro_rules! locked {
    ($lock:expr, $prefix:literal) => {
        locked(
            $lock,
            [
                concat!($prefix, " "),
                concat!($prefix, " LOCK IN SHARE MODE"),
                concat!($prefix, " FOR UPDATE"),
            ],
            $prefix,
        )
    };
}

fn get_sql(lock: &str) -> Cow<'static, str> {
    locked!(
        lock,
        "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash"
    )
}
fn lock_sql(exclusive: bool) -> &'static str {
    if exclusive {
        "SELECT address_hash FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash FOR UPDATE"
    } else {
        "SELECT address_hash FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash LOCK IN SHARE MODE"
    }
}
const PUT_SQL: &str = "INSERT INTO busbar_v4_records(namespace,address_hash,raw_key,value) VALUES(:ns,:hash,:key,:value) ON DUPLICATE KEY UPDATE value=VALUES(value)";
const DELETE_SQL: &str = "DELETE FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash";
const SLOT_LOCK_SQL: &str =
    "SELECT seq,fp,verdict,observed FROM busbar_v4_slots WHERE writer=:w AND slot=:s FOR UPDATE";
const SLOT_RECORD_SQL: &str =
    "UPDATE busbar_v4_slots SET seq=:q,fp=:f,verdict=:v,observed=:o WHERE writer=:w AND slot=:s";

/// Declare the statement that follows the next one on the expected path, so its prepare
/// rides in the same write ([`Conn::will_prepare`]). Only a hint: a refusal surfaces, as
/// before, from that statement's own execute.
fn ahead(conn: &mut Conn, sql: &str) {
    let _ = conn.will_prepare(sql);
}

/// Declare the write that follows: `next`'s statement, else (after the last mutation) the
/// generation put, which every commit with a mutation makes.
fn ahead_write(conn: &mut Conn, next: Option<&Mutation<Own>>, generations: bool) {
    match next {
        Some(Mutation::Put { .. }) => ahead(conn, PUT_SQL),
        Some(Mutation::Delete(_)) => ahead(conn, DELETE_SQL),
        Some(Mutation::DeleteRange { .. }) => {}
        None if generations => ahead(conn, PUT_SQL),
        None => ahead(conn, SLOT_RECORD_SQL),
    }
}

/// Empty suffix is a consistent read. Callers use explicit shared/exclusive locks
/// for admission; full stored keys are always checked even though the index is hashed.
async fn get(conn: &mut Conn, at: &Address, lock: &str) -> Result<Option<OwnSecret>> {
    get_at(conn, at.namespace, &at.key, lock).await
}

/// [`get`] of the record at `namespace` and `key`, borrowed.
async fn get_at(
    conn: &mut Conn,
    namespace: [u8; 16],
    key: &[u8],
    lock: &str,
) -> Result<Option<OwnSecret>> {
    let sql = get_sql(lock);
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .exec_first_args(
            &sql,
            args! {"ns"=>namespace,"hash"=>hash_parts(namespace, key)},
        )
        .await
        .map_err(|_| Failure::Unavailable)?;
    match row {
        None => Ok(None),
        Some((stored, value)) => {
            let value = OwnSecret::held(value);
            if stored != key {
                return Err(Failure::Corrupt);
            }
            Ok(Some(value))
        }
    }
}

pub(super) async fn admission_marker(conn: &mut Conn) -> Result<Option<OwnSecret>> {
    get_at(
        conn,
        lifecycle::ADMISSION_NAMESPACE,
        lifecycle::ADMISSION_KEY,
        "",
    )
    .await
}
async fn lock_locator(
    conn: &mut Conn,
    namespace: [u8; 16],
    key: &[u8],
    exclusive: bool,
) -> Result<()> {
    let _: Option<Vec<u8>> = conn
        .exec_first_args(
            lock_sql(exclusive),
            args! {"ns"=>namespace,"hash"=>hash_parts(namespace, key)},
        )
        .await
        .map_err(|_| Failure::Unknown)?;
    Ok(())
}
async fn put(conn: &mut Conn, at: &Address, value: &[u8]) -> Result<()> {
    put_at(conn, at.namespace, &at.key, value).await
}
/// [`put`] of the record at `namespace` and `key`, borrowed.
async fn put_at(conn: &mut Conn, namespace: [u8; 16], key: &[u8], value: &[u8]) -> Result<()> {
    conn.exec_drop_args(
        PUT_SQL,
        args! {"ns"=>namespace,"hash"=>hash_parts(namespace, key),"key"=>key,"value"=>value},
    )
    .await
    .map_err(|_| Failure::Unknown)
}
async fn delete(conn: &mut Conn, at: &Address) -> Result<()> {
    conn.exec_drop_args(DELETE_SQL, args! {"ns"=>at.namespace,"hash"=>hash(at)})
        .await
        .map_err(|_| Failure::Unknown)
}

pub(super) async fn clock(conn: &mut Conn, info: BackendInfo) -> Result<ClockObservation> {
    // UTC_TIMESTAMP is statement-time; no caller wall clock enters the decision.
    let now: Option<u64> = conn
        .query_first("SELECT TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',UTC_TIMESTAMP())")
        .await
        .map_err(|_| Failure::Unavailable)?;
    Ok(ClockObservation {
        authority: info.clock_authority,
        unix_seconds: now.ok_or(Failure::Corrupt)?,
    })
}

pub(super) async fn read(
    conn: &mut Conn,
    info: BackendInfo,
    request: &Read,
) -> Result<ReadResult<Own>> {
    if request.dataset != info.dataset {
        return Err(Failure::Refused);
    }
    if !request.addresses.is_empty() {
        ahead(conn, &get_sql("LOCK IN SHARE MODE"));
    }
    let mut tx = conn
        .start_transaction()
        .await
        .map_err(|_| Failure::Unavailable)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(request.addresses.len())
        .map_err(|_| Failure::Overloaded)?;
    // Shared row and absence/gap locks make every observed value current at the
    // later clock sample; a preceding MVCC snapshot cannot prove that relationship.
    for at in &request.addresses {
        values.push(get(&mut tx, at, Lock::Shared).await?);
    }
    let observed_at = clock(&mut tx, info).await?;
    if request
        .time
        .is_some_and(|guard| !guard.permits(observed_at.unix_seconds))
    {
        tx.rollback().await.map_err(|_| Failure::Unavailable)?;
        return Ok(ReadResult::TimeGuardFailed { observed_at });
    }
    tx.commit().await.map_err(|_| Failure::Unavailable)?;
    Ok(ReadResult::Values {
        observed_at,
        values,
    })
}

/// Hash-index pagination is independent of raw-key order. It visits the entire
/// matching namespace under one snapshot and keeps only the lowest page+lookahead.
/// MySQL's LONGBLOB ORDER BY/max_sort_length never determines raw-key ordering.
async fn key_batch(
    conn: &mut Conn,
    sql: &mut String,
    namespace: [u8; 16],
    after: Option<&[u8]>,
    for_update: bool,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let lengths_sql = BATCH_LENGTHS_SQL[usize::from(after.is_some())];
    let keys_sql = BATCH_KEYS_SQL[usize::from(after.is_some())];
    // Positional parameters: the namespace, then the cursor when there is one.
    let params = || match after {
        Some(cursor) => Params::from((namespace.as_slice(), cursor)),
        None => Params::from((namespace.as_slice(),)),
    };
    // Inspect only fixed-size hashes/lengths first. This prevents an internal
    // batch of individually legal large keys from overflowing the wire's existing
    // response budget. The byte target only changes batching: even a larger first
    // key is fetched, so this adds no key-size or range-size admission cap.
    let lengths: Vec<(Vec<u8>, u64)> = conn
        .exec(
            batch_text(sql, lengths_sql, FETCH_ROWS, for_update),
            params(),
        )
        .await
        .map_err(|_| Failure::Unavailable)?;
    if lengths.is_empty() {
        return Ok(Vec::new());
    }
    let mut fetch = 0usize;
    let mut size = 0u64;
    for (_, length) in lengths {
        let next = size.saturating_add(length).saturating_add(256);
        if fetch != 0 && next > 8 * 1024 * 1024 {
            break;
        }
        fetch += 1;
        size = next;
    }
    conn.exec(batch_text(sql, keys_sql, fetch, for_update), params())
        .await
        .map_err(|_| Failure::Unavailable)
}
fn check_key(namespace: [u8; 16], digest: &[u8], key: &[u8]) -> Result<()> {
    if hash_parts(namespace, key).as_slice() != digest {
        return Err(Failure::Corrupt);
    }
    Ok(())
}

fn select_key(
    selected: &mut BTreeSet<Vec<u8>>,
    key: Vec<u8>,
    prefix: &[u8],
    after: Option<&[u8]>,
    keep: usize,
) {
    if key.starts_with(prefix) && after.is_none_or(|after| key.as_slice() > after) {
        selected.insert(key);
        if selected.len() > keep {
            selected.pop_last();
        }
    }
}

pub(super) async fn scan(conn: &mut Conn, info: BackendInfo, request: &Scan) -> Result<Page<Own>> {
    if request.dataset != info.dataset
        || request.max_items == 0
        || request.max_bytes == 0
        || (request.after.is_some() && request.generation.is_none() && !request.allow_change)
    {
        return Err(Failure::Refused);
    }
    let keep = request
        .max_items
        .checked_add(1)
        .ok_or(Failure::Overloaded)?;
    let mut tx = conn
        .start_snapshot()
        .await
        .map_err(|_| Failure::Unavailable)?;
    let gen_value = get_at(
        &mut tx,
        control::GENERATION_NAMESPACE.0,
        &request.namespace.0,
        "",
    )
    .await?;
    let current = generation(gen_value.as_ref().map(bytes))?;
    if !request.allow_change
        && request
            .generation
            .is_some_and(|expected| expected != current)
    {
        return Err(Failure::StaleScan);
    }
    let mut selected = BTreeSet::new();
    let mut cursor = None;
    // The batches' statement text, reused by every batch of this scan.
    let mut sql = String::new();
    loop {
        let batch = key_batch(
            &mut tx,
            &mut sql,
            request.namespace.0,
            cursor.as_deref(),
            false,
        )
        .await?;
        if batch.is_empty() {
            break;
        }
        for (digest, key) in batch {
            check_key(request.namespace.0, &digest, &key)?;
            cursor = Some(digest);
            select_key(
                &mut selected,
                key,
                &request.prefix,
                request.after.as_deref(),
                keep,
            );
        }
    }
    // The page's values are lock-free reads of one consistent snapshot, so they are pipelined
    // (`Conn::send_args`): the same statements in the same order, judged in the same order;
    // reads sent ahead of a stop are drained and have no effect. The window starts small and
    // doubles, so a page cut short by `max_bytes` reads at most about as much again ahead.
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(selected.len());
    keys.extend(selected);
    let fetch = keys.len().min(request.max_items);
    let mut rows = Vec::with_capacity(fetch);
    let mut used = 0usize;
    let mut more = false;
    for key in selected {
        if rows.len() == request.max_items {
            more = true;
            break;
        }
        let at = Address {
            namespace: request.namespace.0,
            key,
        };
        let value = get(&mut tx, &at, Lock::Consistent)
            .await?
            .ok_or(Failure::Corrupt)?;
        let size = at
            .key
            .len()
            .checked_add(bytes(&value).len())
            .ok_or(Failure::Overloaded)?;
        let total = used.checked_add(size).ok_or(Failure::Overloaded)?;
        if total > request.max_bytes {
            if rows.is_empty() {
                return Err(Failure::Overloaded);
            };
            if total > request.max_bytes {
                tx.drain(ahead).await;
                if rows.is_empty() {
                    return Err(Failure::Overloaded);
                }
                more = true;
                break 'page;
            }
            used = total;
            rows.push((at, value));
        }
        done += sent;
        window = (window * 2).min(PIPELINE_WINDOW);
    }
    let next = if more {
        rows.last().map(|(at, _)| at.key.clone())
    } else {
        None
    };
    tx.commit().await.map_err(|_| Failure::Unavailable)?;
    Ok(Page {
        generation: current,
        rows,
        next,
    })
}

struct Receipt {
    fingerprint: [u8; 32],
    writer_epoch: u64,
    execution_epoch: u64,
    time: u64,
    result: OwnSecret,
}
fn decode_receipt(payload: Vec<u8>) -> Result<Receipt> {
    let mut payload = Zeroizing::new(payload);
    if payload.len() < 64 || &payload[..8] != RECEIPT_PREFIX {
        return Err(Failure::Corrupt);
    }
    let fingerprint = payload[8..40].try_into().map_err(|_| Failure::Corrupt)?;
    let writer_epoch =
        u64::from_le_bytes(payload[40..48].try_into().map_err(|_| Failure::Corrupt)?);
    let execution_epoch =
        u64::from_le_bytes(payload[48..56].try_into().map_err(|_| Failure::Corrupt)?);
    let time = u64::from_le_bytes(payload[56..64].try_into().map_err(|_| Failure::Corrupt)?);
    if writer_epoch == 0 || execution_epoch == 0 {
        return Err(Failure::Corrupt);
    }
    let result = OwnSecret::held(payload.split_off(64));
    Ok(Receipt {
        fingerprint,
        writer_epoch,
        execution_epoch,
        time,
        result,
    })
}
fn receipt_bytes(request: &PreparedCandidate<Own>, time: u64) -> Result<Zeroizing<Vec<u8>>> {
    let candidate = request.candidate();
    let size = 64usize
        .checked_add(bytes(&candidate.result).len())
        .ok_or(Failure::Overloaded)?;
    let mut payload = Zeroizing::new(Vec::new());
    payload
        .try_reserve_exact(size)
        .map_err(|_| Failure::Overloaded)?;
    busbar_contract::secure::append(&mut payload, RECEIPT_PREFIX);
    busbar_contract::secure::append(&mut payload, &request.fingerprint());
    busbar_contract::secure::append(&mut payload, &candidate.id.writer_epoch.to_le_bytes());
    busbar_contract::secure::append(&mut payload, &candidate.id.execution_epoch.to_le_bytes());
    busbar_contract::secure::append(&mut payload, &time.to_le_bytes());
    busbar_contract::secure::append(&mut payload, bytes(&candidate.result));
    Ok(payload)
}

/// Verify the original physical Applied receipt and current exact checkpoint in
/// one transaction. The plugin does not interpret core checkpoint contents.
pub(super) async fn finish_upgrade(
    conn: &mut Conn,
    row: &crate::legacy::lifecycle::Upgrade,
    decision: &lifecycle::FinishDecision,
) -> Result<crate::legacy::lifecycle::Upgrade> {
    let complete = decision.phase == lifecycle::CompletionPhase::Complete;
    let prior = if complete {
        &row.completed
    } else {
        &row.activation
    };
    if let Some(prior) = prior {
        return if prior.phase_digest == decision.phase_digest {
            Ok(row.clone())
        } else {
            Err(Failure::Refused)
        };
    }
    if complete && row.activation.is_none() {
        return Err(Failure::Refused);
    }
    let selection = crate::legacy::lifecycle::Selection {
        phase_digest: decision.phase_digest,
        checkpoint: decision.checkpoint_value_digest,
    };
    let mut tx = conn
        .start_transaction()
        .await
        .map_err(|_| Failure::Unavailable)?;
    let checked = async {
    let payload:Option<Vec<u8>>=tx.exec_first_args("SELECT payload FROM busbar_v4_receipts WHERE writer=:writer AND operation=:operation LOCK IN SHARE MODE",args!{"writer"=>proof.attempt.writer,"operation"=>proof.attempt.operation}).await.map_err(|_|Failure::Unavailable)?;
    let mut payload = Zeroizing::new(payload.ok_or(Failure::Refused)?);
    let receipt = decode_receipt(std::mem::take(&mut *payload))?;
    if receipt.fingerprint != proof.candidate_fingerprint
        || receipt.writer_epoch != proof.attempt.writer_epoch
        || receipt.execution_epoch != proof.attempt.execution_epoch
        || bytes(&receipt.result) != proof.original_result.expose_own(&Own::here()).as_slice()
    {
        return Err(Failure::Refused);
    }
    let checkpoint = get(&mut tx, &proof.checkpoint_address, "LOCK IN SHARE MODE")
        .await?
        .ok_or(Failure::Refused)?;
        if digest(&checkpoint) != decision.checkpoint_value_digest
            || digest(&marker) != decision.marker_value_digest
        {
            return Err(Failure::Refused);
        }
        crate::legacy::lifecycle::select(&mut tx, row, selection, complete)
            .await
            .map_err(|_| Failure::Unknown)
    }
    .await;
    match checked {
        Ok(next) => {
            tx.commit().await.map_err(|_| Failure::Unknown)?;
            Ok(next)
        }
        Err(error) => {
            tx.rollback().await.map_err(|_| Failure::Unknown)?;
            Err(error)
        }
    }
}
fn changes_control(candidate: &Candidate<Own>, key: &[u8]) -> bool {
    candidate.mutations.iter().any(|m| matches!(m,Mutation::Put{address,..} if address.namespace==control::NAMESPACE.0 && address.key==key))
}

/// Whether a definitive answer keeps its transaction's writes.
enum End {
    Commit,
    /// STALE, replay, OPID_CONFLICT and FENCED write nothing.
    Rollback,
}

/// `None` when no row exists; `Some(None)` for a seq-0 first-use placeholder, which has
/// no verdict and reads as a never-used slot.
async fn lock_slot(
    conn: &mut Conn,
    writer: [u8; 16],
    slot: u32,
) -> Result<Option<Option<SlotRow>>> {
    let row: Option<(u64, Vec<u8>, u8, i64)> = conn
        .exec_first(SLOT_LOCK_SQL, params! {"w"=>writer.as_slice(),"s"=>slot})
        .await
        .map_err(|_| Failure::Unknown)?;
    // A corrupt row is never treated as absent.
    row.map(|(seq, fp, verdict, observed)| {
        if seq == 0 {
            return Ok(None);
        }
        Ok(Some(SlotRow {
            seq,
            fp: fp.as_slice().try_into().map_err(|_| Failure::Corrupt)?,
            verdict: Verdict::from_u8(verdict)?,
            observed: u64::try_from(observed).map_err(|_| Failure::Corrupt)?,
        }))
    })
    .transpose()
}

/// Step 6: record this send's evaluated verdict in its slot row (self-fenced: no row).
async fn record(
    conn: &mut Conn,
    request: &PreparedCandidate<Own>,
    slot: CommitSlot,
    verdict: Verdict,
    observed_at: ClockObservation,
) -> Result<()> {
    let Some(index) = slot.slot() else {
        return Ok(());
    };
    let observed = i64::try_from(observed_at.unix_seconds).map_err(|_| Failure::Corrupt)?;
    conn.exec_drop(
        SLOT_RECORD_SQL,
        params! {
            "q"=>slot.seq(),
            "f"=>request.fingerprint().as_slice(),
            "v"=>verdict.to_u8(),
            "o"=>observed,
            "w"=>request.candidate().id.writer.as_slice(),
            "s"=>index,
        },
    )
    .await
    .map_err(|_| Failure::Unknown)
}

async fn unwritten(
    conn: &mut Conn,
    info: BackendInfo,
    decision: Decision<Own>,
) -> Result<(Committed<Own>, End)> {
    Ok((
        Committed {
            observed_at: clock(conn, info).await?,
            decision,
        },
        End::Rollback,
    ))
}

pub(super) async fn commit(
    conn: &mut Conn,
    info: BackendInfo,
    request: &PreparedCandidate<Own>,
    slot: CommitSlot,
) -> Result<Committed<Own>> {
    let candidate = request.candidate();
    if candidate.id.dataset != info.dataset {
        return Err(Failure::Refused);
    }
    schema::posture(conn).await?;
    let bootstrap = control::initialization(request, info.dataset);
    ahead(
        conn,
        lock_sql(bootstrap || changes_control(candidate, control::DATASET_KEY)),
    );
    // No write has happened yet; a failed START TRANSACTION is not indeterminate.
    let mut tx = conn
        .start_transaction()
        .await
        .map_err(|_| Failure::Unavailable)?;
    let result = apply(&mut tx, info, request, slot).await;
    match result {
        Ok((answer, End::Commit)) => {
            tx.commit().await.map_err(|_| Failure::Unknown)?;
            Ok(answer)
        }
        Ok((answer, End::Rollback)) => {
            tx.rollback().await.map_err(|_| Failure::Unknown)?;
            Ok(answer)
        }
        Err(failure) => {
            // Explicit successful rollback is the only native proof of no effects.
            tx.rollback().await.map_err(|_| Failure::Unknown)?;
            Err(
                if matches!(failure, Failure::Unknown | Failure::Unavailable) {
                    Failure::Refused
                } else {
                    failure
                },
            )
        }
    }
}

/// The slot-row commit rule (STORE-TRANSACTIONS §2.5) in one InnoDB transaction.
async fn apply(
    conn: &mut Conn,
    info: BackendInfo,
    request: &PreparedCandidate<Own>,
    slot: CommitSlot,
) -> Result<(Committed<Own>, End)> {
    let candidate = request.candidate();
    let id = candidate.id;
    // Admission locks precede receipt lookup, but carry no authority verdict.
    // In particular, a retirement must not hold a missing-receipt gap lock while
    // waiting for a prior writer's shared authority lock: that writer still needs
    // to insert its receipt. Only locator hashes are read here; full-key/content
    // checks and all authority validation remain after matching receipt replay.
    let bootstrap = control::initialization(candidate, info.dataset);
    let root_exclusive = bootstrap || changes_control(candidate, control::DATASET_KEY);
    let mut writer_locks = BTreeMap::from([(id.writer, bootstrap)]);
    let mut closed = BTreeSet::new();
    for mutation in &candidate.mutations {
        if let Mutation::Put { address, value } = mutation {
            if address.namespace == control::NAMESPACE.0 {
                if let Some(control::Key::Writer(writer)) = control::Key::decode(&address.key) {
                    writer_locks.insert(writer, true);
                    // Step 7: closing a writer deletes every slot row of that writer.
                    if control::Writer::decode(bytes(value))
                        .is_some_and(|w| w.retired_through == w.admitted_through)
                    {
                        closed.insert(writer);
                    }
                }
            }
        }
    }
    ahead(conn, lock_sql(writer_locks.values().next() == Some(&true)));
    lock_locator(
        conn,
        control::NAMESPACE.0,
        control::DATASET_KEY,
        root_exclusive,
    )
    .await?;
    let mut writer_locks = writer_locks.into_iter().peekable();
    while let Some((writer, exclusive)) = writer_locks.next() {
        match writer_locks.peek() {
            Some((_, next)) => ahead(conn, lock_sql(*next)),
            None => ahead(conn, SLOT_LOCK_SQL),
        }
        lock_locator(
            conn,
            control::NAMESPACE.0,
            &control::writer_key(writer),
            exclusive,
        )
        .await?;
    }
    // Steps 1-3: the slot row comes before fences, time, predicates and any
    // business-state reads. A missing row is seq 0.
    if let Some(index) = slot.slot() {
        let row = match lock_slot(conn, id.writer, index).await? {
            Some(row) => row,
            None => {
                // First use of the slot; a concurrent first use waits on (or
                // deadlocks with) this insert, and either way sees one row.
                conn.exec_drop(
                    "INSERT INTO busbar_v4_slots VALUES(:w,:s,0,REPEAT(0x00,32),0,0) ON DUPLICATE KEY UPDATE seq=seq",
                    params! {"w"=>id.writer.as_slice(),"s"=>index},
                )
                .await
                .map_err(|_| Failure::Unknown)?;
                lock_slot(conn, id.writer, index)
                    .await?
                    .ok_or(Failure::Corrupt)?
            }
        };
        let recorded = row.map_or(0, |row| row.seq);
        if slot.seq() < recorded {
            return unwritten(conn, info, Decision::Stale).await;
        }
        if let Some(row) = row.filter(|row| row.seq == slot.seq()) {
            if row.fp != request.fingerprint() {
                return unwritten(conn, info, Decision::OpIdConflict).await;
            }
            let (decision, observed_at) = row.replay(info.clock_authority);
            return Ok((
                Committed {
                    observed_at,
                    decision,
                },
                End::Rollback,
            ));
        }
    }
    let writer_key = control::writer_key(id.writer);
    let root_lock = if bootstrap || changes_control(candidate, control::DATASET_KEY) {
        Lock::Exclusive
    } else {
        Lock::Shared
    };
    let writer_lock = if bootstrap || changes_control(candidate, &writer_key) {
        "FOR UPDATE"
    } else {
        Lock::Shared
    };
    ahead(conn, &get_sql(writer_lock));
    let root = get_at(conn, control::NAMESPACE.0, control::DATASET_KEY, root_lock).await?;
    if !bootstrap && !candidate.mutations.is_empty() {
        ahead(conn, &get_sql("FOR UPDATE"));
    }
    let writer = get_at(conn, control::NAMESPACE.0, &writer_key, writer_lock).await?;
    if bootstrap {
        // The emptiness proof counts every record `control::counts_toward_empty` counts: all but the
        // import namespace R, which this store's migrate fills before admission. Receipts all count.
        let any_record: Option<Vec<u8>> = conn
            .exec_first_args(
                "SELECT address_hash FROM busbar_v4_records WHERE namespace<>:ns LIMIT 1 FOR UPDATE",
                args! {"ns"=>control::IMPORT_NAMESPACE.0},
            )
            .await
            .map_err(|_| Failure::Unknown)?;
        fresh = any_record.is_none();
        if fresh {
            // A seq-0 placeholder exists only inside its own uncommitted first use.
            let any_slot: Option<Vec<u8>> = conn
                .query_first("SELECT writer FROM busbar_v4_slots WHERE seq<>0 LIMIT 1 FOR UPDATE")
                .await
                .map_err(|_| Failure::Unknown)?;
            fresh = any_slot.is_none();
        }
    }
    if !fresh {
        let (Some(root), Some(writer)) = (root.as_ref(), writer.as_ref()) else {
            return unwritten(conn, info, Decision::Fenced).await;
        };
        let root = control::Dataset::decode(bytes(root)).ok_or(Failure::Corrupt)?;
        let writer = control::Writer::decode(bytes(writer)).ok_or(Failure::Corrupt)?;
        if root.id != info.dataset {
            return Err(Failure::Corrupt);
        }
        if root.writer_epoch != id.writer_epoch || !writer.admits(id.execution_epoch) {
            return unwritten(conn, info, Decision::Fenced).await;
        }
    }
    // Namespace locks serialize affected partitions, including range phantoms.
    // There is no exclusive dataset lock on an ordinary write.
    let mut namespaces = BTreeSet::new();
    for mutation in &candidate.mutations {
        namespaces.insert(match mutation {
            Mutation::Put { address, .. } | Mutation::Delete(address) => address.namespace,
            Mutation::DeleteRange { namespace, .. } => namespace.0,
        });
    }
    let mut invalid = None;
    if scratch
        .binary_search_by_key(&control::GENERATION_NAMESPACE.0, |(namespace, _)| {
            *namespace
        })
        .is_ok()
    {
        invalid = Some(Failure::Refused);
    }
    let mut generations = Vec::new();
    let last = namespaces.len();
    for (index, namespace) in namespaces.into_iter().enumerate() {
        if index + 1 == last && !candidate.predicates.is_empty() {
            ahead(conn, &get_sql("LOCK IN SHARE MODE"));
        }
        let previous = get_at(
            conn,
            control::GENERATION_NAMESPACE.0,
            &namespace,
            "FOR UPDATE",
        )
        .await?;
        match generation(previous.as_ref().map(bytes))?.checked_add(1) {
            Some(next) => generations.push((namespace, next)),
            None => invalid = Some(Failure::Refused),
        }
    }
    let mut conditions = true;
    for predicate in &candidate.predicates {
        let previous = get(conn, &predicate.address, Lock::Shared).await?;
        conditions &= match (&predicate.expected, previous.as_ref()) {
            (ExpectedValue::Absent, None) => true,
            (ExpectedValue::Exact(expected), Some(previous)) => bytes(expected) == bytes(previous),
            _ => false,
        };
    }
    // Validate and lock every mutation's prestate before the clock/effects.
    for mutation in &candidate.mutations {
        match mutation {
            Mutation::Put { address: at, value } => {
                let previous = get(conn, at, "FOR UPDATE").await?;
                if at.namespace == control::NAMESPACE.0 && !fresh {
                    if let Some(key) = control::Key::decode(&at.key) {
                        if !candidate.predicates.iter().any(|p| p.address == *at) {
                            invalid = Some(Failure::Refused);
                        }
                        if let Err(error) = control::replacement(
                            key,
                            info.dataset,
                            previous.as_ref().map(bytes),
                            bytes(value),
                        ) {
                            invalid = Some(error);
                        }
                    } else {
                        invalid = Some(Failure::Refused);
                    }
                }
            }
            Mutation::Delete(at) => {
                if at.namespace == control::NAMESPACE.0 {
                    invalid = Some(Failure::Refused);
                }
                get(conn, at, Lock::Exclusive).await?;
            }
            Mutation::DeleteRange { namespace, .. } => {
                if *namespace == control::NAMESPACE {
                    invalid = Some(Failure::Refused);
                }
                // The exclusive generation lock excludes all native namespace writers.
                // A locking traversal also protects every selected native prestate.
                walk_range(conn, mutation, false).await?;
            }
        }
    }
    // Step 5: time guard, then predicates. Step 6 records every evaluated verdict.
    ahead_write(
        conn,
        candidate.mutations.first(),
        !candidate.mutations.is_empty(),
    );
    let observed_at = clock(conn, info).await?;
    if candidate
        .time
        .is_some_and(|guard| !guard.permits(observed_at.unix_seconds))
    {
        record(conn, request, slot, Verdict::TimeGuard, observed_at).await?;
        return Ok((
            Committed {
                observed_at,
                decision: Decision::TimeGuardFailed { observed_at },
            },
            End::Commit,
        ));
    }
    if !conditions {
        record(conn, request, slot, Verdict::Conflict, observed_at).await?;
        return Ok((
            Committed {
                observed_at,
                decision: Decision::ConditionConflict,
            },
            End::Commit,
        ));
    }
    if let Some(error) = invalid {
        return Err(error);
    }
    for (index, mutation) in candidate.mutations.iter().enumerate() {
        if !matches!(mutation, Mutation::DeleteRange { .. }) {
            ahead_write(conn, candidate.mutations.get(index + 1), true);
        }
        match mutation {
            Mutation::Put { address, value } => {
                put(conn, address.namespace, &address.key, bytes(value)).await?
            }
            Mutation::Delete(at) => delete(conn, at).await?,
            Mutation::DeleteRange { .. } => walk_range(conn, mutation, true).await?,
        }
    }
    let last = generations.len();
    for (index, (namespace, next)) in generations.into_iter().enumerate() {
        if index + 1 == last {
            ahead(conn, SLOT_RECORD_SQL);
        }
        put_at(
            conn,
            control::GENERATION_NAMESPACE.0,
            &namespace,
            &next.to_le_bytes(),
        )
        .await?;
    }
    record(conn, request, slot, Verdict::Applied, observed_at).await?;
    // Step 7, under the closed writer row's exclusive lock. A partial epoch roll keeps rows.
    for writer in closed {
        conn.exec_drop(
            "DELETE FROM busbar_v4_slots WHERE writer=:w",
            params! {"w"=>writer.as_slice()},
        )
        .await
        .map_err(|_| Failure::Unknown)?;
    }
    Ok((
        Committed {
            observed_at,
            decision: Decision::Applied(OwnSecret::held(Vec::new())),
        },
        End::Commit,
    ))
}

async fn walk_range(conn: &mut Conn, mutation: &Mutation<Own>, remove: bool) -> Result<()> {
    let Mutation::DeleteRange {
        namespace,
        prefix,
        exact_key_length,
    } = mutation
    else {
        return Err(Failure::Refused);
    };
    let mut cursor = None;
    // The batches' statement text, reused by every batch of this range.
    let mut sql = String::new();
    loop {
        let batch = key_batch(conn, &mut sql, namespace.0, cursor.as_deref(), true).await?;
        if batch.is_empty() {
            return Ok(());
        }
        for (digest, key) in batch {
            check_key(namespace.0, &digest, &key)?;
            cursor = Some(digest);
            if remove
                && key.starts_with(prefix)
                && u64::try_from(key.len()).ok() == Some(*exact_key_length)
            {
                delete(
                    conn,
                    &Address {
                        namespace: namespace.0,
                        key,
                    },
                )
                .await?;
            }
        }
    }
}

/// The SDK's receipt horizon (`store::v4::retirement::Horizon`, the same proof and rules)
/// kept on the host clock's monotonic nanoseconds (`clock.now`'s `mono_ns`) rather than on
/// a `std::time::Instant`: the store reads no OS clock of its own.
#[derive(Debug)]
pub(super) struct Horizon {
    collectible: u64,
    pending: u64,
    observed_ns: u64,
}

impl Horizon {
    /// Begin observing a floor already proven durably retired by this backend.
    fn new(retired_floor: u64, now_ns: u64) -> Self {
        Self {
            collectible: 0,
            pending: retired_floor,
            observed_ns: now_ns,
        }
    }

    /// The highest floor whose receipts have existed for a full [`MIN_RETENTION`]. A lowered
    /// floor is corruption, not permission to reset the timer.
    fn observe(&mut self, retired_floor: u64, now_ns: u64) -> Result<u64> {
        if retired_floor < self.pending {
            return Err(Failure::Corrupt);
        }
        if self.pending > self.collectible
            && now_ns
                .checked_sub(self.observed_ns)
                .is_some_and(|elapsed| Duration::from_nanos(elapsed) >= MIN_RETENTION)
        {
            self.collectible = self.pending;
        }
        if self.pending == self.collectible && retired_floor > self.pending {
            self.pending = retired_floor;
            self.observed_ns = now_ns;
        }
        Ok(self.collectible)
    }
}

/// The host's monotonic time now (`clock.now`, which never pends), in nanoseconds.
fn host_mono_ns(host: Option<Host<StoreKind>>) -> Result<u64> {
    let host = host.ok_or(Failure::Unavailable)?;
    match host.connector(Ticket::NONE).clock_now() {
        Poll::Ready(Ok(reading)) => Ok(reading.mono_ns),
        Poll::Ready(Err(_)) | Poll::Pending => Err(Failure::Unavailable),
    }
}

/// A durable retirement is observed only while holding its exclusive native row
/// lock. This waits for every earlier shared-lock writer transaction to complete.
pub(super) async fn maintain(
    conn: &mut Conn,
    host: Option<Host<StoreKind>>,
    horizons: &Mutex<BTreeMap<[u8; 16], Horizon>>,
    writers: &BTreeSet<[u8; 16]>,
) -> Result<()> {
    // Native Finish must be able to verify the original Applied receipt even
    // after a long stopped upgrade or cold recovery. Pin all upgrade receipts
    // until the exact Complete checkpoint has been confirmed natively.
    if crate::legacy::lifecycle::load(conn)
        .await
        .map_err(|_| Failure::Unavailable)?
        .is_some_and(|row| row.completed.is_none())
    {
        return Ok(());
    }
    for writer in writers {
        retire(conn, host, horizons, *writer).await?;
    }
    Ok(())
}

/// One writer's receipt collection, in its own transaction under the writer's exclusive
/// native row lock.
async fn retire(
    conn: &mut Conn,
    host: Option<Host<StoreKind>>,
    horizons: &Mutex<BTreeMap<[u8; 16], Horizon>>,
    writer: [u8; 16],
) -> Result<()> {
    ahead(conn, &get_sql("FOR UPDATE"));
    let mut tx = conn
        .start_transaction()
        .await
        .map_err(|_| Failure::Unavailable)?;
    let stored = get_at(
        &mut tx,
        control::NAMESPACE.0,
        &control::writer_key(writer),
        "FOR UPDATE",
    )
    .await?
    .ok_or(Failure::Corrupt)?;
    let floor = control::Writer::decode(bytes(&stored))
        .ok_or(Failure::Corrupt)?
        .retired_through;
    // Sample monotonic time after native lock admission, never while waiting: this
    // step's one reading of the host clock.
    let now = host_mono_ns(host)?;
    let collectible = {
        let mut guards = horizons.lock().map_err(|_| Failure::Unavailable)?;
        guards
            .entry(writer)
            .or_insert_with(|| Horizon::new(floor, now))
            .observe(floor, now)?
    };
    if collectible != 0 {
        let mut receipt_cursor: Option<Vec<u8>> = None;
        loop {
            let (sql, params) = match receipt_cursor.as_deref() {
                Some(after) => (
                    RECEIPT_PAGE_SQL[1],
                    Params::from((writer.as_slice(), after)),
                ),
                None => (RECEIPT_PAGE_SQL[0], Params::from((writer.as_slice(),))),
            };
            let rows: Vec<Vec<u8>> = tx
                .exec(sql, params)
                .await
                .map_err(|_| Failure::Unavailable)?;
            let length = rows.len();
            for operation in rows {
                let payload:Option<Vec<u8>>=tx.exec_first_args("SELECT payload FROM busbar_v4_receipts WHERE writer=:writer AND operation=:operation FOR UPDATE",args!{"writer"=>writer,"operation"=>operation}).await.map_err(|_|Failure::Unavailable)?;
                let receipt = decode_receipt(payload.ok_or(Failure::Corrupt)?)?;
                if receipt.execution_epoch <= collectible {
                    tx.exec_drop_args("DELETE FROM busbar_v4_receipts WHERE writer=:writer AND operation=:operation",args!{"writer"=>writer,"operation"=>operation}).await.map_err(|_|Failure::Unknown)?;
                }
                receipt_cursor = Some(operation);
            }
            if length < FETCH_ROWS {
                break;
            }
        }
    }
    tx.commit().await.map_err(|_| Failure::Unknown)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The static statement texts are exactly what the `format!` spellings produced.
    #[test]
    fn static_statement_texts_match_their_formatted_spelling() {
        let get = "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash";
        let lock =
            "SELECT address_hash FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash";
        for suffix in ["", "LOCK IN SHARE MODE", "FOR UPDATE", "FOR SHARE"] {
            assert_eq!(get_sql(suffix), format!("{get} {suffix}"));
        }
        assert_eq!(GET_CONSISTENT, format!("{get} "));
        assert_eq!(lock_sql(true), format!("{lock} FOR UPDATE"));
        assert_eq!(lock_sql(false), format!("{lock} LOCK IN SHARE MODE"));
    }
    #[test]
    fn page_selection_orders_full_binary_keys_after_a_long_common_prefix() {
        let prefix = vec![0; 4096];
        let make = |tail: &[u8]| {
            let mut key = prefix.clone();
            key.extend_from_slice(tail);
            key
        };
        let after = make(&[0]);
        let mut selected = BTreeSet::new();
        for tail in [&[255][..], &[0, 0], &[127], &[0], &[1], &[0, 255]] {
            select_key(&mut selected, make(tail), &prefix, Some(&after), 3);
        }
        select_key(&mut selected, vec![1], &prefix, Some(&after), 3);
        assert_eq!(
            selected.into_iter().collect::<Vec<_>>(),
            vec![make(&[0, 0]), make(&[0, 255]), make(&[1])]
        );
    }
    #[test]
    fn full_key_hash_and_generation_are_exact_binary() {
        let mut at = Address {
            namespace: [255; 16],
            key: vec![0; 2048],
        };
        let first = hash_parts(at.namespace, &at.key);
        at.key[2047] = 255;
        assert_ne!(first, hash_parts(at.namespace, &at.key));
        assert_eq!(generation(Some(&u64::MAX.to_le_bytes())), Ok(u64::MAX));
        assert_eq!(generation(Some(&[0; 8])), Err(Failure::Corrupt));
        assert_eq!(generation(None), Ok(0));
    }
    #[test]
    fn receipts_preserve_unsigned_epochs_time_and_wiping_result() {
        let mut payload = Vec::from(RECEIPT_PREFIX.as_slice());
        payload.extend_from_slice(&[255; 32]);
        payload.extend_from_slice(&u64::MAX.to_le_bytes());
        payload.extend_from_slice(&(u64::MAX - 1).to_le_bytes());
        payload.extend_from_slice(&u64::MAX.to_le_bytes());
        payload.extend_from_slice(&[0, 255, 0]);
        let receipt = decode_receipt(payload).unwrap();
        assert_eq!(receipt.fingerprint, [255; 32]);
        assert_eq!(receipt.writer_epoch, u64::MAX);
        assert_eq!(receipt.execution_epoch, u64::MAX - 1);
        assert_eq!(receipt.time, u64::MAX);
        assert_eq!(bytes(&receipt.result), &[0, 255, 0]);
        assert!(matches!(decode_receipt(vec![0; 64]), Err(Failure::Corrupt)));
    }
    /// A key batch binds its row limit (`LIMIT ?`) in BOTH passes instead of spelling it into
    /// the text, so one statement serves every batch size: the kept connection prepares each
    /// pass once per cursor and lock, not once per limit. A scripted server answers the length
    /// pass (prepare OK, then one row of hash and length), records the key pass's prepare, then
    /// hangs up.
    #[test]
    fn key_batch_binds_its_row_limit() {
        use mysql_common::constants::ColumnType;
        use mysql_common::packets::Column;
        use mysql_common::proto::MySerialize;
        use std::future::Future;
        use std::io::{Read, Write};
        use std::net::TcpStream;
        /// One client packet's payload (3-byte little-endian length, sequence id 0, payload).
        fn read_packet(stream: &mut TcpStream) -> Vec<u8> {
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(head[3], 0, "every command starts a new sequence");
            let len =
                usize::from(head[0]) | (usize::from(head[1]) << 8) | (usize::from(head[2]) << 16);
            let mut body = vec![0; len];
            stream.read_exact(&mut body).unwrap();
            body
        }
        /// One server packet: 3-byte little-endian length, the sequence id, the payload.
        fn write_packet(stream: &mut TcpStream, seq: u8, payload: &[u8]) {
            let n = payload.len().to_le_bytes();
            let mut out = vec![n[0], n[1], n[2], seq];
            out.extend_from_slice(payload);
            stream.write_all(&out).unwrap();
        }
        fn column(kind: ColumnType) -> Vec<u8> {
            let mut column = Vec::new();
            Column::new(kind).serialize(&mut column);
            column
        }
        // The pre-4.1-deprecated EOF (warnings 0, status SERVER_STATUS_AUTOCOMMIT): the
        // connection negotiated no CLIENT_DEPRECATE_EOF.
        const EOF: [u8; 5] = [0xfe, 0, 0, 2, 0];
        let cursor = [7u8; 32];
        for after in [None, Some(&cursor[..])] {
            for lock in ["", "FOR UPDATE"] {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let server = std::thread::spawn(move || {
                    let mut stream = listener.accept().unwrap().0;
                    // The length pass: COM_STMT_PREPARE, answered with a statement OK (id 1,
                    // no result columns, one parameter definition per `?`, then EOF).
                    let length_pass = read_packet(&mut stream);
                    let params = length_pass[1..].iter().filter(|&&b| b == b'?').count();
                    let mut ok = vec![0x00];
                    ok.extend_from_slice(&1u32.to_le_bytes());
                    ok.extend_from_slice(&0u16.to_le_bytes());
                    ok.extend_from_slice(&u16::try_from(params).unwrap().to_le_bytes());
                    ok.extend_from_slice(&[0, 0, 0]);
                    write_packet(&mut stream, 1, &ok);
                    let mut seq = 2;
                    for _ in 0..params {
                        write_packet(&mut stream, seq, &column(ColumnType::MYSQL_TYPE_VAR_STRING));
                        seq += 1;
                    }
                    if params > 0 {
                        write_packet(&mut stream, seq, &EOF);
                    }
                    // Its COM_STMT_EXECUTE, answered with one binary row: a 32-byte hash and
                    // its key's length, so the key pass fetches exactly one row.
                    let execute = read_packet(&mut stream);
                    write_packet(&mut stream, 1, &[2]);
                    write_packet(&mut stream, 2, &column(ColumnType::MYSQL_TYPE_LONG_BLOB));
                    write_packet(&mut stream, 3, &column(ColumnType::MYSQL_TYPE_LONGLONG));
                    write_packet(&mut stream, 4, &EOF);
                    let mut row = vec![0x00, 0x00, 32];
                    row.extend_from_slice(&[5; 32]);
                    row.extend_from_slice(&10u64.to_le_bytes());
                    write_packet(&mut stream, 5, &row);
                    write_packet(&mut stream, 6, &EOF);
                    // The key pass: record its COM_STMT_PREPARE, then hang up.
                    let key_pass = read_packet(&mut stream);
                    (length_pass, execute, key_pass)
                });
                let opts = std::sync::Arc::new(
                    crate::mysqlwire::Opts::from_url("mysql://u@127.0.0.1/d").unwrap(),
                );
                let mut conn = Conn::over_tcp(std::net::TcpStream::connect(addr).unwrap(), &opts);
                let batch = {
                    let mut batch = std::pin::pin!(key_batch(&mut conn, [9; 16], after, lock));
                    match batch
                        .as_mut()
                        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                    {
                        std::task::Poll::Ready(batch) => batch,
                        std::task::Poll::Pending => panic!("the TCP transport must not pend"),
                    }
                };
                assert!(
                    batch.is_err(),
                    "the scripted server hangs up at the key pass's prepare"
                );
                let (length_pass, execute, key_pass) = server.join().unwrap();
                for (pass, prepared, select) in [
                    (
                        "length",
                        &length_pass,
                        "SELECT address_hash,OCTET_LENGTH(raw_key) FROM ",
                    ),
                    ("key", &key_pass, "SELECT address_hash,raw_key FROM "),
                ] {
                    assert_eq!(
                        prepared.first(),
                        Some(&0x16),
                        "the {pass} pass prepares its statement"
                    );
                    let text = std::str::from_utf8(&prepared[1..]).unwrap();
                    assert!(text.starts_with(select), "the {pass} pass: {text}");
                    let limit = "ORDER BY address_hash LIMIT ?";
                    if lock.is_empty() {
                        assert!(
                            text.trim_end().ends_with(limit),
                            "the {pass} pass binds its row limit, not spelled into the text: {text}"
                        );
                        assert!(
                            !text.contains("FOR UPDATE"),
                            "the {pass} pass takes no lock: {text}"
                        );
                    } else {
                        assert!(
                            text.ends_with(format!("{limit} {lock}").as_str()),
                            "the {pass} pass binds its row limit, then locks: {text}"
                        );
                    }
                }
                assert_eq!(execute.first(), Some(&0x17), "the length pass executes");
                assert_eq!(
                    execute[execute.len() - 8..],
                    (FETCH_ROWS as u64).to_le_bytes(),
                    "the length pass binds FETCH_ROWS as its last parameter"
                );
            }
        }
    }
}
