// SPDX-License-Identifier: Apache-2.0
//! Native InnoDB transactions; every locking prestate read survives until COMMIT.
use super::backend::{Own, OwnSecret};
use super::schema;
use crate::mysqlwire::{args, Conn, Params};
use busbar_contract::abi::sdk::store::v4::backend::{CommitSlot, Committed};
use busbar_contract::abi::sdk::store::v4::slot::{SlotRow, Verdict};
use busbar_contract::persistence::{control, *};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, Failure>;
const FETCH_ROWS: usize = 128;
/// The most page reads [`scan`] keeps in flight at once.
const PIPELINE_WINDOW: usize = 64;
/// `get` with no lock (a consistent read), as its `format!` spelled it.
const GET_CONSISTENT: &str =
    "SELECT raw_key,value FROM busbar_v4_records WHERE namespace=:ns AND address_hash=:hash ";

/// A key batch's statements over a namespace's hashes, by `[after a cursor][for update]`. Every
/// parameter is positional and bound: the namespace, the cursor when there is one, then the row
/// limit (`LIMIT ?`). The limit is never spelled into the text, so whatever the batch size each
/// pass has one statement per cursor and lock, prepared once per kept connection.
macro_rules! batch_sql {
    ($columns:literal) => {
        [
            [
                concat!(
                    "SELECT ",
                    $columns,
                    " FROM busbar_v4_records WHERE namespace=? ORDER BY address_hash LIMIT ?"
                ),
                concat!(
                    "SELECT ",
                    $columns,
                    " FROM busbar_v4_records WHERE namespace=? ORDER BY address_hash LIMIT ? FOR UPDATE"
                ),
            ],
            [
                concat!(
                    "SELECT ",
                    $columns,
                    " FROM busbar_v4_records WHERE namespace=? AND address_hash>? ORDER BY address_hash LIMIT ?"
                ),
                concat!(
                    "SELECT ",
                    $columns,
                    " FROM busbar_v4_records WHERE namespace=? AND address_hash>? ORDER BY address_hash LIMIT ? FOR UPDATE"
                ),
            ],
        ]
    };
}
/// A key batch's first pass (hashes and key lengths), by `[after a cursor][for update]`.
const BATCH_LENGTHS_SQL: [[&str; 2]; 2] = batch_sql!("address_hash,OCTET_LENGTH(raw_key)");
/// A key batch's second pass (hashes and keys), by `[after a cursor][for update]`.
const BATCH_KEYS_SQL: [[&str; 2]; 2] = batch_sql!("address_hash,raw_key");

fn hash_parts(namespace: [u8; 16], key: &[u8]) -> [u8; 32] {
    busbar_contract::crypto::sha256_parts(&[&namespace, key])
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
        other => Cow::Owned(crate::cold::lock_clause(prefix, other)),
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
// The slot-row statements take positional parameters, in the order each comment names.
/// (writer, slot)
const SLOT_LOCK_SQL: &str =
    "SELECT seq,fp,verdict,observed FROM busbar_v4_slots WHERE writer=? AND slot=? FOR UPDATE";
/// (writer, slot): a slot's first use, a seq-0 placeholder.
const SLOT_FIRST_USE_SQL: &str =
    "INSERT INTO busbar_v4_slots VALUES(?,?,0,REPEAT(0x00,32),0,0) ON DUPLICATE KEY UPDATE seq=seq";
/// (seq, fingerprint, verdict, observed, writer, slot)
const SLOT_RECORD_SQL: &str =
    "UPDATE busbar_v4_slots SET seq=?,fp=?,verdict=?,observed=? WHERE writer=? AND slot=?";
/// (writer): closing a writer deletes every slot row of it.
const SLOT_CLOSE_SQL: &str = "DELETE FROM busbar_v4_slots WHERE writer=?";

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
        values.push(get(&mut tx, at, "LOCK IN SHARE MODE").await?);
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
    namespace: [u8; 16],
    after: Option<&[u8]>,
    for_update: bool,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let (at, lock) = (usize::from(after.is_some()), usize::from(for_update));
    // Positional parameters: the namespace, the cursor when there is one, then the row limit.
    let params = |limit: usize| match after {
        Some(cursor) => Params::from((namespace.as_slice(), cursor, limit as u64)),
        None => Params::from((namespace.as_slice(), limit as u64)),
    };
    // Inspect only fixed-size hashes/lengths first. This prevents an internal
    // batch of individually legal large keys from overflowing the wire's existing
    // response budget. The byte target only changes batching: even a larger first
    // key is fetched, so this adds no key-size or range-size admission cap.
    let lengths: Vec<(Vec<u8>, u64)> = conn
        .exec(BATCH_LENGTHS_SQL[at][lock], params(FETCH_ROWS))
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
    conn.exec(BATCH_KEYS_SQL[at][lock], params(fetch))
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
    loop {
        let batch = key_batch(&mut tx, request.namespace.0, cursor.as_deref(), false).await?;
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
    // The selected keys are taken from the front of the ordered set as their answers arrive;
    // a window's locator hashes live in a fixed array, so the page stages no key copies.
    let fetch = selected.len().min(request.max_items);
    let mut rows = Vec::with_capacity(fetch);
    let mut used = 0usize;
    let mut more = selected.len() > fetch;
    let mut hashes = [[0u8; 32]; PIPELINE_WINDOW];
    let mut done = 0usize;
    let mut window = 4usize;
    let namespace = request.namespace.0;
    'page: while done < fetch {
        let width = window.min(fetch - done);
        for (hash, key) in hashes.iter_mut().zip(selected.iter()).take(width) {
            *hash = hash_parts(namespace, key);
        }
        let sent = tx
            .send_args(GET_CONSISTENT, ["ns", "hash"], &hashes[..width], |hash| {
                [&namespace[..], &hash[..]]
            })
            .await
            .map_err(|_| Failure::Unavailable)?;
        for index in 0..sent {
            let Some(key) = selected.pop_first() else {
                tx.drain(sent - index).await;
                return Err(Failure::Corrupt);
            };
            let answer = tx.recv_first_args::<(Vec<u8>, Vec<u8>)>().await;
            let ahead = sent - index - 1;
            let value = match answer {
                Ok(Some((stored, value))) => {
                    let value = OwnSecret::held(value);
                    if stored != key {
                        tx.drain(ahead).await;
                        return Err(Failure::Corrupt);
                    }
                    value
                }
                Ok(None) => {
                    tx.drain(ahead).await;
                    return Err(Failure::Corrupt);
                }
                Err(_) => {
                    tx.drain(ahead).await;
                    return Err(Failure::Unavailable);
                }
            };
            let at = Address { namespace, key };
            let size = at.key.len().checked_add(bytes(&value).len());
            let total = size.and_then(|size| used.checked_add(size));
            let Some(total) = total else {
                tx.drain(ahead).await;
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

/// The fixed Finish compare-and-write (decision 185): the host verified the proof and
/// decided the phase digest; the store neither decodes the marker nor computes a digest.
/// A filled slot replays an equal digest with no write and refuses another. An empty
/// slot (a Complete also needs the Activation slot) requires the stored checkpoint and
/// marker bytes to hash to the supplied digests, then takes the phase digest.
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
        let digest =
            |value: &OwnSecret| -> [u8; 32] { busbar_contract::crypto::sha256(bytes(value)) };
        let checkpoint = get(&mut tx, &decision.checkpoint_address, "LOCK IN SHARE MODE")
            .await?
            .ok_or(Failure::Refused)?;
        let marker = get(
            &mut tx,
            &lifecycle::completion_marker_address(row.target),
            "LOCK IN SHARE MODE",
        )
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
        .exec_first(SLOT_LOCK_SQL, (writer.as_slice(), slot))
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
        (
            slot.seq(),
            request.fingerprint().as_slice(),
            verdict.to_u8(),
            observed,
            request.candidate().id.writer.as_slice(),
            index,
        ),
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
    // Admission locks precede the slot row, but carry no authority verdict.
    // In particular, a retirement must not hold a slot-row gap lock while waiting
    // for a prior writer's shared authority lock: that writer still needs to record
    // its slot row. Only locator hashes are read here; full-key/content checks and
    // all authority validation remain after the slot row.
    let bootstrap = control::initialization(request, info.dataset);
    let root_exclusive = bootstrap || changes_control(candidate, control::DATASET_KEY);
    let mut writer_locks = BTreeMap::new();
    writer_locks.insert(id.writer, bootstrap);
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
                conn.exec_drop(SLOT_FIRST_USE_SQL, (id.writer.as_slice(), index))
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
    // Step 4: fences. A missing root or writer row is not admitted.
    let root_lock = if bootstrap || changes_control(candidate, control::DATASET_KEY) {
        "FOR UPDATE"
    } else {
        "LOCK IN SHARE MODE"
    };
    let writer_lock = if bootstrap || changes_control(candidate, &writer_key) {
        "FOR UPDATE"
    } else {
        "LOCK IN SHARE MODE"
    };
    ahead(conn, &get_sql(writer_lock));
    let root = get_at(conn, control::NAMESPACE.0, control::DATASET_KEY, root_lock).await?;
    if !bootstrap && !candidate.mutations.is_empty() {
        ahead(conn, &get_sql("FOR UPDATE"));
    }
    let writer = get_at(conn, control::NAMESPACE.0, &writer_key, writer_lock).await?;
    // An initialization is exempt from fences only on a dataset with no records,
    // slot rows or authority. On any other dataset it is an ordinary candidate: a
    // peer's registrar is not admitted (FENCED), and an admitted registrar's resend
    // fails its Absent predicates (CONDITION_CONFLICT).
    let mut fresh = false;
    if bootstrap && root.is_none() && writer.is_none() {
        // The emptiness proof counts every record `control::counts_toward_empty` counts: all but the
        // import namespace R, which this store's migrate fills before admission. Slot rows all count.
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
    // Each affected namespace, in order, keyed to the generation this commit writes for it
    // (filled under its lock below): one map, no second staging list.
    let mut generations = BTreeMap::new();
    for mutation in &candidate.mutations {
        generations.insert(
            match mutation {
                Mutation::Put { address, .. } | Mutation::Delete(address) => address.namespace,
                Mutation::DeleteRange { namespace, .. } => namespace.0,
            },
            0u64,
        );
    }
    let mut invalid = None;
    if generations.contains_key(&control::GENERATION_NAMESPACE.0) {
        invalid = Some(Failure::Refused);
    }
    let last = generations.len();
    for (index, (namespace, next)) in generations.iter_mut().enumerate() {
        if index + 1 == last && !candidate.predicates.is_empty() {
            ahead(conn, &get_sql("LOCK IN SHARE MODE"));
        }
        let previous = get_at(
            conn,
            control::GENERATION_NAMESPACE.0,
            namespace,
            "FOR UPDATE",
        )
        .await?;
        // An exhausted generation refuses the commit before any write.
        match generation(previous.as_ref().map(bytes))?.checked_add(1) {
            Some(value) => *next = value,
            None => invalid = Some(Failure::Refused),
        }
    }
    let mut conditions = true;
    for predicate in &candidate.predicates {
        let previous = get(conn, &predicate.address, "LOCK IN SHARE MODE").await?;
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
                get(conn, at, "FOR UPDATE").await?;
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
            Mutation::Put { address, value } => put(conn, address, bytes(value)).await?,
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
        conn.exec_drop(SLOT_CLOSE_SQL, (writer.as_slice(),))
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
    loop {
        let batch = key_batch(conn, namespace.0, cursor.as_deref(), true).await?;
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
        let first = hash(&at);
        at.key[2047] = 255;
        assert_ne!(first, hash(&at));
        assert_eq!(generation(Some(&u64::MAX.to_le_bytes())), Ok(u64::MAX));
        assert_eq!(generation(Some(&[0; 8])), Err(Failure::Corrupt));
        assert_eq!(generation(None), Ok(0));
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
            for (for_update, lock) in [(false, ""), (true, "FOR UPDATE")] {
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
                    let mut batch =
                        std::pin::pin!(key_batch(&mut conn, [9; 16], after, for_update));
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
