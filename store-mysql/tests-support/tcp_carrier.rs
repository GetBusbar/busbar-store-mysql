// SPDX-License-Identifier: Apache-2.0
//! The test-only TCP carrier this repository's live tests use: a transport door that holds the host's
//! opaque I/O handles and owns the policy over them (listen, accept, dial, read, write, flush, shut,
//! arrival), with every framer op refused. It is written here, in test code, so this plugin's tests
//! rely on core alone: no other plugin is built or linked to run them. The host owns every socket.
//!
//! Correct behaviour, decided on its merits: a carrier moves bytes and nothing else. It dials only a
//! literal address (never resolving a name: the host's one destination judge already chose the address
//! it may dial), answers a clean end as a zero-length read with no frame bit, and holds no byte of its
//! own, so a pending op moved nothing and a cancel finds nothing moved.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::Poll;

use busbar_contract::abi::mechanism::call::{AbiStr, OutHead, Outcome};
use busbar_contract::abi::mechanism::door::Statement;
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::door::{abi_str, statement};
use busbar_contract::abi::sdk::io::{Io, IoFailure, DIR_WRITE, MAX_ADDR};
use busbar_contract::abi::sdk::life::{Held, Life, Refreshed, Refusal};
use busbar_contract::abi::sdk::net::SocketAddr;
use busbar_contract::abi::sdk::transport::{form_codes, settings_reading};
use busbar_contract::abi::sdk::{Instance, Lent, Out, Safe, SafeSlot};
use busbar_contract::abi::transport::{
    AcceptIn, AcceptOut, AdoptIn, ArrivalIn, ArrivalOut, BeginIn, Claim, ConnIn, ConnOut, DialIn,
    EmitIn, EncodeIn, FinishIn, FramerOut, FramingIn, IngestIn, IoOut, ListenIn, ListenOut,
    LocateIn, LocateOut, Ops, ReadIn, RefuseIn, ShutIn, TransportTail, WriteIn,
    CANCEL_NOTHING_MOVED, DEST_AUTHORITY, FRAME_PIECE_SIZE, FRAMING_STREAM, READ_END_OF_FRAME,
    ROLE_CARRIER, UNIT0_FIRST_BYTES,
};
use busbar_contract::transport::registry::facts as tfacts;
use busbar_contract::SelectorForm;

/// The carrier's one claim name.
const KEY: &str = "tcp";

const SELECTOR_FORMS: &[SelectorForm] = &[SelectorForm::Port];
const SELECTOR_CODES: [u8; SELECTOR_FORMS.len()] = form_codes(SELECTOR_FORMS);
const FACTS: &[AbiStr] = &[abi_str(tfacts::PEER)];
const CLAIM_NAMES: &[AbiStr] = &[abi_str(KEY)];
const CLAIMS: &[Claim] = &[{
    let mut c = Claim::EMPTY.with_facts(FACTS);
    c.selector_forms = AbiStr::of_bytes(&SELECTOR_CODES);
    c.egress_selector_forms = abi_str("");
    c.status_namespace = AbiStr::ABSENT;
    c.session = 1;
    c.session_bound = 0;
    c.unit0_trigger = UNIT0_FIRST_BYTES;
    c.status_at = 0;
    c
}];
const TAIL: TransportTail = {
    let mut t = TransportTail::EMPTY.with_claim_rows(CLAIMS);
    t.role = ROLE_CARRIER;
    t.framing = FRAMING_STREAM;
    t.frame_piece_size = FRAME_PIECE_SIZE;
    t
};

busbar_contract::statement_extensions!(
    EXTENSIONS: [(
        busbar_contract::abi::mechanism::extensions::EXT_DECLARES,
        include_bytes!("tcp_carrier/declares.json")
    )]
);

const SETTINGS_SCHEMA: &[u8] = include_bytes!("tcp_carrier/settings.schema.json");

/// The carrier's statement.
pub const STATEMENT: Statement = {
    let mut s = statement(KEY, env!("CARGO_PKG_VERSION"), 64)
        .with_kind_tail(&TAIL)
        .with_claims(CLAIM_NAMES);
    s.settings_schema = busbar_contract::abi::mechanism::call::Blob::json(SETTINGS_SCHEMA);
    s.extensions = EXTENSIONS;
    s
};

busbar_contract::plugin_door! {
    ops: Ops,
    statement: STATEMENT,
    lifecycle: life(Carried),
    kind_ops: {
        listen: Safe<Listen>,
        accept: Safe<Accept>,
        dial: Safe<Dial>,
        read: Safe<Read>,
        write: Safe<Write>,
        flush: Safe<Flush>,
        shut: Safe<Shut>,
        arrival: Safe<Arrival>,
        locate: Safe<NoLocate>,
        begin: Safe<NoBegin>,
        ingest: Safe<NoIngest>,
        emit: Safe<NoEmit>,
        encode: Safe<NoEncode>,
        refuse: Safe<NoRefuse>,
        finish: Safe<NoFinish>,
        detach: Safe<NoDetach>,
        adopt: Safe<NoAdopt>,
        timer: Safe<NoTimer>,
    },
}

/// What one instance carries: its listeners and its connections, each by the token it minted.
///
/// The connections sit in [`SHARDS`] maps picked by the token's low bits, each on its own cache
/// line, so concurrent `read`/`write` calls on different connections never wait on one lock (the
/// tokens are minted in sequence, so consecutive connections land in different shards).
pub struct Carried {
    listeners: Mutex<Tokens<u64>>,
    conns: [Shard; SHARDS],
    next: AtomicU64,
}

/// How many connection maps one instance keeps (a power of two).
pub(super) const SHARDS: usize = 16;

/// A shard grown past this many entries' room is shrunk once it falls under a quarter full, so a
/// burst of connections does not stay resident after it ends.
pub(super) const SHRINK_FLOOR: usize = 64;

/// A map keyed by this instance's own tokens, under the fleet's one map hasher (foldhash, ruling
/// 311).
pub(super) type Tokens<V> = foldhash::HashMap<u64, V>;

/// One connection map, alone on its cache line (128 bytes: the line of Apple silicon, and the
/// adjacent-line pair x86 prefetches together).
#[repr(align(128))]
struct Shard(RwLock<Tokens<Conn>>);

/// Forget `token`'s entry, shrinking the map once a burst has drained out of it.
pub(super) fn forget<V>(map: &mut Tokens<V>, token: u64) -> Option<V> {
    let gone = map.remove(&token);
    if map.capacity() > SHRINK_FLOOR && map.len() * 4 < map.capacity() {
        map.shrink_to(map.len() * 2);
    }
    gone
}

/// One connection: the host's handle, and whether its dial has settled.
pub(super) struct Conn {
    pub(crate) io: u64,
    settled: bool,
}

impl Conn {
    pub(crate) fn new(io: u64, settled: bool) -> Self {
        Self { io, settled }
    }
}

type State = Held<Carried>;

impl Life for Carried {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    /// A PENDING carrier op moved nothing, so a cancel finds nothing moved.
    const CANCEL: u32 = CANCEL_NOTHING_MOVED;

    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        no_settings(settings)
    }

    fn open(settings: &[u8], _: &[&[u8]], _: u64) -> Result<Self, Refusal> {
        no_settings(settings)?;
        Ok(Self {
            listeners: Mutex::new(Tokens::default()),
            conns: std::array::from_fn(|_| Shard(RwLock::new(Tokens::default()))),
            next: AtomicU64::new(1),
        })
    }

    fn refresh(&self, settings: &[u8], _: &[&[u8]], _: u64) -> Result<Refreshed, Refusal> {
        no_settings(settings)?;
        Ok(Refreshed::default())
    }

    /// `close`: every host handle this instance still holds, listeners and connections, is closed
    fn close(&self, host: Option<&Host<busbar_contract::plugin::markers::TransportKind>>) {
        let Some(mut io) = host.map(|h| h.io(Ticket::NONE)).filter(Io::armed) else {
            return;
        };
        // Each map is taken whole (its table moves out, nothing is copied or collected) and its
        // handles closed with no lock held.
        let listeners = std::mem::take(&mut *self.listeners());
        let conns: [Tokens<Conn>; SHARDS] = std::array::from_fn(|n| {
            std::mem::take(
                &mut *self.conns[n]
                    .0
                    .write()
                    .unwrap_or_else(PoisonError::into_inner),
            )
        });
        for h in listeners.into_values().chain(
            conns
                .into_iter()
                .flat_map(|m| m.into_values().map(|c| c.io)),
        ) {
            let _ = io.close(h);
        }
    }
}

/// The settings this carrier reads: none. A JSON object (or empty), and every key refused.
fn no_settings(settings: &[u8]) -> Result<(), Refusal> {
    settings_reading(settings, &[]).map(drop)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Carried {
    /// The shard that holds connection `conn` (by its token's low bits).
    fn shard(&self, conn: u64) -> &RwLock<Tokens<Conn>> {
        // The mask keeps the index under `SHARDS`, so the cast never truncates a used bit.
        &self.conns[(conn as usize) & (SHARDS - 1)].0
    }

    /// The map that holds connection `conn`, to change it.
    pub(crate) fn conns(&self, conn: u64) -> RwLockWriteGuard<'_, Tokens<Conn>> {
        self.shard(conn)
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The map that holds connection `conn`, to read it: the per-byte ops share it.
    fn seen(&self, conn: u64) -> RwLockReadGuard<'_, Tokens<Conn>> {
        self.shard(conn)
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn listeners(&self) -> MutexGuard<'_, Tokens<u64>> {
        lock(&self.listeners)
    }

    fn mint(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn handle(&self, conn: u64) -> Option<u64> {
        self.seen(conn).get(&conn).map(|c| c.io)
    }
}

/// Map host policy refusals and system failures to their respective outcomes in the host's words.
/// The host's text moves into the refusal; it is not copied. The SDK's own failures carry its
/// fixed words.
fn refusal(e: IoFailure) -> Refusal {
    match e {
        IoFailure::Refused(t) => Refusal::refused(t),
        IoFailure::Failed(t) => Refusal::failed(t),
        IoFailure::Unarmed => Refusal::failed("the instance was handed no host I/O"),
        IoFailure::NoTicket => Refusal::failed("the call runs on no ticket and cannot pend"),
        IoFailure::Fault => Refusal::failed("the host I/O faulted"),
    }
}

/// Whether a close leaves nothing to retry: the host closed the handle, or refused it as a handle it
/// does not hold for this instance (already released, or taken off its table). Only a failure to
/// close a handle the host still holds is worth retaining the connection for.
fn let_go(closed: &Result<(), IoFailure>) -> bool {
    matches!(closed, Ok(()) | Err(IoFailure::Refused(_)))
}

/// Run `body` over the instance and its I/O, failing the op without either.
macro_rules! over {
    ($op:literal, $inst:expr, $o:expr, |$c:ident, $io:ident| $body:block) => {
        match busbar_contract::carried!($inst, $op) {
            Ok(($c, mut $io)) => $body,
            Err(r) => return $o.fail(r),
        }
    };
}

busbar_contract::not_served! {
    state: State, role: "tcp carrier";
    NoLocate(LocateIn => LocateOut) "locate";
    NoBegin(BeginIn => FramerOut) "begin";
    NoIngest(IngestIn => FramerOut) "ingest";
    /// A carrier has no emit operation, including an `EMIT_TRAILERS` final field block.
    NoEmit(EmitIn => FramerOut) "emit";
    NoEncode(EncodeIn => FramerOut) "encode";
    NoRefuse(RefuseIn => FramerOut) "refuse";
    NoFinish(FinishIn => FramerOut) "finish";
    NoDetach(FramingIn => FramerOut) "detach";
    NoAdopt(AdoptIn => FramerOut) "adopt";
    NoTimer(FramingIn => FramerOut) "timer";
}

/// `listen`: bind the address, and answer the address bound into the host's buffer.
pub struct Listen;
impl SafeSlot for Listen {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = ListenIn;
    type Out = ListenOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, ListenIn>,
        mut o: Out<'_, ListenOut>,
    ) -> Outcome {
        let Ok(bind) = i.bind().as_str() else {
            return o.fail(Refusal::failed("listen: the bind address is not UTF-8"));
        };
        over!("listen", inst, o, |c, io| {
            let mut addr = i.addr_buf();
            match io.listen_host(bind, &mut addr) {
                Ok(h) => {
                    let token = c.mint();
                    c.listeners().insert(token, h);
                    o.set(|o| &o.listener, token);
                    o.set(|o| &o.addr_written, addr.asked() as u64);
                    Outcome::Ready
                }
                Err(e) => o.fail(refusal(e)),
            }
        })
    }
}

/// `accept`: the next connection off the listener, its far end into the host's buffer. A listener
/// the host no longer holds (retired) answers FAILED, and its token is forgotten.
pub struct Accept;
impl SafeSlot for Accept {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = AcceptIn;
    type Out = AcceptOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, AcceptIn>,
        mut o: Out<'_, AcceptOut>,
    ) -> Outcome {
        over!("accept", inst, o, |c, io| {
            let Some(l) = c.listeners().get(&i.listener()).copied() else {
                return o.fail(Refusal::failed("accept: no such listener"));
            };
            let mut peer = i.peer_buf();
            match io.accept_host(l, &mut peer) {
                Poll::Pending => Outcome::Pending,
                Poll::Ready(Ok(h)) => {
                    let token = c.mint();
                    c.conns(token).insert(token, Conn::new(h, true));
                    o.set(|o| &o.conn, token);
                    o.set(|o| &o.peer_written, peer.asked() as u64);
                    Outcome::Ready
                }
                // The host no longer holds the listener (it retired it): the accept FAILED, and the
                // token is forgotten here (`ListenOut::listener`).
                Poll::Ready(Err(IoFailure::Refused(t))) => {
                    forget(&mut c.listeners(), i.listener());
                    o.fail(Refusal::failed(t))
                }
                Poll::Ready(Err(e)) => o.fail(refusal(e)),
            }
        })
    }
}

/// Whether the authority is a literal address this carrier dials: an IP socket address or a `unix:`
/// absolute path. A name is never resolved here.
#[must_use]
pub fn resolve(authority: &str) -> bool {
    authority.starts_with("unix:/") || authority.parse::<SocketAddr>().is_ok()
}

/// `dial`: open the authority's one address and return its token; `flush` settles the connect.
pub struct Dial;
impl SafeSlot for Dial {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = DialIn;
    type Out = ConnOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, DialIn>,
        mut o: Out<'_, ConnOut>,
    ) -> Outcome {
        let Some(dest) = i.dest() else {
            return o.fail(Refusal::failed("dial: no destination"));
        };
        if dest.kind() != DEST_AUTHORITY {
            return o.fail(Refusal::refused(
                "dial: a tcp carrier reaches an authority, never a program",
            ));
        }
        let Ok(authority) = dest.authority().as_str() else {
            return o.fail(Refusal::failed("dial: the authority is not UTF-8"));
        };
        if !resolve(authority) {
            return o.fail(Refusal::refused(
                "dial: the authority is not an IP literal or unix: path; the carrier never resolves a name",
            ));
        }
        over!("dial", inst, o, |c, io| {
            match io.open(authority) {
                Ok(h) => {
                    let token = c.mint();
                    c.conns(token).insert(token, Conn::new(h, false));
                    o.set(|o| &o.conn, token);
                    Outcome::Ready
                }
                Err(e) => o.fail(refusal(e)),
            }
        })
    }
}

/// `flush`: a dial settles — connected; or refused, and the dial answers the far end's refusal.
pub struct Flush;
impl SafeSlot for Flush {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = ConnIn;
    type Out = OutHead;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, ConnIn>,
        mut o: Out<'_, OutHead>,
    ) -> Outcome {
        over!("flush", inst, o, |c, io| {
            let (h, settled) = match c.seen(i.conn()).get(&i.conn()) {
                Some(conn) => (conn.io, conn.settled),
                None => return o.fail(Refusal::failed("flush: no such connection")),
            };
            if settled {
                return Outcome::Ready;
            }
            match io.ready(h, DIR_WRITE) {
                Poll::Pending => Outcome::Pending,
                Poll::Ready(Ok(())) => {
                    if let Some(conn) = c.conns(i.conn()).get_mut(&i.conn()) {
                        conn.settled = true;
                    }
                    Outcome::Ready
                }
                Poll::Ready(Err(e)) => {
                    if let_go(&io.close(h)) {
                        forget(&mut c.conns(i.conn()), i.conn());
                    }
                    o.fail(refusal(e))
                }
            }
        })
    }
}

/// `read`: what the socket has, straight into the host's buffer; every read that moves bytes a frame
/// of the stream, the clean end (`len` 0) carrying no frame bit.
pub struct Read;
impl SafeSlot for Read {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = ReadIn;
    type Out = IoOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, ReadIn>,
        mut o: Out<'_, IoOut>,
    ) -> Outcome {
        over!("read", inst, o, |c, io| {
            let Some(h) = c.handle(i.conn()) else {
                return o.fail(Refusal::failed("read: no such connection"));
            };
            let mut buf = i.buf();
            match io.read_host(h, &mut buf) {
                Poll::Pending => Outcome::Pending,
                Poll::Ready(Ok(n)) => {
                    o.set(|o| &o.len, n as u64);
                    if n > 0 {
                        o.set(|o| &o.flags, READ_END_OF_FRAME);
                    }
                    Outcome::Ready
                }
                Poll::Ready(Err(e)) => o.fail(refusal(e)),
            }
        })
    }
}

/// `write`: what the socket takes of the bytes offered.
pub struct Write;
impl SafeSlot for Write {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = WriteIn;
    type Out = IoOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, WriteIn>,
        mut o: Out<'_, IoOut>,
    ) -> Outcome {
        let bytes = i.bytes();
        over!("write", inst, o, |c, io| {
            let Some(h) = c.handle(i.conn()) else {
                return o.fail(Refusal::failed("write: no such connection"));
            };
            match io.write(h, bytes) {
                Poll::Pending => Outcome::Pending,
                Poll::Ready(Ok(n)) => {
                    o.set(|o| &o.len, n as u64);
                    Outcome::Ready
                }
                Poll::Ready(Err(e)) => o.fail(refusal(e)),
            }
        })
    }
}

/// `shut`: close and forget the connection, retaining it if the host could not close a handle it
/// still holds, so cleanup can retry.
pub struct Shut;
impl SafeSlot for Shut {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = ShutIn;
    type Out = OutHead;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, ShutIn>,
        mut o: Out<'_, OutHead>,
    ) -> Outcome {
        over!("shut", inst, o, |c, io| {
            let conn = forget(&mut c.conns(i.conn()), i.conn());
            if let Some(conn) = conn {
                let closed = io.close(conn.io);
                if !let_go(&closed) {
                    c.conns(i.conn()).insert(i.conn(), conn);
                }
                if let Err(e) = closed {
                    return o.fail(refusal(e));
                }
            }
            Outcome::Ready
        })
    }
}

/// `arrival`: the far end's address and the local port, as the host reads them off the socket.
pub struct Arrival;
impl SafeSlot for Arrival {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = ArrivalIn;
    type Out = ArrivalOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, ArrivalIn>,
        mut o: Out<'_, ArrivalOut>,
    ) -> Outcome {
        over!("arrival", inst, o, |c, io| {
            let Some(h) = c.handle(i.conn()) else {
                return o.fail(Refusal::failed("arrival: no such connection"));
            };
            let mut peer = [0_u8; MAX_ADDR];
            match io.ends(h, &mut peer) {
                Ok((port, n)) => {
                    let mut buf = i.peer_buf();
                    buf.extend(&peer[..n.min(peer.len())]);
                    o.set(|o| &o.local_port, port);
                    o.set(|o| &o.peer_written, buf.written() as u64);
                    o.set(|o| &o.peer_needed, buf.needed() as u64);
                    if buf.fits() {
                        Outcome::Ready
                    } else {
                        o.fail(Refusal::failed("arrival: the peer buffer is too small"))
                    }
                }
                Err(e) => o.fail(refusal(e)),
            }
        })
    }
}
