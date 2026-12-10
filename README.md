<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-store-mysql

First-party signed kind:store plugin cdylib: the MySQL/MariaDB backend for busbar's durable governance store, exported over the store C ABI. Drop the built library into the plugins folder and set store.module: mysql to share virtual keys, budgets, and usage across a fleet of busbar nodes.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `store` | `mysql` | `busbar-store-mysql-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

[![Coverage](https://codecov.io/gh/GetBusbar/busbar-store-mysql/branch/dev/graph/badge.svg)](https://codecov.io/gh/GetBusbar/busbar-store-mysql)

The MySQL/MariaDB backend for busbar's durable governance store — a `kind: store` plugin.

Targets the common SQL subset supported by MySQL 8.0.16+, MariaDB, and Aurora MySQL: one plugin,
protocol-compatible with all three, same reasoning as busbar's Valkey store covering any server that
speaks the standard RESP protocol — broad coverage via standard SQL, not three separate builds.

Qualification: CI runs the live tests and the kind conformance suite against MySQL 8 and MariaDB 11.4
(LTS), each in a service container. Aurora MySQL is compatible by design but not CI-qualified: no CI
leg runs against it.

Point a fleet of busbar nodes at one MySQL/MariaDB server and they share every record core commits
through the store kind across the cluster.

### Install

```yaml
store:
  module: mysql
  private_reach: ["tcp://mysql.internal:3306"]   # a private database: its exact host:port
  settings:
    url: "mysql://user:pass@mysql.internal:3306/busbar"
```

A database on a private, loopback or cluster address (the usual case) is reached only through the store's `private_reach`, which lists its exact `tcp://host:port` (core's key beside `module`, never in `settings`); without it the open is refused with BUSBAR-5051.

Drop the built `.so`/`.dll`/`.dylib` into busbar's `plugins_dir`, or install it live via
`POST /plugins` — see busbar's admin API docs.

### Requirements

- MySQL **>= 8.0.16** (older 8.x releases and Aurora MySQL 2.x parse `CHECK` constraints but do not
  enforce them — the upgrade and the fresh create probe for real enforcement and refuse to go on if it's
  missing, rather than writing a 1.5.5 stub that guards nothing), or MariaDB, or Aurora MySQL 3.x.
- `sql_mode`: the store appends `STRICT_ALL_TABLES` to every connection's session it opens (an
  operator's other modes survive), so a truncating write errors instead of silently corrupting data
  whatever the server default is; the boot probe then checks the session really is strict and refuses
  to start if it is not. Setting it server-wide is no longer required.
- Durable commits: every open checks `innodb_flush_log_at_trx_commit=1` and, with the binary log on,
  `sync_binlog=1` and a `binlog_format` other than `STATEMENT` (InnoDB refuses statement logging under
  READ COMMITTED), and refuses to start (CONFIG) otherwise.

### Security: the network path to the server

Verified TLS through busbar, by default (TRANSPORT-SECURITY-POLICY). With no `ssl-mode`, and with
`ssl-mode=REQUIRED`, `VERIFY_CA` or `VERIFY_IDENTITY`, the store asks for TLS in band (the
SSLRequest) to every host, loopback included, and busbar's connector secures the connection and
verifies the server against its trust store (`advanced.tls`: a private CA under
`advanced.tls.trust_anchors`, or the server's key pinned under `advanced.tls.destinations` with
`verify: pin`). A server that does not offer TLS fails the connect (BUSBAR-3142), which prints the
line that would accept plaintext; nothing, the login included, is sent in clear first.
`ssl-mode=DISABLED` is plaintext, which busbar's host decides on (busbar 1.6.0 admits it only with
the instance's explicit `insecure_transport: { accept: plaintext, reason: "..." }`); core's transport verdict judges this store's dials, so the store keeps no plaintext rule of its own (`check` states the one endpoint it will open and whether it asks for TLS in band). `ssl-mode=PREFERRED` is refused as opportunistic (BUSBAR-3142). A unix socket
(`socket=`) carries no TLS: it is plaintext, and a verifying `ssl-mode` on it is refused. Over TLS
or a socket, `caching_sha2_password` full authentication sends the password as is. The URL arrives resolved from core (the `url` position is a reference position) and its password is held only in a wiped buffer; the scrambles are the host's SHA-1 and SHA-256, and the RSA step is the host's. With `caching_sha2_password`, full
authentication over plaintext TCP requires `server_public_key_sha256=<64 hex digits>`, the SHA-256
of the server public key's DER. A mismatched key is refused before the encrypted response is sent.
An operator-selected `socket=` URL permits full authentication over that local connection.
`mysql_native_password` and fast `caching_sha2_password` authentication keep their scramble responses;
`mysql_clear_password` keeps its explicit operator switch (`enable_cleartext_plugin=true`, and only over TLS or a socket). `mysql_old_password` is gone: `secure_auth=false` is refused.

### Design notes

The store is a driver: it runs the store kind's `read`, `scan`, `commit`, `clock` and `info` over
four native tables (`store-mysql/src/schema.rs`) and decodes no record. What a record means, its
retention and its money belong to core.

- `busbar_v4_meta`: one row, the marker. Its facts are this dataset's identity (dataset, atomic
  domain, clock authority), its physical version and its durability, written last in the transaction
  that completes the data step.
- `busbar_v4_records`: the records. A record's address (namespace and key) is hashed with the host's
  SHA-256 to a fixed-size primary key; the raw key and the value ride beside it as `LONGBLOB`, byte
  for byte. Every point operation checks the stored raw key against the address, so a hash collision
  is refused, never served.
- `busbar_v4_slots`: one row per (writer, slot), the last evaluated sequence of that slot, its
  candidate fingerprint, verdict and observation (G1). A lower sequence answers STALE, an equal one
  replays the recorded verdict.
- `busbar_v4_locks`: one row per namespace, the lock its readers (shared) and writers (exclusive)
  take. Point reads and commits run under READ COMMITTED. Scans use a read-only REPEATABLE READ snapshot.

Every binary column is `BINARY`/`VARBINARY`/`LONGBLOB`: MySQL's default collation is
case-insensitive and its `_bin` collations are PAD SPACE, either of which would let two different
keys compare equal. Comparison is byte-exact.

The store's `clock` is the shared database server's clock: every node of a fleet reads the same
authoritative time, and a commit's time guard is judged against it inside the commit.

Drain and stop older store processes before upgrading. The marker and newer-format checks refuse
incompatible opens, but cannot fence already-open processes or older binaries without those checks.
Reopen all nodes with this build; rollback is described below.

## Versioning

This is v1.6.0, built against busbar 1.6.0 (pinned in `.busbar-ref`). The crates
`busbar-store-mysql` and `busbar-store-mysql-plugin` carry the same version, and the native store
format this build writes is **3** (the marker in `busbar_v4_meta`).

## Upgrading from busbar 1.5.5

The store upgrades itself in place, as the first thing its open does (MIGRATE-ON-BOOT §5,
`store-mysql/src/migrate.rs`). The migration step reads the native marker (`busbar_v4_meta`) once for a current store. Open also checks server posture and the native schema. A marker from a newer busbar is refused (NEWER), an older
pre-release one is refused (UNSUPPORTED), and an unreadable one is refused (UNKNOWN).

Without a marker the store reads its database once and takes one arm:

- **fresh** (an empty database): the 1.5.5 stub goes in under `store_meta`, then the native tables
  and the marker.
- **migrate** (`store_meta.schema_version` 3, the eight v1.0.6 tables): under
  `GET_LOCK('busbar.migrate:<database hash>', 10)` it checks for live 1.5.5 connections (any other
  connection on the database, idle or not, under the same user; grant `PROCESS` to see other
  users), preflights the whole conversion read-only, asks core to admit any recoverable credential
  secrets, checks again, and in one atomic `RENAME TABLE` moves the eight tables to
  `busbar155_*` and puts the stub in as `store_meta`. One InnoDB transaction copies credentials, sequence, denylist and audit rows into their
  fixed R0 record layouts. It copies API keys, usage windows and metering as opaque rows, with a
  header naming each table's columns and primary-key width. It verifies the import against the
  saved source tables before writing the marker. The saved `store_meta` remains available for rollback.
- **resume** / **fresh-resume**: a run stopped after its RENAME finishes from there on the next
  start. A run stopped before it starts again. Either way the result is the same.

A schema below 3 is refused: start busbar 1.5.5 once on the database, stop it, then start 1.6.0.
During migration, resume and a fresh create, tables a 1.5.5 node recreated after the RENAME are quarantined
as `busbar16_orphan_<t>_<ts>`. A non-seed row stops the step until you drop the quarantined table, after
copying the rows you keep into `busbar155_<t>` (the saved table a migration imports from; a fresh create
imports nothing, so export them instead). After the native
marker is committed, the migration step skips this scan. A recreated table can happen on MariaDB only:
MySQL 8 names CHECK constraints per database, the renamed `busbar155_*` tables keep
theirs, so a 1.5.5 node that tries to recreate its tables after the upgrade fails with
`ERROR 3822 (HY000): Duplicate check constraint name 'ck_seq_singleton'` and creates nothing. That
error comes from the 1.5.5 node, not from 1.6.0: it means the database was already upgraded to 1.6;
stop every 1.5.5 node (or roll back as below).

The stub (`store_meta` with the CHECK `busbar_migrated_to_1_6`) makes 1.5.5's own open fail
before it writes anything. The server must enforce CHECK constraints (MySQL 8.0.16+, MariaDB
10.2.1+).

**Server packet size.** 1.6.0 refuses to open (CONFIG, naming the server's value and the floor) on
a server whose `max_allowed_packet` is below **33554664** bytes. Core sizes one commit up to the
store's `max_out` (16777216 bytes), and the store sends a commit as SQL text with every stored byte
written as two hex digits, so the largest packet one commit sends is
`1 + 231 + 2 × 16777216 = 33554664` (the command byte, the `INSERT` statement with its fixed-width
namespace and hash, and the hex-encoded key and value; `engine::commit_packet_floor`). The server
rounds the setting down to a multiple of 1024, so the smallest setting that opens is `33555456`;
`32M` (33554432) is still refused. Servers whose default is below the floor:

| server | default `max_allowed_packet` | below the floor? | source |
|---|---|---|---|
| MySQL 5.7 | 4194304 (4 MiB) | yes (and 1.6.0 needs MySQL 8.0.16+) | MySQL 8.0 manual, "Changes in MySQL 8.0", Server Defaults: changed from 4194304 (4M) to 67108864 (64M) |
| MySQL 8.0 | 67108864 (64 MiB) | no | MySQL 8.0 manual, Server System Variables, `max_allowed_packet`; "Packet Too Large": "The server's default max_allowed_packet value is 64MB" |
| MariaDB | 16777216 (16 MiB) | yes | MariaDB Server docs, Server System Variables, `max_allowed_packet` (one default, no per-release history; check older releases with the query below) |

Check the running value with `SELECT @@GLOBAL.max_allowed_packet;`. Raise it on the server, in the
option file and for the running server (the session value is read-only and taken from the global
one when a connection starts, so reconnect after `SET GLOBAL`):

```ini
[mysqld]
max_allowed_packet=64M
```

```sql
SET GLOBAL max_allowed_packet = 67108864;
```

On a managed service, set `max_allowed_packet` in the instance's parameter group or flags.

**Rollback to 1.5.5.** Stop every 1.6.0 node, then, in this order:

```sql
DROP TABLE busbar_v4_meta;          -- the native marker first, or the store is served as current
DROP TABLE busbar_v4_records, busbar_v4_slots, busbar_v4_locks;
DROP TABLE store_meta;              -- the stub
RENAME TABLE busbar155_store_meta TO store_meta, busbar155_store_sequence TO store_sequence,
  busbar155_api_keys TO api_keys, busbar155_credentials TO credentials,
  busbar155_usage_windows TO usage_windows, busbar155_usage_metering TO usage_metering,
  busbar155_audit_log TO audit_log, busbar155_denylist TO denylist;
```

Writes made under 1.6.0 are not carried back. The next 1.6.0 start migrates the database again.
**If the marker is not dropped first, 1.6.0 serves the store as current and never reads what
1.5.5 wrote after the rollback.**

## Config

Configured under the `mysql` module name. Every settings refusal is a CONFIG refusal (`R_CONFIG`) in
fixed words that never quote a value (a field's refusal names the field).

| setting | type | default | meaning |
|---|---|---|---|
| `url` | string | none (required) | `mysql://user:pass@host:3306/db`, or `socket=` for a unix socket; accepts `{env:}`/`{file:}` references. A private or loopback host also needs the store's `private_reach: ["tcp://host:3306"]` (see Install) |
| `input_budget` | integer | 67108864 | the most request bytes one call accepts; at least the store's `max_out` (16777216) |

`input_budget` (integer, optional, default 67108864) is the most request bytes one call accepts. It may not be below the store's `max_out` (16777216, 16 MiB): core sizes one commit up to that bound, so `open` and `check` refuse a smaller budget as config, naming both numbers, and the settings schema states that minimum for a current bag. `open` also refuses, as config naming both numbers, a server whose `max_allowed_packet` is below 33554664, the largest packet one commit of `max_out` bytes sends (every byte goes out as two hex digits; see "Server packet size" under the upgrade notes). `open` accepts a 1.5.5 bag too: every key other than `url` is dropped with one report line naming it, an `input_budget` in it below `max_out` is dropped with its line (so an upgraded bag always opens), `input_budget` is added, and the converted bag is stated back to core (`settled`); a bag that is already current settles to nothing. A settings value that is not a JSON object, or a `url` that is not a string, is refused as config naming the field or JSON type, without quoting its value. A server that cannot be reached fails the open (FAILED, unavailable).

URL parameters honoured: `user`, `host`, `port`, `socket`, `db_name`, `enable_cleartext_plugin`, `server_public_key_sha256`, `ssl-mode` (`REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY`, `DISABLED`; absent = verified TLS), `max_allowed_packet`. The password goes in userinfo (percent-encoded).

An explicit `max_allowed_packet` also bounds each outgoing command, including its command byte.
Commit checks every fully rendered statement against that client limit before beginning a transaction
or writing namespace locks, slots, generations, or records. A proven violation returns typed capacity
with a read-only authoritative clock observation. Without this explicit setting, no client capacity
limit is inferred from the handshake default. Native server packet errors remain unknown: the server's
raw `max_allowed_packet` setting alone does not establish its exact receive-buffer boundary.

URL parameters REFUSED (never silently ignored), each with a fixed CONFIG text that does not name the
parameter (a parameter name can be the tail of an unencoded password; with a password in the URL,
parameter parsing and unknown-parameter refusals return the one withheld text, while fixed policy/range
errors such as `ssl-mode=PREFERRED`, `max_allowed_packet` range, `socket=` with TLS, non-`mysql://`
scheme, and missing host return their fixed policy/range message without quoting the URL):
`pool_min`, `pool_max` (the host's connector owns the pool), `prefer_socket`,
`reset_connection`, `check_health`, `tcp_keepalive_time_ms`, `tcp_keepalive_probe_interval_secs`,
`tcp_keepalive_probe_count`, `tcp_user_timeout_ms`, `tcp_connect_timeout_ms`, `stmt_cache_size`, `compress`, `secure_auth=false`, and every TLS parameter
other than `ssl-mode` (`ssl`, `tls*`, `require_ssl`, `verify_ca`, `verify_identity`, ...): TLS is set with `ssl-mode` alone.
A URL error never echoes the password; a database stamped with a newer schema than this build is
refused at open.

## Build

```bash
cargo build --release --locked -p busbar-store-mysql-plugin --features dropped-in --lib
```

## Tests

The live Rust tests in `cargo test --workspace --locked` use a dedicated MySQL or MariaDB instance
and a literal loopback TCP address with `ssl-mode=DISABLED` in `BUSBAR_TEST_MYSQL_URL` (the live
fixture connection `plain_stream()` requires plaintext). Set `BUSBAR_TEST_MYSQL_ROOT_PASSWORD` to
its root password (default `busbar`); the root account must be able to create sibling test databases
and grant the store user access.

The independent fixture driver also uses plaintext on a literal loopback IP to create and inspect
test data. If you supply a separate `BUSBAR_TEST_MYSQL_OBSERVER_URL`, it must explicitly set
`ssl-mode=DISABLED` and reach the same MySQL instance with access to the test databases. TLS live
testing runs through the conformance suite (`testing/conformance/cases.toml`) using
`BUSBAR_TEST_SERVICE_CA_PEM`.

```bash
cargo test --workspace --locked
```

With the URL unset, the live cases skip locally and fail when `CI` is set.
MariaDB needs `max_allowed_packet` of at least 33555456 (its default, 16 MiB, is below the open floor;
see Server packet size). CI runs the same tests against MySQL 8 and MariaDB 11.4 by pointing
`BUSBAR_TEST_MYSQL_URL` at each server in turn.

### Status

Built on the MIN-3 SDK (`busbar-plugin-abi`): the store kind's neutral `read`, `scan`, `commit`, `clock` and `info` primitives (ABI-MIN3-INTERFACE §8.1, STORE-TRANSACTIONS §2.5 M1). Qualified servers: MySQL 8 and MariaDB 11.4, both in CI (the live tests and the kind suite run against
each). Aurora MySQL is compatible by design but not CI-qualified. Other server versions are supported by
the same SQL subset but are not exercised.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Differences from 1.5.5

Host-owned pool and socket options listed above are now explicitly refused instead of being
silently ineffective. Invalid packet-size settings and `compress` (at any level) are
refused. Incoming results are bounded to 1,000,000 rows and 256 MiB of row payload per statement,
one result set per statement, and a bounded run of MariaDB progress packets. The client also limits
column metadata and the estimated storage for retained rows to 256 MiB per statement. Without an explicit packet-size setting,
the client advertises 64 MiB in its handshake; that is not an observed server request limit. Exceeding these bounds discards the
connection instead of permitting unbounded allocation. A pre-Unix-epoch system clock is an
error rather than a zero timestamp. Transient credential parameter and packet copies are wiped.
