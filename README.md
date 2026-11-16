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

Point a fleet of busbar nodes at one MySQL/MariaDB server and they share virtual keys, budgets, and
usage across the cluster, same as the sibling `store-postgres` plugin.

### Install

```yaml
store:
  module: mysql
  settings:
    url: "mysql://user:pass@host:3306/busbar"
```

Drop the built `.so`/`.dll`/`.dylib` into busbar's `plugins_dir`, or install it live via
`POST /plugins` — see busbar's admin API docs.

### Requirements

- MySQL **>= 8.0.16** (older 8.x releases and Aurora MySQL 2.x parse `CHECK` constraints but do not
  enforce them — this plugin boot-probes for real enforcement and refuses to start if it's missing,
  rather than silently accepting unvalidated data), or MariaDB, or Aurora MySQL 3.x.
- `sql_mode`: the store appends `STRICT_ALL_TABLES` to every connection's session it opens (an
  operator's other modes survive), so a truncating write errors instead of silently corrupting data
  whatever the server default is; the boot probe then checks the session really is strict and refuses
  to start if it is not. Setting it server-wide is no longer required.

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

- `api_keys`, not `keys`: `KEYS` is a MySQL/MariaDB reserved word. Every other backend (Postgres,
  SQLite, Valkey) keeps `keys`.
- A single-row `store_sequence` revision counter is bumped FIRST in every control-plane transaction,
  before `api_keys`/`credentials`/`denylist` — a fixed lock order that makes deadlock across the
  admin plane structurally impossible.
- Every opaque identifier column (credential lookup handles, key ids, group names, plane-record
  identities, token and unit names) is `VARBINARY`: MySQL's default collation is case-insensitive and
  its `_bin` collations are PAD SPACE, either a real security-relevant footgun for a credential
  handle. Byte-exact comparison, matching Postgres/SQLite's default.
- Every conditional mutation does an explicit `SELECT ... FOR UPDATE` existence/state check before
  acting — MySQL's `rows_affected()` reports rows *changed*, not rows *matched*, so an idempotent
  no-op can't be distinguished from "not found" by row count alone.
- `DELETE /keys/{id}` **tombstones**, it never removes the row: every credential is destroyed,
  `enabled=false`/`deleted_at` are set, but `id`/`name`/`key_group`/`labels` survive so billing
  attribution (`usage_metering.key_id`) keeps resolving forever. The tombstone and credential
  destruction land in the SAME transaction with ONE revision stamp — a hydrator can never observe
  the tombstone without the credentials already being gone.

- busbar 1.6.0's neutral plane records (A2A tasks and their event chains, the MCP call log,
  MCP demotions, push-callback capabilities, and any kind a plane registers later) live in ONE
  `plane_records` table keyed by `(kind, identity, seq)`, with the record body stored opaquely and
  byte-for-byte; single-use tokens (`redeem_plane_token`) live in `plane_tokens`. Retention for the
  `task` kind takes each purged task's event chain with it (a terminal-only sweep drops only terminal
  tasks; an age sweep drops every task older than the cutoff), and deleting a task deletes its chain.
- Raw usage and metering request and billable-request counters preserve the full `u64` range and saturate
  at `u64::MAX`. Quantities use exact signed-128-bit scale-6
  mantissas stored as `DECIMAL(39,0)`, with totals from zero through `i128::MAX` micro-units; quantity overflow is
  refused rather than saturated. A `u64` the other stores' signed columns could not hold (an append's `seq`/`ts`, an upsert's
  `seq`/`ts`, a metering `priced_from_ms`) is refused, never clamped or wrapped. Token redemption
  expiry and clock values retain the full `u64` range, including `u64::MAX`.
- A revoked credential's secret is destroyed with the revoke (the column is NULL, the form `none`).
- Metering is accepted for any `key_id`: there is no foreign key from `usage_metering` to
  `api_keys`, as in the other stores.
- The store v3 tables are `store_ops` (the durable op-id dedupe log) and `store_records` (the
  kernel's records). The store keeps ledger counts, not money: busbar derives money from the counts
  and its rate card. The released schema v3 upgrades directly to v7. Tables belonging to other applications
  are preserved; schema 6 and markers above v7 are refused. The upgrade
  retypes every key column to `VARBINARY` (exact keys), lets a revoked credential lose its
  secret and drops
  `fk_metering_key`. The v4 upgrade adds the recorded group and pricing version to metering
  identities and their open units. Migration preserves each legacy parent's attribution,
  including empty unknown values, and refuses orphan units. Already-collapsed attribution
  cannot be reconstructed. `pricing_version` is now byte-exact `VARBINARY(256)`, preserving
  the full UTF-8 content of the old 64-character column.
  The v4 upgrade widens all four usage model columns to 1088 bytes, preserving the previous
  1024-byte model together with the longest 64-byte exact price-entry carrier. The store
  treats the entire string opaquely; primary keys still compare every byte.

Drain and stop older store processes before upgrading, including an existing schema-v5
deployment receiving the request-counter consolidation below. The existing migration
marker and newer-schema checks refuse incompatible opens, but cannot fence already-open
processes or older binaries without those checks. Reopen all nodes with this build;
rollback requires a pre-upgrade backup and its matching binary.

### Column width limits

A value wider than its column is refused by the server (the store runs `STRICT_ALL_TABLES`), naming
the column and never the value. Widths are in bytes for `VARBINARY`/`TEXT` and characters for
`VARCHAR`:

| column | limit |
|---|---|
| `api_keys.id`, `credentials.id`, `credentials.key_id`, `denylist.sub`, `usage_metering.key_id` | 64 |
| `api_keys.key_group`, `usage_windows.bucket_id`, `usage_window_units.bucket_id`, `usage_metering.key_group_at_use`, `credentials.kind` | 128 |
| `usage_metering.pricing_version`, `usage_metering_units.pricing_version` | 256 |
| `api_keys.name`, `plane_records.kind`, `plane_tokens.kind`, `credentials.public_id` | 256 |
| `credentials.revoke_reason`, `denylist.reason`, `usage_metering.provider`, `usage_metering_units.provider`, `usage_window_units.unit`, `usage_metering_units.unit` | 512 |
| `usage_*.model` | 1088 |
| `usage_windows.bucket_scope`, `usage_window_units.bucket_scope`, `usage_metering.bucket`, `usage_metering_units.bucket` | 32 / 32 / 40 / 40 |
| `plane_records.ident`/`id`/`parent`, `plane_tokens.token`, `store_records.schema_id` | 764 |
| `store_records.rkey` / `value` | 2048 / 512 |
| `api_keys.generation_hash` | 128 |

## Versioning

This is v1.6.0, built against busbar 1.6.0 (pinned in `.busbar-ref`). The crates
`busbar-store-mysql` and `busbar-store-mysql-plugin` carry the same version, and the native store
format this build writes is **2** (the marker in `busbar_v4_meta`).

## Upgrading from busbar 1.5.5

The store upgrades itself in place, as the first thing its open does (MIGRATE-ON-BOOT §5,
`store-mysql/src/migrate.rs`). A current store costs one read of its native marker
(`busbar_v4_meta`) and nothing else. A marker from a newer busbar is refused (NEWER), an older
pre-release one is refused (UNSUPPORTED), and an unreadable one is refused (UNKNOWN).

Without a marker the store reads its database once and takes one arm:

- **fresh** (an empty database): the 1.5.5 stub goes in under `store_meta`, then the native tables
  and the marker.
- **migrate** (`store_meta.schema_version` 3, the eight v1.0.6 tables): under
  `GET_LOCK('busbar.migrate:<database hash>', 10)` it checks for live 1.5.5 connections (any other
  connection on the database, idle or not, under the same user; grant `PROCESS` to see other
  users), preflights the whole conversion read-only, asks core to admit any recoverable SigV4
  secrets, checks again, and in one atomic `RENAME TABLE` moves the eight tables to
  `busbar155_*` and puts the stub in as `store_meta`. One InnoDB transaction then writes the R0
  rows under the import namespace, verifies them both ways against `busbar155_*`, and writes the
  marker.
- **resume** / **fresh-resume**: a run stopped after its RENAME finishes from there on the next
  start. A run stopped before it starts again. Either way the result is the same.

A schema below 3 is refused: start busbar 1.5.5 once on the database, stop it, then start 1.6.0.
Tables a 1.5.5 node recreates after the RENAME are quarantined as `busbar16_orphan_<t>_<ts>`. If
one holds a row, every start is refused until you reconcile it and drop it.

The stub (`store_meta` with the CHECK `busbar_migrated_to_1_6`) makes 1.5.5's own open fail
before it writes anything. The server must enforce CHECK constraints (MySQL 8.0.16+, MariaDB
10.2.1+).

**Rollback to 1.5.5.** Stop every 1.6.0 node, then, in this order:

```sql
DROP TABLE busbar_v4_meta;          -- the native marker first, or the store is served as current
DROP TABLE busbar_v4_records, busbar_v4_slots;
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

Configured under the `mysql` module name. Every settings refusal starts
`invalid mysql plugin config: `.

| setting | type | default | meaning |
|---|---|---|---|
| `url` | string | none (required) | `mysql://user:pass@host:3306/db`, or `socket=` for a unix socket; accepts `{env:}`/`{file:}` references |

`input_budget` (integer, optional, default 67108864) is the most request bytes one call accepts. `open` accepts a 1.5.5 bag too: every key other than `url` is dropped with one report line naming it, `input_budget` is added, and the converted bag is stated back to core (`settled`); a bag that is already current settles to nothing. A settings value that is not a JSON object, or a `url` that is not a string, is refused as config naming the field or JSON type, without quoting its value. A server that cannot be reached fails the open (FAILED, unavailable).

URL parameters honoured: `user`, `host`, `port`, `socket`, `db_name`, `enable_cleartext_plugin`, `server_public_key_sha256`, `ssl-mode` (`REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY`, `DISABLED`; absent = verified TLS), `max_allowed_packet`. The password goes in userinfo (percent-encoded).

URL parameters REFUSED (never silently ignored), each naming the parameter as "is not supported":
`pool_min`, `pool_max` (the host's connector owns the pool), `prefer_socket`,
`reset_connection`, `check_health`, `tcp_keepalive_time_ms`, `tcp_keepalive_probe_interval_secs`,
`tcp_keepalive_probe_count`, `tcp_user_timeout_ms`, `tcp_connect_timeout_ms`, `stmt_cache_size`, `compress`, `secure_auth=false`, and every TLS parameter
other than `ssl-mode` (`ssl`, `tls*`, `require_ssl`, `verify_ca`, `verify_identity`, ...): TLS is set with `ssl-mode` alone.
A URL error never echoes the password; a database stamped with a newer schema than this build is
refused at open.

## Build

```bash
cargo build --release -p busbar-store-mysql-plugin
```

## Tests

```
docker run -d -p 3306:3306 \
  -e MYSQL_ROOT_PASSWORD=busbar -e MYSQL_USER=busbar -e MYSQL_PASSWORD=busbar \
  -e MYSQL_DATABASE=busbar_test mysql:8
BUSBAR_TEST_MYSQL_URL=mysql://busbar:busbar@127.0.0.1:3306/busbar_test cargo test
```

The tests read the server from `BUSBAR_TEST_MYSQL_URL`. Policy: locally, with the variable unset,
most tests skip cleanly; in CI (`CI` set) an unset variable FAILS the run, and the trust-state cases
(MCP demotions and the single-use token ledger, in-crate and over the plugin ABI) fail even locally,
because their unimplemented form is silently green. CI always sets the URL via the `mysql:8` service
container in the shared `plugin-ci.yml` workflow. The migration tests also need the server's `root`
account (`BUSBAR_TEST_MYSQL_ROOT_PASSWORD`, default `busbar`).

### Status

Built on the MIN-3 SDK (`busbar-plugin-abi`): the store kind's neutral `read`, `scan`, `commit`, `clock` and `info` primitives (ABI-MIN3-INTERFACE §8.1, STORE-TRANSACTIONS §2.5 M1). MariaDB compatibility is
validated by schema/query design (standard SQL, no MySQL-8-only syntax used) but not yet exercised
against a live MariaDB container in this repo's test suite — flagged as a follow-up, not a
guarantee. MySQL 8 is the fully tested target.

## License

Apache-2.0. See [LICENSE](LICENSE).

Replay-token expiry uses the shared database server's Unix clock. `expires_at` remains an
absolute Unix-seconds deadline; the caller clock argument does not expire or reclaim tokens.
An expired presentation returns false before mutation, equality with the sampled server second
remains live, and duplicate presentations preserve the winner's expiry. For reserved kind `ticket`, `plane_token_live` checks a persisted Terminal record with an
exact matching expiry against that same database clock without spending it. Missing, pruned,
expired or mismatched receipts return false. Other kinds keep their Active/caller-clock contract. Clock read failures propagate as errors.

Built-in `ticket` records store their absolute expiry in `ts`. Their retention cutoff is
capped at the database clock, preserving still-live receipts even when a caller requests
a future cutoff. Equal deadlines are retained; other record kinds keep their existing rules.

## Differences from 1.5.5

Host-owned pool and socket options listed above are now explicitly refused instead of being
silently ineffective. Invalid packet-size settings and compression levels outside 0–9 are
refused. Incoming results are bounded to 1,000,000 rows and 256 MiB of row payload per statement,
64 result sets, and 1024 consecutive progress packets. Without an explicit packet-size setting,
the server's advertised packet size is capped at 64 MiB. Exceeding these bounds discards the
connection instead of permitting unbounded allocation. A pre-Unix-epoch system clock is an
error rather than a zero timestamp. Transient credential parameter and packet copies are wiped.
