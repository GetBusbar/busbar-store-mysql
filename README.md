# busbar-store-mysql

The MySQL/MariaDB backend for Busbar's durable governance store, packaged as a `kind: store` plugin. It is not linked into the default Busbar 1.6.0 binary. Busbar loads it as a signed drop-in plugin archive, and `store.module: mysql` selects it. A fleet of Busbar nodes then shares virtual keys, budgets and usage.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `store` | `mysql` | `busbar-store-mysql-plugin` (logic: `busbar-store-mysql`) | 1.6.0 (signed drop-in plugin) | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

The plugin uses the common SQL subset of MySQL 8.0.16+, MariaDB and Aurora MySQL 3.x. One plugin speaks the MySQL client protocol to all three, so there are no separate builds per server.

- **Qualified servers:** The live tests and the store kind conformance suite run against MySQL 8 and MariaDB 11.4 (LTS). Aurora MySQL is designed to be compatible but is not tested. Other server versions use the same SQL subset but are not tested either.
- **Fleet sharing:** Point several Busbar nodes at one MySQL/MariaDB server and they share every record that core commits through the store kind.
- **Driver only:** The store runs the store kind's neutral `read`, `scan`, `commit`, `clock` and `info` primitives. It never decodes a record. Core owns what a record means, its retention and its money.
- **Wire client:** The plugin has its own sans-IO MySQL/MariaDB wire codec with no crypto dependencies. It runs over the connections the host provides. The host supplies the SHA-1 and SHA-256 scrambles and the RSA step.
- **Shared clock:** `clock` is the database server's clock. Every node in a fleet reads the same authoritative time, and a commit's time guard is checked against that clock inside the commit.
- **Native format:** This build writes native store format **3**, recorded in the marker table `busbar_v4_meta`.

### Data model

The store keeps four native tables (`store-mysql/src/schema.rs`):

| Table | Contents |
|---|---|
| `busbar_v4_meta` | One row: the marker. It records the dataset's identity (dataset, atomic domain, clock authority), its physical version and its durability. It is written last, in the transaction that completes the data step. |
| `busbar_v4_records` | The records. The host's SHA-256 hashes each record's address (namespace and key) into a fixed-size primary key. The raw key and the value are stored next to it as `LONGBLOB`, byte for byte. Every point operation compares the stored raw key with the address, so a hash collision is refused, never served. |
| `busbar_v4_slots` | One row per (writer, slot): the slot's last evaluated sequence, its candidate fingerprint, verdict and observation. A lower sequence returns STALE. An equal sequence replays the recorded verdict. |
| `busbar_v4_locks` | One row per namespace: the lock that its readers take shared and its writers take exclusive. |

- **Isolation:** Point reads and commits run under READ COMMITTED. Scans use a read-only REPEATABLE READ snapshot.
- **Byte-exact comparison:** Every binary column is `BINARY`, `VARBINARY` or `LONGBLOB`. MySQL's default collation is case-insensitive, and its `_bin` collations are PAD SPACE. Either one would let two different keys compare as equal.

### Server requirements

- **Server version:** MySQL **>= 8.0.16**, MariaDB, or Aurora MySQL 3.x. Older MySQL 8.x releases and Aurora MySQL 2.x parse `CHECK` constraints but do not enforce them. The upgrade and the fresh create both test for real enforcement and refuse to continue without it.
- **`sql_mode`:** The store adds `STRICT_ALL_TABLES` to the session of every connection it opens, and keeps the operator's other modes. A truncating write therefore fails with an error instead of silently corrupting data, whatever the server default is. The boot check confirms that the session is strict and refuses to start if it is not. You do not need to set strict mode server-wide.
- **Durable commits:** Every open checks for `innodb_flush_log_at_trx_commit=1`. With the binary log on, it also checks for `sync_binlog=1` and a `binlog_format` other than `STATEMENT`, because InnoDB refuses statement logging under READ COMMITTED. If any check fails, the open is refused (CONFIG).
- **`max_allowed_packet`:** At least **33554664** bytes; see [Server packet size](#server-packet-size).
- **`CHECK` enforcement:** Required for the 1.5.5 upgrade stub (MySQL 8.0.16+, MariaDB 10.2.1+).

### Network security

By default the connection uses TLS, verified through Busbar.

- **Default TLS:** With no `ssl-mode`, or with `ssl-mode=REQUIRED`, `VERIFY_CA` or `VERIFY_IDENTITY`, the store requests TLS in band (SSLRequest) from every host, loopback included.
- **Server verification:** Busbar's connector secures the connection and verifies the server against Busbar's trust store (`advanced.tls`). Use `advanced.tls.trust_anchors` for a private CA, or pin the server's key under `advanced.tls.destinations` with `verify: pin`.
- **Server without TLS:** The connect fails (BUSBAR-3142), and the error prints the setting that would accept plaintext. Nothing is sent in clear first, including the login.
- **`ssl-mode=DISABLED`:** Plaintext, decided by Busbar's host. Busbar 1.6.0 accepts it only with the instance's explicit `insecure_transport: { accept: plaintext, reason: "..." }`. Core's transport verdict judges this store's connections, so the store has no plaintext rule of its own. `check` reports the one endpoint it will open and whether it requests TLS in band.
- **`ssl-mode=PREFERRED`:** Refused as opportunistic (BUSBAR-3142).
- **Unix socket (`socket=`):** Carries no TLS, so it is plaintext. A verifying `ssl-mode` on a socket is refused.
- **Credential handling:** The URL arrives from core already resolved, because `url` is a reference position. Its password is held only in a buffer that is wiped when dropped.
- **`caching_sha2_password`:** Over TLS or a socket, full authentication sends the password as is.
  - Full authentication over plaintext TCP requires `server_public_key_sha256=<64 hex digits>`, the SHA-256 of the DER of the server's public key. A mismatched key is refused before the encrypted response is sent.
  - A `socket=` URL chosen by the operator allows full authentication over that local connection.
- **Other authentication plugins:**
  - `mysql_native_password` and fast `caching_sha2_password` authentication keep their scramble responses.
  - `mysql_clear_password` needs the explicit `enable_cleartext_plugin=true` and works only over TLS or a socket.
  - `mysql_old_password` is not supported: `secure_auth=false` is refused.

## Configuration (Busbar 1.6.0)

Enable plugin loading and select the store under the `mysql` module name:

```yaml
plugins:
  enabled: true
  dir: plugins
  fetch:
    # Bootstrap pin for the signed busbar-store-mysql release archive placed in plugins/.
    - url: "https://github.com/GetBusbar/busbar-store-mysql/releases/download/v1.6.0/<archive>.tar.gz"
      sha256: "<64-hex SHA-256 of the complete .tar.gz archive>"

store:
  module: mysql
  private_reach: ["tcp://mysql.internal:3306"]   # a private database: its exact host:port
  settings:
    url: "mysql://user:pass@mysql.internal:3306/busbar"
    input_budget: 67108864
```

### Installing the plugin

1. **Place the archive.** Busbar discovers intact `.tar.gz` plugin archives in `plugins.dir`. Put the signed release archive there exactly as published: do not unpack it, and do not copy only the shared library out of it.
2. **Pin the archive.** A drop-in store selected in the base config needs a matching `plugins.fetch[].sha256` entry: the SHA-256 of the complete archive. Whenever the bootstrap artifact changes, update that pin in the same change. This includes upgrades, rollbacks and local rebuilds.
3. **Package local builds.** A locally built `.so`, `.dylib` or `.dll` is not loaded on its own. Package it into a plugin archive and admit it under the configured trust policy. Release archives are signed by the keys in [`release/allowed_signers`](release/allowed_signers).

See the [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) for the archive layout, `plugins.fetch` and trust policy.

### Private reach

A database on a private, loopback or cluster address (the usual case) is reached only through the store's `private_reach`. List its exact `tcp://host:port` there. `private_reach` is a core key next to `module`, never inside `settings`. Without it, the open is refused with BUSBAR-5051.

### Settings

Every settings refusal is a CONFIG refusal (`R_CONFIG`) in fixed wording that never quotes a value. A refusal about a field names the field. The JSON Schema for the bag is [`store-mysql/src/settings.schema.json`](store-mysql/src/settings.schema.json).

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `url` | string | none (required) | `mysql://user:pass@host:3306/db`, or `socket=` for a Unix socket. Accepts `{env:}` and `{file:}` references. A private or loopback host also needs `private_reach`. |
| `input_budget` | integer | `67108864` (64 MiB) | The most request bytes one call accepts. Must be at least the store's `max_out` (`16777216`, 16 MiB). |

**`input_budget`:** Core sizes one commit up to `max_out`. `open` and `check` therefore refuse a smaller budget as CONFIG, naming both numbers, and the settings schema states that minimum for a current bag.

**Other refusals:**
- A settings value that is not a JSON object, or a `url` that is not a string, is refused as CONFIG, naming the field or JSON type but not quoting the value.
- A server that cannot be reached fails the open (FAILED, unavailable).
- A database stamped with a newer schema than this build is refused at open.

**Legacy (1.5.5) settings.** `open` and `check` accept the current bag (`{"url": ..., "input_budget": N}`) and a 1.5.5 bag, which read only `url`. The settle step works as follows:

- **Unknown keys:** Every key other than `url` and `input_budget` is dropped, with one report line naming the key, never its value.
- **Missing budget:** An absent `input_budget` is added as `67108864`, with its report line.
- **Valid budget:** A supplied `input_budget` at or above `max_out` is kept, even when unknown keys are removed from the same bag.
- **Positive budget below `max_out`:** Replaced with `67108864` only when the bag also contains an unknown key, which marks it as a 1.5.5 bag. A bag that holds only `url` and a below-floor budget is refused.
- **Zero or malformed budget:** A zero, negative, fractional or non-numeric `input_budget` is refused before any conversion.
- **Result:** The converted bag is reported back to core (`settled`). A bag that is already current settles to nothing, so opening the returned bag again changes nothing.

### URL parameters

**Honoured:**
- `user`, `host`, `port`, `socket`, `db_name`
- `enable_cleartext_plugin`, `server_public_key_sha256`
- `ssl-mode`: `REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY` or `DISABLED`. Absent means verified TLS.
- `max_allowed_packet`

Put the password in the userinfo, percent-encoded.

**Client packet limit.** An explicit `max_allowed_packet` in the URL also limits each outgoing command, including its command byte. Commit checks every fully rendered statement against that limit before it begins a transaction or writes namespace locks, slots, generations or records. A proven violation returns a typed capacity error with a read-only authoritative clock observation. Without an explicit setting, no client limit is inferred from the handshake default. Packet errors from the server itself stay unknown, because the server's raw `max_allowed_packet` setting does not establish its exact receive-buffer limit.

**Refused (never silently ignored):**
- `pool_min`, `pool_max` (the host's connector owns the pool)
- `prefer_socket`, `reset_connection`, `check_health`
- `tcp_keepalive_time_ms`, `tcp_keepalive_probe_interval_secs`, `tcp_keepalive_probe_count`, `tcp_user_timeout_ms`, `tcp_connect_timeout_ms`
- `stmt_cache_size`, `compress`, `secure_auth=false`
- Every TLS parameter other than `ssl-mode` (`ssl`, `tls*`, `require_ssl`, `verify_ca`, `verify_identity`, ...). TLS is set with `ssl-mode` alone.

Each refusal has a fixed CONFIG text that does not name the parameter, because a parameter name can be the tail of an unencoded password. When the URL contains a password, parsing errors and unknown-parameter refusals return one withheld text. Fixed policy and range errors still return their fixed message, without quoting the URL. These are: `ssl-mode=PREFERRED`, the `max_allowed_packet` range, `socket=` with TLS, a non-`mysql://` scheme, and a missing host. A URL error never echoes the password.

### Server packet size

Busbar 1.6.0 refuses to open (CONFIG, naming the server's value and the minimum) on a server whose `max_allowed_packet` is below **33554664** bytes.

Core sizes one commit up to the store's `max_out` (16777216 bytes). The store sends a commit as SQL text, with every stored byte written as two hex digits. The largest packet one commit sends is therefore `1 + 231 + 2 × 16777216 = 33554664`. That is the command byte, the `INSERT` statement with its fixed-width namespace and hash, and the hex-encoded key and value (`engine::commit_packet_floor`).

The server rounds the setting down to a multiple of 1024, so the smallest setting that opens is `33555456`. `32M` (33554432) is still refused.

| Server | Default `max_allowed_packet` | Below the minimum? | Source |
|---|---|---|---|
| MySQL 5.7 | 4194304 (4 MiB) | yes (1.6.0 also needs MySQL 8.0.16+) | MySQL 8.0 manual, "Changes in MySQL 8.0", Server Defaults: changed from 4194304 (4M) to 67108864 (64M) |
| MySQL 8.0 | 67108864 (64 MiB) | no | MySQL 8.0 manual, Server System Variables, `max_allowed_packet`; "Packet Too Large": "The server's default max_allowed_packet value is 64MB" |
| MariaDB | 16777216 (16 MiB) | yes | MariaDB Server docs, Server System Variables, `max_allowed_packet` (one default, no per-release history; check older releases with the query below) |

Check the running value with `SELECT @@GLOBAL.max_allowed_packet;`.

Raise it in two places: in the option file, and on the running server. The session value is read-only and is copied from the global value when a connection starts, so reconnect after `SET GLOBAL`.

```ini
[mysqld]
max_allowed_packet=64M
```

```sql
SET GLOBAL max_allowed_packet = 67108864;
```

On a managed service, set `max_allowed_packet` in the instance's parameter group or flags.

## Upgrading from Busbar 1.5.5

Before upgrading:

1. **Drain and stop** the older store processes. The marker and newer-format checks refuse incompatible opens, but they cannot stop processes that are already open, or older binaries that lack those checks.
2. **Ensure the migrating account holds the required privileges:**
   - On the store's database: `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `INDEX`, `LOCK TABLES`.
   - Global `PROCESS` (`GRANT PROCESS ON *.*`), directly or through an active role. Migration and resume are refused (`PERMISSION`) without it, because `information_schema.PROCESSLIST` otherwise hides other accounts' live 1.5.5 sessions.
3. **Update the archive pin:** Reopen all nodes with this build and update `plugins.fetch[].sha256` to the 1.6.0 archive.

### How the store upgrades itself

The store upgrades itself in place, as the first step of its open (`store-mysql/src/migrate.rs`).

**With a marker:** On a current store, the migration step reads the native marker (`busbar_v4_meta`) and checks the database catalog for any recreated 1.5.5 tables or leftover `busbar16_orphan_*` tables, quarantining them on every open. If recreated 1.5.5 tables are found while `store_meta` is no longer the 1.6 stub, open refuses without changing anything (rolled back with the marker left in place). Open also checks the server settings and the native schema.

- A marker from a newer Busbar is refused (NEWER).
- An older pre-release marker is refused (UNSUPPORTED).
- An unreadable marker is refused (UNKNOWN).

**Without a marker:** The store reads its database once and takes one of these paths:

- **fresh** (an empty database): Creates the 1.5.5 stub as `store_meta`, then the native tables and the marker.
- **migrate** (`store_meta.schema_version` 3, the eight v1.0.6 tables): Holds `GET_LOCK('busbar.migrate:<database hash>', 10)` for the whole run.
  1. Verifies that the account holds global `PROCESS` (directly or through an active role) and checks for live 1.5.5 connections: any other connection on the database, idle or not.
  2. Preflights the whole conversion read-only.
  3. Asks core to admit any recoverable credential secrets.
  4. Checks for live connections again.
  5. In one atomic `RENAME TABLE`, moves the eight tables to `busbar155_*` and creates the stub as `store_meta`.
  6. In one InnoDB transaction, copies credential, sequence, denylist and audit rows into their fixed record layouts. API keys, usage windows and metering are copied as opaque rows, with a header naming each table's columns and primary-key width.
  7. Verifies the import against the saved source tables before writing the marker.

  The saved tables, including `busbar155_store_meta`, stay in place for rollback.
- **resume** / **fresh-resume:** A run that stopped after its `RENAME` finishes from that point on the next start. A run that stopped before the `RENAME` starts over. Either way, the result is the same.

A schema below 3 is refused. Start Busbar 1.5.5 once on the database, stop it, then start 1.6.0.

### Quarantined tables

On every open—during migration, resume, a fresh create, and after the native marker is committed—the store checks for tables that a 1.5.5 node recreated after the `RENAME`. It quarantines them as `busbar16_orphan_<t>_<ts>`.

If a quarantined table holds any row other than the seed rows, the step stops until you drop that table:
- **During migration or resume (before the marker is written):** First copy the rows you want to keep into `busbar155_<t>`, the saved table the migration imports from.
- **After a fresh create:** Nothing is imported, so export the rows instead.
- **On an already-current store (after the marker is written):** Nothing imports from `busbar155_*` after the marker is written, so export the rows and re-create them through 1.6.0 instead.

**MariaDB only.** A recreated table can happen only on MariaDB. MySQL 8 names `CHECK` constraints per database, and the renamed `busbar155_*` tables keep theirs. A 1.5.5 node that tries to recreate its tables after the upgrade therefore fails with `ERROR 3822 (HY000): Duplicate check constraint name 'ck_seq_singleton'` and creates nothing. That error comes from the 1.5.5 node, not from 1.6.0. It means the database is already upgraded: stop every 1.5.5 node, or roll back as described below.

The stub is `store_meta` with the `CHECK` constraint `busbar_migrated_to_1_6`. It makes 1.5.5's own open fail before 1.5.5 writes anything. The server must enforce `CHECK` constraints (MySQL 8.0.16+, MariaDB 10.2.1+).

### Rollback to 1.5.5

Rollback applies only to a database that 1.6.0 **migrated** from 1.5.5. A database that 1.6.0 created fresh has no saved 1.5.5 tables. Running the recipe on such a database destroys the native data and then fails.

1. Stop every 1.6.0 node.
2. Confirm that all eight saved tables exist **before the first `DROP`**:

   ```sql
   SELECT COUNT(*) FROM information_schema.TABLES
   WHERE TABLE_SCHEMA = DATABASE()
     AND TABLE_NAME IN ('busbar155_store_meta', 'busbar155_store_sequence', 'busbar155_api_keys',
       'busbar155_credentials', 'busbar155_usage_windows', 'busbar155_usage_metering',
       'busbar155_audit_log', 'busbar155_denylist');
   -- must return 8; otherwise do not continue
   ```

3. Run these statements in this order:

   ```sql
   DROP TABLE busbar_v4_meta;          -- the native marker first, or 1.6.0 refuses (rolled back with marker left in place)
   DROP TABLE busbar_v4_records, busbar_v4_slots, busbar_v4_locks;
   DROP TABLE store_meta;              -- the stub
   RENAME TABLE busbar155_store_meta TO store_meta, busbar155_store_sequence TO store_sequence,
     busbar155_api_keys TO api_keys, busbar155_credentials TO credentials,
     busbar155_usage_windows TO usage_windows, busbar155_usage_metering TO usage_metering,
     busbar155_audit_log TO audit_log, busbar155_denylist TO denylist;
   ```

4. Point the bootstrap config back at the 1.5.5 artifact, including its `plugins.fetch[].sha256` pin.

Writes made under 1.6.0 are not carried back. The next 1.6.0 start migrates the database again.

**If the marker is not dropped first, 1.6.0 sees 1.5.5 tables alongside the marker while `store_meta` is no longer the 1.6 stub and refuses to open without changing anything.**

<details><summary>Differences from Busbar 1.5.5</summary>

- **Refused URL parameters:** The host-owned pool and socket options listed under [URL parameters](#url-parameters) are now refused instead of being silently ignored.
- **Packet size and compression:** Invalid packet-size settings and `compress` (at any level) are refused.
- **Result limits:** Each statement may return at most 1,000,000 rows and 256 MiB of row payload, in one result set, plus a limited run of MariaDB progress packets.
- **Memory limits:** The client also limits column metadata, and the estimated storage for retained rows, to 256 MiB per statement. Exceeding any of these limits discards the connection instead of allowing unbounded allocation.
- **Handshake packet size:** Without an explicit packet-size setting, the client advertises 64 MiB in its handshake. That is not an observed server request limit.
- **Clock:** A system clock set before the Unix epoch is an error, not a zero timestamp.
- **Secret wiping:** Transient copies of credential parameters and packets are wiped.
- **Strict mode:** The store sets `STRICT_ALL_TABLES` on its own sessions, so server-wide strict mode is no longer required.
- **Authentication:** `mysql_old_password` is removed; `secure_auth=false` is refused.

</details>

## Versioning

- **Plugin crates:** `busbar-store-mysql` and `busbar-store-mysql-plugin` are both version `1.6.0`.
- **Compatibility:** Busbar 1.6.0, loaded as a signed drop-in `kind: store` plugin.
- **Build dependency:** The workspace builds against `busbar-plugin-sdk` `=1.6.0-rc.2`. This is a build-time SDK pin, separate from the Busbar release the plugin targets.
- **Native store format:** `3` (the marker in `busbar_v4_meta`).

## Building & Testing

The workspace has two crates:

| Crate | Type | Role |
|---|---|---|
| `busbar-store-mysql` | rlib | The logic and its plugin header (`PLUGIN`). |
| `busbar-store-mysql-plugin` | cdylib + rlib | Exports that header as `busbar_plugin`, only with `--features dropped-in`. |

Build the drop-in library:

```bash
cargo build --release --locked -p busbar-store-mysql-plugin --features dropped-in --lib
```

The output is a bare `.so`, `.dylib` or `.dll`. To load it, package it into a plugin archive and admit it under your trust policy (see [Installing the plugin](#installing-the-plugin)).

Run the tests:

```bash
cargo test --workspace --locked
```

### Live tests

- **Database:** The live tests need a dedicated MySQL or MariaDB instance.
- **`BUSBAR_TEST_MYSQL_URL`:** Must point at a literal loopback IP over TCP with `ssl-mode=DISABLED`, for example `mysql://busbar:busbar@127.0.0.1:3306/busbar?ssl-mode=DISABLED`. The live fixture connection (`plain_stream()`) needs plaintext. Use plaintext only on a local test database.
- **`BUSBAR_TEST_MYSQL_ROOT_PASSWORD`:** The root password (default `busbar`). The root account must be able to create sibling test databases and grant the store user access to them.
- **`BUSBAR_TEST_MYSQL_OBSERVER_URL` (optional):** The independent fixture driver creates and inspects test data over plaintext on a literal loopback IP. If you set a separate observer URL, it must set `ssl-mode=DISABLED` explicitly and reach the same instance, with access to the test databases.
- **Without a URL:** If `BUSBAR_TEST_MYSQL_URL` is unset, the live cases are skipped locally and fail when `CI` is set.
- **MariaDB:** Needs `max_allowed_packet` of at least `33555456`, because its 16 MiB default is below the open minimum (see [Server packet size](#server-packet-size)).
- **TLS:** Live TLS testing runs through the conformance suite ([`testing/conformance/cases.toml`](testing/conformance/cases.toml)), using `BUSBAR_TEST_SERVICE_CA_PEM`.

The same tests are qualified against MySQL 8 and MariaDB 11.4, by pointing `BUSBAR_TEST_MYSQL_URL` at each server in turn.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
