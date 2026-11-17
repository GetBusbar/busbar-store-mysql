# Test ledger: the MIN-3 port

The 1.5.x tests drove this plugin through the old loader dispatcher (`Frame`, `Plugin::call`, `load_dropped`,
`load_linked`), the Statement rendering, the contract's door macros, the kernel store kit and an in-process
TCP carrier. MIN-3 removes all of that surface; a test now reaches the plugin only through `busbar-plugin-test`
(rule 1b, no `unsafe`, R131 in `store-mysql-plugin/tests/abi_scan.rs`), or, for the store's own logic, through
the engine, the wire client or the data step directly. TEST-VALUE: each touched test was re-judged; the ones
dropped add nothing the generic suites or the new tests do not, and the reason is stated.

| Old test or file | Disposition |
|---|---|
| `store-mysql/src/v4/native_tests.rs` (slot, predicate, time, scan, range, generation, control-record cases against a live server through the old `Backend`) | the generic cases (replay / OPID_CONFLICT / STALE, slot bounds, fences, time guard before predicates, prestate predicates, put-then-delete, exact-length ranges, generation bump and conditions, G1 closure, scan order, cursor, stale and byte budget) are STORE-TRANSACTIONS §8 item 18 / C-STORE-COMMIT in `busbar-plugin-test`'s `suites::store`, which runs against any store; the engine's own pure cases are `engine::tests`. The control-record cases (`initialization_*`, `authority_*`, `closing_a_writer_*`, ...) are dropped with reason: the store no longer decodes, judges or proves any control record (§2.5 "the store decodes no record and knows no writer, epoch, closure or upgrade"); core fences with FENCE and PREDICATE records |
| `v4/bootstrap_native_tests.rs`, `v4/bootstrap.rs` tests (lifecycle: `bootstrap`, `connect_prepared`, anchor, admission marker) | dropped with reason: the lifecycle and the identity anchor are deleted with the door; there is no `bootstrap` method, and the dataset identity is the marker `open` reads or its data step writes |
| `mysqlwire_tests.rs`, `mysqlwire_auth_tests.rs`, `mysqlwire_tls_tests.rs`, `credentials/*_tests.rs` (the old client against scripted servers and sealed-credential recipes) | dropped with reason: they pinned `Wire`, the SDK chip's sealed packets, the statement cache, compression and the pipelined prepare, none of which exists. What the client still does is covered by `wire::tests` (framing, ERR/OK packets, the scramble algebra, PEM key) and the live witnesses; `opts::tests` keeps the URL cases (defaults, `ssl-mode`, PREFERRED text, socket, no refusal quotes the URL, the RSA pin); `sql::tests` pins the hex-literal rendering that replaced prepared statements. The TLS-in-band cases of S3-STORE-TLS become `Tls::Inband` + `starttls` in `Conn::open`/`secure`, declared by `check` (the endpoint) and exercised by the suites' undeclared-endpoint check |
| `source_interpretation*` and `legacy*` tests | already deleted on `mob/self-migrate` (the data step replaced them) |
| `src/migrate_tests.rs` (settings rule, marker verdict, live data-step witnesses) | kept: the live witnesses (19, 22, 33, 34, rg1-rg3, fresh arms, quarantine) run the data step over the new `Conn` with a test crypto (`src/tests/local_crypto.rs`) against `BUSBAR_TEST_MYSQL_V4_URL`; the marker verdict now reads `Facts` and states the `physical_version` 3 refusals; the lock-row table joins the fresh arm's table list. The two settings cases moved to `settings::tests` (the bag rule is no longer a `Migrate` impl: `open` settles the bag) |
| `src/tests/schema_fixtures.rs` | kept (frozen v1.0.6 schemas the data step upgrades) |
| `settings_schema_tests.rs`, `tests/settings_schema.rs` | `settings::tests::the_schema_accepts_every_bag_open_accepts`: the schema and `open` give one verdict, and the schema accepts every older bag `open` accepts (round 31). The Statement carrier test is dropped: there is no Statement, D_SCHEMA is one describe item the suites read |
| `tests/conformance.rs` (linked and dropped images, replay after unload) | `store-mysql-plugin/tests/conformance.rs`: `suites::migrate` over the bag (a bad bag is refused as config before any dial). The linked/dropped transcript equality and the store suite need a real-connection `Needs` from the facade (gap, see the handoff) |
| `tests/e2e.rs`, `tests/load_into_core.rs` | dropped with reason: the full boot on a live server moved to QA (GetBusbar/busbar #217) per TEST TIERS, and loading into core is the loader's admit suite (W1-L1) over any plugin |
| `tests/former_names.rs` | dropped with reason: the former names are C-ALIAS over the header (`plugin!(.., former_names: "mysql,busbar-store-mysql-plugin")`, IF §12.10 item 2) |
| `tests/kernel_startup_kit.rs` | dropped here, owed at W2-SW-STORE: the kernel's `store_kit` needs epoch rows (STORE-TRANSACTIONS §10 step 2), so it gates at that re-pin, not in this port |
| `tests/no_retention.rs`, `tests/reference_url.rs` | dropped with reason: they probed the old custody (the DSN never retained in plain memory; the reference field's rendering). Custody is now the host's: the `url` position is a `ref_path` (core resolves it and registers it for scrubbing, §12.7, §12.16), the plugin holds it in `Zeroizing` buffers, and no refusal quotes it (`opts::tests::a_refusal_never_quotes_the_url`, `settings::tests::a_bad_bag_is_refused_as_config_without_quoting_the_url`) |
| `tests/slots.rs` | dropped with reason: the slot cases are the generic C-STORE-COMMIT cases above |
| `benches/packet_codec.rs` | dropped with reason: it benchmarked the compressed packet codec, which is gone (`compress` is refused) |
| `tests-support/*` (the in-process TCP carrier, `mysql_io`, RSA key fixture) | dropped with reason: the carrier played the host's connector for the old loader; the Needs are the host's now |
| `store-mysql/declares.json` | untouched: inert in this repo (the stamp carries kind and ABI now) |

The twelve live migration cases keep their existing assertions. Their test-only connection uses
the shared `busbar_plugin_test::host_target::SocketSession`, including verified in-band TLS,
instead of the former plaintext TCP adapter that could not upgrade. Open, all data-step I/O,
connection drop and `SocketTargets::finish` run on one runtime. For a TLS URL, the fixture must
provide `BUSBAR_TEST_MYSQL_CA_FILE`, a readable PEM CA bundle, and a server certificate valid
for the URL's host. The URL must dial an explicit loopback socket address. Missing trust,
certificate failures and declined TLS fail the case; there is no plaintext retry. Source
adoption alone does not qualify these cases: the shared SDK pin and exact native CI run are
integration prerequisites.

Nothing here was run locally (no builds on the Mac); CI runs it.
