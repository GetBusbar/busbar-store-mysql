// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-09 (STORE-OSS-TESTS): the README's refusals, each pinned with no server. The posture `open` judges
//! (strict `sql_mode`, `innodb_flush_log_at_trx_commit=1`, `sync_binlog=1` and a binlog format other than
//! `STATEMENT` when the binary log is on), the CHECK probe's verdict (a server that accepts the probe row does not
//! enforce CHECK and cannot hold the 1.5.5 stub), and every host-owned or TLS URL parameter the README lists as
//! refused (never silently ignored), each with its fixed CONFIG text and never the password.

use crate::opts::Opts;
use crate::schema::judge_posture;
use crate::wire::{Error, MySqlError};
use busbar_plugin_sdk::fail::refused;

const STRICT: &str = "ONLY_FULL_GROUP_BY,STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION";

fn config_refusal(verdict: crate::wire::Result<()>) -> String {
    match verdict {
        Err(Error::Verdict(fail)) => {
            assert_eq!(fail.code(), refused::R_CONFIG, "{}", fail.text());
            fail.text().to_owned()
        }
        Err(other) => panic!("not a CONFIG verdict: {other}"),
        Ok(()) => panic!("the posture was admitted"),
    }
}

#[test]
fn a_durable_strict_posture_opens_with_the_binary_log_on_or_off() {
    for (binlog, sync, format) in [
        (1, 1, Some("ROW")),
        (1, 1, Some("MIXED")),
        (1, 1, Some("row")),
        (1, 1, None),
        (0, 0, Some("STATEMENT")),
        (0, 100, None),
    ] {
        assert!(
            judge_posture(STRICT, 1, binlog, sync, format).is_ok(),
            "binlog {binlog} sync {sync} format {format:?}"
        );
    }
    assert!(judge_posture("STRICT_ALL_TABLES", 1, 0, 0, None).is_ok());
}

#[test]
fn a_session_that_is_not_strict_is_refused_as_config() {
    for mode in [
        "",
        "NO_ENGINE_SUBSTITUTION",
        "STRICT_TRANS_TABLES",
        "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES",
        "strict_all_tables",
        "STRICT_ALL_TABLES_X",
    ] {
        let text = config_refusal(judge_posture(mode, 1, 0, 0, None));
        assert!(text.contains("not in a strict sql_mode"), "{mode}: {text}");
    }
}

#[test]
fn a_redo_log_not_flushed_on_every_commit_is_refused_as_config() {
    for flush in [0, 2] {
        let text = config_refusal(judge_posture(STRICT, flush, 0, 0, None));
        assert!(
            text.contains("innodb_flush_log_at_trx_commit=1"),
            "{flush}: {text}"
        );
    }
}

#[test]
fn a_binary_log_not_synced_on_every_commit_is_refused_as_config() {
    for sync in [0, 2, 1000] {
        let text = config_refusal(judge_posture(STRICT, 1, 1, sync, Some("ROW")));
        assert!(text.contains("set sync_binlog=1"), "{sync}: {text}");
    }
}

#[test]
fn statement_binlog_format_is_refused_as_config_only_with_the_binary_log_on() {
    for format in ["STATEMENT", "statement", "Statement"] {
        let text = config_refusal(judge_posture(STRICT, 1, 1, 1, Some(format)));
        assert!(
            text.contains("binlog_format=STATEMENT") && text.contains("use ROW or MIXED"),
            "{format}: {text}"
        );
    }
}

#[test]
fn open_runs_the_judged_posture_on_the_session_it_read() {
    let schema = include_str!("../schema.rs");
    let posture = &schema[schema.find("pub(crate) async fn posture").expect("posture")..];
    let posture = &posture[..posture.find("\n}\n").expect("its end")];
    assert!(
        posture.contains("packet_floor(packet)?")
            && posture.contains("judge_posture(&mode, flush, binlog, sync, format.as_deref())"),
        "{posture}"
    );
}

fn server_error(code: u16) -> Error {
    Error::MySql(MySqlError {
        state: *b"HY000",
        message: "the probe",
        code,
    })
}

#[test]
fn the_check_probe_refused_as_a_check_violation_means_check_is_enforced() {
    // ER_CHECK_CONSTRAINT_VIOLATED (MySQL 8.0.16+), ER_CONSTRAINT_FAILED (MariaDB).
    for code in [3819, 4025] {
        assert_eq!(
            crate::migrate::check_enforced(Err(server_error(code))),
            Ok(true),
            "{code}"
        );
    }
}

#[test]
fn a_check_probe_the_server_accepts_is_a_server_that_does_not_enforce_check() {
    assert_eq!(crate::migrate::check_enforced(Ok(())), Ok(false));
    let text = crate::migrate::NO_CHECK_ENFORCEMENT;
    assert!(
        text.starts_with("CONFIG: this server does not enforce CHECK constraints")
            && text.contains("MySQL 8.0.16+"),
        "{text}"
    );
    // The stub answers that refusal when the probe is accepted, and drops the stub the probe got into (the server
    // stored it without its CHECK, and `CREATE TABLE IF NOT EXISTS` would keep it past a server upgrade) instead of
    // leaving it behind.
    let migrate = include_str!("../migrate.rs");
    let stub = &migrate[migrate.find("async fn stub(").expect("stub")..];
    let stub = &stub[..stub.find("\n}\n").expect("its end")];
    assert!(
        stub.contains("check_enforced(")
            && stub.contains("c.query_drop(DROP_STUB)")
            && stub.contains("Err(NO_CHECK_ENFORCEMENT.into())"),
        "{stub}"
    );
    assert_eq!(
        crate::migrate::DROP_STUB,
        "DROP TABLE IF EXISTS busbar16_poison"
    );
}

/// A missing grant or database in the data step is the operator's to fix: refused (CONFIG) in fixed words that name
/// only the server error code, never the resumable FAILED unavailable a transient server error is.
#[test]
fn a_missing_grant_or_database_is_refused_never_reported_as_resumable() {
    use busbar_plugin_sdk::fail::failed;
    for code in [1044, 1045, 1142, 1143, 1227] {
        let text = crate::migrate::lost(server_error(code));
        assert!(text.starts_with("PERMISSION: "), "{text}");
        assert!(
            text.contains(&format!("server error {code}")) && !text.contains("resumes"),
            "{text}"
        );
        assert_eq!(crate::migrate::fail_of(text).code(), refused::R_CONFIG);
    }
    let text = crate::migrate::lost(server_error(1046));
    assert!(
        text.starts_with("CONFIG: ") && !text.contains("resumes"),
        "{text}"
    );
    assert_eq!(crate::migrate::fail_of(text).code(), refused::R_CONFIG);
    let transient = crate::migrate::lost(server_error(1213));
    assert!(transient.contains("resumes"), "{transient}");
    assert_eq!(
        crate::migrate::fail_of(transient).code(),
        failed::F_UNAVAILABLE
    );
}

/// `PROCESS` held only through a role passes the migration gate: the effective-privilege probe the server answers
/// decides, a probe refused for the privilege (1227) is the fixed PERMISSION refusal, and any other probe failure is
/// the connection's.
#[test]
fn process_held_through_a_role_passes_and_only_a_privilege_refusal_is_refused() {
    assert_eq!(crate::migrate::process_effective(Ok(())), Ok(()));
    assert_eq!(
        crate::migrate::process_effective(Err(server_error(1227))),
        Err(crate::migrate::NO_PROCESS_PRIVILEGE.to_owned())
    );
    let lost = crate::migrate::process_effective(Err(Error::Io("eof"))).unwrap_err();
    assert!(lost.contains("lost its server connection"), "{lost}");
    // A role-granted PROCESS is not in the direct grant lines: the probe, not the parse, answers for it.
    assert!(!crate::migrate::grants_include_process(&[
        "GRANT USAGE ON *.* TO `busbar`@`%`".to_owned(),
        "GRANT `r_proc`@`%` TO `busbar`@`%`".to_owned(),
    ]));
}

#[test]
fn any_other_probe_error_is_the_connections_and_never_reads_as_enforced() {
    for code in [1062, 1146, 1064, 3820] {
        let verdict = crate::migrate::check_enforced(Err(server_error(code)));
        let text = verdict.expect_err("not a CHECK verdict");
        assert!(text.contains(&format!("server error {code}")), "{text}");
    }
    assert!(crate::migrate::check_enforced(Err(Error::Io("eof"))).is_err());
}

/// The README's list: host-owned pool and socket options, `compress`, `secure_auth=false` and every TLS parameter
/// other than `ssl-mode`. Each is refused with its fixed CONFIG text; with a password in the URL every refusal is
/// the one withheld text, so the password (or a name that could be its tail) is never quoted.
#[test]
fn every_host_owned_and_tls_url_parameter_is_refused_never_ignored() {
    let host_owned = [
        "pool_min=1",
        "pool_max=8",
        "prefer_socket=true",
        "reset_connection=false",
        "check_health=false",
        "tcp_keepalive_time_ms=1000",
        "tcp_keepalive_probe_interval_secs=5",
        "tcp_keepalive_probe_count=3",
        "tcp_user_timeout_ms=1000",
        "tcp_connect_timeout_ms=1000",
        "stmt_cache_size=0",
    ];
    for parameter in host_owned {
        let e = Opts::parse(&format!("mysql://u@db.internal/app?{parameter}"))
            .expect_err(parameter)
            .to_string();
        assert!(
            e.contains("belongs to the connection the host's connector owns"),
            "{parameter}: {e}"
        );
    }
    for parameter in ["compress=true", "compress=0", "compress=1"] {
        let e = Opts::parse(&format!("mysql://u@db.internal/app?{parameter}"))
            .expect_err(parameter)
            .to_string();
        assert!(e.contains("compress is not supported"), "{parameter}: {e}");
    }
    let e = Opts::parse("mysql://u@db.internal/app?secure_auth=false")
        .expect_err("secure_auth=false")
        .to_string();
    assert!(e.contains("secure_auth=false is not supported"), "{e}");
    for parameter in [
        "ssl=true",
        "ssl_ca=/ca.pem",
        "sslcert=/c.pem",
        "tls=true",
        "tls_version=1.3",
        "require_ssl=true",
        "verify_ca=true",
        "verify_identity=true",
    ] {
        let e = Opts::parse(&format!("mysql://u@db.internal/app?{parameter}"))
            .expect_err(parameter)
            .to_string();
        assert!(
            e.contains("TLS is chosen only by ssl-mode"),
            "{parameter}: {e}"
        );
    }
    // With a password, each of them is the one withheld text.
    for parameter in
        host_owned
            .iter()
            .chain(&["compress=true", "secure_auth=false", "tls_version=1.3"])
    {
        let e = Opts::parse(&format!("mysql://u:zq9-secret@db.internal/app?{parameter}"))
            .expect_err(parameter)
            .to_string();
        assert_eq!(e, crate::opts::WITHHELD, "{parameter}");
        assert!(!e.contains("zq9-secret"));
    }
}
