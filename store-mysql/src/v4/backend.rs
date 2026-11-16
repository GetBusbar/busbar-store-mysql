// SPDX-License-Identifier: Apache-2.0
use std::sync::{Arc, OnceLock};

use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::store::v4::backend::{Backend, CommitSlot, Committed};
use busbar_contract::abi::sdk::store::wire::{drive_kept, Body, Pool};
use busbar_contract::abi::sdk::store::{Op, Step};
use busbar_contract::persistence::*;
use busbar_contract::Secret;

use super::{native, schema};
use crate::mysqlwire::{Conn, Opts, UrlError};

busbar_contract::own_seal!(Own);
pub(super) type OwnSecret = Secret<Vec<u8>, Own>;

pub(super) const INIT: &[&str] = crate::mysqlwire::NATIVE_INIT;

/// A refusal in the Backend trait's words (it reports one as an owned String).
fn refused(text: &'static str) -> String {
    crate::cold::owned_text(text)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    url: crate::credentials::MysqlUrl,
    input_budget: usize,
}

pub(crate) struct MysqlV4 {
    pub(crate) opts: Arc<Opts>,
    pool: Arc<Pool>,
    own: Own,
    budget: usize,
    info: Arc<OnceLock<BackendInfo>>,
    bootstrap: super::bootstrap::Bootstrap,
    /// The host this instance was opened on: the data step's recoverable gate asks it.
    host: Option<Host<busbar_contract::plugin::markers::StoreKind>>,
}

macro_rules! on_conn {
    ($self:ident, $op:ident, $fail:expr, |$conn:ident| $body:expr) => {{
        let opts = $self.opts.clone();
        let pool = $self.pool.clone();
        let anchor = $self.bootstrap.anchor();
        drive_kept($op, &pool, move |wire| -> Body<_> {
            Box::pin(async move {
                let mut $conn =
                    match Conn::open_ahead(wire, &opts, 0, INIT, crate::mysqlwire::IDENTITY_QUERY)
                        .await
                    {
                        Ok(conn) => conn,
                        Err(_) => return Err($fail),
                    };
                if super::bootstrap::bind_anchor(&mut $conn, &anchor)
                    .await
                    .is_err()
                {
                    return Err($fail);
                }
                let result = $body;
                $conn.release(INIT).await;
                result
            })
        })
    }};
}

impl Backend for MysqlV4 {
    type Owner = Own;
    fn owner(&self) -> &Own {
        &self.own
    }
    fn input_budget(&self) -> usize {
        self.budget
    }
    fn validate(settings: &[u8]) -> Result<(), String> {
        Self::open(settings, &[], None).map(drop)
    }
    fn open(
        settings: &[u8],
        secrets: &[&[u8]],
        host: Option<Host<busbar_contract::plugin::markers::StoreKind>>,
    ) -> Result<Self, String> {
        let settings: Settings = busbar_contract::abi::sdk::cred::settings_lent(settings, secrets)
            .map_err(|_| refused("invalid primitive MySQL settings"))?;
        if settings.input_budget == 0 {
            return Err(refused("input_budget must be positive"));
        }
        // A transport-security refusal quotes no setting value, so the operator reads its line;
        // any other URL refusal stays generic (its text may echo the URL).
        let opts = Opts::from_captured(settings.url.0).map_err(|e| match e {
            UrlError::Transport(text) => refused(text),
            _ => refused("invalid primitive MySQL URL"),
        })?;
        if !opts.tls && !opts.reaches_loopback_only() {
            return Err(refused(CREDENTIALS_OVER_PLAINTEXT));
        }
        Ok(Self {
            opts: Arc::new(opts),
            pool: Pool::new(crate::KEPT_CONNECTIONS),
            own: Own::here(),
            budget: settings.input_budget,
            info: Arc::new(OnceLock::new()),
            bootstrap: super::bootstrap::Bootstrap::new()?,
            host,
        })
    }
    fn connect(&self, op: &mut Op<'_>) -> Step<Result<(), String>> {
        let info = self.info.clone();
        let host = self.host;
        on_conn!(
            self,
            op,
            refused("primitive MySQL connection unavailable"),
            |conn| {
                // THE DATA STEP first (MIGRATE-ON-BOOT §5): a 1.5.5 store becomes this store's
                // native format, an empty one a fresh native store; its refusal is the open's.
                if schema::posture(&mut conn).await.is_err() {
                    return Err(refused("primitive MySQL physical admission refused"));
                }
                crate::migrate::on_open(&mut conn, host.as_ref()).await?;
                let facts = match schema::open(&mut conn).await {
                    Ok(facts) => facts,
                    // Explain a receipt-era dataset; nothing was changed.
                    Err(_) if schema::receipt_era(&mut conn).await => {
                        return Err(refused(
                            busbar_contract::abi::sdk::store::v4::slot::RECEIPT_ERA_REFUSAL,
                        ))
                    }
                    Err(_) => return Err(refused("primitive MySQL physical admission refused")),
                };
                info.set(facts)
                    .map_err(|_| refused("primitive MySQL already connected"))
            }
        )
    }
    fn bootstrap(
        &self,
        op: &mut Op<'_>,
        request: &lifecycle::Request<Own>,
    ) -> Step<Result<lifecycle::Response<Own>, lifecycle::Error>> {
        self.bootstrap
            .call(op, self.opts.clone(), self.host, request)
    }
    fn connect_prepared(
        &self,
        op: &mut Op<'_>,
        binding: &lifecycle::OpenBinding,
    ) -> Step<Result<(), String>> {
        self.bootstrap
            .open(op, self.opts.clone(), self.info.clone(), binding)
    }
    fn info(&self) -> BackendInfo {
        *self.info.get().expect("connected primitive MySQL")
    }
    fn read(&self, op: &mut Op<'_>, request: &Read) -> Step<Result<ReadResult<Own>, Failure>> {
        let request = Read {
            dataset: request.dataset,
            addresses: request.addresses.clone(),
            time: request.time,
        };
        let info = self.info();
        on_conn!(self, op, Failure::Unavailable, |conn| native::read(
            &mut conn, info, &request
        )
        .await)
    }
    fn scan(&self, op: &mut Op<'_>, request: &Scan) -> Step<Result<Page<Own>, Failure>> {
        let request = Scan {
            dataset: request.dataset,
            namespace: request.namespace,
            prefix: request.prefix.clone(),
            after: request.after.clone(),
            generation: request.generation,
            allow_change: request.allow_change,
            max_items: request.max_items,
            max_bytes: request.max_bytes,
        };
        let info = self.info();
        on_conn!(self, op, Failure::Unavailable, |conn| native::scan(
            &mut conn, info, &request
        )
        .await)
    }
    fn commit(
        &self,
        op: &mut Op<'_>,
        request: &PreparedCandidate<Own>,
        slot: CommitSlot,
    ) -> Step<Result<Committed<Own>, Failure>> {
        let request = request.clone();
        let info = self.info();
        // One native transaction; there is no post-commit maintenance.
        on_conn!(self, op, Failure::Unavailable, |conn| native::commit(
            &mut conn, info, &request, slot
        )
        .await)
    }
    fn clock(
        &self,
        op: &mut Op<'_>,
        dataset: DatasetId,
    ) -> Step<Result<ClockObservation, Failure>> {
        let info = self.info();
        if dataset != info.dataset {
            return Step::Ready(Err(Failure::Refused));
        }
        on_conn!(self, op, Failure::Unavailable, |conn| native::clock(
            &mut conn, info
        )
        .await)
    }
}

/// The plaintext rule (BUSBAR-3146): `ssl-mode=DISABLED` sends the login in clear, which the store
/// keeps off a host that is not loopback until core's transport verdict judges this store's dials
/// (TRANSPORT-SECURITY-POLICY §3; the MIN-3 port deletes this rule with `reaches_loopback_only`).
pub(crate) const CREDENTIALS_OVER_PLAINTEXT: &str = "BUSBAR-3146: ssl-mode=DISABLED would send \
     the store's login in clear to a host that is not loopback; busbar never sends credentials in \
     clear to such a host. Remove ssl-mode=DISABLED (busbar then connects over TLS and verifies \
     the server against advanced.tls), or point the URL at a loopback server or a unix socket \
     (`?socket=`)";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admission_budget_is_explicit_and_settings_are_strict() {
        assert!(
            MysqlV4::validate(br#"{"url":"mysql://user:password@localhost/database"}"#).is_err()
        );
        assert!(MysqlV4::validate(
            br#"{"url":"mysql://user:password@localhost/database","input_budget":0}"#
        )
        .is_err());
        assert!(MysqlV4::validate(
            br#"{"url":"mysql://user:password@localhost/database","input_budget":67108864}"#
        )
        .is_ok());
        assert!(MysqlV4::validate(br#"{"url":"mysql://user:password@localhost/database","input_budget":1,"unknown":true}"#).is_err());
    }

    /// TRANSPORT-SECURITY-POLICY §5/§6: TLS in band is the default for every host (no `ssl-mode`,
    /// REQUIRED, VERIFY_*), so a login to any host goes over verified TLS. Only `ssl-mode=DISABLED`
    /// is plaintext, and until core's verdict judges this store's dials the store still keeps a
    /// plaintext login off a host that is not loopback (BUSBAR-3146).
    #[test]
    fn a_login_never_crosses_in_clear_to_a_host_that_is_not_loopback() {
        for url in [
            "mysql://user:password@db.internal/database?ssl-mode=DISABLED",
            "mysql://user:password@10.0.0.5:3306/database?ssl-mode=DISABLED",
        ] {
            let e = MysqlV4::validate(
                format!(r#"{{"url":"{url}","input_budget":1048576}}"#).as_bytes(),
            )
            .expect_err("refused");
            assert!(e.starts_with("BUSBAR-3146"), "{url}: {e}");
            assert!(!e.contains("password@"), "{e}");
        }
        for url in [
            "mysql://user:password@db.internal/database",
            "mysql://user:password@10.0.0.5:3306/database?ssl-mode=REQUIRED",
            "mysql://user:password@db.internal/database?ssl-mode=VERIFY_IDENTITY",
            "mysql://user:password@127.0.0.1/database",
            "mysql://user:password@127.0.0.1/database?ssl-mode=DISABLED",
            "mysql://user:password@[::1]/database",
            "mysql://user:password@db.internal/database?socket=/run/mysqld.sock",
        ] {
            MysqlV4::validate(format!(r#"{{"url":"{url}","input_budget":1048576}}"#).as_bytes())
                .unwrap_or_else(|e| panic!("{url}: {e}"));
        }
    }

    /// `ssl-mode=PREFERRED` is refused at validation with the policy's own text, not a generic
    /// "invalid URL" (TRANSPORT-SECURITY-POLICY §5: the operator is told the line to add).
    #[test]
    fn ssl_mode_preferred_is_refused_with_the_policy_text() {
        let e = MysqlV4::validate(
            br#"{"url":"mysql://user:password@db.internal/database?ssl-mode=PREFERRED","input_budget":1048576}"#,
        )
        .expect_err("refused");
        assert!(
            e.starts_with("BUSBAR-3142: ssl-mode=PREFERRED is opportunistic"),
            "{e}"
        );
        assert!(e.contains("insecure_transport: { accept: plaintext"), "{e}");
        assert!(!e.contains("password@"), "{e}");
    }
}
