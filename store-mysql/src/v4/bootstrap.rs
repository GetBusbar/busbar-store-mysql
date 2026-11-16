// SPDX-License-Identifier: Apache-2.0
//! Host-owned native preparation: inspect, then open what was inspected. The store's own data
//! step (`crate::migrate`, MIGRATE-ON-BOOT §5) runs first, so a 1.5.5 store is already this
//! store's native format here: inspection answers Empty (never admitted by core) or Current, and
//! there is no historical source to read, fence or resume.
use super::backend::{Own, INIT};
use crate::mysqlwire::{Conn, Opts};
use busbar_contract::{
    abi::sdk::{
        conn::Host,
        store::{
            wire::{drive_channels, Channels},
            Op, Step,
        },
    },
    persistence::{self as p, control, lifecycle as l},
    plugin::markers::StoreKind,
    Secret,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, OnceLock};

pub(super) struct Bootstrap {
    channels: Arc<Channels>,
    state: Arc<Mutex<Option<State>>>,
    anchor: Arc<OnceLock<[u8; 32]>>,
}
struct State {
    control: Option<Conn>,
    reset: bool,
    inspected_current: Option<l::SourceIdentity>,
    inspected_empty: bool,
}
struct StateLease {
    owner: Arc<Mutex<Option<State>>>,
    state: Option<State>,
}
impl Drop for StateLease {
    fn drop(&mut self) {
        if let Some(mut state) = self.state.take() {
            // A dropped in-flight operation never reuses its connection.
            state.reset = true;
            if let Ok(mut slot) = self.owner.lock() {
                *slot = Some(state);
            }
        }
    }
}
impl Bootstrap {
    pub(super) fn anchor(&self) -> Arc<OnceLock<[u8; 32]>> {
        self.anchor.clone()
    }
    pub(super) fn open(
        &self,
        op: &mut Op<'_>,
        opts: Arc<Opts>,
        info: Arc<OnceLock<p::BackendInfo>>,
        binding: &l::OpenBinding,
    ) -> Step<Result<(), String>> {
        let state = self.state.clone();
        let anchor = self.anchor.clone();
        let binding = binding.clone();
        drive_channels(op, &self.channels, move |wires| {
            Box::pin(async move {
                let owned = state
                    .lock()
                    .map_err(|_| "native session unavailable".to_owned())?
                    .take()
                    .ok_or_else(|| "native session busy".to_owned())?;
                let mut lease = StateLease {
                    owner: state.clone(),
                    state: Some(owned),
                };
                let owned = lease
                    .state
                    .as_mut()
                    .ok_or_else(|| "native session unavailable".to_owned())?;
                let result = owned.open(&opts, &info, &wires, &binding, &anchor).await;
                owned.reset = result.is_err();
                *state
                    .lock()
                    .map_err(|_| "native session unavailable".to_owned())? = lease.state.take();
                result.map_err(|_| "native prepared admission refused".to_owned())
            })
        })
    }
    pub(super) fn new() -> Result<Self, String> {
        Ok(Self {
            channels: Arc::new(Channels::new(3)),
            anchor: Arc::new(OnceLock::new()),
            state: Arc::new(Mutex::new(Some(State {
                control: None,
                reset: false,
                inspected_current: None,
                inspected_empty: false,
            }))),
        })
    }
    pub(super) fn call(
        &self,
        op: &mut Op<'_>,
        opts: Arc<Opts>,
        host: Option<Host<StoreKind>>,
        request: &l::Request<Own>,
    ) -> Step<Result<l::Response<Own>, l::Error>> {
        let bounds = match request {
            l::Request::Inspect { bounds } => *bounds,
            // No historical source survives the data step: nothing to begin, read, fence,
            // target or finish.
            _ => return Step::Ready(Err(l::Error::MissingCapability)),
        };
        let state = self.state.clone();
        let anchor = self.anchor.clone();
        drive_channels(op, &self.channels, move |wires| {
            Box::pin(async move {
                let owned = state
                    .lock()
                    .map_err(|_| l::Error::Corrupt)?
                    .take()
                    .ok_or(l::Error::Busy)?;
                let mut lease = StateLease {
                    owner: state.clone(),
                    state: Some(owned),
                };
                let owned = lease.state.as_mut().ok_or(l::Error::Corrupt)?;
                let result = owned
                    .inspect(&opts, host.as_ref(), &wires, bounds, &anchor)
                    .await;
                owned.reset = matches!(&result, Err(l::Error::Unknown | l::Error::Unavailable));
                *state.lock().map_err(|_| l::Error::Corrupt)? = lease.state.take();
                result
            })
        })
    }
}
fn identity_error(_: crate::identity::Error) -> l::Error {
    l::Error::Unavailable
}
fn failure_error(error: p::Failure) -> l::Error {
    match error {
        p::Failure::Refused => l::Error::Refused,
        p::Failure::Overloaded => l::Error::Bounds,
        p::Failure::Unknown => l::Error::Unknown,
        p::Failure::Unavailable => l::Error::Unavailable,
        p::Failure::Corrupt => l::Error::Corrupt,
        p::Failure::StaleScan => l::Error::SourceChanged,
    }
}
impl State {
    /// The control connection, reopened after a reset, bound to the native anchor.
    async fn control(
        &mut self,
        opts: &Arc<Opts>,
        wires: &[busbar_contract::abi::sdk::store::wire::Wire],
        anchor: &OnceLock<[u8; 32]>,
    ) -> Result<&mut Conn, l::Error> {
        if self.reset {
            self.control = None;
            if let Some(wire) = wires.first() {
                wire.close().await;
            }
            self.reset = false;
        }
        if self.control.is_none() {
            let wire = wires.first().ok_or(l::Error::Corrupt)?.clone();
            self.control = Some(
                Conn::open(wire, opts, 0, INIT)
                    .await
                    .map_err(|_| l::Error::Unavailable)?,
            );
        }
        let control = self.control.as_mut().ok_or(l::Error::Corrupt)?;
        bind_anchor(control, anchor).await?;
        Ok(control)
    }

    async fn inspect(
        &mut self,
        opts: &Arc<Opts>,
        host: Option<&Host<StoreKind>>,
        wires: &[busbar_contract::abi::sdk::store::wire::Wire],
        bounds: l::Bounds,
        anchor: &OnceLock<[u8; 32]>,
    ) -> Result<l::Response<Own>, l::Error> {
        if bounds.items == 0 || bounds.bytes == 0 {
            return Err(l::Error::Bounds);
        }
        self.inspected_empty = false;
        self.inspected_current = None;
        let control = self.control(opts, wires, anchor).await?;
        super::schema::posture(control)
            .await
            .map_err(failure_error)?;
        // THE DATA STEP first: a 1.5.5 store becomes this store's native format (or is refused
        // with nothing past its last completed step written).
        if let Err(refusal) = crate::migrate::on_open(control, host).await {
            // This path carries no text to core; the refusal is logged so it is not lost.
            tracing::warn!("{refusal}");
            return Err(l::Error::Refused);
        }
        super::schema::inspect_current(control)
            .await
            .map_err(failure_error)?;
        let marker = super::native::admission_marker(control)
            .await
            .map_err(|_| l::Error::Unavailable)?;
        if marker.is_none() {
            // Never admitted by core: fresh, or just migrated (R0 rows under IMPORT only, which
            // do not count toward empty). Any other record or slot row is not ours to explain.
            if !unadmitted_empty(control).await? {
                return Err(l::Error::Refused);
            }
            self.inspected_empty = true;
            return Ok(l::Response::Inspected(l::Inspection {
                state: l::InspectionState::Empty,
                source: None,
                admission_marker: None,
                catalogue: Vec::new(),
                capabilities: vec![l::NativeCapability::CurrentOpen],
            }));
        }
        let (source, marker, catalogue) = current_source(control).await?;
        check_catalogue_bounds(&catalogue, bounds, 1)?;
        self.inspected_current = Some(source.clone());
        Ok(l::Response::Inspected(l::Inspection {
            state: l::InspectionState::Current,
            source: Some(source),
            admission_marker: marker,
            catalogue,
            capabilities: vec![l::NativeCapability::CurrentOpen],
        }))
    }

    async fn open(
        &mut self,
        opts: &Arc<Opts>,
        info: &Arc<OnceLock<p::BackendInfo>>,
        wires: &[busbar_contract::abi::sdk::store::wire::Wire],
        binding: &l::OpenBinding,
        anchor: &OnceLock<[u8; 32]>,
    ) -> Result<(), l::Error> {
        let inspected_empty = self.inspected_empty;
        let inspected_current = self.inspected_current.clone();
        let control = self.control(opts, wires, anchor).await?;
        let facts = match binding {
            l::OpenBinding::Empty => {
                if !inspected_empty || !unadmitted_empty(control).await? {
                    return Err(l::Error::SourceChanged);
                }
                super::schema::open(control).await.map_err(failure_error)?
            }
            l::OpenBinding::Current {
                source,
                admission_marker_digest,
            } => {
                if inspected_current.as_ref() != Some(source) {
                    return Err(l::Error::Refused);
                }
                let (actual, marker, _) = current_source(control).await?;
                if &actual != source
                    || marker
                        .as_ref()
                        .map(|s| p::archive::digest(s.expose_own(&Own::here())))
                        .unwrap_or([0; 32])
                        != *admission_marker_digest
                {
                    return Err(l::Error::SourceChanged);
                }
                super::schema::open(control).await.map_err(failure_error)?
            }
            // No native upgrade exists to recover: the data step converts in one transaction.
            l::OpenBinding::Recovery(_) => return Err(l::Error::MissingCapability),
        };
        if let Some(prior) = info.get() {
            if prior != &facts {
                return Err(l::Error::SourceChanged);
            }
        } else {
            info.set(facts).map_err(|_| l::Error::Corrupt)?;
        }
        Ok(())
    }
}

/// No admission marker, and no record outside IMPORT and no slot row.
async fn unadmitted_empty(conn: &mut Conn) -> Result<bool, l::Error> {
    if super::native::admission_marker(conn)
        .await
        .map_err(|_| l::Error::Unavailable)?
        .is_some()
    {
        return Ok(false);
    }
    let records: Option<u64> = conn
        .exec_first(
            "SELECT COUNT(*) FROM busbar_v4_records WHERE namespace <> ?",
            (control::IMPORT_NAMESPACE.0.to_vec(),),
        )
        .await
        .map_err(|_| l::Error::Unavailable)?;
    let slots: Option<u64> = conn
        .query_first("SELECT COUNT(*) FROM busbar_v4_slots")
        .await
        .map_err(|_| l::Error::Unavailable)?;
    Ok(records == Some(0) && slots == Some(0))
}

pub(super) async fn bind_anchor(
    conn: &mut Conn,
    anchor: &OnceLock<[u8; 32]>,
) -> Result<(), l::Error> {
    let identity = crate::identity::native_identity(conn)
        .await
        .map_err(identity_error)?;
    let actual = p::archive::digest(&identity);
    let expected = anchor.get_or_init(|| actual);
    if expected != &actual {
        return Err(l::Error::SourceChanged);
    }
    Ok(())
}

/// A table name as an identifier (only names the catalogue lists; never user input).
fn quote(name: &str) -> Result<String, l::Error> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(l::Error::Corrupt);
    }
    Ok(format!("`{name}`"))
}

async fn current_source(
    conn: &mut Conn,
) -> Result<
    (
        l::SourceIdentity,
        Option<Secret<Vec<u8>, Own>>,
        Vec<p::archive::Table>,
    ),
    l::Error,
> {
    let info = super::schema::inspect_current(conn)
        .await
        .map_err(failure_error)?;
    let identity = crate::identity::native_identity(conn)
        .await
        .map_err(identity_error)?;
    let names:Vec<String>=conn.query("SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME LIMIT 34").await.map_err(|_|l::Error::Unavailable)?;
    if names.len() > 32 {
        return Err(l::Error::Bounds);
    }
    let mut tables = Vec::new();
    let mut hash = Sha256::new();
    hash.update(b"mysql.native.current.catalogue.v1\0");
    for name in names {
        let columns:Vec<String>=conn.exec("SELECT COLUMN_NAME FROM information_schema.columns WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=:name ORDER BY ORDINAL_POSITION LIMIT 65",mysql_common::params!{"name"=>&name}).await.map_err(|_|l::Error::Unavailable)?;
        if columns.is_empty() || columns.len() > 64 {
            return Err(l::Error::Corrupt);
        }
        let definition: Option<(String, String)> = conn
            .query_first(format!("SHOW CREATE TABLE {}", quote(&name)?))
            .await
            .map_err(|_| l::Error::Unavailable)?;
        let (returned, ddl) = definition.ok_or(l::Error::Corrupt)?;
        if returned != name {
            return Err(l::Error::Corrupt);
        }
        let layout = ddl.into_bytes();
        for bytes in std::iter::once(name.as_bytes())
            .chain(columns.iter().map(|s| s.as_bytes()))
            .chain(std::iter::once(layout.as_slice()))
        {
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        tables.push(p::archive::Table {
            name,
            columns,
            native_layout: layout,
        });
    }
    let triggers:Vec<(String,String,String,String,String)>=conn.query("SELECT TRIGGER_NAME,EVENT_OBJECT_TABLE,EVENT_MANIPULATION,ACTION_TIMING,ACTION_STATEMENT FROM information_schema.triggers WHERE TRIGGER_SCHEMA=DATABASE() ORDER BY TRIGGER_NAME LIMIT 97").await.map_err(|_|l::Error::Unavailable)?;
    if triggers.len() > 96 {
        return Err(l::Error::Bounds);
    }
    for (name, table, event, timing, statement) in &triggers {
        for bytes in [name, table, event, timing, statement] {
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes.as_bytes());
        }
    }
    let digest = hash.finalize().into();
    let marker = super::native::admission_marker(conn)
        .await
        .map_err(|_| l::Error::Unavailable)?;
    if marker.is_none() {
        return Err(l::Error::Refused);
    }
    Ok((
        l::SourceIdentity {
            native_anchor: Sha256::digest(identity).into(),
            dataset: info.dataset,
            format: Some(l::Format {
                owner: l::CORE_FORMAT.owner,
                physical: info.physical_version,
                logical: 0,
                codec: 1,
            }),
            catalogue_digest: digest,
            layout_digest: digest,
        },
        marker,
        tables,
    ))
}
fn check_catalogue_bounds(
    tables: &[p::archive::Table],
    bounds: l::Bounds,
    capabilities: usize,
) -> Result<(), l::Error> {
    let bytes = tables
        .iter()
        .try_fold(0usize, |sum, t| {
            sum.checked_add(t.name.len())
                .and_then(|n| n.checked_add(t.columns.iter().map(String::len).sum::<usize>()))
                .and_then(|n| n.checked_add(t.native_layout.len()))
        })
        .ok_or(l::Error::Bounds)?;
    let items = tables
        .iter()
        .try_fold(tables.len(), |sum, t| sum.checked_add(t.columns.len()))
        .and_then(|n| n.checked_add(capabilities))
        .ok_or(l::Error::Bounds)?;
    if items > bounds.items as usize || bytes > bounds.bytes as usize {
        return Err(l::Error::Bounds);
    }
    Ok(())
}
