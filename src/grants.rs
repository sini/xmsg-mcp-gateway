use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::auth::VerifiedIdentity;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

pub(crate) const SUMMARY_APPLICATION_ID: i64 = 0x584d4753;
pub(crate) const LEGACY_APPLICATION_ID: i64 = 0x584d4757;
pub(crate) const RETIREMENT_APPLICATION_ID: i64 = 0x584d4752;
const APPLICATION_ID: i64 = LEGACY_APPLICATION_ID;
const SCHEMA_VERSION: i64 = 1;
pub const CUSTODY_SCHEMA_VERSION: i64 = 2;
pub const OUTBOUND_SCHEMA_VERSION: i64 = 3;
pub const EVENTS_SCHEMA_VERSION: i64 = 4;
pub const MAX_SUPPORTED_SCHEMA_VERSION: i64 = crate::authorization_server::SCHEMA_VERSION;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub service: String,
    pub issuer: String,
    pub resource: String,
    pub subject: String,
    pub hosted_client: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub grant_id: String,
    pub revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentResult {
    pub created: bool,
    pub revision: i64,
    pub enabled: bool,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("grant denied")]
    Denied,
    #[error("no grant changed: unknown id, stale revision or unchanged state")]
    NoChange,
    #[error("another binding is already enabled for this exact profile")]
    Conflict,
    #[error("invalid empty grant binding")]
    InvalidBinding,
    #[error("grant id is already enrolled for a different exact binding")]
    EnrollmentConflict,
    #[error("unrecognized authority store")]
    InvalidStore,
    #[error("authority store belongs to a different service, resource or owner profile")]
    ProfileMismatch,
    #[error("authority store I/O failed")]
    Io(#[from] std::io::Error),
    #[error("authority store unavailable")]
    Database(#[from] rusqlite::Error),
    #[error("service operation is still in progress")]
    OperationBusy,
}

pub fn exact_audience(value: &Value, resource: &str) -> bool {
    match value {
        Value::String(audience) => audience == resource,
        Value::Array(audiences) => audiences.len() == 1 && audiences[0].as_str() == Some(resource),
        _ => false,
    }
}

#[derive(Clone, Copy)]
pub enum Migration {
    Custody,
    CustodySummaries,
    Outbound,
    Retirement,
    Events,
    Profiles,
    Attachments,
    AuthorizationServer,
    PeerIdentity,
    OutboundOwner,
}

pub struct Store {
    pub(crate) connection: Connection,
    pub(crate) file: PathBuf,
}

impl Store {
    pub fn initialize(file: &Path) -> Result<Self, Error> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(file)?;
        let mut connection = Self::connect(file, Duration::from_secs(30))?;
        let tx = connection.transaction()?;
        tx.execute_batch(
            "CREATE TABLE grants (
                id TEXT PRIMARY KEY NOT NULL,
                service TEXT NOT NULL,
                issuer TEXT NOT NULL,
                resource TEXT NOT NULL,
                subject TEXT NOT NULL,
                hosted_client TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision > 0),
                enabled INTEGER NOT NULL CHECK(enabled IN (0, 1))
             );
             CREATE UNIQUE INDEX one_enabled_per_service ON grants(service)
                WHERE enabled = 1;",
        )?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(Self {
            connection,
            file: file.canonicalize()?,
        })
    }

    pub fn initialize_if_needed(file: &Path) -> Result<bool, Error> {
        match Self::initialize(file) {
            Ok(_) => Ok(true),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Self::open_readonly(file)?;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    pub fn open(file: &Path) -> Result<Self, Error> {
        Self::open_with_wait(file, Duration::from_secs(30))
    }

    pub(crate) fn open_for_dispatch(file: &Path) -> Result<Self, Error> {
        Self::open_with_wait(file, Duration::from_millis(250))
    }

    fn open_with_wait(file: &Path, wait: Duration) -> Result<Self, Error> {
        tracing::debug!(target: "gateway_policy_store", "open");
        let connection = Self::connect(file, wait)?;
        Self::from_connection(file, connection)
    }

    pub fn open_readonly(file: &Path) -> Result<Self, Error> {
        match Self::open_readonly_once(file) {
            Err(Error::Database(rusqlite::Error::SqliteFailure(error, _)))
                if error.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK =>
            {
                recovery::recover(file)?;
                Self::open_readonly_once(file)
            }
            result => result,
        }
    }

    fn open_readonly_once(file: &Path) -> Result<Self, Error> {
        let connection = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.busy_timeout(Duration::from_secs(30))?;
        Self::from_connection(file, connection)
    }

    fn from_connection(file: &Path, connection: Connection) -> Result<Self, Error> {
        Self::validate_connection(&connection)?;
        Ok(Self {
            connection,
            file: file.canonicalize()?,
        })
    }

    pub(crate) fn validate_connection(connection: &Connection) -> Result<(), Error> {
        let application: i64 =
            connection.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if !matches!(
            application,
            LEGACY_APPLICATION_ID | RETIREMENT_APPLICATION_ID | SUMMARY_APPLICATION_ID
        ) || !(SCHEMA_VERSION..=MAX_SUPPORTED_SCHEMA_VERSION).contains(&version)
        {
            return Err(Error::InvalidStore);
        }
        connection.prepare("SELECT id, service, issuer, resource, subject, hosted_client, revision, enabled FROM grants LIMIT 0")?;
        if version >= CUSTODY_SCHEMA_VERSION {
            crate::custody::validate_schema(connection)?;
        }
        if version >= OUTBOUND_SCHEMA_VERSION {
            crate::outbound::validate_schema(connection)?;
        }
        if version >= EVENTS_SCHEMA_VERSION {
            crate::event_store::validate_schema(connection)?;
        }
        crate::attachment_store::validate_optional(connection)?;
        if version >= crate::authorization_server::SCHEMA_VERSION {
            crate::authorization_server::validate_schema(connection)?;
        }
        Ok(())
    }

    fn connect(file: &Path, wait: Duration) -> Result<Connection, Error> {
        let connection = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(wait)?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(connection)
    }

    pub fn migration_applied(&self, migration: Migration) -> Result<bool, crate::outbound::Error> {
        let marker: i64 = self
            .connection
            .pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = self
            .connection
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        let recognized = match marker {
            LEGACY_APPLICATION_ID => {
                (SCHEMA_VERSION..=MAX_SUPPORTED_SCHEMA_VERSION).contains(&version)
            }
            SUMMARY_APPLICATION_ID => {
                (CUSTODY_SCHEMA_VERSION..=MAX_SUPPORTED_SCHEMA_VERSION).contains(&version)
            }
            RETIREMENT_APPLICATION_ID => {
                (OUTBOUND_SCHEMA_VERSION..=MAX_SUPPORTED_SCHEMA_VERSION).contains(&version)
            }
            _ => false,
        };
        if !recognized {
            return Err(Error::InvalidStore.into());
        }
        let retirement_tables: i64 = self.connection.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('outbound_retirement_schema','outbound_request_fences','outbound_retired','outbound_retirement_clock')",[],|r|r.get(0))?;
        let recovery_column: i64 = self.connection.query_row("SELECT COUNT(*) FROM pragma_table_info('outbound_reservations') WHERE name='recovery_until'",[],|r|r.get(0))?;
        let retirement = retirement_tables == 4 && recovery_column == 1;
        if retirement {
            if version < OUTBOUND_SCHEMA_VERSION {
                return Err(Error::InvalidStore.into());
            }
            self.require_retirement_ready()?;
        } else if retirement_tables != 0
            || recovery_column != 0
            || marker == RETIREMENT_APPLICATION_ID
        {
            return Err(Error::InvalidStore.into());
        }
        if version >= EVENTS_SCHEMA_VERSION {
            let key_check: bool = self.connection.query_row(
                "SELECT COUNT(*)=1 AND MAX(id)=1 AND MIN(length(value))>0 FROM event_key_check",
                [],
                |r| r.get(0),
            )?;
            if !key_check {
                return Err(Error::InvalidStore.into());
            }
        }
        Ok(match migration {
            Migration::Custody => version >= CUSTODY_SCHEMA_VERSION,
            Migration::CustodySummaries => marker == SUMMARY_APPLICATION_ID,
            Migration::Outbound => version >= OUTBOUND_SCHEMA_VERSION,
            Migration::Retirement => retirement,
            Migration::Events => version >= EVENTS_SCHEMA_VERSION,
            Migration::Profiles => self.profiles_migrated()?,
            Migration::Attachments => self.attachments_migrated()?,
            Migration::AuthorizationServer => {
                version >= crate::authorization_server::SCHEMA_VERSION
            }
            Migration::PeerIdentity => self.peer_identity_migrated()?,
            Migration::OutboundOwner => self.outbound_owner_migrated()?,
        })
    }

    pub fn pending_migrations(&self) -> Result<Vec<&'static str>, crate::outbound::Error> {
        let _snapshot = self.connection.unchecked_transaction()?;
        self.pending_migrations_snapshot()
    }

    fn pending_migrations_snapshot(&self) -> Result<Vec<&'static str>, crate::outbound::Error> {
        Self::validate_connection(&self.connection)?;
        tracing::debug!(target:"gateway_migrations_snapshot", "read-only migration snapshot pinned");
        let mut pending = Vec::new();
        for (migration, command) in [
            (Migration::Custody, "migrate-custody"),
            (Migration::Outbound, "migrate-outbound"),
            (Migration::Retirement, "migrate-retirement"),
            (Migration::CustodySummaries, "migrate-custody-summaries"),
            (Migration::Events, "migrate-events"),
            (Migration::Profiles, "migrate-profiles"),
            (Migration::Attachments, "migrate-attachments"),
            (
                Migration::AuthorizationServer,
                "migrate-authorization-server",
            ),
            (Migration::PeerIdentity, "migrate-peer-identity"),
            (Migration::OutboundOwner, "migrate-outbound-owner"),
        ] {
            if !self.migration_applied(migration)? {
                pending.push(command);
            }
        }
        Ok(pending)
    }

    fn profiles_migrated(&self) -> Result<bool, Error> {
        let marker: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='grant_profiles_schema')",
            [], |row| row.get(0),
        )?;
        let new_index: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='one_enabled_per_binding')",
            [], |row| row.get(0),
        )?;
        let legacy_index: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='one_enabled_per_service')",
            [], |row| row.get(0),
        )?;
        if !marker && !new_index && legacy_index {
            return Ok(false);
        }
        if !marker || !new_index || legacy_index {
            return Err(Error::InvalidStore);
        }
        let schema: Vec<i64> = self
            .connection
            .prepare("SELECT version FROM grant_profiles_schema")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        let sql: String = self.connection.query_row(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name='one_enabled_per_binding'",
            [],
            |row| row.get(0),
        )?;
        if schema != [1] || sql != "CREATE UNIQUE INDEX one_enabled_per_binding ON grants(service,issuer,resource,subject,hosted_client) WHERE enabled = 1" {
            return Err(Error::InvalidStore);
        }
        Ok(true)
    }

    pub fn require_profiles_ready(&self) -> Result<(), Error> {
        if !self.profiles_migrated()? {
            return Err(Error::InvalidStore);
        }
        Ok(())
    }

    pub fn migrate_profiles(&mut self) -> Result<(), Error> {
        let tx = self.connection.transaction()?;
        Self::validate_connection(&tx)?;
        let old_index: i64 = tx.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='one_enabled_per_service'",
            [], |row| row.get(0),
        )?;
        if old_index != 1 {
            return Err(Error::InvalidStore);
        }
        tx.execute_batch(
            "CREATE TABLE grant_profiles_schema(version INTEGER PRIMARY KEY CHECK(version=1));
             INSERT INTO grant_profiles_schema VALUES(1);
             DROP INDEX one_enabled_per_service;
             CREATE UNIQUE INDEX one_enabled_per_binding ON grants(service,issuer,resource,subject,hosted_client) WHERE enabled = 1;",
        )?;
        tx.commit()?;
        self.require_profiles_ready()
    }

    pub fn validate_profiles(&self, bindings: &[Binding]) -> Result<(), Error> {
        self.require_profiles_ready()?;
        if bindings.is_empty() {
            return Err(Error::ProfileMismatch);
        }
        let mut statement = self
            .connection
            .prepare("SELECT service,issuer,resource,subject,hosted_client FROM grants")?;
        let rows = statement.query_map([], |row| {
            Ok(Binding {
                service: row.get(0)?,
                issuer: row.get(1)?,
                resource: row.get(2)?,
                subject: row.get(3)?,
                hosted_client: row.get(4)?,
            })
        })?;
        let mut total = 0;
        for row in rows {
            if !bindings.contains(&row?) {
                return Err(Error::ProfileMismatch);
            }
            total += 1;
        }
        if total == 0 {
            return Err(Error::ProfileMismatch);
        }
        Ok(())
    }

    fn validate_binding(id: &str, binding: &Binding) -> Result<(), Error> {
        if [
            id,
            &binding.service,
            &binding.issuer,
            &binding.resource,
            &binding.subject,
            &binding.hosted_client,
        ]
        .iter()
        .any(|s| s.trim().is_empty())
        {
            return Err(Error::InvalidBinding);
        }
        Ok(())
    }

    fn insert_enrollment(tx: &Transaction<'_>, id: &str, binding: &Binding) -> Result<(), Error> {
        tx.execute(
            "INSERT INTO grants (id, service, issuer, resource, subject, hosted_client, revision, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 0)",
            params![id, binding.service, binding.issuer, binding.resource, binding.subject, binding.hosted_client],
        )?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version >= EVENTS_SCHEMA_VERSION {
            tx.execute(
                "INSERT INTO grants_event_history(grant_id,ever_enabled) VALUES (?1,0)",
                [id],
            )?;
        }
        Ok(())
    }

    pub fn enroll(&mut self, id: &str, binding: &Binding) -> Result<(), Error> {
        Self::validate_binding(id, binding)?;
        let tx = self.connection.transaction()?;
        Self::insert_enrollment(&tx, id, binding)?;
        tx.commit()?;
        Ok(())
    }

    pub fn enroll_if_needed(
        &mut self,
        id: &str,
        binding: &Binding,
    ) -> Result<EnrollmentResult, Error> {
        Self::validate_binding(id, binding)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx.query_row(
            "SELECT service,issuer,resource,subject,hosted_client,revision,enabled FROM grants WHERE id=?1",
            [id], |row| Ok((Binding { service: row.get(0)?, issuer: row.get(1)?, resource: row.get(2)?, subject: row.get(3)?, hosted_client: row.get(4)? }, row.get::<_, i64>(5)?, row.get::<_, bool>(6)?)),
        ).optional()?;
        if let Some((existing, revision, enabled)) = existing {
            if existing != *binding {
                return Err(Error::EnrollmentConflict);
            }
            tx.commit()?;
            return Ok(EnrollmentResult {
                created: false,
                revision,
                enabled,
            });
        }
        Self::insert_enrollment(&tx, id, binding)?;
        tx.commit()?;
        Ok(EnrollmentResult {
            created: true,
            revision: 1,
            enabled: false,
        })
    }

    pub(crate) fn grant_enabled(&self, id: &str) -> Result<bool, Error> {
        let enabled: Option<i64> = self
            .connection
            .query_row("SELECT enabled FROM grants WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(enabled == Some(1))
    }

    pub fn set_enabled(&mut self, id: &str, revision: i64, enabled: bool) -> Result<i64, Error> {
        let service: String = self
            .connection
            .query_row("SELECT service FROM grants WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .optional()?
            .ok_or(Error::NoChange)?;
        let _lease = self.wait_operation_lease(&service, Duration::from_secs(30))?;
        let tx = self.connection.transaction()?;
        let (next, events_change) = Self::set_enabled_in(&tx, id, revision, enabled)?;
        tx.commit()?;
        if let Some(change) = events_change {
            change.committed();
        }
        Ok(next)
    }

    pub(crate) fn set_enabled_in(
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        revision: i64,
        enabled: bool,
    ) -> Result<(i64, Option<crate::event_diagnostic::Fence>), Error> {
        let changed = tx.execute(
            "UPDATE grants SET enabled = ?1, revision = revision + 1
             WHERE id = ?2 AND revision = ?3 AND enabled != ?1",
            params![enabled, id, revision],
        ).map_err(|error| {
            if matches!(&error, rusqlite::Error::SqliteFailure(code, _) if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE) {
                Error::Conflict
            } else {
                Error::Database(error)
            }
        })?;
        if changed != 1 {
            return Err(Error::NoChange);
        }
        let next = tx.query_row("SELECT revision FROM grants WHERE id = ?1", [id], |r| {
            r.get(0)
        })?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if !enabled && version >= crate::authorization_server::SCHEMA_VERSION {
            tx.execute("UPDATE oauth_families SET revoked_at=COALESCE(revoked_at,unixepoch()),revoked_reason=COALESCE(revoked_reason,'grant_disabled') WHERE grant_id=?1",[id])?;
        }
        let events_change = if version >= EVENTS_SCHEMA_VERSION {
            Some(crate::event_store::enabled_transition(
                tx, id, next, enabled,
            )?)
        } else {
            None
        };
        Ok((next, events_change))
    }

    pub fn validate_profile(&self, binding: &Binding) -> Result<(), Error> {
        let (total, foreign): (i64, i64) = self.connection.query_row(
            "SELECT COUNT(*), COALESCE(SUM(service != ?1 OR issuer != ?2 OR resource != ?3 OR subject != ?4), 0) FROM grants",
            params![binding.service, binding.issuer, binding.resource, binding.subject],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if total == 0 || foreign != 0 {
            return Err(Error::ProfileMismatch);
        }
        Ok(())
    }

    pub fn authorize(&self, binding: &VerifiedIdentity) -> Result<Authorization, Error> {
        tracing::debug!(target:"gateway_grant_authorize",class="lookup");
        self.connection
            .query_row(
                "SELECT id, revision FROM grants WHERE service = ?1 AND issuer = ?2
             AND resource = ?3 AND subject = ?4 AND hosted_client = ?5 AND enabled = 1",
                params![
                    binding.service(),
                    binding.issuer(),
                    binding.resource(),
                    binding.subject(),
                    binding.hosted_client()
                ],
                |r| {
                    Ok(Authorization {
                        grant_id: r.get(0)?,
                        revision: r.get(1)?,
                    })
                },
            )
            .optional()?
            .ok_or(Error::Denied)
    }
}

#[path = "grants_recovery.rs"]
mod recovery;

#[cfg(all(test, unix))]
#[path = "grants_recovery_tests.rs"]
mod recovery_tests;

#[path = "grants_backup.rs"]
mod backup;
pub use backup::{BackupError, BackupResult};

#[cfg(test)]
#[path = "grants_bootstrap_tests.rs"]
mod bootstrap_tests;
