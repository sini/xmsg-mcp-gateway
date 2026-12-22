use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

use crate::grants::{Binding, Error as GrantError, Store};

pub const PEER_IDENTITY_SCHEMA_VERSION: i64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    pub peer_id: String,
    pub service: String,
    pub display_label: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStateSummary {
    pub peer_id: String,
    pub service: String,
    pub grant_count: usize,
    pub custody_count: usize,
    pub outbound_reservation_count: usize,
    pub outbound_retired_count: usize,
    pub event_checkpoint_count: usize,
    pub event_subscription_count: usize,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("peer not found")]
    PeerNotFound,
    #[error("peer binding not found; explicit relink required")]
    BindingNotFound,
    #[error("relink refused: verified subject does not match peer principal")]
    SubjectMismatch,
    #[error("peer already exists")]
    PeerAlreadyExists,
    #[error("ambiguous legacy store: cannot infer single peer")]
    AmbiguousLegacyStore,
    #[error("peer identity schema has not been migrated")]
    MigrationRequired,
    #[error("invalid peer identity store")]
    InvalidStore,
    #[error(transparent)]
    Grant(#[from] GrantError),
    #[error("authority store unavailable")]
    Database(#[from] rusqlite::Error),
}

/// Deterministic stable peer ID derived from the peer's canonical service identity,
/// independent of display labels and renewable OAuth grants.
pub fn stable_peer_id(service: &str) -> String {
    format!(
        "peer-{}",
        crate::custody::fingerprint(&["peer-identity-v1", service])
    )
}

fn now_epoch_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl Store {
    pub(crate) fn peer_identity_migrated(&self) -> Result<bool, GrantError> {
        let marker: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='peer_identity_schema')",
            [],
            |row| row.get(0),
        )?;
        if !marker {
            return Ok(false);
        }
        let versions: Vec<i64> = self
            .connection
            .prepare("SELECT version FROM peer_identity_schema")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        if versions != [PEER_IDENTITY_SCHEMA_VERSION] {
            return Err(GrantError::InvalidStore);
        }
        for table in [
            "peers",
            "peer_bindings",
            "peer_grants",
            "peer_custody_items",
            "peer_outbound_reservations",
            "peer_outbound_retired",
            "peer_event_checkpoints",
            "peer_event_subscriptions",
            "peer_relinks",
        ] {
            let exists: bool = self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                [table],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(GrantError::InvalidStore);
            }
        }
        Ok(true)
    }

    pub(crate) fn require_peer_identity_ready(&self) -> Result<(), Error> {
        if !self.peer_identity_migrated()? {
            return Err(Error::MigrationRequired);
        }
        Ok(())
    }

    /// Additively create peer-identity tables and bind all existing single-peer state
    /// (grants, custody items, outbound reservations/retirements, event checkpoints and
    /// subscriptions) to the existing peer without altering legacy table schemas.
    pub fn migrate_peer_identity(&mut self) -> Result<(), Error> {
        let tx = self.connection.transaction()?;
        Self::validate_connection(&tx)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version < crate::authorization_server::SCHEMA_VERSION {
            return Err(Error::InvalidStore);
        }
        let already: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='peer_identity_schema')",
            [],
            |row| row.get(0),
        )?;
        if already {
            return Err(Error::InvalidStore);
        }
        tx.execute_batch(
            "CREATE TABLE peer_identity_schema(version INTEGER PRIMARY KEY CHECK(version=1));
             INSERT INTO peer_identity_schema VALUES(1);
             CREATE TABLE peers(
                peer_id TEXT PRIMARY KEY NOT NULL,
                service TEXT NOT NULL UNIQUE,
                display_label TEXT NOT NULL,
                created_at INTEGER NOT NULL
             );
             CREATE TABLE peer_bindings(
                issuer TEXT NOT NULL,
                resource TEXT NOT NULL,
                subject TEXT NOT NULL,
                hosted_client TEXT NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id),
                grant_id TEXT,
                PRIMARY KEY(issuer, resource, subject, hosted_client)
             );
             CREATE TABLE peer_grants(
                grant_id TEXT PRIMARY KEY NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id)
             );
             CREATE TABLE peer_custody_items(
                bus TEXT NOT NULL,
                upstream_id TEXT NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id),
                PRIMARY KEY(bus, upstream_id)
             );
             CREATE TABLE peer_outbound_reservations(
                owner TEXT NOT NULL,
                operation TEXT NOT NULL,
                request_id TEXT NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id),
                PRIMARY KEY(owner, operation, request_id)
             );
             CREATE TABLE peer_outbound_retired(
                owner TEXT NOT NULL,
                request_id TEXT NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id),
                PRIMARY KEY(owner, request_id)
             );
             CREATE TABLE peer_event_checkpoints(
                owner_key TEXT PRIMARY KEY NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id)
             );
             CREATE TABLE peer_event_subscriptions(
                id TEXT PRIMARY KEY NOT NULL,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id)
             );
             CREATE TABLE peer_relinks(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                peer_id TEXT NOT NULL REFERENCES peers(peer_id),
                issuer TEXT NOT NULL,
                resource TEXT NOT NULL,
                subject TEXT NOT NULL,
                hosted_client TEXT NOT NULL,
                grant_id TEXT,
                created_at INTEGER NOT NULL
             );",
        )?;

        let services: Vec<String> = {
            let mut stmt = tx.prepare("SELECT DISTINCT service FROM grants ORDER BY service")?;
            let rows = stmt
                .query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            rows
        };
        if services.len() > 1 {
            return Err(Error::AmbiguousLegacyStore);
        }
        if let Some(service) = services.into_iter().next() {
            let peer_id = stable_peer_id(&service);
            let now = now_epoch_secs();
            tx.execute(
                "INSERT INTO peers(peer_id, service, display_label, created_at) VALUES(?1, ?2, ?3, ?4)",
                params![peer_id, service, service, now],
            )?;
            bind_legacy_rows_to_peer(&tx, &peer_id)?;
        }
        tx.commit()?;
        self.require_peer_identity_ready()
    }

    /// Reconcile rows written by an earlier single-peer binary during a rollback.
    /// Succeeds only when the store holds at most one peer; refuses if multiple peers exist.
    pub fn reconcile_single_peer_rollback(&mut self) -> Result<usize, Error> {
        self.require_peer_identity_ready()?;
        let tx = self.connection.transaction()?;
        let peer_ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT peer_id FROM peers ORDER BY peer_id")?;
            let rows = stmt
                .query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            rows
        };
        let changed = match peer_ids.as_slice() {
            [] => 0,
            [peer_id] => bind_legacy_rows_to_peer(&tx, peer_id)?,
            _ => return Err(Error::AmbiguousLegacyStore),
        };
        tx.commit()?;
        Ok(changed)
    }

    /// Resolve a peer strictly by its exact verified OAuth binding. Never falls back to
    /// display labels, service names, or subject-only matching.
    pub fn resolve_peer_by_binding(&self, binding: &Binding) -> Result<PeerRecord, Error> {
        self.require_peer_identity_ready()?;
        self.connection
            .query_row(
                "SELECT p.peer_id, p.service, p.display_label, p.created_at
                 FROM peer_bindings b
                 JOIN peers p ON p.peer_id = b.peer_id
                 WHERE b.issuer = ?1 AND b.resource = ?2 AND b.subject = ?3 AND b.hosted_client = ?4",
                params![
                    binding.issuer,
                    binding.resource,
                    binding.subject,
                    binding.hosted_client
                ],
                |row| {
                    Ok(PeerRecord {
                        peer_id: row.get(0)?,
                        service: row.get(1)?,
                        display_label: row.get(2)?,
                        created_at: row.get(3)?,
                    })
                },
            )
            .optional()?
            .ok_or(Error::BindingNotFound)
    }

    /// Create a new peer starting with empty custody, outbound, and event state.
    pub fn create_peer(
        &mut self,
        peer_id: &str,
        service: &str,
        display_label: &str,
        binding: &Binding,
        grant_id: Option<&str>,
    ) -> Result<PeerRecord, Error> {
        self.require_peer_identity_ready()?;
        let tx = self.connection.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM peers WHERE peer_id = ?1 OR service = ?2)",
            params![peer_id, service],
            |row| row.get(0),
        )?;
        if exists {
            return Err(Error::PeerAlreadyExists);
        }
        let now = now_epoch_secs();
        tx.execute(
            "INSERT INTO peers(peer_id, service, display_label, created_at) VALUES(?1, ?2, ?3, ?4)",
            params![peer_id, service, display_label, now],
        )?;
        tx.execute(
            "INSERT INTO peer_bindings(issuer, resource, subject, hosted_client, peer_id, grant_id)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                binding.issuer,
                binding.resource,
                binding.subject,
                binding.hosted_client,
                peer_id,
                grant_id,
            ],
        )?;
        if let Some(grant) = grant_id {
            tx.execute(
                "INSERT INTO peer_grants(grant_id, peer_id) VALUES(?1, ?2)",
                params![grant, peer_id],
            )?;
        }
        tx.commit()?;
        Ok(PeerRecord {
            peer_id: peer_id.to_string(),
            service: service.to_string(),
            display_label: display_label.to_string(),
            created_at: now,
        })
    }

    /// Explicitly relink a new OAuth binding to an existing peer. Only succeeds when the
    /// verified subject matches the existing peer's subject; a different subject is refused.
    pub fn relink_peer(
        &mut self,
        peer_id: &str,
        new_binding: &Binding,
        grant_id: Option<&str>,
    ) -> Result<(), Error> {
        self.require_peer_identity_ready()?;
        let tx = self.connection.transaction()?;
        let peer_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM peers WHERE peer_id = ?1)",
            [peer_id],
            |row| row.get(0),
        )?;
        if !peer_exists {
            return Err(Error::PeerNotFound);
        }
        let existing_subject: Option<String> = tx
            .query_row(
                "SELECT subject FROM peer_bindings WHERE peer_id = ?1 LIMIT 1",
                [peer_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(existing_subject) = existing_subject else {
            return Err(Error::BindingNotFound);
        };
        if new_binding.subject != existing_subject {
            return Err(Error::SubjectMismatch);
        }
        tx.execute(
            "INSERT INTO peer_bindings(issuer, resource, subject, hosted_client, peer_id, grant_id)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new_binding.issuer,
                new_binding.resource,
                new_binding.subject,
                new_binding.hosted_client,
                peer_id,
                grant_id,
            ],
        )?;
        if let Some(grant) = grant_id {
            tx.execute(
                "INSERT OR IGNORE INTO peer_grants(grant_id, peer_id) VALUES(?1, ?2)",
                params![grant, peer_id],
            )?;
        }
        tx.execute(
            "INSERT INTO peer_relinks(peer_id, issuer, resource, subject, hosted_client, grant_id, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                peer_id,
                new_binding.issuer,
                new_binding.resource,
                new_binding.subject,
                new_binding.hosted_client,
                grant_id,
                now_epoch_secs(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Update only the presentation display label for a peer without altering its stable peer_id.
    pub fn rename_peer_label(&mut self, peer_id: &str, new_label: &str) -> Result<(), Error> {
        self.require_peer_identity_ready()?;
        let changed = self.connection.execute(
            "UPDATE peers SET display_label = ?2 WHERE peer_id = ?1",
            params![peer_id, new_label],
        )?;
        if changed == 0 {
            return Err(Error::PeerNotFound);
        }
        Ok(())
    }

    /// Summarize all state records bound to `peer_id`.
    pub fn peer_state_summary(&self, peer_id: &str) -> Result<PeerStateSummary, Error> {
        self.require_peer_identity_ready()?;
        let service: String = self
            .connection
            .query_row(
                "SELECT service FROM peers WHERE peer_id = ?1",
                [peer_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::PeerNotFound)?;
        let count = |table: &str| -> Result<usize, rusqlite::Error> {
            let sql = format!("SELECT COUNT(*) FROM {table} WHERE peer_id = ?1");
            let n: i64 = self
                .connection
                .query_row(&sql, [peer_id], |row| row.get(0))?;
            Ok(n as usize)
        };
        Ok(PeerStateSummary {
            peer_id: peer_id.to_string(),
            service,
            grant_count: count("peer_grants")?,
            custody_count: count("peer_custody_items")?,
            outbound_reservation_count: count("peer_outbound_reservations")?,
            outbound_retired_count: count("peer_outbound_retired")?,
            event_checkpoint_count: count("peer_event_checkpoints")?,
            event_subscription_count: count("peer_event_subscriptions")?,
        })
    }

    /// List custody upstream IDs bound to `peer_id`.
    pub fn peer_custody_upstream_ids(&self, peer_id: &str) -> Result<Vec<(String, String)>, Error> {
        self.require_peer_identity_ready()?;
        let mut stmt = self.connection.prepare(
            "SELECT c.bus, c.upstream_id
             FROM peer_custody_items p
             JOIN custody_items c ON c.bus = p.bus AND c.upstream_id = p.upstream_id
             WHERE p.peer_id = ?1
             ORDER BY c.bus, c.upstream_id",
        )?;
        let rows = stmt
            .query_map([peer_id], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// List outbound reservation request IDs bound to `peer_id`.
    pub fn peer_outbound_request_ids(&self, peer_id: &str) -> Result<Vec<String>, Error> {
        self.require_peer_identity_ready()?;
        let mut stmt = self.connection.prepare(
            "SELECT r.request_id
             FROM peer_outbound_reservations p
             JOIN outbound_reservations r
               ON r.owner = p.owner AND r.operation = p.operation AND r.request_id = p.request_id
             WHERE p.peer_id = ?1
             ORDER BY r.request_id",
        )?;
        let rows = stmt
            .query_map([peer_id], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// List event checkpoint `(owner_key, observation_checkpoint)` pairs bound to `peer_id`.
    pub fn peer_event_checkpoints(&self, peer_id: &str) -> Result<Vec<(String, i64)>, Error> {
        self.require_peer_identity_ready()?;
        let mut stmt = self.connection.prepare(
            "SELECT c.owner_key, c.observation_checkpoint
             FROM peer_event_checkpoints p
             JOIN event_checkpoints c ON c.owner_key = p.owner_key
             WHERE p.peer_id = ?1
             ORDER BY c.owner_key",
        )?;
        let rows = stmt
            .query_map([peer_id], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

fn bind_legacy_rows_to_peer(tx: &Connection, peer_id: &str) -> Result<usize, rusqlite::Error> {
    let mut total = 0usize;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_grants(grant_id, peer_id)
         SELECT id, ?1 FROM grants",
        [peer_id],
    )?;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_bindings(issuer, resource, subject, hosted_client, peer_id, grant_id)
         SELECT issuer, resource, subject, hosted_client, ?1, id FROM grants",
        [peer_id],
    )?;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_custody_items(bus, upstream_id, peer_id)
         SELECT bus, upstream_id, ?1 FROM custody_items",
        [peer_id],
    )?;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_outbound_reservations(owner, operation, request_id, peer_id)
         SELECT owner, operation, request_id, ?1 FROM outbound_reservations",
        [peer_id],
    )?;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_outbound_retired(owner, request_id, peer_id)
         SELECT owner, request_id, ?1 FROM outbound_retired",
        [peer_id],
    )?;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_event_checkpoints(owner_key, peer_id)
         SELECT owner_key, ?1 FROM event_checkpoints",
        [peer_id],
    )?;
    total += tx.execute(
        "INSERT OR IGNORE INTO peer_event_subscriptions(id, peer_id)
         SELECT id, ?1 FROM event_subscriptions",
        [peer_id],
    )?;
    Ok(total)
}
