use rusqlite::{params, Connection};
use xmsg_mcp_gateway::event_store::EventKey;
use xmsg_mcp_gateway::grants::{Binding, Migration, Store};
use xmsg_mcp_gateway::peer_identity::{stable_peer_id, Error as PeerError};

fn key_file(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let file = dir.join("event.key");
    std::fs::write(&file, [7u8; 32]).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    file
}

fn artemis_binding() -> Binding {
    Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://auth.example.test".into(),
        resource: "https://gateway.example.test/mcp".into(),
        subject: "subject-artemis".into(),
        hosted_client: "client-artemis-1".into(),
    }
}

fn seed_migrated_base_store(dir: &std::path::Path) -> (std::path::PathBuf, Store) {
    let state = dir.join("state.db");
    let key_path = key_file(dir);
    let key = EventKey::load(&key_path).unwrap();
    let mut store = Store::initialize(&state).unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_events(&key).unwrap();
    store.migrate_profiles().unwrap();
    store.migrate_attachments().unwrap();
    store.migrate_authorization_server().unwrap();
    (state, store)
}

fn seed_artemis_legacy_state(state: &std::path::Path) {
    let conn = Connection::open(state).unwrap();
    let b = artemis_binding();
    conn.execute(
        "INSERT INTO grants(id, service, issuer, resource, subject, hosted_client, revision, enabled)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, 1, 1)",
        params!["grant-artemis", b.service, b.issuer, b.resource, b.subject, b.hosted_client],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO custody_items(bus, upstream_id, event_id, grant_id, grant_revision, mailbox, owner, origin, text, envelope, in_reply_to, fingerprint, received_at, expires_at, held)
         VALUES('bus-1', 'up-1', 'ev-1', 'grant-artemis', 1, 'xmsg-gateway@xmsg-gateway.xmsg-gateway', 'artemis', 'peer@node', 'hello', NULL, NULL, 'fp-1', 100, 9999999999, 1)",
        [],
    )
    .unwrap();
    let legacy_owner = xmsg_mcp_gateway::outbound::legacy_outbound_owner(
        &b.service,
        &b.issuer,
        &b.resource,
        &b.subject,
    );
    conn.execute(
        "INSERT INTO outbound_reservations(owner, operation, request_id, payload_hash, sender, grant_id, grant_revision, idempotency_key, target, correlation, framed_text, created_at, retry_until, state, receipt)
         VALUES(?1, 'send', 'req-1', 'hash-1', 'xmsg-gateway@xmsg-gateway.xmsg-gateway', 'grant-artemis', 1, 'idem-1', 'peer@node', NULL, 'hi', 100, 9999999999, 'confirmed', '{\"id\":\"m1\"}')",
        [&legacy_owner],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbound_retired(owner, request_id, sender, grant_id)
         VALUES(?1, 'req-0', 'xmsg-gateway@xmsg-gateway.xmsg-gateway', 'grant-artemis')",
        [&legacy_owner],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO event_checkpoints(owner_key, observation_checkpoint) VALUES('ev-owner-1', 42)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO event_subscriptions(id, owner_key, service, issuer, resource, subject, hosted_client, bus, mailbox, grant_id, grant_revision, generation, expires, url, secret, bearer, status)
         VALUES('sub-1', 'ev-owner-1', 'xmsg-gateway', ?1, ?2, ?3, ?4, 'bus-1', 'xmsg-gateway@xmsg-gateway.xmsg-gateway', 'grant-artemis', 1, 1, 9999999999, X'01', X'02', X'03', 'active')",
        params![b.issuer, b.resource, b.subject, b.hosted_client],
    )
    .unwrap();
}

#[test]
fn existing_peer_migration_binds_all_state_and_replays_across_restart_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut store) = seed_migrated_base_store(dir.path());
    seed_artemis_legacy_state(&state);

    assert_eq!(
        store.pending_migrations().unwrap(),
        vec!["migrate-peer-identity", "migrate-outbound-owner"]
    );
    store.migrate_peer_identity().unwrap();
    store.migrate_outbound_owner().unwrap();
    assert!(store.pending_migrations().unwrap().is_empty());
    assert!(store.migration_applied(Migration::PeerIdentity).unwrap());

    let expected_peer_id = stable_peer_id("xmsg-gateway");
    let resolved = store.resolve_peer_by_binding(&artemis_binding()).unwrap();
    assert_eq!(resolved.peer_id, expected_peer_id);
    assert_eq!(resolved.service, "xmsg-gateway");

    let summary = store.peer_state_summary(&expected_peer_id).unwrap();
    assert_eq!(summary.grant_count, 1);
    assert_eq!(summary.custody_count, 1);
    assert_eq!(summary.outbound_reservation_count, 1);
    assert_eq!(summary.outbound_retired_count, 1);
    assert_eq!(summary.event_checkpoint_count, 1);
    assert_eq!(summary.event_subscription_count, 1);

    // Simulate process restart.
    drop(store);
    let reopened = Store::open(&state).unwrap();
    assert_eq!(
        reopened
            .peer_custody_upstream_ids(&expected_peer_id)
            .unwrap(),
        vec![("bus-1".into(), "up-1".into())]
    );
    assert_eq!(
        reopened
            .peer_outbound_request_ids(&expected_peer_id)
            .unwrap(),
        vec!["req-1".to_string()]
    );
    assert_eq!(
        reopened.peer_event_checkpoints(&expected_peer_id).unwrap(),
        vec![("ev-owner-1".into(), 42)]
    );
    drop(reopened);

    // Simulate rollback to the previous single-peer binary: user_version remains 5 and
    // legacy tables remain writable without touching peer_* tables.
    {
        let legacy_conn = Connection::open(&state).unwrap();
        let user_version: i64 = legacy_conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(user_version, 5);
        legacy_conn
            .execute(
                "INSERT INTO custody_items(bus, upstream_id, event_id, grant_id, grant_revision, mailbox, owner, origin, text, envelope, in_reply_to, fingerprint, received_at, expires_at, held)
                 VALUES('bus-1', 'up-rollback', 'ev-rb', 'grant-artemis', 1, 'xmsg-gateway@xmsg-gateway.xmsg-gateway', 'artemis', 'peer@node', 'during-rollback', NULL, NULL, 'fp-rb', 200, 9999999999, 1)",
                [],
            )
            .unwrap();
        legacy_conn
            .execute(
                "INSERT INTO outbound_reservations(owner, operation, request_id, payload_hash, sender, grant_id, grant_revision, idempotency_key, target, correlation, framed_text, created_at, retry_until, state, receipt)
                 VALUES('owner-artemis', 'send', 'req-rb', 'hash-rb', 'xmsg-gateway@xmsg-gateway.xmsg-gateway', 'grant-artemis', 1, 'idem-rb', 'peer@node', NULL, 'rb', 200, 9999999999, 'confirmed', '{\"id\":\"m-rb\"}')",
                [],
            )
            .unwrap();
    }

    // Restart forward again and reconcile rollback-era writes.
    let mut forward = Store::open(&state).unwrap();
    let reconciled = forward.reconcile_single_peer_rollback().unwrap();
    assert_eq!(reconciled, 2);
    assert_eq!(
        forward
            .peer_custody_upstream_ids(&expected_peer_id)
            .unwrap(),
        vec![
            ("bus-1".into(), "up-1".into()),
            ("bus-1".into(), "up-rollback".into()),
        ]
    );
    assert_eq!(
        forward
            .peer_outbound_request_ids(&expected_peer_id)
            .unwrap(),
        vec!["req-1".to_string(), "req-rb".to_string()]
    );
}

#[test]
fn second_synthetic_peer_starts_empty_and_cannot_see_first_peer_state() {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut store) = seed_migrated_base_store(dir.path());
    seed_artemis_legacy_state(&state);
    store.migrate_peer_identity().unwrap();

    let gemini_binding = Binding {
        service: "gemini".into(),
        issuer: "https://auth.example.test".into(),
        resource: "https://gateway.example.test/mcp".into(),
        subject: "subject-gemini".into(),
        hosted_client: "client-gemini-1".into(),
    };
    let gemini_id = stable_peer_id("gemini");
    let created = store
        .create_peer(
            &gemini_id,
            "gemini",
            "Gemini",
            &gemini_binding,
            Some("grant-gemini"),
        )
        .unwrap();
    assert_eq!(created.peer_id, gemini_id);

    let summary = store.peer_state_summary(&gemini_id).unwrap();
    assert_eq!(summary.custody_count, 0);
    assert_eq!(summary.outbound_reservation_count, 0);
    assert_eq!(summary.outbound_retired_count, 0);
    assert_eq!(summary.event_checkpoint_count, 0);
    assert_eq!(summary.event_subscription_count, 0);
    assert!(store
        .peer_custody_upstream_ids(&gemini_id)
        .unwrap()
        .is_empty());
    assert!(store
        .peer_outbound_request_ids(&gemini_id)
        .unwrap()
        .is_empty());
    assert!(store.peer_event_checkpoints(&gemini_id).unwrap().is_empty());

    // Multi-peer store must refuse single-peer rollback inference.
    assert!(matches!(
        store.reconcile_single_peer_rollback().unwrap_err(),
        PeerError::AmbiguousLegacyStore
    ));
}

#[test]
fn label_independence_and_explicit_relink_refuses_different_subject() {
    let dir = tempfile::tempdir().unwrap();
    let (state, mut store) = seed_migrated_base_store(dir.path());
    seed_artemis_legacy_state(&state);
    store.migrate_peer_identity().unwrap();

    let artemis_id = stable_peer_id("xmsg-gateway");
    // Display label change never alters stable peer_id or state.
    store
        .rename_peer_label(&artemis_id, "Renamed Label")
        .unwrap();
    let resolved = store.resolve_peer_by_binding(&artemis_binding()).unwrap();
    assert_eq!(resolved.peer_id, artemis_id);
    assert_eq!(resolved.display_label, "Renamed Label");

    // Unmapped client even with same subject is refused until explicitly relinked.
    let rotated_client = Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://auth.example.test".into(),
        resource: "https://gateway.example.test/mcp".into(),
        subject: "subject-artemis".into(),
        hosted_client: "client-artemis-2".into(),
    };
    assert!(matches!(
        store.resolve_peer_by_binding(&rotated_client).unwrap_err(),
        PeerError::BindingNotFound
    ));

    // Different subject is refused on explicit relink and never inherits.
    let wrong_subject = Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://auth.example.test".into(),
        resource: "https://gateway.example.test/mcp".into(),
        subject: "subject-attacker".into(),
        hosted_client: "client-attacker".into(),
    };
    assert!(matches!(
        store
            .relink_peer(&artemis_id, &wrong_subject, Some("grant-attacker"))
            .unwrap_err(),
        PeerError::SubjectMismatch
    ));
    assert!(matches!(
        store.resolve_peer_by_binding(&wrong_subject).unwrap_err(),
        PeerError::BindingNotFound
    ));

    // Explicit relink with the same verified subject restores access to the existing peer.
    store
        .relink_peer(&artemis_id, &rotated_client, Some("grant-artemis-2"))
        .unwrap();
    let relinked = store.resolve_peer_by_binding(&rotated_client).unwrap();
    assert_eq!(relinked.peer_id, artemis_id);
    assert_eq!(
        store.peer_state_summary(&artemis_id).unwrap().custody_count,
        1
    );
}
