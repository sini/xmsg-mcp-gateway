#![cfg(unix)]
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;
#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod serving_fixture;

use base64::Engine;
use rusqlite::{params, Connection};
use serde_json::json;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use xmsg_mcp_gateway::auth::Verifier;
use xmsg_mcp_gateway::grants::{Binding, Migration, Store};
use xmsg_mcp_gateway::outbound::{
    dispatch, legacy_outbound_owner, outbound_owner_parts, Endpoint, Error, Limits, Outcome,
    Permission, Policy, Receipt, Request, RequestId, SendArguments,
};
use xmsg_mcp_gateway::xmsg_config::XmsgConfig;

fn fingerprint(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn token(claims: &serde_json::Value) -> String {
    format!(
        "e30.{}.fixture",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(claims).unwrap())
    )
}

#[test]
fn outbound_owner_migration_upgrades_legacy_rows_and_preserves_peer_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state.db");
    let key = dir.path().join("events.key");
    std::fs::write(&key, vec![7u8; 32]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut store = Store::initialize(&state).unwrap();
    let b = Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://issuer.example".into(),
        resource: "https://gateway.example/mcp".into(),
        subject: "owner-1".into(),
        hosted_client: "client-a".into(),
    };
    store.enroll("grant-a", &b).unwrap();
    store.set_enabled("grant-a", 1, true).unwrap();
    store.migrate_profiles().unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store.migrate_retirement().unwrap();
    store
        .migrate_events(&xmsg_mcp_gateway::event_store::EventKey::load(&key).unwrap())
        .unwrap();
    store.migrate_attachments().unwrap();
    store.migrate_authorization_server().unwrap();

    let old_owner = legacy_outbound_owner(&b.service, &b.issuer, &b.resource, &b.subject);
    let expected_new = outbound_owner_parts(
        &b.service,
        &b.issuer,
        &b.resource,
        &b.subject,
        &b.hosted_client,
        "grant-a",
    );
    assert_ne!(old_owner, expected_new);

    let conn = Connection::open(&state).unwrap();
    conn.execute(
        "INSERT INTO outbound_reservations(owner, operation, request_id, payload_hash, sender, grant_id, grant_revision, idempotency_key, target, correlation, framed_text, created_at, retry_until, state, receipt, recovery_until)
         VALUES(?1, 'send', 'req-live', 'hash-1', 'xmsg-gateway@bus', 'grant-a', 2, 'idem-1', 'peer@node', NULL, 'hi', 100, 9999999999, 'confirmed', '{\"id\":\"m1\"}', 9999999999)",
        [&old_owner],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbound_retired(owner, request_id, sender, grant_id)
         VALUES(?1, 'req-retired', 'xmsg-gateway@bus', 'grant-a')",
        [&old_owner],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbound_request_fences(owner, request_id) VALUES(?1, 'req-live'), (?1, 'req-retired')",
        [&old_owner],
    )
    .unwrap();
    drop(conn);

    store.migrate_peer_identity().unwrap();
    assert_eq!(
        store.pending_migrations().unwrap(),
        vec!["migrate-outbound-owner"]
    );
    store.migrate_outbound_owner().unwrap();
    assert!(store.pending_migrations().unwrap().is_empty());
    assert!(store.migration_applied(Migration::OutboundOwner).unwrap());

    let conn = Connection::open(&state).unwrap();
    let res_owner: String = conn
        .query_row(
            "SELECT owner FROM outbound_reservations WHERE request_id='req-live'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let ret_owner: String = conn
        .query_row(
            "SELECT owner FROM outbound_retired WHERE request_id='req-retired'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let fence_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM outbound_request_fences WHERE owner=?1",
            [&expected_new],
            |r| r.get(0),
        )
        .unwrap();
    let peer_res_owner: String = conn
        .query_row(
            "SELECT owner FROM peer_outbound_reservations WHERE request_id='req-live'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let peer_ret_owner: String = conn
        .query_row(
            "SELECT owner FROM peer_outbound_retired WHERE request_id='req-retired'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(res_owner, expected_new);
    assert_eq!(ret_owner, expected_new);
    assert_eq!(fence_count, 2);
    assert_eq!(peer_res_owner, expected_new);
    assert_eq!(peer_ret_owner, expected_new);
}

#[test]
fn outbound_owner_migration_refuses_unknown_and_ambiguous_rows() {
    // Unknown grant_id in outbound_reservations
    {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.db");
        let mut store = Store::initialize(&state).unwrap();
        store.migrate_profiles().unwrap();
        store.migrate_custody().unwrap();
        store.migrate_outbound().unwrap();
        store.migrate_retirement().unwrap();
        let conn = Connection::open(&state).unwrap();
        conn.execute(
            "INSERT INTO outbound_reservations(owner, operation, request_id, payload_hash, sender, grant_id, grant_revision, idempotency_key, target, correlation, framed_text, created_at, retry_until, state)
             VALUES('unknown-owner', 'send', 'req-1', 'h', 's', 'missing-grant', 1, 'k', 't', NULL, 'hi', 1, 2, 'pending')",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(store.migrate_outbound_owner().is_err());
        assert!(!store.migration_applied(Migration::OutboundOwner).unwrap());
    }

    // Ambiguous orphaned fence with two grants sharing (service, issuer, resource, subject)
    {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.db");
        let mut store = Store::initialize(&state).unwrap();
        let b1 = Binding {
            service: "gateway".into(),
            issuer: "https://issuer.example".into(),
            resource: "https://gateway.example/mcp".into(),
            subject: "owner".into(),
            hosted_client: "client-1".into(),
        };
        let b2 = Binding {
            hosted_client: "client-2".into(),
            ..b1.clone()
        };
        store.enroll("g1", &b1).unwrap();
        store.enroll("g2", &b2).unwrap();
        store.migrate_profiles().unwrap();
        store.migrate_custody().unwrap();
        store.migrate_outbound().unwrap();
        store.migrate_retirement().unwrap();
        let old_owner = legacy_outbound_owner(&b1.service, &b1.issuer, &b1.resource, &b1.subject);
        let conn = Connection::open(&state).unwrap();
        conn.execute(
            "INSERT INTO outbound_request_fences(owner, request_id) VALUES(?1, 'orphan-req')",
            [&old_owner],
        )
        .unwrap();
        drop(conn);
        assert!(store.migrate_outbound_owner().is_err());
        assert!(!store.migration_applied(Migration::OutboundOwner).unwrap());
    }
}

#[tokio::test]
async fn outbound_retries_stay_scoped_to_client_and_grant_and_unmigrated_is_refused() {
    let fixture = serving_fixture::Fixture::new();
    let mut first_config = fixture.config["verifier"].clone();
    first_config["required_scopes"] = json!(["send:write"]);
    let mut second_config = first_config.clone();
    second_config["hosted_client"] = json!("other-client");
    let verifier = Verifier::from_profiles(vec![
        serde_json::from_value(first_config).unwrap(),
        serde_json::from_value(second_config).unwrap(),
    ])
    .unwrap();
    let other_client = Binding {
        hosted_client: "other-client".into(),
        ..fixture.binding.clone()
    };

    let mut own_claims = provider::claims(&fixture.binding);
    own_claims["scope"] = json!("send:write");
    let own_bearer = token(&own_claims);
    fixture
        .tokens
        .lock()
        .unwrap()
        .insert(own_bearer.clone(), own_claims);

    let mut other_claims = provider::claims(&other_client);
    other_claims["scope"] = json!("send:write");
    let other_bearer = token(&other_claims);
    fixture
        .tokens
        .lock()
        .unwrap()
        .insert(other_bearer.clone(), other_claims);

    let mut store = Store::open(&fixture.store_file).unwrap();
    store.migrate_profiles().unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store.migrate_retirement().unwrap();
    store.enroll("other-grant", &other_client).unwrap();
    store.set_enabled("other-grant", 1, true).unwrap();
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["receiver@peer".into()]),
            required_scope: "send:write".into(),
        }),
        reply: None,
    };
    store.set_outbound_policy("grant", 2, &policy).unwrap();
    store
        .set_outbound_policy("other-grant", 2, &policy)
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = XmsgConfig {
        service: "gateway".into(),
        expected_node: "fixture".into(),
        daemon_uid: xmsg::client::current_uid(),
        register_socket: directory.path().join("register.sock"),
        agent_socket: directory.path().join("agent.sock"),
        max_frame_bytes: 4096,
        operation_timeout_ms: 2000,
    };
    let listener = UnixListener::bind(&config.register_socket).unwrap();
    let agent = UnixListener::bind(&config.agent_socket).unwrap();
    std::fs::set_permissions(
        &config.register_socket,
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::set_permissions(&config.agent_socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let reg_server = tokio::spawn(async move {
        let mut reg = BufReader::new(listener.accept().await.unwrap().0);
        let mut line = String::new();
        reg.read_line(&mut line).await.unwrap();
        reg.get_mut()
            .write_all(
                b"{\"status\":\"ok\",\"node\":\"fixture\",\"address\":\"gateway@fixture\"}\n",
            )
            .await
            .unwrap();
        let _ = reg.read_line(&mut line).await;
    });
    let agent_server = tokio::spawn(async move {
        while let Ok((stream, _)) = agent.accept().await {
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let req: serde_json::Value = serde_json::from_str(&req_line).unwrap();
            let resp = match req["action"].as_str() {
                Some("health") => "{\"status\":\"ok\"}\n",
                Some("list") => {
                    "{\"status\":\"ok\",\"nodes\":[{\"node\":\"peer\",\"status\":\"ok\"}],\"recipients\":[{\"address\":\"receiver@peer\",\"node\":\"peer\",\"kind\":\"service\",\"harness\":\"svc\",\"status\":\"live\",\"label\":\"receiver\",\"user\":\"fixture-user\"}],\"total\":1,\"truncated\":false}\n"
                }
                Some("send") | Some("send_service") => {
                    "{\"status\":\"ok\",\"message_id\":\"msg-other\",\"address\":\"receiver@peer\",\"outcome\":\"delivered\"}\n"
                }
                other => panic!("unexpected agent action: {other:?}"),
            };
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;
        }
    });
    let registration = config.register().await.unwrap();
    let endpoint = Endpoint::from_registered(&registration).unwrap();
    let limits = Limits {
        dedup_lifetime_secs: 60,
        result_recovery_secs: 86400,
        max_framed_bytes: 65536,
        timeout: Duration::from_secs(3),
        max_reservations: 1000,
        max_retained_bytes: 64 * 1024 * 1024,
    };
    let request = Request::Send(SendArguments {
        attachments: vec![],
        request_id: RequestId::parse("shared-id").unwrap(),
        to: "receiver@peer".into(),
        text: "hello".into(),
    });

    // Unmigrated store must refuse outbound dispatch.
    let unmigrated = dispatch(
        &mut store,
        &endpoint,
        &verifier,
        &own_bearer,
        "bus",
        &request,
        &limits,
    )
    .await;
    assert!(matches!(unmigrated, Err(Error::MigrationRequired)));

    // Seed a pre-migration confirmed reservation for grant/client-a, then migrate.
    let old_owner = legacy_outbound_owner(
        &fixture.binding.service,
        &fixture.binding.issuer,
        &fixture.binding.resource,
        &fixture.binding.subject,
    );
    let payload = fingerprint(&["send", "receiver@peer", "", "hello"]);
    let own_receipt = Receipt::Send(xmsg::client::SendResult {
        message_id: "msg-own".into(),
        address: "receiver@peer".into(),
        outcome: "delivered".into(),
    });
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let db = Connection::open(&fixture.store_file).unwrap();
    db.execute(
        "INSERT INTO outbound_request_fences VALUES(?1, 'shared-id')",
        [&old_owner],
    )
    .unwrap();
    db.execute(
        "INSERT INTO outbound_reservations(owner,operation,request_id,payload_hash,sender,grant_id,grant_revision,idempotency_key,target,framed_text,created_at,retry_until,state,receipt,recovery_until)
         VALUES(?1,'send','shared-id',?2,'gateway@fixture','grant',2,'own-key','receiver@peer','hello',?3,?4,'confirmed',?5,?4)",
        params![
            old_owner,
            payload,
            at,
            at + 86400,
            serde_json::to_string(&own_receipt).unwrap()
        ],
    )
    .unwrap();
    drop(db);

    store.migrate_outbound_owner().unwrap();

    // Retrying with the originating client+grant recovers the migrated reservation without bus I/O.
    let own_outcome = dispatch(
        &mut store,
        &endpoint,
        &verifier,
        &own_bearer,
        "bus",
        &request,
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(own_outcome, Outcome::Confirmed(own_receipt));

    // The other client+grant with the same request_id is isolated and submits its own message.
    let other_outcome = dispatch(
        &mut store,
        &endpoint,
        &verifier,
        &other_bearer,
        "bus",
        &request,
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(
        other_outcome,
        Outcome::Confirmed(Receipt::Send(xmsg::client::SendResult {
            message_id: "msg-other".into(),
            address: "receiver@peer".into(),
            outcome: "delivered".into(),
        }))
    );

    drop(endpoint);
    drop(registration);
    agent_server.abort();
    tokio::time::timeout(Duration::from_secs(2), reg_server)
        .await
        .unwrap()
        .unwrap();
}
